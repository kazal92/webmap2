"""Tests for capture sessions, SQLite WAL storage, scoping, persistence, and security."""

from __future__ import annotations

import sqlite3

from fastapi.testclient import TestClient

from backend.app.launcher_config import load_config
from backend.app.main import create_app
from backend.app.settings import in_capture_scope, site_domain, valid_host_header
from backend.app.store.sqlite_base import open_db
from backend.tests.conftest import (
    UI_REVIEW_HEADERS,
    UI_SYNC_HEADERS,
    VALID_EXT_ORIGIN,
    create_session,
    post_capture_record,
)


def test_health_and_wal_mode(client: TestClient, isolated_projects_dir) -> None:
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"

    db_file = isolated_projects_dir / "default.sqlite3"
    assert db_file.is_file()
    conn = open_db(db_file)
    try:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        sync_val = conn.execute("PRAGMA synchronous;").fetchone()[0]
        assert str(mode).lower() == "wal"
        assert int(sync_val) == 1  # NORMAL
    finally:
        conn.close()


def test_cctld_scope_and_host_validation() -> None:
    assert site_domain("api.example.co.kr") == "example.co.kr"
    assert site_domain("auth.corp.co.uk") == "corp.co.uk"
    assert site_domain("portal.sub.example.co.jp") == "example.co.jp"

    assert in_capture_scope("https://api.example.co.kr/v1", "https://app.example.co.kr", True)
    assert not in_capture_scope("https://evil-example.co.kr/v1", "https://app.example.co.kr", True)
    assert not in_capture_scope("https://evil.co.kr/v1", "https://app.example.co.kr", True)
    assert not in_capture_scope("https://api.example.co.kr/v1", "https://app.example.co.kr", False)

    assert valid_host_header("127.0.0.1:8765")
    assert valid_host_header("localhost:8765")
    assert valid_host_header("[::1]:8765")
    assert valid_host_header("127.0.0.1:9000")
    assert valid_host_header("localhost:9000")
    assert valid_host_header("[::1]:9000")
    assert not valid_host_header("evil.com")
    assert not valid_host_header("127.0.0.1.evil.com:8765")


def test_load_config_defaults_to_port_9000(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("WEBMAP_PORT", raising=False)
    monkeypatch.delenv("WEBMAP_HOST", raising=False)
    monkeypatch.delenv("WEBMAP_CONFIG", raising=False)
    cfg = load_config(tmp_path / "missing.toml")
    assert cfg.server.host == "127.0.0.1"
    assert cfg.server.port == 9000
    assert cfg.analysis.max_js_url_strings == 2000


def test_security_middlewares_and_499_disconnect(client: TestClient) -> None:
    # Bad Host blocked (DNS rebinding)
    bad_host = client.get("/api/v1/health", headers={"Host": "attacker.example"})
    assert bad_host.status_code == 403

    # Missing x-webmap-action CSRF header on UI write
    no_csrf = client.post("/api/v1/projects", json={"id": "p2", "name": "P2"})
    assert no_csrf.status_code == 403

    sess = create_session(client, scope_origin="https://app.example.co.kr")

    # Bad extension origin
    bad_ext = post_capture_record(
        client,
        sess,
        {"url": "https://app.example.co.kr/api/ping", "method": "GET", "status": 200},
        origin="https://evil.example",
    )
    assert bad_ext.status_code == 403

    # Bad HMAC browser token
    bad_tok = post_capture_record(
        client,
        sess,
        {"url": "https://app.example.co.kr/api/ping", "method": "GET", "status": 200},
        token="00" * 32,
    )
    assert bad_tok.status_code == 401

    # Chrome extension Origin allowed on session creation/preflight (with x-webmap-action)
    opt_resp = client.options(
        "/api/v1/chrome/sessions",
        headers={"Origin": VALID_EXT_ORIGIN},
    )
    assert opt_resp.status_code == 204
    assert opt_resp.headers.get("access-control-allow-origin") == VALID_EXT_ORIGIN

    ext_sess_resp = client.post(
        "/api/v1/chrome/sessions",
        headers={"Origin": VALID_EXT_ORIGIN, **UI_SYNC_HEADERS},
        json={"project_id": "default", "scope_origin": "https://app.example.co.kr"},
    )
    assert ext_sess_resp.status_code == 200
    assert ext_sess_resp.headers.get("access-control-allow-origin") == VALID_EXT_ORIGIN

    # Arbitrary web origin still blocked on session creation
    evil_sess_resp = client.post(
        "/api/v1/chrome/sessions",
        headers={"Origin": "https://evil.example", **UI_SYNC_HEADERS},
        json={"project_id": "default", "scope_origin": "https://app.example.co.kr"},
    )
    assert evil_sess_resp.status_code == 403

    # Chrome extension Origin allowed on project listing & creation (least privilege)
    ext_proj_opt = client.options(
        "/api/v1/projects",
        headers={"Origin": VALID_EXT_ORIGIN},
    )
    assert ext_proj_opt.status_code == 204
    assert ext_proj_opt.headers.get("access-control-allow-origin") == VALID_EXT_ORIGIN

    ext_proj_list = client.get(
        "/api/v1/projects",
        headers={"Origin": VALID_EXT_ORIGIN},
    )
    assert ext_proj_list.status_code == 200
    assert ext_proj_list.headers.get("access-control-allow-origin") == VALID_EXT_ORIGIN

    ext_proj_create = client.post(
        "/api/v1/projects",
        headers={"Origin": VALID_EXT_ORIGIN, **UI_SYNC_HEADERS},
        json={"id": "ext-created", "name": "Ext Created"},
    )
    assert ext_proj_create.status_code == 200
    assert ext_proj_create.headers.get("access-control-allow-origin") == VALID_EXT_ORIGIN

    # Arbitrary web origin blocked on project creation
    evil_proj_create = client.post(
        "/api/v1/projects",
        headers={"Origin": "https://evil.example", **UI_SYNC_HEADERS},
        json={"id": "evil-proj", "name": "Evil"},
    )
    assert evil_proj_create.status_code == 403

    # Extension origin stays blocked on project edit/delete (least privilege)
    ext_proj_patch = client.patch(
        "/api/v1/projects/ext-created",
        headers={"Origin": VALID_EXT_ORIGIN, **UI_SYNC_HEADERS},
        json={"name": "Blocked"},
    )
    assert ext_proj_patch.status_code == 403

    ext_proj_del = client.delete(
        "/api/v1/projects/ext-created",
        headers={"Origin": VALID_EXT_ORIGIN, **UI_SYNC_HEADERS},
    )
    assert ext_proj_del.status_code == 403


def test_capture_dedupe_pause_resume_and_subdomain_distribution(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://app.example.co.kr", include_subdomains=True)

    # First record
    r1 = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/v1/users/42?tab=profile",
            "method": "GET",
            "status": 200,
            "wire_request_headers": {"Authorization": "Bearer abc", "Cookie": "sid=1"},
            "response_headers": {"Content-Type": "application/json"},
            "response_body": '{"ok":true}',
        },
    )
    assert r1.status_code == 200
    assert r1.json()["accepted"] is True
    assert r1.json()["deduped"] is False
    assert r1.json()["site_origin"] == "https://api.example.co.kr"

    # Duplicate record (same method, template, query keys, status, body hash)
    r2 = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/v1/users/99?tab=security",
            "method": "GET",
            "status": 200,
            "response_body": '{"ok":true}',
        },
    )
    assert r2.status_code == 200
    assert r2.json()["deduped"] is True

    # Out of scope rejected
    r_oos = post_capture_record(
        client,
        sess,
        {"url": "https://evil-example.co.kr/leak", "method": "GET", "status": 200},
    )
    assert r_oos.status_code == 200
    assert r_oos.json()["accepted"] is False
    assert r_oos.json()["reason"] == "out_of_scope"

    # Pause -> skip -> Resume -> accept
    p_res = client.post(f"/api/v1/chrome/sessions/{sess['id']}/pause", headers=UI_SYNC_HEADERS)
    assert p_res.status_code == 200
    assert p_res.json()["session"]["status"] == "paused"

    r_paused = post_capture_record(
        client,
        sess,
        {"url": "https://app.example.co.kr/paused-check", "method": "GET", "status": 200},
    )
    assert r_paused.json()["accepted"] is False
    assert r_paused.json()["reason"] == "paused"

    res_res = client.post(f"/api/v1/chrome/sessions/{sess['id']}/resume", headers=UI_SYNC_HEADERS)
    assert res_res.status_code == 200
    assert res_res.json()["session"]["status"] == "active"

    r_resumed = post_capture_record(
        client,
        sess,
        {"url": "https://app.example.co.kr/resumed-check", "method": "POST", "status": 201},
    )
    assert r_resumed.json()["accepted"] is True

    # Stop -> 409 on further capture
    stop_res = client.post(f"/api/v1/chrome/sessions/{sess['id']}/stop", headers=UI_SYNC_HEADERS)
    assert stop_res.status_code == 200
    r_after_stop = post_capture_record(
        client,
        sess,
        {"url": "https://app.example.co.kr/after-stop", "method": "GET", "status": 200},
    )
    assert r_after_stop.status_code == 409


def test_project_isolation_restart_persistence_and_exports(make_app) -> None:
    app1 = make_app()
    with TestClient(app1) as c1:
        assert c1.post("/api/v1/projects", headers=UI_SYNC_HEADERS, json={"id": "proj-a", "name": "A"}).status_code == 200
        assert c1.post("/api/v1/projects", headers=UI_SYNC_HEADERS, json={"id": "proj-b", "name": "B"}).status_code == 200

        sess_a = create_session(c1, project_id="proj-a", scope_origin="https://portal.example.com")
        rec = post_capture_record(
            c1,
            sess_a,
            {
                "url": "https://portal.example.com/assets/app.js",
                "method": "GET",
                "status": 200,
                "mime_type": "application/javascript",
                "response_body": 'fetch("/api/secret/export", { method: "POST" });',
            },
        )
        assert rec.status_code == 200
        site_id = rec.json()["site_id"]

        c1.post(f"/api/v1/chrome/sessions/{sess_a['id']}/flush", headers=UI_SYNC_HEADERS)

        scripts_a = c1.get(f"/api/v1/chrome/sites/{site_id}/scripts?project_id=proj-a").json()["scripts"]
        assert len(scripts_a) == 1
        script_id = scripts_a[0]["id"]

        # Project B must NOT see Project A's script
        leak_check = c1.get(f"/api/v1/chrome/scripts/{script_id}?project_id=proj-b")
        assert leak_check.status_code == 404

        # Hide route & save review memo in Project A
        routes_a = c1.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=proj-a").json()["routes"]
        target_route = next(r for r in routes_a if r["path_template"] == "/api/secret/export")
        assert (
            c1.patch(
                f"/api/v1/chrome/sites/{site_id}/routes/{target_route['id']}/hidden?project_id=proj-a",
                headers=UI_REVIEW_HEADERS,
                json={"hidden": True},
            ).status_code
            == 200
        )
        assert (
            c1.put(
                f"/api/v1/chrome/sites/{site_id}/routes/{target_route['id']}/review?project_id=proj-a",
                headers=UI_REVIEW_HEADERS,
                json={"status": "investigating", "priority": "critical", "note": "Check IDOR on export"},
            ).status_code
            == 200
        )

        # Chronological records + CSV/JSON export
        recs = c1.get(f"/api/v1/chrome/sites/{site_id}/records?project_id=proj-a").json()["records"]
        assert len(recs) == 1
        csv_resp = c1.get("/api/v1/projects/proj-a/export?format=csv")
        assert csv_resp.status_code == 200
        assert "/api/secret/export" in csv_resp.text
        assert "Check IDOR on export" in csv_resp.text

    # Simulate full server restart with a brand new create_app() instance
    app2 = make_app()
    with TestClient(app2) as c2:
        sites_restored = c2.get("/api/v1/chrome/sites?project_id=proj-a").json()["sites"]
        assert len(sites_restored) == 1

        visible_only = c2.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=proj-a").json()["routes"]
        assert all(r["path_template"] != "/api/secret/export" for r in visible_only)

        with_hidden = c2.get(
            f"/api/v1/chrome/sites/{site_id}/routes?project_id=proj-a&include_hidden=true"
        ).json()["routes"]
        restored = next(r for r in with_hidden if r["path_template"] == "/api/secret/export")
        assert restored["hidden"] is True
        assert restored["review_status"] == "investigating"
        assert restored["review_priority"] == "critical"
        assert restored["review_note"] == "Check IDOR on export"


def test_client_disconnect_returns_499(client: TestClient) -> None:
    from starlette.requests import ClientDisconnect
    from backend.app.routers import capture as capture_router

    sess = create_session(client, scope_origin="https://app.example.co.kr")
    orig_body = capture_router.Request.body

    async def fake_body(self):
        raise ClientDisconnect()

    capture_router.Request.body = fake_body
    try:
        resp = client.post(
            f"/api/v1/chrome/capture/{sess['id']}/record",
            headers={
                "Origin": VALID_EXT_ORIGIN,
                "X-WebMap-Browser-Token": sess["browser_token"],
            },
            content=b"{}",
        )
        assert resp.status_code == 499
    finally:
        capture_router.Request.body = orig_body


def test_project_update_rename_and_delete_lifecycle(client: TestClient, isolated_projects_dir) -> None:
    # Create two projects
    r_a = client.post(
        "/api/v1/projects",
        headers=UI_SYNC_HEADERS,
        json={"id": "proj-a", "name": "Project A"},
    )
    assert r_a.status_code == 200
    r_other = client.post(
        "/api/v1/projects",
        headers=UI_SYNC_HEADERS,
        json={"id": "proj-existing", "name": "Existing"},
    )
    assert r_other.status_code == 200

    # Capture a route in proj-a
    sess = create_session(client, project_id="proj-a", scope_origin="https://app.example.co.kr")
    rec = post_capture_record(
        client,
        sess,
        {"url": "https://app.example.co.kr/api/v1/profile", "method": "GET", "status": 200},
    )
    assert rec.status_code == 200

    # Display name edit works even while capture session is active
    rename_name_resp = client.patch(
        "/api/v1/projects/proj-a",
        headers=UI_SYNC_HEADERS,
        json={"name": "Project A Renamed"},
    )
    assert rename_name_resp.status_code == 200
    assert rename_name_resp.json()["project"]["name"] == "Project A Renamed"
    assert rename_name_resp.json()["project"]["id"] == "proj-a"

    # ID rename & delete blocked (409) while capture session is active
    busy_rename = client.patch(
        "/api/v1/projects/proj-a",
        headers=UI_SYNC_HEADERS,
        json={"new_id": "proj-b", "name": "Project B"},
    )
    assert busy_rename.status_code == 409
    busy_delete = client.delete("/api/v1/projects/proj-a", headers=UI_SYNC_HEADERS)
    assert busy_delete.status_code == 409

    # Stop session, then rename ID + name
    stop_resp = client.post(f"/api/v1/chrome/sessions/{sess['id']}/stop", headers=UI_SYNC_HEADERS)
    assert stop_resp.status_code == 200

    # Duplicate ID conflict returns 409
    dup_resp = client.patch(
        "/api/v1/projects/proj-a",
        headers=UI_SYNC_HEADERS,
        json={"new_id": "proj-existing"},
    )
    assert dup_resp.status_code == 409

    rename_resp = client.patch(
        "/api/v1/projects/proj-a",
        headers=UI_SYNC_HEADERS,
        json={"new_id": "proj-b", "name": "Project B"},
    )
    assert rename_resp.status_code == 200
    proj_b = rename_resp.json()["project"]
    assert proj_b["id"] == "proj-b"
    assert proj_b["name"] == "Project B"
    assert proj_b["counts"]["routes"] == 1
    assert not (isolated_projects_dir / "proj-a.sqlite3").exists()
    assert (isolated_projects_dir / "proj-b.sqlite3").is_file()

    # Case-only rename on Windows/Linux works cleanly
    case_resp = client.patch(
        "/api/v1/projects/proj-b",
        headers=UI_SYNC_HEADERS,
        json={"new_id": "Proj-B", "name": "Project B Upper"},
    )
    assert case_resp.status_code == 200
    assert case_resp.json()["project"]["id"] == "Proj-B"

    # Data remains intact under new project ID
    sites_b = client.get("/api/v1/chrome/sites?project_id=Proj-B").json()["sites"]
    assert len(sites_b) == 1
    routes_b = client.get(f"/api/v1/chrome/sites/{sites_b[0]['id']}/routes?project_id=Proj-B").json()["routes"]
    assert any(r["path_template"] == "/api/v1/profile" for r in routes_b)

    # Delete all projects including default -> list becomes empty cleanly
    for pid in ("Proj-B", "proj-existing", "default"):
        del_resp = client.delete(f"/api/v1/projects/{pid}", headers=UI_SYNC_HEADERS)
        assert del_resp.status_code == 200
        assert del_resp.json()["deleted"] is True

    assert not (isolated_projects_dir / "default.sqlite3").exists()
    assert client.get("/api/v1/projects").json()["projects"] == []


def test_routes_include_menu_name_and_records_include_analysis_progress(client: TestClient) -> None:
    from backend.app.services.reanalyze import _set_script_progress, get_script_progress

    # Unit check on smooth asymptotic progress helper
    _set_script_progress(
        "default",
        "sc-progress-test",
        status="running",
        stage="parsing",
        progress=15,
        size_bytes=900_000,
    )
    snap_running = get_script_progress("default", "sc-progress-test")
    assert snap_running is not None
    assert snap_running["status"] == "running"
    assert snap_running["stage"] == "parsing"
    assert 15 <= snap_running["progress"] < 100

    _set_script_progress(
        "default",
        "sc-progress-test",
        status="done",
        stage="done",
        progress=100,
        size_bytes=900_000,
    )
    snap_done = get_script_progress("default", "sc-progress-test")
    assert snap_done is not None and snap_done["progress"] == 100

    sess = create_session(client, scope_origin="https://app.example.co.kr", include_subdomains=True)

    # 1. JS bundle record (triggers static analysis)
    r_js = post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/assets/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "resource_type": "Script",
            "response_body": 'fetch("/api/v1/unlinked"); fetch("/api/v1/orders");',
        },
    )
    assert r_js.status_code == 200
    site_id = r_js.json()["site_id"]

    # 2. XHR call linked to a screen menu name
    r_api = post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/api/v1/orders",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "resource_type": "XHR",
            "response_body": '{"orders": []}',
            "page_context": {
                "page_url": "https://app.example.co.kr/orders",
                "menu_name": "주문 관리 > 주문 목록",
                "trigger_label": "조회",
                "trigger_kind": "click",
            },
        },
    )
    assert r_api.status_code == 200
    assert client.post(f"/api/v1/chrome/sessions/{sess['id']}/stop", headers=UI_SYNC_HEADERS).status_code == 200

    # Routes expose primary menu_name when linked, empty string when unlinked
    routes = client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=default").json()["routes"]
    orders_route = next(r for r in routes if r["path_template"] == "/api/v1/orders")
    unlinked_route = next(r for r in routes if r["path_template"] == "/api/v1/unlinked")
    assert orders_route["menu_name"] == "주문 관리 > 주문 목록"
    assert unlinked_route["menu_name"] == ""

    # Records expose per-record analysis_status / progress / location count + site analysis_summary
    rec_payload = client.get(f"/api/v1/chrome/sites/{site_id}/records?project_id=default").json()
    summary = rec_payload["analysis_summary"]
    assert summary["total_scripts"] == 1
    assert summary["done"] == 1
    assert summary["running"] == 0
    assert summary["overall_percent"] == 100

    records = rec_payload["records"]
    js_rec = next(r for r in records if r["path"] == "/assets/app.js")
    api_rec = next(r for r in records if r["path"] == "/api/v1/orders")
    assert js_rec["analysis_status"] == "done"
    assert js_rec["analysis_progress"] == 100
    assert js_rec["script_location_count"] >= 2
    assert api_rec["analysis_status"] == ""
    assert api_rec["analysis_progress"] is None


def test_site_hide_restore_delete_and_reanalyze_persistence(client: TestClient) -> None:
    # Real HTTP site + static-only discovered subdomain inside JS bundle
    sess = create_session(client, scope_origin="https://app.example.co.kr", include_subdomains=True)
    r_js = post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/assets/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "resource_type": "Script",
            "response_body": 'const devUrl = "https://dev-api.example.co.kr/"; fetch("https://app.example.co.kr/api/ping");',
        },
    )
    assert r_js.status_code == 200
    assert client.post(f"/api/v1/chrome/sessions/{sess['id']}/stop", headers=UI_SYNC_HEADERS).status_code == 200

    res = client.get("/api/v1/chrome/sites?project_id=default").json()
    assert res["hidden_site_count"] == 0
    by_origin = {s["origin"]: s for s in res["sites"]}
    assert "https://app.example.co.kr" in by_origin
    assert "https://dev-api.example.co.kr" in by_origin
    assert by_origin["https://app.example.co.kr"]["has_traffic"] is True
    assert by_origin["https://dev-api.example.co.kr"]["has_traffic"] is False

    dev_id = by_origin["https://dev-api.example.co.kr"]["id"]

    # Hide static-only site: disappears from default list, increments hidden_site_count
    hide_resp = client.patch(
        f"/api/v1/chrome/sites/{dev_id}/hidden?project_id=default",
        json={"hidden": True},
        headers=UI_REVIEW_HEADERS,
    )
    assert hide_resp.status_code == 200
    assert hide_resp.json()["hidden"] is True

    after_hide = client.get("/api/v1/chrome/sites?project_id=default").json()
    assert after_hide["hidden_site_count"] == 1
    assert all(s["id"] != dev_id for s in after_hide["sites"])

    with_hidden = client.get("/api/v1/chrome/sites?project_id=default&include_hidden=true").json()
    hidden_dev = next(s for s in with_hidden["sites"] if s["id"] == dev_id)
    assert hidden_dev["hidden"] is True

    # Reanalyzing app site must NOT clear chrome_sites.hidden
    app_id = by_origin["https://app.example.co.kr"]["id"]
    re_resp = client.post(
        f"/api/v1/chrome/sites/{app_id}/reanalyze?project_id=default",
        headers=UI_SYNC_HEADERS,
    )
    assert re_resp.status_code == 200
    after_re = client.get("/api/v1/chrome/sites?project_id=default").json()
    assert after_re["hidden_site_count"] == 1
    assert all(s["id"] != dev_id for s in after_re["sites"])

    # Restore hidden site
    restore_resp = client.patch(
        f"/api/v1/chrome/sites/{dev_id}/hidden?project_id=default",
        json={"hidden": False},
        headers=UI_REVIEW_HEADERS,
    )
    assert restore_resp.status_code == 200
    after_restore = client.get("/api/v1/chrome/sites?project_id=default").json()
    assert after_restore["hidden_site_count"] == 0
    assert any(s["id"] == dev_id and s["hidden"] is False for s in after_restore["sites"])

    # Permanently delete static-only site; repeat delete returns 404
    del_resp = client.delete(
        f"/api/v1/chrome/sites/{dev_id}?project_id=default",
        headers=UI_REVIEW_HEADERS,
    )
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] == dev_id
    after_del = client.get("/api/v1/chrome/sites?project_id=default&include_hidden=true").json()
    assert all(s["id"] != dev_id for s in after_del["sites"])
    assert (
        client.delete(
            f"/api/v1/chrome/sites/{dev_id}?project_id=default",
            headers=UI_REVIEW_HEADERS,
        ).status_code
        == 404
    )


def test_route_detail_includes_scoped_site_auth_headers(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://app.example.co.kr")

    # Record on site A (app.example.co.kr) with wire_request_headers + JS uninvoked route
    r1 = post_capture_record(
        client,
        sess,
        {
            "seq": 1,
            "url": "https://app.example.co.kr/assets/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "wire_request_headers": {
                "Cookie": "sid=app-cookie-1",
                "Authorization": "Bearer app-jwt-1",
                "X-CSRF-Token": "csrf-app-1",
            },
            "response_body": 'fetch("/api/admin/audit-export", { method: "POST", body: JSON.stringify({ format: "csv" }) });',
        },
    )
    assert r1.status_code == 200
    site_app_id = r1.json()["site_id"]

    # Newer record on a different origin (api.example.co.kr) must NOT leak into site A
    r2 = post_capture_record(
        client,
        sess,
        {
            "seq": 2,
            "url": "https://api.example.co.kr/v1/health",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "wire_request_headers": {
                "Cookie": "sid=other-origin-cookie",
                "X-API-Key": "secret-other-origin",
            },
            "response_body": '{"ok":true}',
        },
    )
    assert r2.status_code == 200

    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    routes = client.get(f"/api/v1/chrome/sites/{site_app_id}/routes?project_id=default").json()["routes"]
    uninvoked = next(r for r in routes if r["path_template"] == "/api/admin/audit-export")

    detail = client.get(
        f"/api/v1/chrome/sites/{site_app_id}/routes/{uninvoked['id']}?project_id=default"
    )
    assert detail.status_code == 200
    payload = detail.json()
    auth_hdrs = payload["site_auth_headers"]
    assert auth_hdrs["Cookie"] == "sid=app-cookie-1"
    assert auth_hdrs["Authorization"] == "Bearer app-jwt-1"
    assert auth_hdrs["X-CSRF-Token"] == "csrf-app-1"
    assert "X-API-Key" not in auth_hdrs


def test_script_context_multiline_and_minified(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://ctx.example.co.kr")
    multi_lines = "\n".join(f"const line_{i} = {i};" for i in range(1, 50))
    multi_lines = multi_lines.replace("const line_25 = 25;", 'const line_25 = fetch("/api/ctx/target");')
    r1 = post_capture_record(
        client,
        sess,
        {
            "seq": 1,
            "url": "https://ctx.example.co.kr/assets/multi.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": multi_lines,
        },
    )
    assert r1.status_code == 200
    site_id = r1.json()["site_id"]

    # Large single-line minified JS
    mini_prefix = "var a=1;" * 350
    mini_target = 'fetch("/api/ctx/minified",{method:"POST"});'
    mini_suffix = "var b=2;" * 200
    mini_js = mini_prefix + mini_target + mini_suffix
    target_off = len(mini_prefix)
    r2 = post_capture_record(
        client,
        sess,
        {
            "seq": 2,
            "url": "https://ctx.example.co.kr/assets/bundle.min.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": mini_js,
        },
    )
    assert r2.status_code == 200
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    scripts = client.get(f"/api/v1/chrome/sites/{site_id}/scripts?project_id=default").json()["scripts"]
    multi_sc = next(s for s in scripts if s["url"].endswith("/multi.js"))
    mini_sc = next(s for s in scripts if s["url"].endswith("/bundle.min.js"))

    ctx_multi = client.get(
        f"/api/v1/chrome/scripts/{multi_sc['id']}/context?project_id=default&line=25&radius=15"
    )
    assert ctx_multi.status_code == 200
    cm = ctx_multi.json()
    assert cm["is_minified"] is False
    assert cm["start_line"] == 10
    assert cm["end_line"] == 40
    assert any(l["line"] == 25 and l["is_target"] is True and "/api/ctx/target" in l["text"] for l in cm["lines"])

    ctx_mini = client.get(
        f"/api/v1/chrome/scripts/{mini_sc['id']}/context?project_id=default&line=1&start_offset={target_off}&end_offset={target_off + len(mini_target)}&radius=15"
    )
    assert ctx_mini.status_code == 200
    cn = ctx_mini.json()
    assert cn["is_minified"] is True
    assert "/api/ctx/minified" in cn["snippet_window"]


def test_session_role_diff_comparison(client: TestClient) -> None:
    sess_admin = create_session(client, scope_origin="https://role.example.co.kr")
    sess_user = create_session(client, scope_origin="https://role.example.co.kr")

    # Admin session sees /api/admin/users (200), /api/profile (200), and /api/settings (200)
    r_adm_1 = post_capture_record(
        client,
        sess_admin,
        {
            "seq": 1,
            "url": "https://role.example.co.kr/api/admin/users",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "wire_request_headers": {"Authorization": "Bearer admin-tok"},
            "response_body": '[{"id":1,"role":"admin"}]',
        },
    )
    site_id = r_adm_1.json()["site_id"]
    post_capture_record(
        client,
        sess_admin,
        {
            "seq": 2,
            "url": "https://role.example.co.kr/api/settings",
            "method": "POST",
            "status": 200,
            "mime_type": "application/json",
            "wire_request_headers": {"Authorization": "Bearer admin-tok"},
            "response_body": '{"saved":true}',
        },
    )
    post_capture_record(
        client,
        sess_admin,
        {
            "seq": 3,
            "url": "https://role.example.co.kr/api/public",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "wire_request_headers": {"Authorization": "Bearer admin-tok"},
            "response_body": '{"ok":1}',
        },
    )

    # Normal user session gets 403 on /api/settings, never hits /api/admin/users, and hits /api/public (200) + /api/help (200)
    post_capture_record(
        client,
        sess_user,
        {
            "seq": 1,
            "url": "https://role.example.co.kr/api/settings",
            "method": "POST",
            "status": 403,
            "mime_type": "application/json",
            "wire_request_headers": {"Cookie": "sid=user-sid"},
            "response_body": '{"error":"forbidden"}',
        },
    )
    post_capture_record(
        client,
        sess_user,
        {
            "seq": 2,
            "url": "https://role.example.co.kr/api/public",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "wire_request_headers": {"Cookie": "sid=user-sid"},
            "response_body": '{"ok":1}',
        },
    )
    post_capture_record(
        client,
        sess_user,
        {
            "seq": 3,
            "url": "https://role.example.co.kr/api/help",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "wire_request_headers": {"Cookie": "sid=user-sid"},
            "response_body": '{"faq":[]}',
        },
    )

    client.post(f"/api/v1/chrome/sessions/{sess_admin['id']}/flush", headers=UI_SYNC_HEADERS)
    client.post(f"/api/v1/chrome/sessions/{sess_user['id']}/flush", headers=UI_SYNC_HEADERS)

    sess_resp = client.get(f"/api/v1/chrome/sites/{site_id}/sessions?project_id=default")
    assert sess_resp.status_code == 200
    sessions = sess_resp.json()["sessions"]
    assert len(sessions) == 2
    by_sid = {s["session_id"]: s for s in sessions}
    assert by_sid[sess_admin["id"]]["auth_hint"] == "Authorization"
    assert by_sid[sess_user["id"]]["auth_hint"] == "Cookie"

    diff_resp = client.get(
        f"/api/v1/chrome/sites/{site_id}/sessions/diff?project_id=default&session_a={sess_admin['id']}&session_b={sess_user['id']}"
    )
    assert diff_resp.status_code == 200
    diff = diff_resp.json()
    assert diff["summary"]["only_a"] == 1
    assert diff["summary"]["only_b"] == 1
    assert diff["summary"]["status_diff"] == 1
    assert diff["summary"]["same_access"] == 1
    assert diff["summary"]["suspect_count"] >= 2

    by_path = {it["path_template"]: it for it in diff["items"]}
    assert by_path["/api/admin/users"]["diff_kind"] == "only_a"
    assert by_path["/api/admin/users"]["suspect"] is True
    assert by_path["/api/settings"]["diff_kind"] == "status_diff"
    assert by_path["/api/settings"]["suspect"] is True
    assert by_path["/api/settings"]["session_a_status"] == 200
    assert by_path["/api/settings"]["session_b_status"] == 403
    assert by_path["/api/help"]["diff_kind"] == "only_b"
    assert by_path["/api/public"]["diff_kind"] == "same_access"


def test_lan_bind_host_and_client_allowance(isolated_projects_dir) -> None:
    from backend.app.launcher_config import AnalysisConfig, AppConfig, ServerConfig, StorageConfig
    from backend.app.settings import is_allowed_client

    # Default loopback bind blocks private LAN hosts and LAN clients
    assert valid_host_header("192.168.0.50:9000", bind_host="127.0.0.1") is False
    assert is_allowed_client("192.168.0.51", bind_host="127.0.0.1") is False

    # Specific LAN bind allows matching LAN IP & LAN clients, rejects other hosts/external domains
    assert valid_host_header("192.168.0.50:9000", bind_host="192.168.0.50") is True
    assert valid_host_header("192.168.0.99:9000", bind_host="192.168.0.50") is False
    assert valid_host_header("evil.example:9000", bind_host="192.168.0.50") is False
    assert is_allowed_client("192.168.0.51", bind_host="192.168.0.50") is True
    assert is_allowed_client("8.8.8.8", bind_host="192.168.0.50") is False

    # Wildcard bind 0.0.0.0 allows RFC1918/link-local LAN hosts, rejects public IPs & external domains
    assert valid_host_header("192.168.1.25:9000", bind_host="0.0.0.0") is True
    assert valid_host_header("10.0.0.12:9000", bind_host="0.0.0.0") is True
    assert valid_host_header("8.8.8.8:9000", bind_host="0.0.0.0") is False
    assert valid_host_header("evil.example:9000", bind_host="0.0.0.0") is False
    assert is_allowed_client("192.168.1.30", bind_host="0.0.0.0") is True
    assert is_allowed_client("8.8.8.8", bind_host="0.0.0.0") is False

    lan_app = create_app(
        AppConfig(
            server=ServerConfig(host="192.168.0.50", port=9000),
            storage=StorageConfig(projects_dir=isolated_projects_dir),
            analysis=AnalysisConfig(node_bin="node", timeout_sec=20),
            allow_test_host=False,
        )
    )
    with TestClient(lan_app) as lan_client:
        ok = lan_client.get("/api/v1/health", headers={"Host": "192.168.0.50:9000"})
        assert ok.status_code == 200

        ok_write = lan_client.post(
            "/api/v1/projects",
            headers={
                "Host": "192.168.0.50:9000",
                "Origin": "http://192.168.0.50:9000",
                "x-webmap-action": "sync",
            },
            json={"id": "lan-proj", "name": "LAN Project"},
        )
        assert ok_write.status_code == 200

        blocked = lan_client.get("/api/v1/health", headers={"Host": "evil.example:9000"})
        assert blocked.status_code == 403

    loopback_app = create_app(
        AppConfig(
            server=ServerConfig(host="127.0.0.1", port=9000),
            storage=StorageConfig(projects_dir=isolated_projects_dir),
            analysis=AnalysisConfig(node_bin="node", timeout_sec=20),
            allow_test_host=False,
        )
    )
    with TestClient(loopback_app) as lb_client:
        assert lb_client.get("/api/v1/health", headers={"Host": "192.168.0.50:9000"}).status_code == 403


def test_visited_spa_pages_sync_to_routes_and_migrate_v7(client: TestClient, isolated_projects_dir) -> None:
    from backend.app.store.sqlite_base import db_session

    sess = create_session(client, scope_origin="https://app.example.co.kr", include_subdomains=True)

    # 1. History API SPA navigation via page-meta + cross-origin API triggered from that screen
    meta_resp = client.post(
        f"/api/v1/chrome/capture/{sess['id']}/page-meta",
        headers={"X-WebMap-Browser-Token": sess["browser_token"]},
        json={
            "page_url": "https://app.example.co.kr/ko/company/notice",
            "page_title": "App",
            "menu_name": "Company > 공지사항",
            "heading": "공지사항",
            "breadcrumb": ["Company", "공지사항"],
            "is_navigation": True,
        },
    )
    assert meta_resp.status_code == 200
    front_site_id = meta_resp.json()["site_id"]

    api_resp = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/v1/notices",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "resource_type": "XHR",
            "response_body": "[]",
            "page_context": {
                "page_url": "https://app.example.co.kr/ko/company/notice",
                "menu_name": "Company > 공지사항",
                "trigger_label": "공지 목록",
                "trigger_kind": "load",
            },
        },
    )
    assert api_resp.status_code == 200

    # 2. HashRouter SPA screen (#/admin/users) should get has_page=True + ADMIN, not GQL
    hash_meta = client.post(
        f"/api/v1/chrome/capture/{sess['id']}/page-meta",
        headers={"X-WebMap-Browser-Token": sess["browser_token"]},
        json={
            "page_url": "https://app.example.co.kr/#/admin/users",
            "menu_name": "Admin > Users",
            "is_navigation": True,
        },
    )
    assert hash_meta.status_code == 200

    # 3. Legacy SSR document visit should keep a single row with both has_http=True and has_page=True
    ssr_resp = post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/board/list.do",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html",
            "resource_type": "Document",
            "response_body": "<html><body><h1>Board</h1></body></html>",
            "page_context": {
                "page_url": "https://app.example.co.kr/board/list.do",
                "menu_name": "게시판",
            },
        },
    )
    assert ssr_resp.status_code == 200
    assert client.post(f"/api/v1/chrome/sessions/{sess['id']}/stop", headers=UI_SYNC_HEADERS).status_code == 200

    all_routes = client.get(
        f"/api/v1/chrome/sites/{front_site_id}/routes?project_id=default&hide_vendor=true"
    ).json()["routes"]
    by_path = {r["path_template"]: r for r in all_routes}

    notice_route = by_path["/ko/company/notice"]
    assert notice_route["has_page"] is True
    assert notice_route["has_http"] is False
    assert "UNINVOKED" not in notice_route["auto_tags"]
    assert notice_route["menu_name"] == "Company > 공지사항"

    hash_route = by_path["/#/admin/users"]
    assert hash_route["has_page"] is True
    assert hash_route["has_http"] is False
    assert "ADMIN" in hash_route["auto_tags"]

    ssr_routes = [r for r in all_routes if r["path_template"] == "/board/list.do"]
    assert len(ssr_routes) == 1
    assert ssr_routes[0]["has_http"] is True
    assert ssr_routes[0]["has_page"] is True

    spa_only = client.get(
        f"/api/v1/chrome/sites/{front_site_id}/routes?project_id=default&source=spa_only"
    ).json()["routes"]
    spa_paths = {r["path_template"] for r in spa_only}
    assert "/ko/company/notice" in spa_paths
    assert "/#/admin/users" in spa_paths
    assert "/board/list.do" not in spa_paths

    gql_only = client.get(
        f"/api/v1/chrome/sites/{front_site_id}/routes?project_id=default&source=gql_only"
    ).json()["routes"]
    assert all(r["path_template"] != "/#/admin/users" for r in gql_only)

    detail = client.get(
        f"/api/v1/chrome/sites/{front_site_id}/routes/{notice_route['id']}?project_id=default"
    ).json()
    assert detail["spa_page"] is not None
    assert detail["spa_page"]["display_name"] == "Company > 공지사항"
    assert any(api["path_template"] == "/v1/notices" for api in detail["spa_page"]["routes"])

    # 4. Schema v7 -> v8 backfill migration on an older DB missing has_page
    old_db = isolated_projects_dir / "legacy_v7.sqlite3"
    raw_conn = sqlite3.connect(str(old_db))
    raw_conn.executescript(
        """
        CREATE TABLE project_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO project_meta(key, value) VALUES ('schema_version', '7');
        CREATE TABLE chrome_sites (
            id TEXT PRIMARY KEY, origin TEXT UNIQUE NOT NULL, site_domain TEXT NOT NULL,
            hidden INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE chrome_routes (
            id TEXT PRIMARY KEY, site_id TEXT NOT NULL, path_template TEXT NOT NULL, method TEXT NOT NULL,
            has_http INTEGER NOT NULL DEFAULT 0, has_call INTEGER NOT NULL DEFAULT 0,
            has_template INTEGER NOT NULL DEFAULT 0, has_form INTEGER NOT NULL DEFAULT 0,
            has_string INTEGER NOT NULL DEFAULT 0, last_status INTEGER, hit_count INTEGER NOT NULL DEFAULT 0,
            params_json TEXT NOT NULL DEFAULT '{}', tags_json TEXT NOT NULL DEFAULT '[]',
            manual_tags_json TEXT NOT NULL DEFAULT '[]', hidden INTEGER NOT NULL DEFAULT 0,
            first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL,
            UNIQUE(site_id, path_template, method)
        );
        CREATE TABLE chrome_records (
            id TEXT PRIMARY KEY, site_id TEXT NOT NULL, session_id TEXT, seq INTEGER NOT NULL DEFAULT 0,
            method TEXT NOT NULL, url TEXT NOT NULL, path TEXT NOT NULL, path_template TEXT NOT NULL,
            query_string TEXT NOT NULL DEFAULT '', status INTEGER, mime_type TEXT NOT NULL DEFAULT '',
            resource_type TEXT NOT NULL DEFAULT '', request_headers_json TEXT NOT NULL DEFAULT '{}',
            wire_request_headers_json TEXT NOT NULL DEFAULT '{}', request_body TEXT NOT NULL DEFAULT '',
            response_headers_json TEXT NOT NULL DEFAULT '{}', response_body TEXT NOT NULL DEFAULT '',
            body_truncated INTEGER NOT NULL DEFAULT 0, redirect_chain_json TEXT NOT NULL DEFAULT '[]',
            initiator_url TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL,
            duration_ms REAL NOT NULL DEFAULT 0, dedupe_key TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE chrome_pages (
            id TEXT PRIMARY KEY, site_id TEXT NOT NULL, page_path TEXT NOT NULL, sample_url TEXT NOT NULL,
            menu_name TEXT NOT NULL DEFAULT '', custom_menu_name TEXT NOT NULL DEFAULT '',
            page_title TEXT NOT NULL DEFAULT '', heading TEXT NOT NULL DEFAULT '',
            breadcrumb_json TEXT NOT NULL DEFAULT '[]', visit_count INTEGER NOT NULL DEFAULT 1,
            first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, UNIQUE(site_id, page_path)
        );
        INSERT INTO chrome_sites VALUES ('s1', 'https://spa.test', 'spa.test', 0, 't1', 't1');
        INSERT INTO chrome_pages VALUES ('p1', 's1', '/ko/company/notice', 'https://spa.test/ko/company/notice', 'Notice', '', '', '', '[]', 2, 't1', 't1');
        INSERT INTO chrome_pages VALUES ('p2', 's1', '/ko/traveler/refund-methods', 'https://spa.test/ko/traveler/refund-methods', 'Refund', '', '', '', '[]', 1, 't1', 't1');
        INSERT INTO chrome_routes VALUES ('r2', 's1', '/ko/traveler/refund-methods', 'GET', 0, 0, 0, 0, 1, NULL, 0, '{}', '["UNINVOKED"]', '[]', 0, 't1', 't1');
        """
    )
    raw_conn.commit()
    raw_conn.close()

    with db_session(old_db) as migrated:
        rows = migrated.execute("SELECT path_template, has_page, has_string, tags_json FROM chrome_routes WHERE site_id='s1' ORDER BY path_template").fetchall()
        row_map = {r["path_template"]: dict(r) for r in rows}
        assert row_map["/ko/company/notice"]["has_page"] == 1
        assert row_map["/ko/traveler/refund-methods"]["has_page"] == 1
        assert row_map["/ko/traveler/refund-methods"]["has_string"] == 1
        assert "UNINVOKED" not in row_map["/ko/traveler/refund-methods"]["tags_json"]


def test_extract_script_context_handles_utf16_emojis_and_mid_string_minified_windows():
    from backend.app.store.script_store import _scan_js_lexer_state, extract_script_context

    # Include non-BMP emojis before target AND a long string literal straddling target - 1100
    prefix_emojis = 'const banner="💿👋";' + ("a=1;" * 150)
    long_str = 'const msg="' + ("x" * 350) + 'description";'
    mid_code = "function f(l,L){return l?1:0;}" * 25
    target_call = 'mn.post(l+"v1/front/captcha/verify-captcha",{captcha:L},{withCredentials:!0})'
    suffix = ";" + ("z=2;" * 200)
    content = prefix_emojis + long_str + mid_code + target_call + suffix

    py_start = content.index(target_call)
    py_end = py_start + len(target_call)
    u16_start = len(content[:py_start].encode("utf-16-le")) // 2
    u16_end = len(content[:py_end].encode("utf-16-le")) // 2
    assert u16_start == py_start + 2  # shifted by 2 surrogate pairs

    ctx = extract_script_context(
        {"id": "sc-min", "source_kind": "js", "content": content},
        line=1,
        start_offset=u16_start,
        end_offset=u16_end,
        radius=15,
    )
    win = ctx["snippet_window"]
    assert ctx["is_minified"] is True
    assert win[ctx["target_rel_start"]:ctx["target_rel_end"]] == target_call
    assert _scan_js_lexer_state(win[:ctx["target_rel_start"]]) == (None, False)
    assert _scan_js_lexer_state(win) == (None, False)


def test_cross_session_js_dedupe_continuous_seq_and_chronological_order(client: TestClient) -> None:
    """Identical JS assets dedupe across sessions while APIs keep per-session records & continuous seq."""
    js_v1 = 'fetch("/api/v1/ping");'
    js_v2 = 'fetch("/api/v1/ping-v2");'

    s1 = create_session(client, scope_origin="https://dedupe.example.com")
    r_js1 = post_capture_record(
        client,
        s1,
        {
            "url": "https://dedupe.example.com/assets/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": js_v1,
        },
    )
    assert r_js1.status_code == 200
    assert r_js1.json()["deduped"] is False

    r_api1 = post_capture_record(
        client,
        s1,
        {
            "url": "https://dedupe.example.com/api/profile",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "request_headers": {"Authorization": "Bearer sess1-token"},
            "response_body": '{"user":"a"}',
        },
    )
    assert r_api1.json()["deduped"] is False
    site_id = r_js1.json()["site_id"]

    # Second session loads exact same JS + hits same API -> JS is deduped, API is recorded for Session Diff
    s2 = create_session(client, scope_origin="https://dedupe.example.com")
    r_js2 = post_capture_record(
        client,
        s2,
        {
            "url": "https://dedupe.example.com/assets/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": js_v1,
        },
    )
    assert r_js2.json()["deduped"] is True

    r_api2 = post_capture_record(
        client,
        s2,
        {
            "url": "https://dedupe.example.com/api/profile",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "request_headers": {"Authorization": "Bearer sess2-newest-token"},
            "response_body": '{"user":"b"}',
        },
    )
    assert r_api2.json()["deduped"] is False

    # Modified JS content at the same URL creates a new record
    r_js_mod = post_capture_record(
        client,
        s2,
        {
            "url": "https://dedupe.example.com/assets/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": js_v2,
        },
    )
    assert r_js_mod.json()["deduped"] is False

    recs = client.get(f"/api/v1/chrome/sites/{site_id}/records?project_id=default").json()["records"]
    assert len(recs) == 4
    # Continuous seq 1..4 without collision or skip, ordered newest-first
    assert [r["seq"] for r in recs] == [4, 3, 2, 1]

    # Latest site auth headers come from newest session (s2)
    from backend.app.store.route_store import get_latest_site_auth_headers
    from backend.app.store.sqlite_base import db_session

    db_path = client.app.state.project_store.db_path("default")
    with db_session(db_path) as conn:
        hdrs = get_latest_site_auth_headers(conn, site_id)
    assert hdrs.get("Authorization") == "Bearer sess2-newest-token"


def test_pure_static_js_excluded_from_inspector_and_cascade_record_delete(client: TestClient) -> None:
    """Pure static JS bundles stay out of Inspector; deleting captures cascades to scripts, routes, audits, and pages."""
    sess = create_session(client, scope_origin="https://web.cleanup.test", include_subdomains=True)

    # 1. Pure static JS + dynamic JSONP JS + cross-subdomain API + HTML page
    r_js = post_capture_record(
        client,
        sess,
        {
            "url": "https://web.cleanup.test/assets/bundle-1234.js?v=9",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "resource_type": "Script",
            "response_body": (
                'const el = document.body; el.innerHTML = userHtml;\n'
                'fetch("https://api.cleanup.test/v1/hidden-from-bundle");\n'
            ),
        },
    )
    assert r_js.status_code == 200
    assert r_js.json()["route_id"] == ""
    web_site_id = r_js.json()["site_id"]
    js_rec_id = r_js.json()["record_id"]

    r_jsonp = post_capture_record(
        client,
        sess,
        {
            "url": "https://web.cleanup.test/jsonp.js?callback=initWidget",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "resource_type": "Script",
            "response_body": "initWidget({ok:true});",
        },
    )
    assert r_jsonp.status_code == 200
    assert r_jsonp.json()["route_id"] != ""

    r_api1 = post_capture_record(
        client,
        sess,
        {
            "url": "https://web.cleanup.test/api/orders",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "resource_type": "Fetch",
            "response_body": "[]",
        },
    )
    r_api2 = post_capture_record(
        client,
        sess,
        {
            "url": "https://web.cleanup.test/api/orders",
            "method": "GET",
            "status": 500,
            "mime_type": "application/json",
            "resource_type": "Fetch",
            "response_body": '{"err":1}',
        },
    )
    assert r_api1.json()["record_id"] != r_api2.json()["record_id"]

    r_doc = post_capture_record(
        client,
        sess,
        {
            "url": "https://web.cleanup.test/portal/home",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html",
            "resource_type": "Document",
            "response_body": "<html><head><title>Portal</title></head><body>Hi</body></html>",
            "page_context": {"page_url": "https://web.cleanup.test/portal/home", "menu_name": "Portal"},
        },
    )
    assert r_doc.status_code == 200
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    # Pure static JS is omitted from Inspector routes, while dynamic ?callback= JS remains
    web_routes = client.get(f"/api/v1/chrome/sites/{web_site_id}/routes?project_id=default").json()["routes"]
    web_paths = {r["path_template"] for r in web_routes}
    assert "/assets/bundle-1234.js" not in web_paths
    assert "/jsonp.js" in web_paths
    assert "/api/orders" in web_paths

    # Cross-subdomain route came from bundle-1234.js + SAST finding on script exists
    sites = {s["origin"]: s["id"] for s in client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]}
    api_site_id = sites["https://api.cleanup.test"]
    api_routes = client.get(f"/api/v1/chrome/sites/{api_site_id}/routes?project_id=default").json()["routes"]
    assert any(r["path_template"] == "/v1/hidden-from-bundle" for r in api_routes)
    sast_before = client.get(
        f"/api/v1/chrome/sites/{web_site_id}/audit?project_id=default&category=sast"
    ).json()["findings"]
    assert any(f["rule_id"] == "dom_xss_sink" for f in sast_before)

    # 2. Delete JS record -> cascades script, SAST finding, and cross-subdomain orphaned route
    del_js = client.post(
        f"/api/v1/chrome/sites/{web_site_id}/records/delete?project_id=default",
        headers=UI_REVIEW_HEADERS,
        json={"record_ids": [js_rec_id]},
    )
    assert del_js.status_code == 200
    assert del_js.json()["deleted_records"] == 1
    assert del_js.json()["deleted_scripts"] == 1

    assert client.get(f"/api/v1/chrome/sites/{api_site_id}/routes?project_id=default").json()["routes"] == []
    sast_after = client.get(
        f"/api/v1/chrome/sites/{web_site_id}/audit?project_id=default&category=sast"
    ).json()["findings"]
    assert not any(f["rule_id"] == "dom_xss_sink" for f in sast_after)

    # 3. Delete 1 of 2 HTTP records on /api/orders -> route stays with hit_count=1, last_status=200
    del_one_api = client.post(
        f"/api/v1/chrome/sites/{web_site_id}/records/delete?project_id=default",
        headers=UI_REVIEW_HEADERS,
        json={"record_ids": [r_api2.json()["record_id"]]},
    )
    assert del_one_api.status_code == 200
    orders_route = next(
        r
        for r in client.get(f"/api/v1/chrome/sites/{web_site_id}/routes?project_id=default").json()["routes"]
        if r["path_template"] == "/api/orders"
    )
    assert orders_route["hit_count"] == 1
    assert orders_route["last_status"] == 200

    # Delete second HTTP record -> /api/orders removed as orphan
    del_last_api = client.post(
        f"/api/v1/chrome/sites/{web_site_id}/records/delete?project_id=default",
        headers=UI_REVIEW_HEADERS,
        json={"record_ids": [r_api1.json()["record_id"]]},
    )
    assert del_last_api.status_code == 200
    assert all(
        r["path_template"] != "/api/orders"
        for r in client.get(f"/api/v1/chrome/sites/{web_site_id}/routes?project_id=default").json()["routes"]
    )

    # 4. Clear all captures on site -> records, scripts, routes, pages, audits all cleared
    clr = client.delete(
        f"/api/v1/chrome/sites/{web_site_id}/records?project_id=default",
        headers=UI_REVIEW_HEADERS,
    )
    assert clr.status_code == 200
    assert clr.json()["deleted_records"] >= 2
    assert client.get(f"/api/v1/chrome/sites/{web_site_id}/records?project_id=default").json()["records"] == []
    assert client.get(f"/api/v1/chrome/sites/{web_site_id}/scripts?project_id=default").json()["scripts"] == []
    assert client.get(f"/api/v1/chrome/sites/{web_site_id}/routes?project_id=default").json()["routes"] == []
    assert (
        client.get(f"/api/v1/chrome/sites/{web_site_id}/pages?project_id=default&all_sites=false").json()["pages"]
        == []
    )


def test_delete_routes_single_batch_and_template_cascade(client: TestClient) -> None:
    """Deleting routes removes locations/reviews/page links and matched concrete siblings while preserving captures."""
    sess = create_session(client, scope_origin="https://routes-del.example.test")

    js_code = """
    fetch("/{lang}/traveler/refund");
    fetch("/api/noise-1");
    fetch("/api/noise-2");
    """
    r_js = post_capture_record(
        client,
        sess,
        {
            "url": "https://routes-del.example.test/assets/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": js_code,
        },
    )
    site_id = r_js.json()["site_id"]

    # Concrete sibling + HTTP record that matches /{lang}/traveler/refund
    post_capture_record(
        client,
        sess,
        {
            "url": "https://routes-del.example.test/ko/traveler/refund",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "resource_type": "Fetch",
            "response_body": '{"ok":true}',
            "page_context": {
                "page_url": "https://routes-del.example.test/home",
                "menu_name": "홈",
                "trigger_label": "조회",
            },
        },
    )
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    routes = client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=default").json()["routes"]
    by_path = {r["path_template"]: r for r in routes}
    assert "/{lang}/traveler/refund" in by_path
    assert "/ko/traveler/refund" in by_path["/{lang}/traveler/refund"]["matched_paths"]
    assert "/api/noise-1" in by_path
    assert "/api/noise-2" in by_path

    tpl_id = by_path["/{lang}/traveler/refund"]["id"]
    client.put(
        f"/api/v1/chrome/sites/{site_id}/routes/{tpl_id}/review?project_id=default",
        headers=UI_REVIEW_HEADERS,
        json={"status": "investigating", "priority": "high", "note": "check me"},
    )

    # 1. Single DELETE on template route must cascade to concrete /ko/traveler/refund sibling
    del_single = client.delete(
        f"/api/v1/chrome/sites/{site_id}/routes/{tpl_id}?project_id=default",
        headers=UI_REVIEW_HEADERS,
    )
    assert del_single.status_code == 200
    assert del_single.json()["deleted_routes"] == 2
    assert del_single.json()["deleted_locations"] >= 1
    assert del_single.json()["deleted_page_links"] >= 1

    # Missing route -> 404
    assert (
        client.delete(
            f"/api/v1/chrome/sites/{site_id}/routes/{tpl_id}?project_id=default",
            headers=UI_REVIEW_HEADERS,
        ).status_code
        == 404
    )

    # 2. Batch delete noise routes
    n1_id = by_path["/api/noise-1"]["id"]
    n2_id = by_path["/api/noise-2"]["id"]
    del_batch = client.post(
        f"/api/v1/chrome/sites/{site_id}/routes/delete?project_id=default",
        headers=UI_REVIEW_HEADERS,
        json={"route_ids": [n1_id, n2_id, n1_id]},
    )
    assert del_batch.status_code == 200
    assert del_batch.json()["deleted_routes"] == 2

    remaining = client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=default").json()["routes"]
    rem_paths = {r["path_template"] for r in remaining}
    assert "/{lang}/traveler/refund" not in rem_paths
    assert "/ko/traveler/refund" not in rem_paths
    assert "/api/noise-1" not in rem_paths
    assert "/api/noise-2" not in rem_paths

    # Capture records & scripts remain preserved
    assert len(client.get(f"/api/v1/chrome/sites/{site_id}/records?project_id=default").json()["records"]) == 2
    assert len(client.get(f"/api/v1/chrome/sites/{site_id}/scripts?project_id=default").json()["scripts"]) == 1


def test_explicit_role_label_capture_switch_and_diff(client: TestClient, isolated_projects_dir) -> None:
    from backend.app.store.sqlite_base import SCHEMA_VERSION, db_session

    ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
    create_resp = client.post(
        "/api/v1/chrome/sessions",
        headers={**UI_SYNC_HEADERS, "Origin": ext_origin},
        json={
            "project_id": "default",
            "scope_origin": "https://role.example.test",
            "include_subdomains": False,
            "role_label": "  관리자  ",
        },
    )
    assert create_resp.status_code == 200
    sess = create_resp.json()["session"]
    assert sess["role_label"] == "관리자"

    # 1. Capture under 관리자
    r1 = post_capture_record(
        client,
        sess,
        {
            "url": "https://role.example.test/api/me",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "request_headers": {"Authorization": "Bearer admin"},
            "response_body": '{"role":"admin"}',
        },
    )
    assert r1.status_code == 200
    assert r1.json()["deduped"] is False
    site_id = r1.json()["site_id"]

    assert (
        post_capture_record(
            client,
            sess,
            {
                "url": "https://role.example.test/api/admin/users",
                "method": "GET",
                "status": 200,
                "mime_type": "application/json",
                "request_headers": {"Authorization": "Bearer admin"},
                "response_body": '[{"id":1}]',
            },
        ).status_code
        == 200
    )
    assert (
        post_capture_record(
            client,
            sess,
            {
                "url": "https://role.example.test/assets/app.js",
                "method": "GET",
                "status": 200,
                "mime_type": "application/javascript",
                "response_body": "console.log('hi');",
            },
        ).status_code
        == 200
    )

    # 2. Switch role mid-session via POST /role (CORS-compatible with Chrome extension)
    role_resp = client.post(
        f"/api/v1/chrome/sessions/{sess['id']}/role",
        headers={**UI_SYNC_HEADERS, "Origin": ext_origin},
        json={"role_label": "일반사용자"},
    )
    assert role_resp.status_code == 200
    assert role_resp.headers.get("access-control-allow-origin") == ext_origin
    assert role_resp.json()["session"]["role_label"] == "일반사용자"

    # Same endpoint & 200 status after role switch MUST NOT be deduped
    r2 = post_capture_record(
        client,
        sess,
        {
            "url": "https://role.example.test/api/me",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "request_headers": {"Authorization": "Bearer user"},
            "response_body": '{"role":"user"}',
        },
    )
    assert r2.status_code == 200
    assert r2.json()["deduped"] is False

    assert (
        post_capture_record(
            client,
            sess,
            {
                "url": "https://role.example.test/api/admin/users",
                "method": "GET",
                "status": 403,
                "mime_type": "application/json",
                "request_headers": {"Authorization": "Bearer user"},
                "response_body": '{"error":"forbidden"}',
            },
        ).status_code
        == 200
    )

    # In-flight payload snapshot with explicit role_label overrides current session role
    assert (
        post_capture_record(
            client,
            sess,
            {
                "url": "https://role.example.test/api/admin/audit",
                "method": "GET",
                "status": 200,
                "mime_type": "application/json",
                "role_label": "관리자",
                "response_body": '[]',
            },
        ).status_code
        == 200
    )

    # 3. Unlabeled session should NOT pollute /roles list
    unlabeled_sess = create_session(client, scope_origin="https://role.example.test", include_subdomains=False)
    assert (
        post_capture_record(
            client,
            unlabeled_sess,
            {
                "url": "https://role.example.test/api/public",
                "method": "GET",
                "status": 200,
                "mime_type": "application/json",
                "response_body": '{"ok":true}',
            },
        ).status_code
        == 200
    )

    # 4. Verify /roles excludes unlabeled and pure-static JS
    roles_resp = client.get(f"/api/v1/chrome/sites/{site_id}/roles?project_id=default")
    assert roles_resp.status_code == 200
    roles = roles_resp.json()["roles"]
    assert {r["role_label"] for r in roles} == {"관리자", "일반사용자"}
    by_role = {r["role_label"]: r for r in roles}
    assert by_role["관리자"]["route_count"] == 3  # /api/me, /api/admin/users, /api/admin/audit (no /assets/app.js)
    assert by_role["일반사용자"]["route_count"] == 2  # /api/me, /api/admin/users

    # 5. Same role diff rejected
    assert (
        client.get(
            f"/api/v1/chrome/sites/{site_id}/roles/diff?project_id=default&role_a=관리자&role_b=관리자"
        ).status_code
        == 400
    )

    # 6. Verify /roles/diff compares accurately with role names and excludes static JS
    diff_resp = client.get(
        f"/api/v1/chrome/sites/{site_id}/roles/diff?project_id=default&role_a=관리자&role_b=일반사용자"
    )
    assert diff_resp.status_code == 200
    diff = diff_resp.json()
    assert diff["role_a"] == "관리자"
    assert diff["role_b"] == "일반사용자"
    items_by_path = {it["path_template"]: it for it in diff["items"]}
    assert "/assets/app.js" not in items_by_path
    assert "/api/public" not in items_by_path
    assert items_by_path["/api/me"]["diff_kind"] == "same_access"
    assert items_by_path["/api/admin/users"]["diff_kind"] == "status_diff"
    assert items_by_path["/api/admin/users"]["suspect"] is True
    assert "관리자" in items_by_path["/api/admin/users"]["suspect_reason"]
    assert "일반사용자" in items_by_path["/api/admin/users"]["suspect_reason"]
    assert items_by_path["/api/admin/audit"]["diff_kind"] == "only_a"
    assert items_by_path["/api/admin/audit"]["suspect"] is True

    # 7. Verify list_records & get_route_detail return role_label
    recs = client.get(f"/api/v1/chrome/sites/{site_id}/records?project_id=default").json()["records"]
    me_recs = [r for r in recs if r["path"] == "/api/me"]
    assert {r["role_label"] for r in me_recs} == {"관리자", "일반사용자"}
    me_route_id = me_recs[0]["route_id"]
    detail = client.get(
        f"/api/v1/chrome/sites/{site_id}/routes/{me_route_id}?project_id=default"
    ).json()
    assert {r["role_label"] for r in detail["records"]} == {"관리자", "일반사용자"}

    # 8. Verify v9 -> v10 migration adds role_label cleanly without index error
    v9_db = isolated_projects_dir / "legacy_v9.sqlite3"
    raw = sqlite3.connect(str(v9_db))
    raw.executescript(
        """
        CREATE TABLE project_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO project_meta(key, value) VALUES ('schema_version', '9');
        CREATE TABLE chrome_sites (
            id TEXT PRIMARY KEY, origin TEXT UNIQUE NOT NULL, site_domain TEXT NOT NULL,
            hidden INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE chrome_records (
            id TEXT PRIMARY KEY, site_id TEXT NOT NULL, session_id TEXT,
            seq INTEGER NOT NULL DEFAULT 0, method TEXT NOT NULL, url TEXT NOT NULL,
            path TEXT NOT NULL, path_template TEXT NOT NULL, query_string TEXT NOT NULL DEFAULT '',
            status INTEGER, mime_type TEXT NOT NULL DEFAULT '', resource_type TEXT NOT NULL DEFAULT '',
            request_headers_json TEXT NOT NULL DEFAULT '{}', wire_request_headers_json TEXT NOT NULL DEFAULT '{}',
            request_body TEXT NOT NULL DEFAULT '', response_headers_json TEXT NOT NULL DEFAULT '{}',
            response_body TEXT NOT NULL DEFAULT '', body_truncated INTEGER NOT NULL DEFAULT 0,
            redirect_chain_json TEXT NOT NULL DEFAULT '[]', initiator_url TEXT NOT NULL DEFAULT '',
            page_url TEXT NOT NULL DEFAULT '', menu_name TEXT NOT NULL DEFAULT '',
            trigger_label TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL,
            duration_ms REAL NOT NULL DEFAULT 0, dedupe_key TEXT NOT NULL,
            audited_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
        );
        """
    )
    raw.commit()
    raw.close()
    with db_session(v9_db) as conn:
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(chrome_records)").fetchall()}
        assert "role_label" in cols
        ver = conn.execute("SELECT value FROM project_meta WHERE key = 'schema_version'").fetchone()["value"]
        assert int(ver) == SCHEMA_VERSION



