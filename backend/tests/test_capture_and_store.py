"""Tests for capture sessions, SQLite WAL storage, scoping, persistence, and security."""

from __future__ import annotations

import sqlite3

from fastapi.testclient import TestClient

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
    assert not valid_host_header("evil.com")
    assert not valid_host_header("127.0.0.1.evil.com:8765")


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
