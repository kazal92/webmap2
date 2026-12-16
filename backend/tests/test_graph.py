"""Tests for the Cytoscape attack-surface graph builder, API route, and vendor bundle."""

from __future__ import annotations

from fastapi.testclient import TestClient

from backend.tests.conftest import UI_SYNC_HEADERS, create_session, post_capture_record


def test_attack_surface_graph_cross_origin_legacy_and_filters(client: TestClient) -> None:
    # 1. Verify Cytoscape static asset is served locally offline
    cy_res = client.get("/vendor/cytoscape/dist/cytoscape.min.js")
    assert cy_res.status_code == 200
    assert len(cy_res.content) > 100_000

    sess = create_session(client, scope_origin="https://app.example.co.kr", include_subdomains=True)

    # SPA JS bundle making a cross-origin API call to api.example.co.kr + string-only ref
    js_body = r"""
    async function deleteAccount(userId) {
      return fetch(`https://api.example.co.kr/admin/users/${userId}`, { method: "DELETE" });
    }
    const hintOnly = "/docs/string-only-path";
    """
    r_js = post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/assets/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": js_body,
        },
    )
    assert r_js.status_code == 200
    app_site_id = r_js.json()["site_id"]

    # Legacy JSP document with HTML <form> action
    html_body = """
    <html><body>
      <form action="/legacy/save.do" method="POST">
        <input name="mbrNo" />
      </form>
    </body></html>
    """
    post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/legacy/index.jsp",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html",
            "response_body": html_body,
        },
    )
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    # Unified graph (default: include_string=false, all_sites=true)
    g1 = client.get(f"/api/v1/chrome/sites/{app_site_id}/graph?project_id=default").json()
    stats = g1["stats"]
    assert stats["origin_count"] == 2
    assert stats["script_count"] == 2
    assert stats["cross_origin_edges"] == 1

    route_paths = {n["path_template"] for n in g1["nodes"] if n["kind"] == "route"}
    assert "/admin/users/{userId}" in route_paths
    assert "/legacy/save.do" in route_paths
    assert "/docs/string-only-path" not in route_paths  # STRING-only hidden by default

    cross_edges = [e for e in g1["edges"] if e.get("cross_origin")]
    assert len(cross_edges) == 1
    assert cross_edges[0]["label"] == "TEMPLATE"
    # Every Origin node must be connected (e.g. uninvoked API subdomain connects via 'owns' edge)
    connected_ids = {e["source"] for e in g1["edges"]} | {e["target"] for e in g1["edges"]}
    for n in g1["nodes"]:
        if n["kind"] == "origin":
            assert n["id"] in connected_ids

    # include_string=true surfaces string-only nodes
    g_str = client.get(
        f"/api/v1/chrome/sites/{app_site_id}/graph?project_id=default&include_string=true"
    ).json()
    str_paths = {n["path_template"] for n in g_str["nodes"] if n["kind"] == "route"}
    assert "/docs/string-only-path" in str_paths

    # high_risk_only=true keeps risk routes and excludes plain GET HTML page HTTP-only route
    g_hr = client.get(
        f"/api/v1/chrome/sites/{app_site_id}/graph?project_id=default&high_risk_only=true"
    ).json()
    hr_paths = {n["path_template"] for n in g_hr["nodes"] if n["kind"] == "route"}
    assert "/admin/users/{userId}" in hr_paths
    assert "/legacy/index.jsp" not in hr_paths

    # all_sites=false focuses on app_site_id while still exposing source origin if external script references it
    api_site = next(
        s for s in client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]
        if "api.example.co.kr" in s["origin"]
    )
    g_single = client.get(
        f"/api/v1/chrome/sites/{api_site['id']}/graph?project_id=default&all_sites=false"
    ).json()
    assert g_single["stats"]["cross_origin_edges"] == 1
    assert any(n["kind"] == "script" and "app.js" in n["url"] for n in g_single["nodes"])


def test_attack_surface_graph_max_nodes_cap_and_missing_site(client: TestClient) -> None:
    missing = client.get("/api/v1/chrome/sites/nonexistent/graph?project_id=default")
    assert missing.status_code == 404

    sess = create_session(client, scope_origin="https://many.example.co.kr")
    # Emit 25 unique endpoints so max_nodes=20 triggers truncation flag cleanly
    calls = "\n".join(f'fetch("/api/v1/item{i}");' for i in range(25))
    r = post_capture_record(
        client,
        sess,
        {
            "url": "https://many.example.co.kr/assets/many.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": calls,
        },
    )
    sid = r.json()["site_id"]
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    capped = client.get(f"/api/v1/chrome/sites/{sid}/graph?project_id=default&max_nodes=20").json()
    assert capped["stats"]["route_count"] == 20
    assert capped["stats"]["truncated"] is True
    assert capped["stats"]["total_routes_before_cap"] >= 25


def test_screen_flow_graph_with_param_chains_and_finding_anchors(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://www.shop.co.kr", include_subdomains=True)

    # 1. Screen /ko/apply invokes POST /v1/apply with high-signal `fileId` and generic `page`
    r_apply = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.shop.co.kr/v1/apply?page=1",
            "method": "POST",
            "status": 200,
            "mime_type": "application/json",
            "resource_type": "XHR",
            "request_headers": {"Content-Type": "application/json"},
            "request_body": '{"fileId": 9901}',
            "response_body": '{"token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc"}',
            "response_headers": {"Access-Control-Allow-Origin": "*"},
            "page_context": {
                "page_url": "https://www.shop.co.kr/ko/apply",
                "menu_name": "여행객 > 환급 신청",
                "trigger_label": "신청하기",
                "trigger_kind": "submit",
            },
        },
    )
    assert r_apply.status_code == 200
    api_site_id = r_apply.json()["site_id"]
    apply_rec_id = r_apply.json()["record_id"]

    # 2. Screen /ko/notice triggers /v1/file/info sharing `fileId` (and CORS/JWT or explicit audit finding)
    r_file = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.shop.co.kr/v1/file/info?fileId=9901&page=2",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "resource_type": "Fetch",
            "response_body": '{"name": "doc.pdf"}',
            "page_context": {
                "page_url": "https://www.shop.co.kr/ko/notice",
                "menu_name": "안내 > 공지사항",
                "trigger_label": "첨부 보기",
                "trigger_kind": "click",
            },
        },
    )
    assert r_file.status_code == 200
    assert client.post(f"/api/v1/chrome/sessions/{sess['id']}/stop", headers=UI_SYNC_HEADERS).status_code == 200

    # Insert an explicit high-severity audit finding anchored to apply_rec_id (and test grouping)
    from backend.app.store.audit_store import upsert_finding
    from backend.app.store.sqlite_base import db_session

    db_path = client.app.state.project_store.db_path("default")
    with db_session(db_path) as conn:
        for idx in range(2):
            upsert_finding(
                conn,
                site_id=api_site_id,
                category="http",
                rule_id="http_cors_wildcard",
                severity="high",
                title="와일드카드 CORS 허용",
                target_kind="record",
                target_id=apply_rec_id,
                target_url="https://api.shop.co.kr/v1/apply",
                fingerprint_hint=f"hint-{idx}",
            )

    graph = client.get(
        f"/api/v1/chrome/sites/{api_site_id}/graph?project_id=default&mode=screen_flow&all_sites=false&include_param_links=true&include_findings=true"
    ).json()

    stats = graph["stats"]
    assert stats["mode"] == "screen_flow"
    assert stats["page_count"] == 2
    assert stats["route_count"] == 2
    assert stats["param_link_edges"] >= 1
    assert stats["finding_count"] == 1  # grouped (anchor, category, rule_id)

    page_labels = {n["label"] for n in graph["nodes"] if n["kind"] == "page"}
    assert page_labels == {"여행객 > 환급 신청", "안내 > 공지사항"}

    trig_edges = [e for e in graph["edges"] if e["edge_kind"] == "triggers"]
    assert any(e["label"] == "신청하기" and e["cross_origin"] is True for e in trig_edges)
    assert any(e["label"] == "첨부 보기" and e["cross_origin"] is True for e in trig_edges)

    param_edges = [e for e in graph["edges"] if e["edge_kind"] == "param_link"]
    assert len(param_edges) == 1
    assert "fileId" in param_edges[0]["params"]
    assert "page" not in param_edges[0]["params"]

    finding_nodes = [n for n in graph["nodes"] if n["kind"] == "finding"]
    assert len(finding_nodes) == 1
    assert finding_nodes[0]["count"] == 2
    assert "(2)" in finding_nodes[0]["label"]
    assert any(e["edge_kind"] == "finding" and e["target"] == finding_nodes[0]["id"] for e in graph["edges"])

    # Disable param links and findings toggles cleanly
    graph_min = client.get(
        f"/api/v1/chrome/sites/{api_site_id}/graph?project_id=default&mode=screen_flow&all_sites=false&include_param_links=false&include_findings=false"
    ).json()
    assert graph_min["stats"]["param_link_edges"] == 0
    assert graph_min["stats"]["finding_count"] == 0
