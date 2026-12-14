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
