"""Phase 2 tests: SourceMap sourcesContent tree, GraphQL splitting, WebSocket/SSE, and migration."""

from __future__ import annotations

import base64
import json
import sqlite3

from fastapi.testclient import TestClient

from backend.app.analyzers.graphql import extract_graphql_operations
from backend.app.analyzers.sourcemap import normalize_source_path
from backend.app.store.sqlite_base import open_db
from backend.tests.conftest import (
    UI_SYNC_HEADERS,
    VALID_EXT_ORIGIN,
    create_session,
    post_capture_record,
)


def post_ws_frame(
    client: TestClient,
    session: dict,
    payload: dict,
    *,
    origin: str = VALID_EXT_ORIGIN,
    token: str | None = None,
):
    return client.post(
        f"/api/v1/chrome/capture/{session['id']}/ws-frame",
        headers={
            "Origin": origin,
            "X-WebMap-Browser-Token": token if token is not None else session["browser_token"],
        },
        json=payload,
    )


def test_phase1_db_migrates_seamlessly_to_phase2(isolated_projects_dir, make_app) -> None:
    # Create a legacy Phase 1 schema DB without chrome_sourcemaps or chrome_ws_frames
    db_path = isolated_projects_dir / "legacy_p1.sqlite3"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE project_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO project_meta VALUES ('schema_version', '1');
        INSERT INTO project_meta VALUES ('project_id', 'legacy_p1');
        INSERT INTO project_meta VALUES ('project_name', 'Legacy P1');
        CREATE TABLE chrome_sites (
            id TEXT PRIMARY KEY, origin TEXT UNIQUE NOT NULL, site_domain TEXT NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()

    # Open via open_db and via app API
    migrated = open_db(db_path)
    try:
        tables = {
            r[0]
            for r in migrated.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert "chrome_sourcemaps" in tables
        assert "chrome_sourcemap_sources" in tables
        assert "chrome_ws_frames" in tables
        ver = migrated.execute("SELECT value FROM project_meta WHERE key='schema_version'").fetchone()[0]
        assert int(ver) >= 2
    finally:
        migrated.close()


def test_external_and_inline_sourcemaps_tree_search_and_isolation(make_app) -> None:
    app = make_app()
    with TestClient(app) as client:
        client.post("/api/v1/projects", headers=UI_SYNC_HEADERS, json={"id": "p-sm", "name": "SM"})
        client.post("/api/v1/projects", headers=UI_SYNC_HEADERS, json={"id": "p-other", "name": "Other"})
        sess = create_session(client, project_id="p-sm", scope_origin="https://app.example.co.kr")

        # 1. External .map with path traversal attempt & node_modules
        map_payload = {
            "version": 3,
            "file": "main.js",
            "sourceRoot": "../",
            "sources": [
                "webpack:///src/api/admin.ts",
                "webpack:///../../../../etc/passwd",
                "webpack:///node_modules/axios/index.js",
            ],
            "sourcesContent": [
                'export async function deleteUser(uid: string) {\n  return fetch(`/api/v2/admin/users/${uid}`, { method: "DELETE" });\n}\n',
                "traversal-content",
                "module.exports = function axios() {};",
            ],
        }
        sm_resp = post_capture_record(
            client,
            sess,
            {
                "url": "https://app.example.co.kr/assets/main.js.map",
                "method": "GET",
                "status": 200,
                "mime_type": "application/json",
                "response_body": json.dumps(map_payload),
            },
        )
        assert sm_resp.status_code == 200
        sm_data = sm_resp.json()
        assert sm_data["accepted"] is True
        assert sm_data["source_count"] == 3
        site_id = sm_data["site_id"]

        # Verify .map did NOT pollute chrome_routes
        routes = client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=p-sm").json()["routes"]
        assert all(not r["path_template"].endswith(".map") for r in routes)

        # 2. Inline base64 sourceMappingURL inside JS bundle
        inline_map = {
            "version": 3,
            "sources": ["vite:///src/views/SecretPanel.vue"],
            "sourcesContent": ["<template><div>InternalFlag</div></template>"],
        }
        b64 = base64.b64encode(json.dumps(inline_map).encode("utf-8")).decode("ascii")
        js_with_inline = f'console.log("app");\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{b64}\n'
        post_capture_record(
            client,
            sess,
            {
                "url": "https://app.example.co.kr/assets/inline-chunk.js",
                "method": "GET",
                "status": 200,
                "mime_type": "application/javascript",
                "response_body": js_with_inline,
            },
        )
        client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

        # List sourcemaps
        sms = client.get(f"/api/v1/chrome/sites/{site_id}/sourcemaps?project_id=p-sm").json()["sourcemaps"]
        assert len(sms) == 2
        ext_sm = next(s for s in sms if s["url"].endswith("main.js.map"))
        assert ext_sm["app_source_count"] == 2  # admin.ts + sanitized etc/passwd (node_modules excluded)

        # List sources excluding node_modules by default
        srcs_app = client.get(
            f"/api/v1/chrome/sourcemaps/{ext_sm['id']}/sources?project_id=p-sm"
        ).json()["sources"]
        paths = [s["source_path"] for s in srcs_app]
        assert "src/api/admin.ts" in paths
        assert "etc/passwd" in paths  # leading ../ stripped safely
        assert not any("node_modules" in p for p in paths)

        # Include node_modules when requested
        srcs_all = client.get(
            f"/api/v1/chrome/sourcemaps/{ext_sm['id']}/sources?project_id=p-sm&include_node_modules=true"
        ).json()["sources"]
        assert any("node_modules/axios/index.js" in s["source_path"] for s in srcs_all)

        # Search across sourcemaps
        matches = client.get(
            f"/api/v1/chrome/sites/{site_id}/sourcemaps/search?project_id=p-sm&q=deleteUser"
        ).json()["matches"]
        assert len(matches) == 1
        assert matches[0]["source_path"] == "src/api/admin.ts"
        assert matches[0]["line"] == 1

        # Detail lookup & project isolation
        src_id = matches[0]["id"]
        detail = client.get(f"/api/v1/chrome/sourcemaps/source/{src_id}?project_id=p-sm").json()["source"]
        assert "DELETE" in detail["content"]
        leak = client.get(f"/api/v1/chrome/sourcemaps/source/{src_id}?project_id=p-other")
        assert leak.status_code == 404

        # Path normalization safety check
        clean, is_nm = normalize_source_path("webpack:///../../secret/key.ts")
        assert clean == "secret/key.ts"
        assert is_nm is False


def test_graphql_operation_splitting_and_false_positive_guard(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://api.example.co.kr")

    # 1. Named POST GraphQL mutation
    r1 = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/graphql",
            "method": "POST",
            "status": 200,
            "request_headers": {"Content-Type": "application/json"},
            "request_body": json.dumps(
                {
                    "operationName": "UpdateMemberRole",
                    "variables": {"memberId": 42, "role": "ADMIN"},
                    "query": "mutation UpdateMemberRole($memberId: ID!, $role: String!) { updateRole(id: $memberId, role: $role) { ok } }",
                }
            ),
            "response_body": '{"data":{"updateRole":{"ok":true}}}',
        },
    )
    assert r1.status_code == 200
    site_id = r1.json()["site_id"]

    # 2. Anonymous POST GraphQL query on same /graphql URL (must NOT dedupe against UpdateMemberRole)
    post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/graphql",
            "method": "POST",
            "status": 200,
            "request_headers": {"Content-Type": "application/json"},
            "request_body": json.dumps({"query": "{ viewer { id email } }"}),
            "response_body": '{"data":{"viewer":{"id":"1"}}}',
        },
    )

    # 3. Batched GraphQL array + Persisted query
    post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/graphql",
            "method": "POST",
            "status": 200,
            "request_headers": {"Content-Type": "application/json"},
            "request_body": json.dumps(
                [
                    {
                        "operationName": "GetOrders",
                        "variables": {"limit": 20},
                        "query": "query GetOrders($limit: Int) { orders(limit: $limit) { id } }",
                    },
                    {
                        "operationName": "PersistedAudit",
                        "variables": {"orgId": "org-1"},
                        "extensions": {"persistedQuery": {"version": 1, "sha256Hash": "abc"}},
                    },
                ]
            ),
        },
    )

    # 4. GET GraphQL query
    post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/graphql?operationName=GetFlags&query=query%20GetFlags%20%7B%20flags%20%7D&variables=%7B%22env%22%3A%22prod%22%7D",
            "method": "GET",
            "status": 200,
        },
    )

    # 5. Non-GraphQL JSON search endpoint with "query" field MUST NOT be misclassified
    post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/api/v1/search",
            "method": "POST",
            "status": 200,
            "request_headers": {"Content-Type": "application/json"},
            "request_body": json.dumps({"query": "apple", "page": 1}),
        },
    )

    routes = client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=default").json()["routes"]
    by_key = {(r["method"], r["path_template"]): r for r in routes}

    assert ("POST", "/graphql#UpdateMemberRole") in by_key
    assert "GQL" in by_key[("POST", "/graphql#UpdateMemberRole")]["tags"]
    assert set(by_key[("POST", "/graphql#UpdateMemberRole")]["params"]["body"]) >= {"memberId", "role"}

    assert ("POST", "/graphql#query:viewer") in by_key
    assert ("POST", "/graphql#GetOrders") in by_key
    assert ("POST", "/graphql#PersistedAudit") in by_key
    assert ("GET", "/graphql#GetFlags") in by_key
    assert "env" in by_key[("GET", "/graphql#GetFlags")]["params"]["body"]

    # Non-GraphQL search stayed clean
    assert ("POST", "/api/v1/search") in by_key
    assert "GQL" not in by_key[("POST", "/api/v1/search")]["tags"]

    # Unit check on false positive guard
    assert extract_graphql_operations("https://api.example.com/search", "application/json", '{"query":"hello"}') == []


def test_websocket_and_sse_capture_scope_filtering_and_persistence(make_app) -> None:
    app1 = make_app()
    with TestClient(app1) as client:
        sess = create_session(client, scope_origin="https://app.example.co.kr", include_subdomains=True)

        # Out-of-scope wss rejected
        oos = post_ws_frame(
            client,
            sess,
            {"connection_id": "c0", "url": "wss://evil-example.co.kr/ws", "direction": "sent", "payload": "hi"},
        )
        assert oos.status_code == 200
        assert oos.json()["accepted"] is False
        assert oos.json()["reason"] == "out_of_scope"

        # Invalid token rejected
        bad_tok = post_ws_frame(
            client,
            sess,
            {"connection_id": "c1", "url": "wss://ws.example.co.kr/socket", "direction": "sent", "payload": "hi"},
            token="ff" * 32,
        )
        assert bad_tok.status_code == 401

        # In-scope wss sent & received
        f1 = post_ws_frame(
            client,
            sess,
            {
                "connection_id": "ws-101",
                "url": "wss://ws.example.co.kr/chat",
                "protocol": "ws",
                "direction": "sent",
                "payload": '{"action":"join","roomId":7}',
            },
        )
        assert f1.status_code == 200
        assert f1.json()["accepted"] is True
        ws_site_id = f1.json()["site_id"]
        assert f1.json()["site_origin"] == "https://ws.example.co.kr"

        post_ws_frame(
            client,
            sess,
            {
                "connection_id": "ws-101",
                "url": "wss://ws.example.co.kr/chat",
                "protocol": "ws",
                "direction": "received",
                "payload": '{"event":"joined","secretToken":"tok-99"}',
            },
        )

        # Also test HTTP text/event-stream (SSE) extraction
        post_capture_record(
            client,
            sess,
            {
                "url": "https://ws.example.co.kr/events/stream",
                "method": "GET",
                "status": 200,
                "mime_type": "text/event-stream",
                "response_body": 'event: alert\nid: 1\ndata: {"msg":"stream-ready"}\n\ndata: ping\n\n',
            },
        )

        # Query & filter frames
        all_ws = client.get(f"/api/v1/chrome/sites/{ws_site_id}/ws-frames?project_id=default").json()
        assert len(all_ws["connections"]) == 2
        assert len(all_ws["frames"]) == 4

        sent_only = client.get(
            f"/api/v1/chrome/sites/{ws_site_id}/ws-frames?project_id=default&direction=sent"
        ).json()["frames"]
        assert len(sent_only) == 1
        assert "roomId" in sent_only[0]["payload"]

        sse_only = client.get(
            f"/api/v1/chrome/sites/{ws_site_id}/ws-frames?project_id=default&protocol=sse"
        ).json()["frames"]
        assert len(sse_only) == 2
        assert sse_only[0]["event_type"] == "alert"

        search_res = client.get(
            f"/api/v1/chrome/sites/{ws_site_id}/ws-frames?project_id=default&search=secretToken"
        ).json()["frames"]
        assert len(search_res) == 1

    # Verify persistence across app restart
    app2 = make_app()
    with TestClient(app2) as c2:
        restored = c2.get(f"/api/v1/chrome/sites/{ws_site_id}/ws-frames?project_id=default").json()["frames"]
        assert len(restored) == 4


def test_round2_gql_only_filter_malformed_map_and_large_sourcemap_perf(client: TestClient) -> None:
    import time

    sess = create_session(client, scope_origin="https://api.example.co.kr")

    # Malformed / null-entry sourcemap must fail gracefully or sanitize cleanly
    bad_sm = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/assets/broken.js.map",
            "method": "GET",
            "status": 200,
            "response_body": "{not valid json",
        },
    )
    assert bad_sm.status_code == 200
    assert bad_sm.json()["accepted"] is False

    # Null sources entry in valid map
    null_src_map = {
        "version": 3,
        "sources": [None, "", "webpack:///src/real.ts"],
        "sourcesContent": ["ignored", "ignored2", "export const API_KEY_HINT = 1;"],
    }
    null_resp = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/assets/nulls.js.map",
            "method": "GET",
            "status": 200,
            "response_body": json.dumps(null_src_map),
        },
    )
    assert null_resp.status_code == 200
    assert null_resp.json()["source_count"] == 1

    # Large ~2 MB sourcemap with 200 files + search performance
    big_sources = [f"webpack:///src/module_{i}/service.ts" for i in range(200)]
    pad = "// " + ("x" * 9800) + "\n"
    big_contents = [f"{pad}export function handler_{i}() {{ return {i}; }}\n" for i in range(200)]
    big_contents[142] += "export const ADMIN_OVERRIDE_TOKEN = 'secret-needle';\n"
    big_map = json.dumps({"version": 3, "sources": big_sources, "sourcesContent": big_contents})
    assert len(big_map) > 1_900_000

    t0 = time.perf_counter()
    big_resp = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/assets/large-app.js.map",
            "method": "GET",
            "status": 200,
            "response_body": big_map,
        },
    )
    assert big_resp.status_code == 200
    site_id = big_resp.json()["site_id"]

    search_hits = client.get(
        f"/api/v1/chrome/sites/{site_id}/sourcemaps/search?project_id=default&q=ADMIN_OVERRIDE_TOKEN"
    ).json()["matches"]
    elapsed = time.perf_counter() - t0
    assert elapsed < 5.0, f"Large 2MB sourcemap ingest+search took {elapsed:.2f}s"
    assert len(search_hits) == 1
    assert search_hits[0]["source_path"] == "src/module_142/service.ts"

    # gql_only backend filter check + REST non-GQL isolation
    post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/graphql",
            "method": "POST",
            "status": 200,
            "request_headers": {"Content-Type": "application/json"},
            "request_body": json.dumps({"operationName": "ListTenants", "query": "query ListTenants { tenants { id } }"}),
        },
    )
    post_capture_record(
        client,
        sess,
        {"url": "https://api.example.co.kr/rest/health", "method": "GET", "status": 200},
    )
    gql_routes = client.get(
        f"/api/v1/chrome/sites/{site_id}/routes?project_id=default&source=gql_only"
    ).json()["routes"]
    assert len(gql_routes) == 1
    assert gql_routes[0]["path_template"] == "/graphql#ListTenants"

    # WS large payload truncation (> 256 KB)
    big_ws_payload = "A" * 300000
    ws_big = post_ws_frame(
        client,
        sess,
        {"connection_id": "ws-big", "url": "wss://api.example.co.kr/stream", "direction": "received", "payload": big_ws_payload},
    )
    assert ws_big.status_code == 200
    ws_frames = client.get(
        f"/api/v1/chrome/sites/{site_id}/ws-frames?project_id=default&connection_id=ws-big"
    ).json()["frames"]
    assert len(ws_frames) == 1
    assert ws_frames[0]["payload_truncated"] is True
