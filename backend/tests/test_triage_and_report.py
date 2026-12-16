"""Phase 4 tests: auto priority triage tags, manual tags, filters, and Markdown/CSV evidence reports."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.analyzers.triage import compute_route_triage, sanitize_manual_tags
from backend.app.services.report_service import fenced_code_block, mask_header_value, safe_md_cell
from backend.app.store.sqlite_base import SCHEMA_VERSION, open_db
from backend.tests.conftest import UI_REVIEW_HEADERS, UI_SYNC_HEADERS, create_session, post_capture_record


def test_schema_v3_migrates_to_v4_with_manual_tags_column(isolated_projects_dir: Path) -> None:
    db_path = isolated_projects_dir / "p3_old.sqlite3"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE project_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO project_meta VALUES ('schema_version', '3');
        CREATE TABLE chrome_sites (
            id TEXT PRIMARY KEY, origin TEXT UNIQUE NOT NULL, site_domain TEXT NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE chrome_routes (
            id TEXT PRIMARY KEY,
            site_id TEXT NOT NULL,
            path_template TEXT NOT NULL,
            method TEXT NOT NULL,
            has_http INTEGER NOT NULL DEFAULT 0,
            has_call INTEGER NOT NULL DEFAULT 0,
            has_template INTEGER NOT NULL DEFAULT 0,
            has_form INTEGER NOT NULL DEFAULT 0,
            has_string INTEGER NOT NULL DEFAULT 0,
            last_status INTEGER,
            hit_count INTEGER NOT NULL DEFAULT 0,
            params_json TEXT NOT NULL DEFAULT '{}',
            tags_json TEXT NOT NULL DEFAULT '[]',
            hidden INTEGER NOT NULL DEFAULT 0,
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()

    migrated = open_db(db_path)
    try:
        cols = {str(r[1]) for r in migrated.execute("PRAGMA table_info(chrome_routes)").fetchall()}
        assert "manual_tags_json" in cols
        ver = migrated.execute("SELECT value FROM project_meta WHERE key='schema_version'").fetchone()[0]
        assert ver == str(SCHEMA_VERSION)
    finally:
        migrated.close()


def test_auto_triage_rules_spa_and_legacy_and_noise_guards() -> None:
    # 1. Modern SPA admin + IDOR + UNINVOKED + mutating method
    tags_spa, score_spa = compute_route_triage(
        path_template="/api/v2/admin/users/{id}",
        method="DELETE",
        has_http=False,
        has_call=True,
        has_template=True,
        has_form=False,
        last_status=None,
        params={"js": ["role", "reason", "force"]},
    )
    assert set(tags_spa) >= {"UNINVOKED", "ADMIN", "AUTH", "IDOR"}
    assert score_spa >= 90

    # 2. GraphQL operation-level tagging
    tags_gql, _ = compute_route_triage(
        path_template="/graphql#AdminExportUsers",
        method="POST",
        has_http=True,
        has_call=True,
        has_template=False,
        has_form=False,
        last_status=403,
        params={"body": ["orgId"]},
    )
    assert set(tags_gql) >= {"ADMIN", "FILE", "IDOR", "AUTHZ_DENIED"}
    assert "UNINVOKED" not in tags_gql

    # 3. Legacy SSR (.do / .jsp) form & IDOR params
    tags_legacy, _ = compute_route_triage(
        path_template="/member/uploadAttach.do",
        method="POST",
        has_http=False,
        has_call=False,
        has_template=False,
        has_form=True,
        params={"form": ["mbrNo", "fileName"]},
    )
    assert set(tags_legacy) >= {"UNINVOKED", "FILE", "IDOR"}

    # 4. False-positive guards & STRING-only UNINVOKED weight differentiation:
    #    STRING-only non-asset gets UNINVOKED with lighter score (10 < CALL 25); static asset GET gets [];
    #    "administrator-guide" doesn't get ADMIN; root "/" doesn't get IDOR
    tags_fp, score_fp = compute_route_triage(
        path_template="/docs/administrator-guide.html",
        method="GET",
        has_http=False,
        has_call=False,
        has_template=False,
        has_form=False,
        has_string=True,
        params={},
    )
    assert tags_fp == ["UNINVOKED"]
    assert score_fp == 10

    tags_call, score_call = compute_route_triage(
        path_template="/docs/guide",
        method="GET",
        has_http=False,
        has_call=True,
        has_template=False,
        has_form=False,
        params={},
    )
    assert tags_call == ["UNINVOKED"]
    assert score_call == 25 and score_fp < score_call

    tags_asset, score_asset = compute_route_triage(
        path_template="/assets/app.js",
        method="GET",
        has_http=False,
        has_call=False,
        has_template=False,
        has_form=False,
        has_string=True,
        params={},
    )
    assert tags_asset == []
    assert score_asset == 0

    # Sanitize manual tags
    assert sanitize_manual_tags([" IDOR확정 ", "idor확정", "", "A\x07B  C"]) == ["IDOR확정", "AB C"]


def test_end_to_end_triage_manual_tags_and_markdown_csv_reports(make_app) -> None:
    app = make_app()
    with TestClient(app) as client:
        sess = create_session(client, scope_origin="https://portal.example.co.kr")

        # 1. JS bundle revealing uninvoked admin delete route & legacy file upload form
        js_bundle = r"""
        async function purgeUser(userId) {
          return fetch(`/api/admin/users/${userId}`, {
            method: "DELETE",
            body: JSON.stringify({ confirm: true, reason: "policy" })
          });
        }
        """
        post_capture_record(
            client,
            sess,
            {
                "url": "https://portal.example.co.kr/assets/app.js",
                "method": "GET",
                "status": 200,
                "mime_type": "application/javascript",
                "response_body": js_bundle,
            },
        )

        # 2. HTTP 403 capture with sensitive Authorization & Cookie headers + pipe in body
        post_capture_record(
            client,
            sess,
            {
                "url": "https://portal.example.co.kr/legacy/fileDownload.do?fileId=42",
                "method": "GET",
                "status": 403,
                "mime_type": "application/json",
                "wire_request_headers": {
                    "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload123456.signature9999",
                    "Cookie": "JSESSIONID=SECRET9876543210; theme=dark",
                },
                "response_headers": {"Set-Cookie": "auth_tok=TOK1234567890; Path=/"},
                "response_body": '{"error":"forbidden | check ``` fence"}',
            },
        )
        client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

        sites = client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]
        site_id = sites[0]["id"]

        # Run passive audit so section 4 in report also gets populated
        assert (
            client.post(
                f"/api/v1/chrome/sites/{site_id}/audit/run?project_id=default",
                headers=UI_SYNC_HEADERS,
            ).status_code
            == 200
        )

        # Verify route filters by tag
        uninvoked = client.get(
            f"/api/v1/chrome/sites/{site_id}/routes?project_id=default&tag=UNINVOKED"
        ).json()["routes"]
        assert len(uninvoked) == 1
        assert uninvoked[0]["path_template"] == "/api/admin/users/{userId}"
        assert "ADMIN" in uninvoked[0]["auto_tags"]
        assert "IDOR" in uninvoked[0]["auto_tags"]

        denied = client.get(
            f"/api/v1/chrome/sites/{site_id}/routes?project_id=default&tag=AUTHZ_DENIED"
        ).json()["routes"]
        assert len(denied) == 1
        file_route_id = denied[0]["id"]
        assert "FILE" in denied[0]["auto_tags"]
        assert "IDOR" in denied[0]["auto_tags"]

        # CSRF check on manual tags endpoint
        no_csrf = client.put(
            f"/api/v1/chrome/sites/{site_id}/routes/{file_route_id}/tags?project_id=default",
            json={"manual_tags": ["권한우회확인"]},
        )
        assert no_csrf.status_code == 403

        # Save manual tag + review note
        tag_resp = client.put(
            f"/api/v1/chrome/sites/{site_id}/routes/{file_route_id}/tags?project_id=default",
            headers=UI_REVIEW_HEADERS,
            json={"manual_tags": ["권한우회확인", "Burp재전송"]},
        )
        assert tag_resp.status_code == 200
        assert tag_resp.json()["manual_tags"] == ["권한우회확인", "Burp재전송"]
        assert (
            client.put(
                f"/api/v1/chrome/sites/{site_id}/routes/{file_route_id}/review?project_id=default",
                headers=UI_REVIEW_HEADERS,
                json={"status": "investigating", "priority": "critical", "note": "403 bypass test needed"},
            ).status_code
            == 200
        )

        # Markdown preview (masked) & export endpoint
        prev = client.get(
            f"/api/v1/projects/default/report/preview?site_id={site_id}&scope=priority&mask_sensitive=true"
        )
        assert prev.status_code == 200
        md = prev.json()["markdown"]
        assert "# WebMap2 모의해킹 Recon · 증적 리포트" in md
        assert "/api/admin/users/{userId}" in md
        assert "/legacy/fileDownload.do" in md
        assert "[권한우회확인]" in md
        assert "403 bypass test needed" in md
        assert "## 4. 패시브 보안 감사 결과" in md
        # Secrets must be masked when mask_sensitive=true
        assert "secretpayload123456" not in md
        assert "SECRET9876543210" not in md
        assert "TOK1234567890" not in md
        # Dynamic fence protects triple-backtick payload
        assert "````" in md

        # Export MD download
        md_dl = client.get(f"/api/v1/projects/default/export?format=md&site_id={site_id}&scope=reviewed")
        assert md_dl.status_code == 200
        assert md_dl.headers["content-type"].startswith("text/markdown")
        assert "/legacy/fileDownload.do" in md_dl.text
        assert "/api/admin/users/{userId}" not in md_dl.text  # untouched by review

        # Export MD with mask_sensitive=false preserves raw header
        raw_md = client.get(
            f"/api/v1/projects/default/report/preview?site_id={site_id}&scope=all&mask_sensitive=false"
        ).json()["markdown"]
        assert "SECRET9876543210" in raw_md

        # CSV export includes triage_score, auto_tags, manual_tags
        csv_dl = client.get(f"/api/v1/projects/default/export?format=csv&site_id={site_id}")
        assert csv_dl.status_code == 200
        header_line = csv_dl.text.splitlines()[0]
        assert "triage_score" in header_line
        assert "auto_tags" in header_line
        assert "manual_tags" in header_line
        assert "권한우회확인" in csv_dl.text

    # Re-open fresh app to confirm manual tags persist across restart
    app2 = make_app()
    with TestClient(app2) as c2:
        restored = c2.get(
            f"/api/v1/chrome/sites/{site_id}/routes?project_id=default&review_status=investigating&tag=권한우회확인"
        ).json()["routes"]
        assert len(restored) == 1
        assert restored[0]["manual_tags"] == ["권한우회확인", "Burp재전송"]


def test_markdown_escaping_and_masking_helpers() -> None:
    assert safe_md_cell("a|b\nc\td") == "a\\|b c d"
    assert mask_header_value("Authorization", "Bearer abcdefghijklmnop") == "Bearer abcd...mnop"
    assert mask_header_value("Cookie", "sid=1234567890abcdef; lang=ko") == "sid=1234...cdef; lang=****"
    assert mask_header_value("Content-Type", "application/json") == "application/json"
    fenced = fenced_code_block("hello ``` world", "text")
    assert fenced.startswith("````text\n") and fenced.endswith("\n````")


def test_round2_static_asset_fp_guard_korean_legacy_and_multisite_report(client: TestClient) -> None:
    # 1. Static asset paths must not receive ADMIN/AUTH/FILE/IDOR tags
    assert compute_route_triage(
        path_template="/assets/admin-icon.svg",
        method="GET",
        has_http=True,
        has_call=False,
        has_template=False,
        has_form=False,
        params={},
    )[0] == []
    assert compute_route_triage(
        path_template="/static/upload-widget.css",
        method="GET",
        has_http=True,
        has_call=False,
        has_template=False,
        has_form=False,
        params={},
    )[0] == []

    # 2. Korean legacy eGov/Spring naming patterns
    tags_kr, _ = compute_route_triage(
        path_template="/member/findPw.do",
        method="POST",
        has_http=False,
        has_call=True,
        has_template=False,
        has_form=False,
        params={"js": ["user_no", "mbrNm"]},
    )
    assert set(tags_kr) >= {"UNINVOKED", "AUTH", "IDOR"}

    # 3. Unified multi-origin project report combines SPA origin + API subdomain
    sess = create_session(client, scope_origin="https://app.example.co.kr", include_subdomains=True)
    r1 = post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/assets/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": 'fetch("https://api.example.co.kr/admin/settings", { method: "POST" });',
        },
    )
    assert r1.status_code == 200
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    # Preview without site_id aggregates both app.example.co.kr and api.example.co.kr
    unified = client.get("/api/v1/projects/default/report/preview?scope=priority").json()
    assert unified["stats"]["site_count"] == 2
    assert "/admin/settings" in unified["markdown"]
    assert "api.example.co.kr" in unified["markdown"]
