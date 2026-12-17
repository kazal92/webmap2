"""Tests for v5 schema migration, Screen/Menu -> API mapping, shared-param links, and menu_csv."""

from __future__ import annotations

import csv
import io
import sqlite3

from fastapi.testclient import TestClient

from backend.app.store.sqlite_base import SCHEMA_VERSION, open_db
from backend.tests.conftest import (
    UI_REVIEW_HEADERS,
    UI_SYNC_HEADERS,
    create_session,
    post_capture_record,
)


def test_v4_to_v5_schema_migration(tmp_path) -> None:
    db_file = tmp_path / "legacy_v4.sqlite3"
    conn = sqlite3.connect(str(db_file))
    conn.executescript(
        """
        CREATE TABLE project_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO project_meta(key, value) VALUES ('schema_version', '4');
        CREATE TABLE chrome_sites (
            id TEXT PRIMARY KEY,
            origin TEXT UNIQUE NOT NULL,
            site_domain TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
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
        CREATE TABLE chrome_records (
            id TEXT PRIMARY KEY,
            site_id TEXT NOT NULL,
            session_id TEXT,
            seq INTEGER NOT NULL DEFAULT 0,
            method TEXT NOT NULL,
            url TEXT NOT NULL,
            path TEXT NOT NULL,
            path_template TEXT NOT NULL,
            query_string TEXT NOT NULL DEFAULT '',
            status INTEGER,
            mime_type TEXT NOT NULL DEFAULT '',
            resource_type TEXT NOT NULL DEFAULT '',
            request_headers_json TEXT NOT NULL DEFAULT '{}',
            wire_request_headers_json TEXT NOT NULL DEFAULT '{}',
            request_body TEXT NOT NULL DEFAULT '',
            response_headers_json TEXT NOT NULL DEFAULT '{}',
            response_body TEXT NOT NULL DEFAULT '',
            body_truncated INTEGER NOT NULL DEFAULT 0,
            redirect_chain_json TEXT NOT NULL DEFAULT '[]',
            initiator_url TEXT NOT NULL DEFAULT '',
            started_at TEXT NOT NULL,
            duration_ms REAL NOT NULL DEFAULT 0,
            dedupe_key TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()

    migrated = open_db(db_file)
    try:
        tables = {
            r[0]
            for r in migrated.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert "chrome_pages" in tables
        assert "chrome_page_routes" in tables
        rec_cols = {
            str(r[1])
            for r in migrated.execute("PRAGMA table_info(chrome_records)").fetchall()
        }
        assert {"page_url", "menu_name", "trigger_label"}.issubset(rec_cols)
        ver = migrated.execute(
            "SELECT value FROM project_meta WHERE key = 'schema_version'"
        ).fetchone()
        assert int(ver["value"]) == SCHEMA_VERSION
    finally:
        migrated.close()


def test_spa_menu_mapping_shared_params_and_menu_csv(client: TestClient) -> None:
    sess = create_session(
        client,
        scope_origin="https://www.example.co.kr",
        include_subdomains=True,
    )

    # 1. User visits SPA page /ko/apply -> triggers POST to api.example.co.kr with fileId & generic page
    r_doc1 = post_capture_record(
        client,
        sess,
        {
            "url": "https://www.example.co.kr/ko/apply",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html",
            "resource_type": "Document",
            "response_body": "<html><head><title>환급 신청</title></head><body><div id='app'></div></body></html>",
            "page_context": {
                "page_url": "https://www.example.co.kr/ko/apply",
                "page_title": "환급 신청",
                "menu_name": "여행객 > 환급 신청",
                "trigger_label": "페이지 로드",
                "trigger_kind": "load",
            },
        },
    )
    assert r_doc1.status_code == 200

    r_api1 = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/v1/apply?page=1&size=20",
            "method": "POST",
            "status": 200,
            "mime_type": "application/json",
            "resource_type": "XHR",
            "request_headers": {"Content-Type": "application/json"},
            "request_body": '{"fileId": 4092, "voucherNo": "KR-100"}',
            "response_body": '{"ok": true}',
            "page_context": {
                "page_url": "https://www.example.co.kr/ko/apply",
                "page_title": "환급 신청",
                "menu_name": "여행객 > 환급 신청",
                "trigger_label": "신청하기",
                "trigger_kind": "submit",
            },
        },
    )
    assert r_api1.status_code == 200
    api_site_id = r_api1.json()["site_id"]
    apply_route_id = r_api1.json()["route_id"]

    # 2. Second screen calls shared /v1/file/info with same fileId (and shares /v1/menu across pages)
    r_api2 = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/v1/file/info?fileId=4092&page=2",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "resource_type": "Fetch",
            "response_body": '{"name": "receipt.pdf"}',
            "page_context": {
                "page_url": "https://www.example.co.kr/ko/notices/55",
                "page_title": "공지사항",
                "menu_name": "가맹점 > 공지사항",
                "trigger_label": "첨부파일 보기",
                "trigger_kind": "click",
            },
        },
    )
    assert r_api2.status_code == 200
    file_route_id = r_api2.json()["route_id"]

    # Both screens call shared menu endpoint
    for p_url, m_name in (
        ("https://www.example.co.kr/ko/apply", "여행객 > 환급 신청"),
        ("https://www.example.co.kr/ko/notices/55", "가맹점 > 공지사항"),
    ):
        assert (
            post_capture_record(
                client,
                sess,
                {
                    "url": "https://api.example.co.kr/v1/menu",
                    "method": "GET",
                    "status": 200,
                    "mime_type": "application/json",
                    "resource_type": "XHR",
                    "page_context": {
                        "page_url": p_url,
                        "menu_name": m_name,
                        "trigger_label": "페이지 로드",
                        "trigger_kind": "load",
                    },
                },
            ).status_code
            == 200
        )

    # Flush background tasks
    assert client.post(f"/api/v1/chrome/sessions/{sess['id']}/stop", headers=UI_REVIEW_HEADERS).status_code == 200

    # Check pages endpoint from API origin (all_sites=true includes www pages calling api routes!)
    pages_resp = client.get(f"/api/v1/chrome/sites/{api_site_id}/pages?project_id=default&all_sites=true")
    assert pages_resp.status_code == 200
    pages = pages_resp.json()["pages"]
    assert len(pages) == 2

    apply_page = next(p for p in pages if p["page_path"] == "/ko/apply")
    assert apply_page["display_name"] == "여행객 > 환급 신청"
    apply_link = next(r for r in apply_page["routes"] if r["route_id"] == apply_route_id)
    assert apply_link["trigger_label"] == "신청하기"
    assert any(rel["param"] == "fileId" and rel["route_id"] == file_route_id for rel in apply_link["related_params"])

    menu_link = next(r for r in apply_page["routes"] if r["path_template"] == "/v1/menu")
    assert menu_link["shared_page_count"] == 2

    # Numeric notice path normalized
    notice_page = next(p for p in pages if p["page_path"] == "/ko/notices/{id}")
    assert notice_page["display_name"] == "가맹점 > 공지사항"

    # Route detail exposes related_routes (without generic 'page') and pages
    detail = client.get(
        f"/api/v1/chrome/sites/{api_site_id}/routes/{apply_route_id}?project_id=default"
    ).json()
    assert any(rel["param"] == "fileId" and rel["route_id"] == file_route_id for rel in detail["related_routes"])
    assert all(rel["param"].lower() != "page" for rel in detail["related_routes"])
    assert len(detail["pages"]) == 1
    assert detail["pages"][0]["trigger_label"] == "신청하기"

    # Custom menu name edit persists
    patch_resp = client.patch(
        f"/api/v1/chrome/pages/{apply_page['id']}?project_id=default",
        headers=UI_REVIEW_HEADERS,
        json={"custom_menu_name": "여행객 > 세금환급 신청(수정)"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["page"]["display_name"] == "여행객 > 세금환급 신청(수정)"

    # Export menu_csv
    csv_resp = client.get("/api/v1/projects/default/export?format=menu_csv")
    assert csv_resp.status_code == 200
    rows = list(csv.reader(io.StringIO(csv_resp.text)))
    assert rows[0][:6] == ["메뉴명", "화면 Origin", "화면 경로", "트리거", "구분", "메서드"]
    assert any(r[0] == "여행객 > 세금환급 신청(수정)" and r[3] == "신청하기" and r[7] == "/v1/apply" for r in rows[1:])


def test_legacy_ssr_html_form_populates_static_page_menu_map(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://legacy.example.co.kr", include_subdomains=False)
    html_doc = """
    <html>
      <head><title>주문 관리 - 레거시 시스템</title></head>
      <body>
        <h1>신규 주문 등록</h1>
        <form action="/order/save.do" method="post">
          <input type="text" name="orderNo" />
          <input type="text" name="amount" />
          <button type="submit">주문 저장</button>
        </form>
      </body>
    </html>
    """
    resp = post_capture_record(
        client,
        sess,
        {
            "url": "https://legacy.example.co.kr/order/form.do",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html",
            "resource_type": "Document",
            "response_body": html_doc,
        },
    )
    assert resp.status_code == 200
    site_id = resp.json()["site_id"]

    # Wait for background HTML analysis task
    assert client.post(f"/api/v1/chrome/sessions/{sess['id']}/stop", headers=UI_REVIEW_HEADERS).status_code == 200

    pages = client.get(f"/api/v1/chrome/sites/{site_id}/pages?project_id=default&all_sites=false").json()["pages"]
    assert len(pages) == 1
    pg = pages[0]
    assert pg["page_path"] == "/order/form.do"
    assert pg["display_name"] == "신규 주문 등록"
    assert len(pg["routes"]) == 1
    assert pg["routes"][0]["method"] == "POST"
    assert pg["routes"][0]["path_template"] == "/order/save.do"
    assert pg["routes"][0]["trigger_label"] == "주문 저장"
    assert pg["routes"][0]["source_kind"] == "STATIC"


def test_page_meta_endpoint_updates_spa_menu_after_initial_api_and_enforces_security(
    client: TestClient,
) -> None:
    from backend.app.analyzers.html_analyzer import analyze_html_document

    # Static HTML heading should ignore hidden header Logo and pick visible main heading
    analyzed = analyze_html_document(
        """
        <html>
          <head><title>CubeRefund</title></head>
          <body>
            <header><h1><a class="logo"><span class="hide-txt">Logo</span></a></h1></header>
            <main><h1>환급 창구 안내</h1></main>
          </body>
        </html>
        """,
        page_url="https://www.example.co.kr/ko/traveler/announcement",
    )
    assert analyzed["page_meta"]["heading"] == "환급 창구 안내"

    sess = create_session(
        client,
        scope_origin="https://www.example.co.kr",
        include_subdomains=True,
    )

    # 1. Initial SPA route load fires API BEFORE settled DOM breadcrumb is extracted (menu_name is empty)
    r_api = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/v1/front/commonCode/city",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "resource_type": "XHR",
            "response_body": "[]",
            "page_context": {
                "page_url": "https://www.example.co.kr/ko/traveler/announcement",
                "page_title": "",
                "menu_name": "",
                "trigger_label": "페이지 로드",
                "trigger_kind": "load",
            },
        },
    )
    assert r_api.status_code == 200
    api_site_id = r_api.json()["site_id"]

    # 2. Extension posts settled DOM metadata via page-meta endpoint (even with no subsequent API calls)
    pm_headers = {
        "X-WebMap-Browser-Token": sess["browser_token"],
        "Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
    }
    pm_resp = client.post(
        f"/api/v1/chrome/capture/{sess['id']}/page-meta",
        headers=pm_headers,
        json={
            "page_url": "https://www.example.co.kr/ko/traveler/announcement",
            "page_title": "CubeRefund",
            "menu_name": "Tourist > 환급 창구 안내",
            "heading": "환급 창구 안내",
            "breadcrumb": ["Tourist", "환급 창구 안내"],
            "is_navigation": True,
        },
    )
    assert pm_resp.status_code == 200
    assert pm_resp.json()["accepted"] is True
    assert pm_resp.json()["page_path"] == "/ko/traveler/announcement"

    # Security & scope checks on page-meta
    assert (
        client.post(
            f"/api/v1/chrome/capture/{sess['id']}/page-meta",
            headers={"X-WebMap-Browser-Token": "wrong-token"},
            json={"page_url": "https://www.example.co.kr/ko/traveler/announcement"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            f"/api/v1/chrome/capture/{sess['id']}/page-meta",
            headers={
                "X-WebMap-Browser-Token": sess["browser_token"],
                "Origin": "https://evil.example.net",
            },
            json={"page_url": "https://www.example.co.kr/ko/traveler/announcement"},
        ).status_code
        == 403
    )
    oos = client.post(
        f"/api/v1/chrome/capture/{sess['id']}/page-meta",
        headers=pm_headers,
        json={"page_url": "https://other-domain.com/secret"},
    )
    assert oos.status_code == 200
    assert oos.json() == {"accepted": False, "reason": "out_of_scope"}

    pages = client.get(
        f"/api/v1/chrome/sites/{api_site_id}/pages?project_id=default&all_sites=true"
    ).json()["pages"]
    assert len(pages) == 1
    pg = pages[0]
    assert pg["page_path"] == "/ko/traveler/announcement"
    assert pg["display_name"] == "Tourist > 환급 창구 안내"
    assert pg["visit_count"] == 2
    assert pg["routes"][0]["trigger_label"] == "페이지 로드"


def test_pages_per_origin_isolation_and_api_caller_fallback(client: TestClient) -> None:
    sess = create_session(
        client,
        scope_origin="https://www.example.co.kr",
        include_subdomains=True,
    )

    # 1. www frontend page calls api subdomain
    r_www_doc = post_capture_record(
        client,
        sess,
        {
            "url": "https://www.example.co.kr/ko/home",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html",
            "resource_type": "Document",
            "response_body": "<html><head><title>홈</title></head><body><h1>메인</h1></body></html>",
            "page_context": {"page_url": "https://www.example.co.kr/ko/home", "menu_name": "홈"},
        },
    )
    assert r_www_doc.status_code == 200
    www_site_id = r_www_doc.json()["site_id"]

    r_api = post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.co.kr/v1/public/info",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "resource_type": "XHR",
            "page_context": {
                "page_url": "https://www.example.co.kr/ko/home",
                "menu_name": "홈",
                "trigger_label": "페이지 로드",
            },
        },
    )
    assert r_api.status_code == 200
    api_site_id = r_api.json()["site_id"]

    # 2. Separate admin subdomain page calls admin API
    r_admin_doc = post_capture_record(
        client,
        sess,
        {
            "url": "https://admin.example.co.kr/dashboard",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html",
            "resource_type": "Document",
            "response_body": "<html><head><title>관리자</title></head><body><h1>대시보드</h1></body></html>",
            "page_context": {"page_url": "https://admin.example.co.kr/dashboard", "menu_name": "대시보드"},
        },
    )
    assert r_admin_doc.status_code == 200
    admin_site_id = r_admin_doc.json()["site_id"]

    assert (
        post_capture_record(
            client,
            sess,
            {
                "url": "https://admin.example.co.kr/admin/stats",
                "method": "GET",
                "status": 200,
                "mime_type": "application/json",
                "resource_type": "XHR",
                "page_context": {
                    "page_url": "https://admin.example.co.kr/dashboard",
                    "menu_name": "대시보드",
                    "trigger_label": "통계 조회",
                },
            },
        ).status_code
        == 200
    )

    assert client.post(f"/api/v1/chrome/sessions/{sess['id']}/stop", headers=UI_REVIEW_HEADERS).status_code == 200

    # Selecting www returns ONLY www pages (with api calls attached), NOT admin pages
    www_pages = client.get(
        f"/api/v1/chrome/sites/{www_site_id}/pages?project_id=default&all_sites=false"
    ).json()["pages"]
    assert [p["origin"] for p in www_pages] == ["https://www.example.co.kr"]
    assert www_pages[0]["scope_mode"] == "site_pages"
    assert [r["path_template"] for r in www_pages[0]["routes"]] == ["/v1/public/info"]

    # Selecting admin returns ONLY admin pages
    admin_pages = client.get(
        f"/api/v1/chrome/sites/{admin_site_id}/pages?project_id=default&all_sites=false"
    ).json()["pages"]
    assert [p["origin"] for p in admin_pages] == ["https://admin.example.co.kr"]
    assert admin_pages[0]["scope_mode"] == "site_pages"
    assert [r["path_template"] for r in admin_pages[0]["routes"]] == ["/admin/stats"]

    # Selecting API-only origin falls back to callers targeting THAT API origin only
    api_pages = client.get(
        f"/api/v1/chrome/sites/{api_site_id}/pages?project_id=default&all_sites=false"
    ).json()["pages"]
    assert len(api_pages) == 1
    assert api_pages[0]["origin"] == "https://www.example.co.kr"
    assert api_pages[0]["scope_mode"] == "api_callers"
    assert [r["route_origin"] for r in api_pages[0]["routes"]] == ["https://api.example.co.kr"]

    # all_sites=true merges both origins
    all_pages = client.get(
        f"/api/v1/chrome/sites/{www_site_id}/pages?project_id=default&all_sites=true"
    ).json()["pages"]
    assert {p["origin"] for p in all_pages} == {
        "https://www.example.co.kr",
        "https://admin.example.co.kr",
    }


def test_menu_map_edit_triggers_and_delete_pages_and_links(client: TestClient) -> None:
    """Menu map supports editing trigger labels, removing individual API links, and deleting screens."""
    sess = create_session(client, scope_origin="https://menu.example.com", include_subdomains=True)

    # 1. Create two SPA pages via page-meta + two API links on page 1
    m1 = client.post(
        f"/api/v1/chrome/capture/{sess['id']}/page-meta",
        headers={"X-WebMap-Browser-Token": sess["browser_token"]},
        json={
            "page_url": "https://menu.example.com/spa/users",
            "page_title": "사용자",
            "menu_name": "관리 > 사용자",
            "is_navigation": True,
        },
    )
    assert m1.status_code == 200
    site_id = m1.json()["site_id"]

    m2 = client.post(
        f"/api/v1/chrome/capture/{sess['id']}/page-meta",
        headers={"X-WebMap-Browser-Token": sess["browser_token"]},
        json={
            "page_url": "https://menu.example.com/spa/noise",
            "page_title": "오탐 메뉴",
            "menu_name": "오탐",
            "is_navigation": True,
        },
    )
    assert m2.status_code == 200

    for path_part, lbl in (("/api/users/list", "조회 버튼"), ("/api/users/noise", "잘못 찍힌 액션")):
        assert (
            post_capture_record(
                client,
                sess,
                {
                    "url": f"https://menu.example.com{path_part}",
                    "method": "GET",
                    "status": 200,
                    "mime_type": "application/json",
                    "resource_type": "Fetch",
                    "page_context": {
                        "page_url": "https://menu.example.com/spa/users",
                        "menu_name": "관리 > 사용자",
                        "trigger_label": lbl,
                    },
                },
            ).status_code
            == 200
        )

    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    pages = client.get(f"/api/v1/chrome/sites/{site_id}/pages?project_id=default&all_sites=false").json()["pages"]
    users_pg = next(p for p in pages if p["page_path"] == "/spa/users")
    noise_pg = next(p for p in pages if p["page_path"] == "/spa/noise")
    list_link = next(r for r in users_pg["routes"] if r["path_template"] == "/api/users/list")
    noise_link = next(r for r in users_pg["routes"] if r["path_template"] == "/api/users/noise")

    # 2. Edit trigger_label on page-route link
    patch_trig = client.patch(
        f"/api/v1/chrome/page-routes/{list_link['id']}?project_id=default",
        headers=UI_REVIEW_HEADERS,
        json={"trigger_label": "사용자 목록 조회"},
    )
    assert patch_trig.status_code == 200
    assert patch_trig.json()["link"]["trigger_label"] == "사용자 목록 조회"

    # 3. Delete noisy API link from /spa/users
    del_link = client.delete(
        f"/api/v1/chrome/page-routes/{noise_link['id']}?project_id=default",
        headers=UI_REVIEW_HEADERS,
    )
    assert del_link.status_code == 200

    pages_after_link = client.get(
        f"/api/v1/chrome/sites/{site_id}/pages?project_id=default&all_sites=false"
    ).json()["pages"]
    users_pg_after = next(p for p in pages_after_link if p["page_path"] == "/spa/users")
    assert [r["path_template"] for r in users_pg_after["routes"]] == ["/api/users/list"]
    assert users_pg_after["routes"][0]["trigger_label"] == "사용자 목록 조회"

    # 4. Delete noisy SPA page (/spa/noise) -> removes page and clears orphan SPA route from Inspector
    del_noise = client.delete(
        f"/api/v1/chrome/pages/{noise_pg['id']}?project_id=default",
        headers=UI_REVIEW_HEADERS,
    )
    assert del_noise.status_code == 200
    assert del_noise.json()["deleted_pages"] == 1

    routes_after_del = {
        r["path_template"]
        for r in client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=default").json()["routes"]
    }
    assert "/spa/noise" not in routes_after_del
    assert "/spa/users" in routes_after_del

    # 5. Clear remaining site pages via DELETE /sites/{site_id}/pages
    clr_pages = client.delete(
        f"/api/v1/chrome/sites/{site_id}/pages?project_id=default",
        headers=UI_REVIEW_HEADERS,
    )
    assert clr_pages.status_code == 200
    assert clr_pages.json()["deleted_pages"] == 1
    assert client.get(f"/api/v1/chrome/sites/{site_id}/pages?project_id=default&all_sites=false").json()["pages"] == []

