"""Tests for universal SPA (Babel AST Sink->Caller) + Legacy SSR (HTML form/inline script) analysis."""

from __future__ import annotations

from fastapi.testclient import TestClient

from backend.app.analyzers.html_analyzer import analyze_html_document
from backend.app.analyzers.js_parser import analyze_js_code
from backend.app.analyzers.route_catalog import extract_http_params, is_noise_target, normalize_path_template
from backend.tests.conftest import (
    UI_REVIEW_HEADERS,
    UI_SYNC_HEADERS,
    VALID_EXT_ORIGIN,
    create_session,
    post_capture_record,
)

MODERN_SPA_BUNDLE = r"""
const api = axios.create({ baseURL: "https://api.example.co.kr" });
const { post: apiPost, get: apiGet } = api;

function sendRequest(endpoint, bodyObj) {
  return apiPost(endpoint, bodyObj);
}

const submitExport = (payload) => sendRequest("/v2/admin/export", payload);

function triggerAuditExport() {
  const exportPayload = { format: "csv", includeDeleted: true };
  return submitExport(exportPayload);
}

const ADMIN_BASE = "https://api.example.co.kr";
function fetchTenantUser(userId) {
  return fetch(`${ADMIN_BASE}/v2/tenants/${userId}/profile?includeRoles=1`, {
    method: "PATCH",
    body: JSON.stringify({ role: "admin", active: true }),
  });
}

function uploadAvatar() {
  const fd = new FormData();
  fd.append("avatarFile", null);
  fd.append("tenantCode", "acme");
  return api.post("/v2/users/avatar", fd);
}

const usp = new URLSearchParams({ sortBy: "createdAt", order: "desc" });
apiGet("/v2/audit/logs", { params: usp });

// Noise that MUST NOT pollute API routes:
const svgNs = "http://www.w3.org/2000/svg";
const mime = "application/json";
const assetUrl = "/static/logo.png";
const dateStr = "2026/12/02";
"""

LEGACY_HTML_DOC = """<!DOCTYPE html>
<html>
<head><title>Legacy Member Portal</title></head>
<body>
  <form id="profileForm" action="updateProfile.do" method="POST">
    <input type="text" name="userId" value="u100" />
    <select name="role"><option value="USER">USER</option></select>
    <textarea name="bio"></textarea>
    <button type="submit">Save</button>
  </form>
  <input type="hidden" name="csrfToken" form="profileForm" value="xyz" />

  <form method="GET">
    <input type="text" name="keyword" />
  </form>

  <a href="../notice/list.jsp?page=1">Notices</a>
  <a href="javascript:void(0)">Noop</a>

  <script>
    function checkDuplicate() {
      $.post("./checkDup.do", { loginId: "tester", channel: "web" });
    }
    function legacyXhr() {
      var xhr = new XMLHttpRequest();
      xhr.open("POST", "/legacy/saveMemo.aspx");
      xhr.send("memoId=10&memoBody=hello");
    }
    $.ajax("../admin/resetPwd.do", {
      type: "PUT",
      data: { targetSeq: 55, notifyEmail: true }
    });
  </script>
</body>
</html>
"""


def test_modern_spa_subdomain_sink_to_caller_and_cross_origin_lookup(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://app.example.co.kr", include_subdomains=True)

    rec = post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/assets/main.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": MODERN_SPA_BUNDLE,
        },
    )
    assert rec.status_code == 200
    app_site_id = rec.json()["site_id"]

    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    sites = client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]
    by_origin = {s["origin"]: s for s in sites}
    assert "https://app.example.co.kr" in by_origin
    assert "https://api.example.co.kr" in by_origin
    api_site_id = by_origin["https://api.example.co.kr"]["id"]

    # Check JS call-only filter on api.example.co.kr
    api_calls = client.get(
        f"/api/v1/chrome/sites/{api_site_id}/routes?project_id=default&source=js_call_only"
    ).json()["routes"]
    by_key = {(r["method"], r["path_template"]): r for r in api_calls}

    assert ("POST", "/v2/admin/export") in by_key
    export_route = by_key[("POST", "/v2/admin/export")]
    assert export_route["has_call"] is True
    assert export_route["has_http"] is False
    assert set(export_route["params"].get("js", [])) >= {"format", "includeDeleted"}

    assert ("PATCH", "/v2/tenants/{userId}/profile") in by_key
    tenant_route = by_key[("PATCH", "/v2/tenants/{userId}/profile")]
    assert tenant_route["has_template"] is True
    assert "includeRoles" in tenant_route["params"].get("query", [])
    assert set(tenant_route["params"].get("js", [])) >= {"role", "active"}

    assert ("POST", "/v2/users/avatar") in by_key
    avatar_route = by_key[("POST", "/v2/users/avatar")]
    assert set(avatar_route["params"].get("js", [])) >= {"avatarFile", "tenantCode"}

    assert ("GET", "/v2/audit/logs") in by_key
    logs_route = by_key[("GET", "/v2/audit/logs")]
    assert set(logs_route["params"].get("query", [])) >= {"sortBy", "order"}

    # Verify noise was filtered out
    all_routes = client.get(
        f"/api/v1/chrome/sites/{app_site_id}/routes?project_id=default"
    ).json()["routes"]
    all_paths = {r["path_template"] for r in all_routes}
    assert "/static/logo.png" not in all_paths
    assert "/2026/12/02" not in all_paths

    # Cross-subdomain jump: route on api.example.co.kr points to script on app.example.co.kr
    detail = client.get(
        f"/api/v1/chrome/sites/{api_site_id}/routes/{export_route['id']}?project_id=default"
    ).json()
    assert len(detail["locations"]) >= 1
    loc = detail["locations"][0]
    assert loc["source_origin"] == "https://app.example.co.kr"
    assert loc["line"] >= 1
    assert loc["start_offset"] < loc["end_offset"]

    script_resp = client.get(f"/api/v1/chrome/scripts/{loc['script_id']}?project_id=default")
    assert script_resp.status_code == 200
    script_content = script_resp.json()["script"]["content"]
    assert "submitExport" in script_content[loc["start_offset"] : loc["end_offset"]] or "sendRequest" in script_content[loc["start_offset"] : loc["end_offset"]]


def test_legacy_ssr_html_forms_inline_scripts_relative_paths_and_offsets(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://legacy.example.com", include_subdomains=True)

    rec = post_capture_record(
        client,
        sess,
        {
            "url": "https://legacy.example.com/member/edit.jsp",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html",
            "response_body": LEGACY_HTML_DOC,
        },
    )
    assert rec.status_code == 200
    site_id = rec.json()["site_id"]

    # Also test x-www-form-urlencoded HTTP capture
    post_capture_record(
        client,
        sess,
        {
            "url": "https://legacy.example.com/member/updateProfile.do",
            "method": "POST",
            "status": 302,
            "request_headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "request_body": "userId=u100&role=ADMIN&memo=hello+world",
        },
    )

    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    routes = client.get(
        f"/api/v1/chrome/sites/{site_id}/routes?project_id=default"
    ).json()["routes"]
    by_key = {(r["method"], r["path_template"]): r for r in routes}

    # Form with relative action + external form="profileForm" input
    assert ("POST", "/member/updateProfile.do") in by_key
    upd = by_key[("POST", "/member/updateProfile.do")]
    assert upd["has_http"] is True
    assert upd["has_form"] is True
    assert set(upd["params"].get("form", [])) >= {"userId", "role", "bio", "csrfToken", "memo"}

    # Form without action resolves to current page
    assert ("GET", "/member/edit.jsp") in by_key
    edit_route = by_key[("GET", "/member/edit.jsp")]
    assert edit_route["has_form"] is True
    assert "keyword" in edit_route["params"].get("query", [])

    # Inline script relative paths & jQuery/XHR
    assert ("POST", "/member/checkDup.do") in by_key
    dup = by_key[("POST", "/member/checkDup.do")]
    assert dup["has_call"] is True
    assert set(dup["params"].get("js", [])) >= {"loginId", "channel"}

    assert ("POST", "/legacy/saveMemo.aspx") in by_key
    memo = by_key[("POST", "/legacy/saveMemo.aspx")]
    assert set(memo["params"].get("js", [])) >= {"memoId", "memoBody"}

    assert ("PUT", "/admin/resetPwd.do") in by_key
    reset = by_key[("PUT", "/admin/resetPwd.do")]
    assert set(reset["params"].get("js", [])) >= {"targetSeq", "notifyEmail"}

    # Verify HTML line/offset remapping points accurately into LEGACY_HTML_DOC
    memo_detail = client.get(
        f"/api/v1/chrome/sites/{site_id}/routes/{memo['id']}?project_id=default"
    ).json()
    loc = memo_detail["locations"][0]
    script_doc = client.get(
        f"/api/v1/chrome/scripts/{loc['script_id']}?project_id=default"
    ).json()["script"]["content"]
    sliced = script_doc[loc["start_offset"] : loc["end_offset"]]
    assert "/legacy/saveMemo.aspx" in sliced
    lines = script_doc.splitlines()
    assert "/legacy/saveMemo.aspx" in lines[loc["line"] - 1]


def test_vendor_filter_string_cap_and_reanalyze_preserves_reviews(make_app) -> None:
    app = make_app(max_js_url_strings=15)
    with TestClient(app) as client:
        sess = create_session(client, scope_origin="https://spa.example.com")

        # 1. Vendor script
        post_capture_record(
            client,
            sess,
            {
                "url": "https://spa.example.com/vendor/jquery-3.7.1.min.js",
                "method": "GET",
                "status": 200,
                "mime_type": "application/javascript",
                "response_body": '/*! jQuery v3.7.1 */ var x = "/vendor/internal-only";',
            },
        )

        # 2. Large string-heavy app bundle exceeding max_js_url_strings=15
        many_strings = "\n".join(f'const s{i} = "/api/v1/item{i}";' for i in range(40))
        many_strings += '\nfetch("/api/v1/confirmed-call", { method: "POST" });\n'
        rec = post_capture_record(
            client,
            sess,
            {
                "url": "https://spa.example.com/assets/bundle.js",
                "method": "GET",
                "status": 200,
                "mime_type": "application/javascript",
                "response_body": many_strings,
            },
        )
        site_id = rec.json()["site_id"]
        client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

        scripts = client.get(f"/api/v1/chrome/sites/{site_id}/scripts?project_id=default").json()["scripts"]
        vendor_sc = next(s for s in scripts if "jquery" in s["url"])
        app_sc = next(s for s in scripts if "bundle.js" in s["url"])
        assert vendor_sc["is_vendor"] is True
        assert app_sc["is_vendor"] is False
        assert app_sc["analysis_limited"] is True

        # hide_vendor=true excludes vendor-only route
        routes_no_vendor = client.get(
            f"/api/v1/chrome/sites/{site_id}/routes?project_id=default&hide_vendor=true"
        ).json()["routes"]
        assert all(r["path_template"] != "/vendor/internal-only" for r in routes_no_vendor)
        assert any(r["path_template"] == "/api/v1/confirmed-call" for r in routes_no_vendor)

        # Hide & review one route, then run full reanalyze and verify preservation
        confirmed = next(r for r in routes_no_vendor if r["path_template"] == "/api/v1/confirmed-call")
        client.patch(
            f"/api/v1/chrome/sites/{site_id}/routes/{confirmed['id']}/hidden?project_id=default",
            headers=UI_REVIEW_HEADERS,
            json={"hidden": True},
        )
        client.put(
            f"/api/v1/chrome/sites/{site_id}/routes/{confirmed['id']}/review?project_id=default",
            headers=UI_REVIEW_HEADERS,
            json={"status": "done", "priority": "high", "note": "Verified safe"},
        )

        re_resp = client.post(
            f"/api/v1/chrome/sites/{site_id}/reanalyze?project_id=default",
            headers=UI_SYNC_HEADERS,
        )
        assert re_resp.status_code == 200
        assert re_resp.json()["summary"]["analyzed"] == 2

        after_routes = client.get(
            f"/api/v1/chrome/sites/{site_id}/routes?project_id=default&include_hidden=true"
        ).json()["routes"]
        confirmed_after = next(r for r in after_routes if r["path_template"] == "/api/v1/confirmed-call")
        assert confirmed_after["hidden"] is True
        assert confirmed_after["review_status"] == "done"
        assert confirmed_after["review_note"] == "Verified safe"


def test_route_catalog_helpers() -> None:
    assert is_noise_target("http://www.w3.org/2000/svg")
    assert is_noise_target("application/x-www-form-urlencoded")
    assert is_noise_target("/assets/app.css")
    assert not is_noise_target("updateProfile.do")
    assert normalize_path_template("/users/12345/orders") == "/users/{id}/orders"
    assert normalize_path_template("/member/update.do") == "/member/update.do"
    p = extract_http_params(
        "https://x.test/a?q=1&sort=asc",
        "application/x-www-form-urlencoded",
        "userId=10&items[]=a&items[]=b",
    )
    assert p["query"] == ["q", "sort"]
    assert p["form"] == ["items[]", "userId"]


def test_round2_ts_object_class_wrappers_new_url_and_noise_filter(client: TestClient) -> None:
    ts_spa = r"""
    const client = axios.create({ baseURL: "https://api.example.co.kr" });
    const userApi = {
      updateRole: (id: string, body: unknown) => client.patch(`/v2/users/${id}/role`, body as any),
    };
    class OrderService {
      cancel(orderId: string, reasonBody: unknown) {
        return client.post(`/v2/orders/${orderId}/cancel`, reasonBody as Record<string, unknown>);
      }
    }
    const svc = new OrderService();
    function execUpdates() {
      userApi.updateRole("u9", { role: "SUPER_ADMIN", grantBy: "root" });
      svc.cancel("ord-77", { reason: "duplicate_charge" });
      const reportUrl = new URL("/v2/reports/export", "https://api.example.co.kr");
      fetch(new Request(reportUrl, { method: "POST", body: JSON.stringify({ format: "xlsx" }) }));
      const reqCfg = { url: "https://api.example.co.kr/v2/cache/purge", method: "DELETE", data: { scope: "all" } };
      axios(reqCfg);
    }
    // Noise that MUST NOT leak into routes
    const flag1 = "/g";
    const flag2 = "/i";
    const regexStr = "/^api\\/v1/[gim]";
    const srcMapComment = "//# sourceMappingURL=main.js.map";
    """

    sess = create_session(client, scope_origin="https://app.example.co.kr", include_subdomains=True)
    post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/assets/ts-chunk.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": ts_spa,
        },
    )
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    sites = {s["origin"]: s for s in client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]}
    api_id = sites["https://api.example.co.kr"]["id"]
    app_id = sites["https://app.example.co.kr"]["id"]

    api_routes = client.get(f"/api/v1/chrome/sites/{api_id}/routes?project_id=default").json()["routes"]
    by_key = {(r["method"], r["path_template"]): r for r in api_routes}

    assert ("PATCH", "/v2/users/{id}/role") in by_key
    assert set(by_key[("PATCH", "/v2/users/{id}/role")]["params"].get("js", [])) >= {"role", "grantBy"}

    assert ("POST", "/v2/orders/{orderId}/cancel") in by_key
    assert set(by_key[("POST", "/v2/orders/{orderId}/cancel")]["params"].get("js", [])) >= {"reason"}

    assert ("POST", "/v2/reports/export") in by_key
    assert "format" in by_key[("POST", "/v2/reports/export")]["params"].get("js", [])

    assert ("DELETE", "/v2/cache/purge") in by_key
    assert "scope" in by_key[("DELETE", "/v2/cache/purge")]["params"].get("js", [])

    app_paths = {
        r["path_template"]
        for r in client.get(f"/api/v1/chrome/sites/{app_id}/routes?project_id=default").json()["routes"]
    }
    assert "/g" not in app_paths
    assert "/i" not in app_paths


def test_round2_legacy_meta_iframe_formaction_try_xhr_and_korean_utf8(client: TestClient) -> None:
    html = """<!DOCTYPE html>
    <html>
    <head>
      <meta http-equiv="refresh" content="0;url=/legacy/ssoRedirect.do?next=home">
    </head>
    <body>
      <iframe src="/legacy/menuFrame.jsp"></iframe>
      <form action="/legacy/saveUser.do" method="POST">
        <input name="userName" value="홍길동" />
        <button type="submit" formaction="/legacy/deleteUser.do" formmethod="DELETE">삭제</button>
      <script>
        function sendInTry() {
          var xhr = new XMLHttpRequest();
          try {
            xhr.open("POST", "/legacy/tryEndpoint.aspx");
            xhr.send(JSON.stringify({ koreanKey: "값", itemNo: 1 }));
          } catch (e) {}
        }
      </script>
    </body>
    </html>
    """
    sess = create_session(client, scope_origin="https://legacy.example.com")
    rec = post_capture_record(
        client,
        sess,
        {
            "url": "https://legacy.example.com/portal/main.jsp",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html; charset=utf-8",
            "response_body": html,
        },
    )
    site_id = rec.json()["site_id"]
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    routes = client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=default").json()["routes"]
    by_key = {(r["method"], r["path_template"]): r for r in routes}

    assert ("POST", "/legacy/saveUser.do") in by_key
    assert ("DELETE", "/legacy/deleteUser.do") in by_key
    assert ("POST", "/legacy/tryEndpoint.aspx") in by_key
    assert set(by_key[("POST", "/legacy/tryEndpoint.aspx")]["params"].get("js", [])) >= {"koreanKey", "itemNo"}
    assert ("GET", "/legacy/ssoRedirect.do") in by_key
    assert ("GET", "/legacy/menuFrame.jsp") in by_key

    # Korean memo search persistence
    target = by_key[("DELETE", "/legacy/deleteUser.do")]
    client.put(
        f"/api/v1/chrome/sites/{site_id}/routes/{target['id']}/review?project_id=default",
        headers=UI_REVIEW_HEADERS,
        json={"status": "investigating", "priority": "critical", "note": "관리자 삭제 권한 우회 점검"},
    )
    searched = client.get(
        f"/api/v1/chrome/sites/{site_id}/routes?project_id=default&search=권한"
    ).json()["routes"]
    assert len(searched) == 1
    assert searched[0]["id"] == target["id"]


def test_round2_multimegabyte_bundle_performance_and_cap() -> None:
    import time
    from backend.app.analyzers.js_parser import analyze_js_code

    # Construct ~2 MB minified JS bundle with thousands of strings + real API calls
    chunk = 'var a="/static/item_{i}";function f{i}(){return 1+2;}'
    blocks = [chunk.replace("{i}", str(i)) for i in range(36000)]  # ~2.0 MB
    big_code = "".join(blocks) + ';fetch("/api/v9/critical-hidden",{method:"POST",body:JSON.stringify({secretKey:1})});'
    assert len(big_code) > 1_800_000

    t0 = time.perf_counter()
    res = analyze_js_code(big_code, max_string_refs=300, timeout_sec=20)
    elapsed = time.perf_counter() - t0

    assert elapsed < 10.0, f"Too slow on 2MB bundle: {elapsed:.2f}s"
    assert res["stats"]["limited"] is True
    assert res["stats"]["string_count"] == 300
    assert any(r["raw_target"] == "/api/v9/critical-hidden" and r["method"] == "POST" for r in res["refs"])


def test_minified_shadowed_param_cycles_no_stack_overflow() -> None:
    from backend.app.analyzers.js_parser import analyze_js_code

    minified_cycle_js = """
    function f(e, t) {
      return fetch(e, { method: "POST", body: t });
    }
    function g(e, t) {
      return f(e, t);
    }
    function a(e, t) {
      return b(t, e);
    }
    function b(e, t) {
      return a(t, e);
    }
    function h(e, t) {
      return axios(t);
    }
    g("/api/v1/shadow-safe", { token: "abc", userId: 1 });
    a("/api/v1/unused", { ok: 1 });
    h(1, { url: "/api/v1/opts-cycle", method: "PUT", data: { active: true } });
    """
    res = analyze_js_code(minified_cycle_js, max_string_refs=100, timeout_sec=10)
    targets = {(r["method"], r["raw_target"]) for r in res["refs"]}
    assert ("POST", "/api/v1/shadow-safe") in targets
    shadow_ref = next(r for r in res["refs"] if r["raw_target"] == "/api/v1/shadow-safe")
    assert set(shadow_ref["fields"]) >= {"token", "userId"}
    assert ("PUT", "/api/v1/opts-cycle") in targets


def test_minified_bundled_axios_promise_wrapper_and_relative_base_url(client: TestClient) -> None:
    bundled_js = r"""
    var zl = function(cfg) { return cfg; };
    zl.AxiosHeaders = function() {};
    zl.HttpStatusCode = { Ok: 200 };
    const IU = zl;

    const At = (e, n = !0) => {
      const headers = { "Content-Type": "application/json" };
      let d;
      return e.method === void 0 || e.method === "get" || e.method === "GET"
        ? (d = { params: e.params })
        : (d = { data: e.params }),
        new Promise((r, h) => {
          IU({
            baseURL: "https://api.example.co.kr/api",
            method: e.method === void 0 ? "get" : e.method,
            url: e.url,
            ...d,
            headers,
          });
        });
    };

    const Bs = {
      login(e, n) {
        return At({ url: "login", method: "post", params: e, anonymous: !0 });
      },
      verifyOtp(e) {
        return At({ url: "login/otp", method: "post", params: { code: e.code, mfaToken: e.mfaToken } });
      },
      getUser() {
        return At({ url: "user/info" });
      },
      deleteById(id) {
        return At({ url: `user/${id}`, method: "delete" });
      },
    };

    async function LoginPageSubmit(l, d) {
      return await Bs.login({ username: l.value, password: d.value });
    }
    """

    sess = create_session(client, scope_origin="https://app.example.co.kr", include_subdomains=True)
    rec = post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/assets/index-bundle.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": bundled_js,
        },
    )
    assert rec.status_code == 200
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    sites = client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]
    by_origin = {s["origin"]: s for s in sites}
    assert "https://api.example.co.kr" in by_origin
    api_site_id = by_origin["https://api.example.co.kr"]["id"]

    routes = client.get(f"/api/v1/chrome/sites/{api_site_id}/routes?project_id=default").json()["routes"]
    by_key = {(r["method"], r["path_template"]): r for r in routes}

    assert ("POST", "/api/login") in by_key
    login_route = by_key[("POST", "/api/login")]
    assert login_route["has_call"] is True
    assert set(login_route["params"].get("js", [])) >= {"username", "password"}
    # Wrapper option keys must not leak as API fields
    assert "anonymous" not in login_route["params"].get("js", [])
    assert "url" not in login_route["params"].get("js", [])
    assert "method" not in login_route["params"].get("js", [])

    assert ("POST", "/api/login/otp") in by_key
    assert set(by_key[("POST", "/api/login/otp")]["params"].get("js", [])) >= {"code", "mfaToken"}

    assert ("GET", "/api/user/info") in by_key
    assert ("DELETE", "/api/user/{id}") in by_key
    del_route = by_key[("DELETE", "/api/user/{id}")]
    assert del_route["has_template"] is True
    assert set(del_route["auto_tags"]) >= {"UNINVOKED", "IDOR"}


def test_no_minified_global_identifier_or_generic_method_pollution() -> None:
    from backend.app.analyzers.js_parser import analyze_js_code

    code = r"""
    function libA() {
      const e = { PriorityQueue: 1, daysShort: 2, gaussianBlur: 3 };
      return e;
    }
    const tabs = {
      create(opts) { return opts; }
    };
    const userApi = {
      create(e) {
        return axios.post("/api/user", e);
      }
    };
    tabs.create({ avoidRouteWatcher: true, registerTab: true });
    function submitForm() {
      return userApi.create({ email: "a@b.com", role: "member" });
    }
    submitForm();
    """
    res = analyze_js_code(code, max_string_refs=100, timeout_sec=10)
    post_user = next(r for r in res["refs"] if r["raw_target"] == "/api/user" and r["method"] == "POST")
    assert set(post_user["fields"]) == {"email", "role"}
    assert "PriorityQueue" not in post_user["fields"]
    assert "daysShort" not in post_user["fields"]
    assert "avoidRouteWatcher" not in post_user["fields"]


def test_nested_spread_env_config_and_scoped_minified_vars(client: TestClient) -> None:
    bundle = r"""
    function libNoise() {
      const t = "px";
      const g = "importLibrary";
      const o = "The Google Maps JavaScript API";
      return t + g + o;
    }
    const envTable = {
      development: { BASE_API: "https://dev-api.example.com/" },
      production: { BASE_API: "https://api-www.example.com/" },
    };
    const activeEnv = "production";
    const appCfg = { ...envTable[activeEnv] || envTable.development };
    const httpMod = function(c) { return c; };
    httpMod.AxiosHeaders = function() {};
    httpMod.get = function() {};
    httpMod.post = function() {};

    function CaptchaWidget() {
      const t = appCfg.BASE_API;
      httpMod.get(t + "v1/front/captcha", { responseType: "blob" });
      return httpMod.post(t + "v1/front/captcha/verify-captcha", { captcha: "1234" });
    }
    function FileDownloadBtn(fileObj) {
      const g = appCfg.BASE_API;
      return httpMod.get(`${g}v1/front/file/download/${fileObj.id}`, { responseType: "blob" });
    }
    """
    sess = create_session(client, scope_origin="https://www.example.com", include_subdomains=True)
    rec = post_capture_record(
        client,
        sess,
        {
            "url": "https://www.example.com/assets/index.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": bundle,
        },
    )
    assert rec.status_code == 200
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    sites = {s["origin"]: s for s in client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]}
    assert "https://api-www.example.com" in sites
    api_id = sites["https://api-www.example.com"]["id"]
    routes = client.get(f"/api/v1/chrome/sites/{api_id}/routes?project_id=default").json()["routes"]
    by_key = {(r["method"], r["path_template"]): r for r in routes}

    assert ("GET", "/v1/front/captcha") in by_key
    assert ("POST", "/v1/front/captcha/verify-captcha") in by_key
    assert "captcha" in by_key[("POST", "/v1/front/captcha/verify-captcha")]["params"].get("js", [])
    assert ("GET", "/v1/front/file/download/{param}") in by_key
    assert all("px" not in p and "importLibrary" not in p for _, p in by_key)


def test_store_axios_property_and_closure_factory_api_client(client: TestClient) -> None:
    bundle = r"""
    const envCfg = { BASE_API: "https://api-www.example.com/" };
    const ax = function(c) { return c; };
    ax.AxiosHeaders = function() {};
    ax.create = function(c) { return c; };
    const makeStore = fn => ({ getState: () => fn(() => {}, () => makeStoreRes) });
    let makeStoreRes;
    const apiStore = (() => {
      const state = {
        axiosInstance: ax.create({ baseURL: envCfg.BASE_API }),
        request: async (s, r, i = "", a) => {
          const o = getStore().axiosInstance;
          let g = i ? `${s}/${i}` : s;
          let h = {};
          if (r === "delete" && a) h = { data: a };
          else if (a) h = { data: a };
          return o({ method: r, url: g, ...h });
        },
        createApiClient: s => ({
          all: () => getStore().request(s, "get"),
          find: r => getStore().request(s, "get", `${r}`),
          update: (r, i) => getStore().request(s, "put", `${r}`, i),
          submit: (r, i, a) => getStore().request(s, r, i, a),
        }),
      };
      const getStore = () => state;
      return { getState: getStore };
    })();

    const uploadStore = (() => {
      const state = {
        axiosInstance: ax.create({ baseURL: envCfg.BASE_API }),
        uploadFile: async (s, r) => {
          const a = getUpload().axiosInstance;
          return a.post(s, r);
        },
        createFileUploadClient: s => ({
          upload: r => getUpload().uploadFile(s, r),
        }),
      };
      const getUpload = () => state;
      return { getState: getUpload };
    })();

    const authClient = apiStore.getState().createApiClient("v1/front/auth");
    const noticeClient = apiStore.getState().createApiClient("v1/front/notices");
    const fileClient = uploadStore.getState().createFileUploadClient("v1/front/file/create");

    const doLogin = payload => authClient.submit("post", "login", payload);
    const listNotices = () => noticeClient.all();
    const getNotice = id => noticeClient.find(id);
    const updateNotice = (r, i) => noticeClient.update(r, i);

    function submitLoginForm() {
      return doLogin({ email: "a@b.com", password: "pw" });
    }
    function submitUpdate() {
      return updateNotice(42, { title: "hello", visible: true });
    }
    function uploadDoc(fileObj) {
      const fd = new FormData();
      fd.append("fileUploadType", "REPORT");
      fd.append("file", fileObj);
      return fileClient.upload(fd);
    }
    """
    sess = create_session(client, scope_origin="https://www.example.com", include_subdomains=True)
    rec = post_capture_record(
        client,
        sess,
        {
            "url": "https://www.example.com/assets/store-bundle.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": bundle,
        },
    )
    assert rec.status_code == 200
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    sites = {s["origin"]: s for s in client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]}
    assert "https://api-www.example.com" in sites
    api_id = sites["https://api-www.example.com"]["id"]
    routes = client.get(f"/api/v1/chrome/sites/{api_id}/routes?project_id=default").json()["routes"]
    by_key = {(r["method"], r["path_template"]): r for r in routes}

    assert ("POST", "/v1/front/auth/login") in by_key
    assert set(by_key[("POST", "/v1/front/auth/login")]["params"].get("js", [])) >= {"email", "password"}
    assert ("GET", "/v1/front/notices") in by_key
    assert ("GET", "/v1/front/notices/{r}") in by_key or ("GET", "/v1/front/notices/{id}") in by_key
    assert ("PUT", "/v1/front/notices/{r}") in by_key
    assert set(by_key[("PUT", "/v1/front/notices/{r}")]["params"].get("js", [])) >= {"title", "visible"}
    assert ("POST", "/v1/front/file/create") in by_key
    assert set(by_key[("POST", "/v1/front/file/create")]["params"].get("js", [])) >= {"fileUploadType", "file"}


def test_traffic_guided_http_prefix_discovery_and_unresolved_sinks(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://www.example.com", include_subdomains=True)

    # 1. Capture real HTTP traffic on api.example.com so prefix `v1/front/` is observed
    post_capture_record(
        client,
        sess,
        {
            "url": "https://api.example.com/v1/front/uris/menu",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "response_body": '{"ok":true}',
        },
    )

    # 2. Capture JS bundle using Proxy/opaque calls + bare prefix string `"v1/front/admin/export"`
    proxy_bundle = r"""
    const hiddenPath = "v1/front/admin/export";
    function opaqueDispatch(dynamicUrl) {
      return fetch(dynamicUrl, { method: "POST" });
    }
    """
    rec = post_capture_record(
        client,
        sess,
        {
            "url": "https://www.example.com/assets/proxy.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": proxy_bundle,
        },
    )
    app_site_id = rec.json()["site_id"]
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    sites = {s["origin"]: s for s in client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]}
    api_id = sites["https://api.example.com"]["id"]
    api_routes = client.get(f"/api/v1/chrome/sites/{api_id}/routes?project_id=default").json()["routes"]
    by_key = {(r["method"], r["path_template"]): r for r in api_routes}
    assert ("GET", "/v1/front/admin/export") in by_key
    assert by_key[("GET", "/v1/front/admin/export")]["has_string"] is True

    # 3. Verify unresolved_sinks is persisted in script analysis metadata
    scripts = client.get(f"/api/v1/chrome/sites/{app_site_id}/scripts?project_id=default").json()["scripts"]
    proxy_sc = next(s for s in scripts if "proxy.js" in s["url"])
    sc_detail = client.get(f"/api/v1/chrome/scripts/{proxy_sc['id']}?project_id=default").json()["script"]
    unresolved = sc_detail["analysis"].get("unresolved_sinks", [])
    assert len(unresolved) >= 1
    assert any(u["callee"] == "fetch" and u["method"] == "POST" for u in unresolved)


def test_round3_multi_architecture_route_extraction_coverage(client: TestClient):
    """Verify multi-site route extraction across React, Next.js, Vue3/WS, Spring/JSP, HTMX, Angular, and Ky/Superagent/Router."""
    # 1. React/Vite wrapper suppression: dynamic TEMPLATE in wrapper should NOT leak as noisy directRef when caller resolves it
    react_code = r"""
    const client = axios.create({ baseURL: "https://api.example.com" });
    function callApi(path, body) {
      return client.post(`/v1${path}`, body);
    }
    export function saveMember() {
      return callApi("/member/save", { name: "alice", role: "admin" });
    }
    """
    react_res = analyze_js_code(react_code, url="https://app.example.com/assets/index.js")
    react_refs = react_res["refs"]
    assert any(
        r["method"] == "POST"
        and r["raw_target"].endswith("/v1/member/save")
        and r["ref_kind"] == "CALL"
        and set(["name", "role"]).issubset(set(r.get("fields", [])))
        for r in react_refs
    )
    assert not any(
        r["ref_kind"] == "TEMPLATE" and "${" in r["raw_target"]
        for r in react_refs
    )

    # 2. Next.js fetch + URLSearchParams + new Request() + Ky + Superagent + nested Router
    modern_code = r"""
    const searchQs = new URLSearchParams({ cursor: "0", filter: "active" });
    fetch(`/api/next/items?${searchQs.toString()}`);

    const delReq = new Request("/api/req/orders/99", { method: "DELETE" });
    fetch(delReq);

    ky.post("/api/ky/checkout", {
      json: { itemId: "sku-1", qty: 2 },
      searchParams: { dryRun: "1" },
    });

    superagent
      .put("/api/sa/profile")
      .send({ nickname: "bob", bio: "hello" })
      .query({ notify: true });

    const appRoutes = [
      {
        path: "/admin",
        children: [
          { path: "users/:id" },
          { path: "audit-logs" },
        ],
      },
    ];
    """
    modern_res = analyze_js_code(modern_code, url="https://shop.example.com/_next/static/app.js")
    m_refs = modern_res["refs"]
    m_strings = modern_res["strings"]

    next_ref = next(r for r in m_refs if "/api/next/items" in r["raw_target"])
    assert next_ref["method"] == "GET"
    assert {"cursor", "filter"}.issubset(set(next_ref.get("query_fields", [])))

    req_ref = next(r for r in m_refs if r["raw_target"] == "/api/req/orders/99")
    assert req_ref["method"] == "DELETE"
    assert req_ref["ref_kind"] == "CALL"

    ky_ref = next(r for r in m_refs if r["raw_target"] == "/api/ky/checkout")
    assert ky_ref["method"] == "POST"
    assert {"itemId", "qty"}.issubset(set(ky_ref.get("fields", [])))
    assert "dryRun" in ky_ref.get("query_fields", [])

    sa_ref = next(r for r in m_refs if r["raw_target"] == "/api/sa/profile")
    assert sa_ref["method"] == "PUT"
    assert {"nickname", "bio"}.issubset(set(sa_ref.get("fields", [])))
    assert "notify" in sa_ref.get("query_fields", [])

    router_targets = {s["raw_target"] for s in m_strings}
    assert "/admin" in router_targets
    assert "/admin/users/:id" in router_targets
    assert "/admin/audit-logs" in router_targets

    # 3. Angular HttpClient (this.http.* + this.baseUrl class property)
    angular_code = r"""
    class BillingService {
      baseUrl = "https://billing.example.com";
      constructor(http) {
        this.http = http;
      }
      listInvoices() {
        return this.http.get(`${this.baseUrl}/v1/invoices`);
      }
      updatePlan() {
        return this.http.patch(`${this.baseUrl}/v1/plan`, { tier: "enterprise", seats: 10 });
      }
    }
    """
    ng_res = analyze_js_code(angular_code, url="https://ng.example.com/main.js")
    ng_refs = ng_res["refs"]
    assert any(
        r["method"] == "GET"
        and r["raw_target"] == "https://billing.example.com/v1/invoices"
        and r["ref_kind"] == "CALL"
        for r in ng_refs
    )
    patch_ref = next(
        r for r in ng_refs if r["method"] == "PATCH" and r["raw_target"] == "https://billing.example.com/v1/plan"
    )
    assert {"tier", "seats"}.issubset(set(patch_ref.get("fields", [])))

    # 4. Legacy Spring/JSP f.action = ... + HTMX + data-* HTML + WebSocket/EventSource end-to-end DB ingest
    legacy_html = """<!doctype html>
    <html>
      <body>
        <form name="loginForm" method="post">
          <input type="text" name="userId" />
          <input type="password" name="userPw" />
        </form>
        <button hx-post="/api/ticket/reply" hx-vals='{"ticketId": 42, "message": "ack"}'>Reply</button>
        <div hx-get="/api/ticket/status?tab=open">Load</div>
        <a href="#" data-url="/legacy/export.php?fmt=csv">Export</a>
        <script>
          function goLogin() {
            var f = document.loginForm;
            f.action = "/CubeCEO/login/loginCheckProc";
            f.submit();
          }
          const ws = new WebSocket("wss://ws.example.com/live/events");
          const sse = new EventSource("/sse/notifications");
        </script>
      </body>
    </html>
    """
    html_res = analyze_html_document(legacy_html, page_url="https://app.example.com/login.jsp")
    h_refs = html_res["refs"]
    h_strings = html_res["strings"]

    assert any(
        r["ref_kind"] == "FORM"
        and r["method"] == "POST"
        and r["raw_target"] == "/CubeCEO/login/loginCheckProc"
        for r in h_refs
    )
    hx_post = next(r for r in h_refs if r["raw_target"] == "/api/ticket/reply")
    assert hx_post["ref_kind"] == "CALL"
    assert hx_post["method"] == "POST"
    assert {"ticketId", "message"}.issubset(set(hx_post.get("fields", [])))
    assert any(r["ref_kind"] == "CALL" and r["method"] == "GET" and "/api/ticket/status" in r["raw_target"] for r in h_refs)
    assert any(s["raw_target"].startswith("/legacy/export.php") and s["callee"] == "[data-url]" for s in h_strings)
    assert any(r["raw_target"] == "wss://ws.example.com/live/events" and r["callee"] == "new WebSocket" for r in h_refs)
    assert any(r["raw_target"] == "/sse/notifications" and r["callee"] == "new EventSource" for r in h_refs)

    # End-to-end ingest checks: wss:// maps to https://ws.example.com with WS tag, and f.action persists as FORM POST
    sess = create_session(client, scope_origin="https://app.example.com", include_subdomains=True)
    post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.com/login.jsp",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html",
            "response_body": legacy_html,
        },
    )
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    sites = {s["origin"]: s for s in client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]}
    assert "https://ws.example.com" in sites
    ws_site_id = sites["https://ws.example.com"]["id"]
    ws_routes = client.get(f"/api/v1/chrome/sites/{ws_site_id}/routes?project_id=default").json()["routes"]
    ws_route = next(r for r in ws_routes if r["path_template"] == "/live/events")
    assert "WS" in ws_route.get("tags", [])

    app_site_id = sites["https://app.example.com"]["id"]
    app_routes = client.get(f"/api/v1/chrome/sites/{app_site_id}/routes?project_id=default").json()["routes"]
    by_app_key = {(r["method"], r["path_template"]): r for r in app_routes}
    assert ("POST", "/CubeCEO/login/loginCheckProc") in by_app_key
    assert by_app_key[("POST", "/CubeCEO/login/loginCheckProc")]["has_form"] is True
    assert ("POST", "/api/ticket/reply") in by_app_key
    assert by_app_key[("POST", "/api/ticket/reply")]["has_call"] is True
    assert ("GET", "/sse/notifications") in by_app_key


def test_round4_legacy_events_ssr_hydration_and_modern_clients(client: TestClient):
    """Verify legacy inline events + location/jQuery attr, __NEXT_DATA__/_buildManifest, and ky.create/$fetch/URLSearchParams.append."""
    # 1. Legacy inline HTML events, javascript: href, SSR __NEXT_DATA__, JSON-LD noise rejection
    ssr_and_legacy_html = """<!doctype html>
    <html>
      <head>
        <script type="application/ld+json">{"@context":"https://schema.org","url":"https://schema.org/IgnoreMe"}</script>
      </head>
      <body>
        <button onclick="goDetail('/admin/excelDown.do')">Export Excel</button>
        <a href="javascript:openPop('/user/popup.jsp?id=1')">Popup</a>
        <script>
          $('#loginFrm').attr('action', '/CubeCEO/login/loginCheckProc').submit();
          location.href = "/download/report.do?fmt=xlsx";
          window.open("/popup/audit.jsp?tab=log");
        </script>
        <script id="__NEXT_DATA__" type="application/json">
          {
            "page": "/admin/users/[id]",
            "runtimeConfig": {
              "apiBase": "https://api.example.com/v2/internal"
            }
          }
        </script>
      </body>
    </html>
    """
    html_res = analyze_html_document(ssr_and_legacy_html, page_url="https://app.example.com/home")
    h_refs = html_res["refs"]
    h_strings = html_res["strings"]

    assert any(s["raw_target"] == "/admin/excelDown.do" and s["callee"] == "html[onclick]" for s in h_strings)
    assert any(s["raw_target"] == "/user/popup.jsp?id=1" and s["callee"] == "a[javascript:]" for s in h_strings)
    assert any(s["raw_target"] == "/admin/users/[id]" and s["callee"] == "script[__NEXT_DATA__]" for s in h_strings)
    assert any(
        s["raw_target"] == "https://api.example.com/v2/internal" and s["callee"] == "script[__NEXT_DATA__]"
        for s in h_strings
    )
    assert not any("IgnoreMe" in s["raw_target"] for s in h_strings)

    assert any(
        r["ref_kind"] == "FORM"
        and r["method"] == "POST"
        and r["raw_target"] == "/CubeCEO/login/loginCheckProc"
        for r in h_refs
    )
    report_ref = next(r for r in h_refs if r["raw_target"] == "/download/report.do?fmt=xlsx")
    assert report_ref["method"] == "GET"
    assert "fmt" in report_ref["query_fields"]

    popup_ref = next(r for r in h_refs if r["raw_target"] == "/popup/audit.jsp?tab=log")
    assert popup_ref["method"] == "GET"
    assert "tab" in popup_ref["query_fields"]

    # 2. Modern JS: ky.create({ prefixUrl }), $fetch / ofetch.create / useFetch, URLSearchParams.append/set, _buildManifest.js
    modern_bundle = r"""
    const kyApi = ky.create({ prefixUrl: "https://api.example.com" });
    kyApi.post("v1/orders", {
      json: { itemId: 1, coupon: "VIP" },
      searchParams: { dry: "1" },
    });

    const nuxtApi = ofetch.create({ baseURL: "https://api.example.com" });
    nuxtApi("/v1/nuxt/session", { method: "DELETE" });

    $fetch("/api/nuxt/users", {
      method: "POST",
      query: { role: "admin" },
      body: { email: "a@b.com" },
    });
    useFetch("/api/nuxt/profile", { query: { lang: "ko" } });

    const listQs = new URLSearchParams();
    listQs.append("page", "1");
    listQs.set("sort", "desc");
    axios.get(`/api/list?${listQs.toString()}`);

    self.__BUILD_MANIFEST = {
      sortedPages: ["/admin", "/admin/users/[id]", "/_app", "/_error"],
      "/billing/invoices/[invoiceId]": ["static/chunks/invoices.js"],
    };
    """
    js_res = analyze_js_code(modern_bundle, url="https://app.example.com/_next/static/manifest.js")
    j_refs = js_res["refs"]
    j_strings = js_res["strings"]

    ky_order = next(r for r in j_refs if r["raw_target"] == "v1/orders")
    assert ky_order["base_url"] == "https://api.example.com"
    assert ky_order["method"] == "POST"
    assert {"itemId", "coupon"}.issubset(set(ky_order["fields"]))
    assert "dry" in ky_order["query_fields"]

    nuxt_del = next(r for r in j_refs if r["raw_target"] == "/v1/nuxt/session")
    assert nuxt_del["base_url"] == "https://api.example.com"
    assert nuxt_del["method"] == "DELETE"

    dfetch = next(r for r in j_refs if r["raw_target"] == "/api/nuxt/users")
    assert dfetch["method"] == "POST"
    assert "role" in dfetch["query_fields"]
    assert "email" in dfetch["fields"]

    ufetch = next(r for r in j_refs if r["raw_target"] == "/api/nuxt/profile")
    assert ufetch["method"] == "GET"
    assert "lang" in ufetch["query_fields"]

    qs_ref = next(r for r in j_refs if "/api/list" in r["raw_target"])
    assert {"page", "sort"}.issubset(set(qs_ref["query_fields"]))

    m_targets = {s["raw_target"] for s in j_strings}
    assert "/admin" in m_targets
    assert "/admin/users/[id]" in m_targets
    assert "/billing/invoices/[invoiceId]" in m_targets
    assert "/_app" not in m_targets

    # 3. End-to-end DB ingest verifies Next.js [id] normalization + ky.create baseURL + HTML __NEXT_DATA__
    sess = create_session(client, scope_origin="https://app.example.com", include_subdomains=True)
    post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.com/home",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html",
            "response_body": ssr_and_legacy_html,
        },
    )
    post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.com/_next/static/manifest.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": modern_bundle,
        },
    )
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    sites = {s["origin"]: s for s in client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]}
    app_routes = client.get(f"/api/v1/chrome/sites/{sites['https://app.example.com']['id']}/routes?project_id=default").json()["routes"]
    api_routes = client.get(f"/api/v1/chrome/sites/{sites['https://api.example.com']['id']}/routes?project_id=default").json()["routes"]

    app_keys = {(r["method"], r["path_template"]) for r in app_routes}
    api_keys = {(r["method"], r["path_template"]) for r in api_routes}
    assert ("GET", "/admin/excelDown.do") in app_keys
    assert ("GET", "/user/popup.jsp") in app_keys
    assert ("GET", "/admin/users/{id}") in app_keys
    assert ("GET", "/billing/invoices/{invoiceId}") in app_keys
    assert ("POST", "/CubeCEO/login/loginCheckProc") in app_keys
    assert ("POST", "/v1/orders") in api_keys
    assert ("GET", "/v2/internal") in api_keys


def test_round5_template_concrete_merge_and_screen_route_filtering(client: TestClient):
    """Merge /{lang}/... and /ko/... into one row, propagate SPA visited state, protect reserved segments, and tag ROUTE."""
    bundle_js = r"""
    const routes = [
      {
        path: "/:lang",
        children: [
          { path: "traveler/refund-methods" },
          { path: "company/about" },
        ],
      },
    ];
    const links = [
      "https://www.example.com/ko/traveler/refund-methods",
      "https://www.example.com/en/traveler/refund-methods",
      "https://www.example.com/ko/company/about",
    ];
    function apiTest() {
      fetch("/v1/users/me");
      fetch("/v1/users/admin");
      fetch(`/v1/users/${userId}`);
    }
    """
    sess = create_session(client, scope_origin="https://www.example.com", include_subdomains=True)
    post_capture_record(
        client,
        sess,
        {
            "url": "https://www.example.com/assets/index.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": bundle_js,
        },
    )
    # Simulate visiting /ko/traveler/refund-methods as an SPA route (no HTTP document fetch)
    pm_resp = client.post(
        f"/api/v1/chrome/capture/{sess['id']}/page-meta",
        headers={
            "Origin": VALID_EXT_ORIGIN,
            "X-WebMap-Browser-Token": sess["browser_token"],
        },
        json={
            "page_url": "https://www.example.com/ko/traveler/refund-methods",
            "menu_name": "Tourist > 환급 절차 안내",
            "is_navigation": True,
        },
    )
    assert pm_resp.status_code == 200
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    sites = {s["origin"]: s for s in client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]}
    site_id = sites["https://www.example.com"]["id"]
    routes = client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=default").json()["routes"]
    paths = [r["path_template"] for r in routes]

    # 1. /{lang}/... collapses /ko/... and /en/... into a single template row
    assert "/{lang}/traveler/refund-methods" in paths
    assert "/ko/traveler/refund-methods" not in paths
    assert "/en/traveler/refund-methods" not in paths
    assert "/{lang}/company/about" in paths
    assert "/ko/company/about" not in paths

    refund_route = next(r for r in routes if r["path_template"] == "/{lang}/traveler/refund-methods")
    assert "ROUTE" in refund_route["tags"]
    assert refund_route["has_page"] is True
    assert refund_route["sample_path"] == "/ko/traveler/refund-methods"
    assert refund_route["matched_paths"] == [
        "/en/traveler/refund-methods",
        "/ko/traveler/refund-methods",
    ]
    assert refund_route["menu_name"] == "Tourist > 환급 절차 안내"
    assert "UNINVOKED" not in refund_route["auto_tags"]
    assert "UNINVOKED" not in refund_route["tags"]

    # Unvisited /{lang}/company/about still keeps ROUTE + UNINVOKED until visited
    about_route = next(r for r in routes if r["path_template"] == "/{lang}/company/about")
    assert "ROUTE" in about_route["tags"]
    assert about_route["has_page"] is False
    assert "UNINVOKED" in about_route["auto_tags"]

    # 2. Reserved segments (/me, /admin) MUST NOT collapse into /v1/users/{userId}
    assert "/v1/users/{userId}" in paths
    assert "/v1/users/me" in paths
    assert "/v1/users/admin" in paths

    # 3. Search by concrete /ko/... path still matches the merged template row
    searched = client.get(
        f"/api/v1/chrome/sites/{site_id}/routes?project_id=default&search=/ko/traveler/refund-methods"
    ).json()["routes"]
    assert [r["path_template"] for r in searched] == ["/{lang}/traveler/refund-methods"]

    # 4. source=route_only returns ROUTE/SPA screen routes without API endpoints
    route_only = client.get(
        f"/api/v1/chrome/sites/{site_id}/routes?project_id=default&source=route_only"
    ).json()["routes"]
    ro_paths = {r["path_template"] for r in route_only}
    assert {"/{lang}/traveler/refund-methods", "/{lang}/company/about"}.issubset(ro_paths)
    assert "/v1/users/me" not in ro_paths

    # 5. Detail endpoint returns merged locations, matched_paths, and spa_page
    detail = client.get(
        f"/api/v1/chrome/sites/{site_id}/routes/{refund_route['id']}?project_id=default"
    ).json()
    assert detail["route"]["has_page"] is True
    assert detail["route"]["sample_path"] == "/ko/traveler/refund-methods"
    assert len(detail["locations"]) >= 3
    assert detail["spa_page"] is not None
    assert detail["spa_page"]["page_path"] == "/ko/traveler/refund-methods"

    # 6. Hiding/restoring merged template cascades to concrete siblings so /ko/... doesn't pop back out
    hide_resp = client.patch(
        f"/api/v1/chrome/sites/{site_id}/routes/{refund_route['id']}/hidden?project_id=default",
        headers=UI_REVIEW_HEADERS,
        json={"hidden": True},
    )
    assert hide_resp.status_code == 200
    after_hide_paths = {
        r["path_template"]
        for r in client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=default").json()["routes"]
    }
    assert "/{lang}/traveler/refund-methods" not in after_hide_paths
    assert "/ko/traveler/refund-methods" not in after_hide_paths
    assert "/en/traveler/refund-methods" not in after_hide_paths

    unhide_resp = client.patch(
        f"/api/v1/chrome/sites/{site_id}/routes/{refund_route['id']}/hidden?project_id=default",
        headers=UI_REVIEW_HEADERS,
        json={"hidden": False},
    )
    assert unhide_resp.status_code == 200
    after_unhide = client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=default").json()["routes"]
    restored = next(r for r in after_unhide if r["path_template"] == "/{lang}/traveler/refund-methods")
    assert restored["has_page"] is True
    assert restored["matched_paths"] == ["/en/traveler/refund-methods", "/ko/traveler/refund-methods"]
    assert "UNINVOKED" not in restored["tags"]


def test_project_wide_reanalyze_across_multiple_domains(client: TestClient):
    """POST /reanalyze re-analyzes scripts across all distinct domains in the project and tracks status."""
    s_alpha = create_session(client, scope_origin="https://alpha.example.com", include_subdomains=True)
    post_capture_record(
        client,
        s_alpha,
        {
            "url": "https://alpha.example.com/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": 'fetch("/api/alpha/ping");',
        },
    )
    client.post(f"/api/v1/chrome/sessions/{s_alpha['id']}/flush", headers=UI_SYNC_HEADERS)

    s_beta = create_session(client, scope_origin="https://beta.other.org", include_subdomains=True)
    post_capture_record(
        client,
        s_beta,
        {
            "url": "https://beta.other.org/main.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": 'axios.post("/api/beta/submit", { item: 1 });',
        },
    )
    client.post(f"/api/v1/chrome/sessions/{s_beta['id']}/flush", headers=UI_SYNC_HEADERS)

    re_resp = client.post("/api/v1/chrome/reanalyze?project_id=default", headers=UI_SYNC_HEADERS)
    assert re_resp.status_code == 200, re_resp.text
    summary = re_resp.json()["summary"]
    assert summary["sites_count"] == 2
    assert summary["analyzed"] >= 2
    assert summary["errors"] == 0

    st_resp = client.get("/api/v1/chrome/reanalyze/status?project_id=default")
    assert st_resp.status_code == 200
    prog = st_resp.json()["progress"]
    assert prog is not None
    assert prog["status"] == "done"
    assert prog["scope"] == "project"
    assert prog["percent"] == 100
    assert prog["sites_count"] == 2

    sites = {s["origin"]: s for s in client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]}
    alpha_routes = {
        r["path_template"]
        for r in client.get(f"/api/v1/chrome/sites/{sites['https://alpha.example.com']['id']}/routes?project_id=default").json()["routes"]
    }
    beta_routes = {
        r["path_template"]
        for r in client.get(f"/api/v1/chrome/sites/{sites['https://beta.other.org']['id']}/routes?project_id=default").json()["routes"]
    }
    assert "/api/alpha/ping" in alpha_routes
    assert "/api/beta/submit" in beta_routes


def test_rolldown_cross_chunk_import_order_and_standalone_fallback(client: TestClient):
    """Rolldown code-split chunks resolve baseURL across chunks regardless of capture order."""
    lib_chunk = (
        'import{a as e}from"./vendor-axios.js";'
        'const w=e.create({baseURL:"/api"});'
        'export{w};'
    )
    feature_chunk = (
        'import{r as e}from"./rolldown-runtime-QTnfLwEv.js";'
        'import{w as l}from"./zod.lib-BvaO6ERA.js";'
        'async function p(e,{userName:t,deptName:n}){'
        'let{data:r}=await l.get(`/admin/bi-user`,{params:{searchType:e,...t&&{userName:t},...n&&{deptName:n}}});'
        'return r;}'
        'export{p};'
    )

    # 1. Capture feature chunk BEFORE lib chunk (dependent refresh must update /admin/bi-user -> /api/admin/bi-user)
    sess = create_session(client, scope_origin="https://rolldown.example.com", include_subdomains=True)
    post_capture_record(
        client,
        sess,
        {
            "url": "https://rolldown.example.com/assets/bi-user-Cz9fMK7L.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": feature_chunk,
        },
    )
    fl1 = client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)
    assert fl1.status_code == 200

    site_id = next(
        s["id"]
        for s in client.get("/api/v1/chrome/sites?project_id=default").json()["sites"]
        if s["origin"] == "https://rolldown.example.com"
    )
    standalone_routes = {
        (r["method"], r["path_template"]): r
        for r in client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=default").json()["routes"]
    }
    assert ("GET", "/admin/bi-user") in standalone_routes
    bi_only = standalone_routes[("GET", "/admin/bi-user")]
    assert bi_only["has_call"] is True
    assert set(bi_only["params"].get("query", [])) >= {"searchType", "userName", "deptName"}

    # Capture lib chunk afterwards -> dependent refresh picks up baseURL="/api"
    post_capture_record(
        client,
        sess,
        {
            "url": "https://rolldown.example.com/assets/zod.lib-BvaO6ERA.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": lib_chunk,
        },
    )
    fl2 = client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)
    assert fl2.status_code == 200

    merged_routes = {
        (r["method"], r["path_template"]): r
        for r in client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=default").json()["routes"]
    }
    assert ("GET", "/api/admin/bi-user") in merged_routes
    api_route = merged_routes[("GET", "/api/admin/bi-user")]
    assert api_route["has_call"] is True
    assert set(api_route["params"].get("query", [])) >= {"searchType", "userName", "deptName"}

    # 2. Full project reanalyze uses topological sort so lib chunk always runs before feature chunk
    re_resp = client.post(f"/api/v1/chrome/sites/{site_id}/reanalyze?project_id=default", headers=UI_SYNC_HEADERS)
    assert re_resp.status_code == 200
    after_re = {
        (r["method"], r["path_template"]): r
        for r in client.get(f"/api/v1/chrome/sites/{site_id}/routes?project_id=default").json()["routes"]
    }
    assert ("GET", "/api/admin/bi-user") in after_re
    assert ("GET", "/admin/bi-user") not in after_re


def test_universal_js_syntax_normalization_duck_typing_and_guards():
    """Bundler idioms, cross-chunk constants, duck-typing, TemplateLiteral net, and false-positive guards."""
    code = r"""
    import { c as extClient } from "./shared-client.js";
    import { ENDPOINTS, API_PREFIX } from "./constants.js";

    const cond = Math.random() > 0.5;
    const basePart = "/api";

    async function callAll() {
      // 1. Indirect sequence call (0, client.post) + ternary spread + Object.assign
      await (0, extClient.post)(["/api", "v2", "users"].join("/"), Object.assign({}, { role: "admin" }, cond ? { teamId: 1 } : { orgId: 2 }));

      // 2. .concat() + imported constant
      await extClient.get(basePart.concat("/items"));
      await extClient.get(API_PREFIX.concat(ENDPOINTS.AUDIT));

      // 3. Webpack numeric module chunk call().method
      await r(8492).post("/v1/orders", { orderId: 1, currency: "KRW" });

      // 4. Config-object HTTP helper without explicit baseURL (method + headers)
      httpReq({ url: "/v1/submit", method: "POST", headers: { "X-Test": "1" }, data: { submitToken: "x" } });

      // 5. Dynamic template literal backup net
      const dynUrl = `/v1/users/${userId}/roles`;
      customMysteryInvoker(dynUrl);
    }

    // 6. Local wrapper must still propagate via Sink -> Caller (not duck-typed as /list)
    const innerApi = axios.create({ baseURL: "" });
    const userApi = {
      get(p) {
        return innerApi.get("/internal" + p);
      }
    };
    function runLocal() {
      return userApi.get("/list");
    }

    // 7. False positives that MUST NOT produce HTTP CALL refs or noisy STRINGs
    const m = new Map();
    m.get("/not-an-api");
    router.get("/health", (req, res) => res.send("ok"));
    openModal({ url: "/help-modal" });
    const styled = css`/a/b`;
    const badDyn = `/${anything}`;
    """

    res = analyze_js_code(
        code,
        imported_symbols={
            "./shared-client.js": {"c": {"kind": "axios", "baseURL": ""}},
            "./constants.js": {
                "API_PREFIX": {"kind": "string", "value": "/v3"},
                "ENDPOINTS": {"kind": "object", "props": {"AUDIT": "/audit"}},
            },
        },
    )
    refs_by_target = {(r["method"], r["raw_target"]): r for r in res["refs"]}
    str_targets = {s["raw_target"] for s in res["strings"]}

    assert ("POST", "/api/v2/users") in refs_by_target
    assert set(refs_by_target[("POST", "/api/v2/users")]["fields"]) >= {"role", "teamId", "orgId"}
    assert ("GET", "/api/items") in refs_by_target
    assert ("GET", "/v3/audit") in refs_by_target
    assert ("POST", "/v1/orders") in refs_by_target
    assert set(refs_by_target[("POST", "/v1/orders")]["fields"]) >= {"orderId", "currency"}
    assert ("POST", "/v1/submit") in refs_by_target
    assert "submitToken" in refs_by_target[("POST", "/v1/submit")]["fields"]
    assert ("GET", "/internal/list") in refs_by_target
    assert ("GET", "/list") not in refs_by_target

    # Dynamic backtick backup net caught dynUrl
    assert "/v1/users/${userId}/roles" in str_targets

    # Rejected false positives
    assert ("GET", "/not-an-api") not in refs_by_target
    assert ("GET", "/health") not in refs_by_target
    assert ("GET", "/help-modal") not in refs_by_target
    assert "/a/b" not in str_targets
    assert "/${anything}" not in str_targets









