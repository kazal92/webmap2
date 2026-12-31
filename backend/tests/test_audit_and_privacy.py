"""Phase 3 tests: DOM SAST hints, HTTP/JWT/Cookie/CORS audit, PII/Secret scanners, and audit API."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.analyzers.betterleaks import scan_secrets, verify_binary_sha256
from backend.app.analyzers.http_audit import audit_http_record, decode_jwt, split_set_cookie_values
from backend.app.analyzers.http_privacy import scan_pii
from backend.app.store.sqlite_base import open_db
from backend.tests.conftest import (
    UI_REVIEW_HEADERS,
    UI_SYNC_HEADERS,
    create_session,
    post_capture_record,
)


def _make_jwt(header: dict, payload: dict, sig: str = "sig123") -> str:
    def enc(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{enc(header)}.{enc(payload)}.{sig}"


def _make_valid_kr_rrn(front: str = "920512", back6: str = "123456") -> str:
    digits = [int(ch) for ch in (front + back6)]
    weights = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
    check = (11 - (sum(d * w for d, w in zip(digits, weights)) % 11)) % 10
    return f"{front}-{back6}{check}"


def _make_valid_luhn_card(prefix15: str = "411111111111111") -> str:
    digits = [int(c) for c in prefix15]
    rev = digits[::-1]
    total = 0
    for idx, n in enumerate(rev):
        val = n * 2 if idx % 2 == 0 else n
        if val > 9:
            val -= 9
        total += val
    check = (10 - (total % 10)) % 10
    raw = prefix15 + str(check)
    return f"{raw[0:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:16]}"


def _make_valid_bizno(first9: str = "123456789") -> str:
    digits = [int(c) for c in first9]
    weights = (1, 3, 7, 1, 3, 7, 1, 3, 5)
    total = sum(d * w for d, w in zip(digits, weights)) + (digits[8] * 5) // 10
    check = (10 - (total % 10)) % 10
    return f"{first9[:3]}-{first9[3:5]}-{first9[5:]}{check}"


def test_schema_v2_migrates_to_v3_with_audit_table(isolated_projects_dir: Path) -> None:
    db_path = isolated_projects_dir / "p2_old.sqlite3"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE project_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO project_meta VALUES ('schema_version', '2');
        CREATE TABLE chrome_sites (
            id TEXT PRIMARY KEY, origin TEXT UNIQUE NOT NULL, site_domain TEXT NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()

    migrated = open_db(db_path)
    try:
        tables = {r[0] for r in migrated.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "chrome_audit_findings" in tables
        ver = migrated.execute("SELECT value FROM project_meta WHERE key='schema_version'").fetchone()[0]
        assert int(ver) >= 3
    finally:
        migrated.close()


def test_client_dom_sast_hints_and_html_offset_mapping(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://spa.example.co.kr")

    js_code = r"""
    function renderComment(el, userHtml, safeEl) {
      el.innerHTML = userHtml;
      safeEl.innerHTML = ""; // static empty string must not fire
      document.write("<div>" + userHtml + "</div>");
    }
    window.addEventListener("message", (ev) => {
      eval(ev.data);
    });
    window.addEventListener("message", (ev) => {
      if (ev.origin !== "https://trusted.example.co.kr") return;
      console.log(ev.data);
    });
    function doRedirect(params) {
      const nextUrl = params.get("redirect");
      window.location.href = nextUrl;
    }
    function saveAuth(tok) {
      localStorage.setItem("access_token", tok);
      localStorage.setItem("ui_theme", "dark");
    }
    const ReactComp = () => <div dangerouslySetInnerHTML={{ __html: raw }} />;
    window.parent.postMessage({ ok: true }, "*");
    """

    html_doc = """<!DOCTYPE html>
    <html>
    <body>
      <div v-html="userBio"></div>
      <script>
        const fn = new Function("return " + userExpr);
      </script>
    </body>
    </html>
    """

    r1 = post_capture_record(
        client,
        sess,
        {
            "url": "https://spa.example.co.kr/assets/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": js_code,
        },
    )
    site_id = r1.json()["site_id"]
    post_capture_record(
        client,
        sess,
        {
            "url": "https://spa.example.co.kr/profile.html",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html",
            "response_body": html_doc,
        },
    )
    # Vendor script should be tagged is_vendor=True and hidden by default
    post_capture_record(
        client,
        sess,
        {
            "url": "https://spa.example.co.kr/vendor/jquery-3.7.1.min.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": "function a(x,y){x.innerHTML=y;}",
        },
    )
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    audit_resp = client.get(
        f"/api/v1/chrome/sites/{site_id}/audit?project_id=default&category=sast"
    )
    assert audit_resp.status_code == 200
    findings = audit_resp.json()["findings"]
    rules = {f["rule_id"] for f in findings}

    assert "dom_xss_sink" in rules
    assert "postmessage_no_origin_check" in rules
    assert "postmessage_listener" in rules
    assert "postmessage_wildcard_target" in rules
    assert "open_redirect_sink" in rules
    assert "code_eval_sink" in rules
    assert "token_storage" in rules
    assert "vue_v_html" in rules

    # Static empty innerHTML must not trigger; ui_theme must not trigger token_storage
    assert not any("safeEl" in f["snippet"] for f in findings)
    assert not any("ui_theme" in f["title"] for f in findings)
    # Vendor findings suppressed unless include_vendor=true
    assert all(not f["is_vendor"] for f in findings)

    # Verify HTML inline script line/offset mapping on new Function
    nf = next(f for f in findings if f["target_url"].endswith("profile.html") and f["rule_id"] == "code_eval_sink")
    assert nf["line"] == 6
    assert "new Function" in html_doc[nf["start_offset"] : nf["end_offset"]]


def test_http_audit_jwt_cookie_cors_and_headers() -> None:
    none_jwt = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "admin", "password": "pw1"}, sig="")
    hs_jwt = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "u42", "role": "user", "exp": 4102444800})

    decoded = decode_jwt(hs_jwt)
    assert decoded is not None
    assert decoded["alg"] == "HS256"
    assert decoded["payload"]["sub"] == "u42"

    cookies = split_set_cookie_values(
        ["SID=abc123; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT, prefs=dark; Path=/; HttpOnly; Secure; SameSite=Lax"]
    )
    assert len(cookies) == 2

    findings = audit_http_record(
        {
            "id": "rec-1",
            "url": "https://api.example.co.kr/v1/auth/me",
            "method": "GET",
            "status": 200,
            "mime_type": "text/html",
            "wire_request_headers": {
                "Origin": "https://evil.attacker",
                "Authorization": f"Bearer {none_jwt}",
            },
            "response_headers": {
                "Set-Cookie": "SESSIONID=xyz; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
                "Access-Control-Allow-Origin": "https://evil.attacker",
                "Access-Control-Allow-Credentials": "true",
                "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
            },
            "response_body": json.dumps({"nextToken": hs_jwt}),
        }
    )

    by_rule = {f["rule_id"]: f for f in findings}
    assert by_rule["jwt_alg_none"]["severity"] == "critical"
    assert "jwt_decoded" in by_rule
    assert by_rule["cookie_missing_flags"]["severity"] == "high"
    assert by_rule["cors_reflected_origin"]["severity"] == "high"
    assert by_rule["csp_unsafe_directive"]["severity"] == "medium"
    assert "missing_security_headers" in by_rule


def test_pii_and_secret_scanners_accuracy_and_false_positive_guards(tmp_path: Path) -> None:
    valid_rrn = _make_valid_kr_rrn()
    invalid_rrn = valid_rrn[:-1] + str((int(valid_rrn[-1]) + 1) % 10)
    valid_card = _make_valid_luhn_card()
    invalid_card = valid_card[:-1] + str((int(valid_card[-1]) + 1) % 10)
    valid_bizno = _make_valid_bizno()

    pii_sample = (
        f"user_rrn={valid_rrn}\n"
        f"bad_rrn={invalid_rrn}\n"
        f"card={valid_card}\n"
        f"bad_card={invalid_card}\n"
        f"phone=010-9876-5432\n"
        f"biz={valid_bizno}\n"
        f"email=security@corp.co.kr\n"
        f"asset=logo@2x.png\n"
    )
    pii_res = scan_pii(pii_sample)
    rules = [f["rule_id"] for f in pii_res["findings"]]
    assert rules.count("pii_kr_rrn") == 1
    assert rules.count("pii_credit_card") == 1
    assert rules.count("pii_kr_phone") == 1
    assert rules.count("pii_kr_bizno") == 1
    assert rules.count("pii_email") == 1
    # Verify masking hides middle characters
    rrn_f = next(f for f in pii_res["findings"] if f["rule_id"] == "pii_kr_rrn")
    assert "******" in rrn_f["masked_value"]
    assert valid_rrn[7:] not in rrn_f["snippet"]

    # Secrets (built dynamically to represent synthetic keys cleanly)
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    gh_tok = "ghp_" + ("A1b2C3d4E5" * 3) + "AbCdEf"
    pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
    high_entropy = "Xy9Kp2Qm8Vz4Rt7Wn3Ls6Jh5"
    secret_sample = (
        f'const aws = "{aws_key}";\n'
        f'const gh = "{gh_tok}";\n'
        f'const pem = "{pem_hdr}";\n'
        f'const api_key = "{high_entropy}";\n'
        f'const test_api_key = "changeme_placeholder_value_0000";\n'
    )
    sec_res = scan_secrets(secret_sample)
    sec_rules = {f["rule_id"] for f in sec_res["findings"]}
    assert "secret_aws_access_key" in sec_rules
    assert "secret_github_token" in sec_rules
    assert "secret_private_key" in sec_rules
    assert "secret_generic_assignment" in sec_rules
    assert not any("changeme" in f["snippet"].lower() for f in sec_res["findings"])

    # SHA-256 verification helper check
    dummy_bin = tmp_path / "scanner.bin"
    dummy_bin.write_bytes(b"webmap2-offline-binary")
    digest = hashlib.sha256(b"webmap2-offline-binary").hexdigest()
    assert verify_binary_sha256(dummy_bin, digest) is True
    assert verify_binary_sha256(dummy_bin, "0" * 64) is False


def test_end_to_end_audit_run_idempotency_sourcemap_and_csrf(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://app.example.co.kr")
    aws_key = "AKIA" + "TESTKEY123456789"  # 20 chars total (AKIA + 16)
    valid_rrn = _make_valid_kr_rrn()

    # Record with cookies + CORS + PII in JSON body
    r_http = post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/api/profile",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "response_headers": {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
                "Set-Cookie": "auth_sid=123; Path=/",
            },
            "response_body": json.dumps({"rrn": valid_rrn, "email": "admin@example.co.kr"}),
        },
    )
    site_id = r_http.json()["site_id"]

    # SourceMap containing a secret
    sm_body = json.dumps(
        {
            "version": 3,
            "sources": ["webpack:///src/config/keys.ts"],
            "sourcesContent": [f'export const BACKUP_AWS = "{aws_key}";\n'],
        }
    )
    post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/assets/app.js.map",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "response_body": sm_body,
        },
    )
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    # CSRF check: missing x-webmap-action must fail 403
    no_csrf = client.post(f"/api/v1/chrome/sites/{site_id}/audit/run?project_id=default")
    assert no_csrf.status_code == 403

    # Run audit twice -> verify idempotency (same total count)
    run1 = client.post(
        f"/api/v1/chrome/sites/{site_id}/audit/run?project_id=default",
        headers=UI_SYNC_HEADERS,
    )
    assert run1.status_code == 200
    total1 = run1.json()["summary"]["total"]
    assert total1 >= 4

    run2 = client.post(
        f"/api/v1/chrome/sites/{site_id}/audit/run?project_id=default",
        headers=UI_SYNC_HEADERS,
    )
    assert run2.status_code == 200
    assert run2.json()["summary"]["total"] == total1

    # Secret found inside sourcemap_source
    secrets = client.get(
        f"/api/v1/chrome/sites/{site_id}/audit?project_id=default&category=secret"
    ).json()["findings"]
    assert len(secrets) == 1
    assert secrets[0]["target_kind"] == "sourcemap_source"
    assert secrets[0]["severity"] == "critical"
    assert secrets[0]["start_offset"] >= 0


def test_round2_sast_css_downgrade_cookie_domain_basic_auth_and_json_password(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://app.example.co.kr")

    js_sample = r"""
    function injectCss(styleEl, name, val) {
      styleEl.innerHTML = `@keyframes ${name} { from { opacity: ${val}; } }`;
    }
    function writeCookie(tok) {
      document.cookie = "sid=" + tok + "; path=/";
      document.domain = "example.co.kr";
    }
    """
    r_js = post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/assets/ui.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": js_sample,
        },
    )
    site_id = r_js.json()["site_id"]

    basic_b64 = base64.b64encode(b"admin_user:SuperSecretPass!").decode("ascii")
    post_capture_record(
        client,
        sess,
        {
            "url": "https://app.example.co.kr/api/users/42",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "wire_request_headers": {"Authorization": f"Basic {basic_b64}"},
            "response_body": json.dumps({"user": "alice", "password": "PlaintextLeak99", "masked": "******"}),
        },
    )
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    run_res = client.post(
        f"/api/v1/chrome/sites/{site_id}/audit/run?project_id=default",
        headers=UI_SYNC_HEADERS,
    )
    assert run_res.status_code == 200

    all_findings = client.get(
        f"/api/v1/chrome/sites/{site_id}/audit?project_id=default"
    ).json()["findings"]
    by_rule = {f["rule_id"]: f for f in all_findings}

    assert by_rule["dom_xss_sink_css"]["severity"] == "low"
    assert "dom_cookie_write" in by_rule
    assert "dom_domain_relax" in by_rule
    assert by_rule["auth_basic_credentials"]["severity"] == "high"
    assert "SuperSecretPass!" not in by_rule["auth_basic_credentials"]["snippet"]
    assert by_rule["pii_plaintext_password_field"]["severity"] == "high"
    assert "PlaintextLeak99" not in by_rule["pii_plaintext_password_field"]["snippet"]


def test_audit_run_backfills_legacy_script_sast_once(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://legacy.example.co.kr")
    res = post_capture_record(
        client,
        sess,
        {
            "url": "https://legacy.example.co.kr/assets/legacy.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": "function render(el, userInput) { el.innerHTML = userInput; }\n",
        },
    )
    site_id = res.json()["site_id"]
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    # Simulate a pre-Phase-3 DB row missing sast_version and SAST findings
    db_path = client.app.state.project_store.db_path("default")
    with open_db(db_path) as conn:
        conn.execute("DELETE FROM chrome_audit_findings WHERE site_id = ? AND category = 'sast'", (site_id,))
        conn.execute("UPDATE chrome_scripts SET analysis_json = '{}' WHERE site_id = ?", (site_id,))
        conn.commit()

    run1 = client.post(
        f"/api/v1/chrome/sites/{site_id}/audit/run?project_id=default",
        headers=UI_SYNC_HEADERS,
    )
    assert run1.status_code == 200
    total1 = run1.json()["summary"]["total"]

    sast_findings = client.get(
        f"/api/v1/chrome/sites/{site_id}/audit?project_id=default&category=sast"
    ).json()["findings"]
    assert any(f["rule_id"] == "dom_xss_sink" for f in sast_findings)

    with open_db(db_path) as conn:
        raw_json = conn.execute(
            "SELECT analysis_json FROM chrome_scripts WHERE site_id = ?", (site_id,)
        ).fetchone()[0]
    assert json.loads(raw_json)["sast_version"] == 3

    # Running again must stay idempotent without duplicates
    run2 = client.post(
        f"/api/v1/chrome/sites/{site_id}/audit/run?project_id=default",
        headers=UI_SYNC_HEADERS,
    )
    assert run2.status_code == 200
    assert run2.json()["summary"]["total"] == total1



def test_audit_triage_persistence_and_report_exclusion(client: TestClient) -> None:
    sess = create_session(client, scope_origin="https://triage-audit.example.co.kr")
    res = post_capture_record(
        client,
        sess,
        {
            "seq": 1,
            "url": "https://triage-audit.example.co.kr/assets/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": (
                "function bad1(el, a) { el.innerHTML = a; }\n"
                "function bad2(s) { return eval(s); }\n"
            ),
        },
    )
    assert res.status_code == 200
    site_id = res.json()["site_id"]
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    run1 = client.post(
        f"/api/v1/chrome/sites/{site_id}/audit/run?project_id=default",
        headers=UI_SYNC_HEADERS,
    )
    assert run1.status_code == 200
    findings = client.get(
        f"/api/v1/chrome/sites/{site_id}/audit?project_id=default&category=sast"
    ).json()["findings"]
    assert len(findings) >= 2
    xss_f = next(f for f in findings if f["rule_id"] == "dom_xss_sink")
    eval_f = next(f for f in findings if f["rule_id"] == "code_eval_sink")

    # Confirm one finding with note, ignore the other
    c_resp = client.put(
        f"/api/v1/chrome/sites/{site_id}/audit/{xss_f['id']}/triage?project_id=default",
        headers=UI_REVIEW_HEADERS,
        json={"status": "confirmed", "note": "Verified unsanitized prop"},
    )
    assert c_resp.status_code == 200
    assert c_resp.json()["triage"]["triage_status"] == "confirmed"

    i_resp = client.put(
        f"/api/v1/chrome/sites/{site_id}/audit/{eval_f['id']}/triage?project_id=default",
        headers=UI_REVIEW_HEADERS,
        json={"status": "ignored", "note": "Dead legacy helper"},
    )
    assert i_resp.status_code == 200
    assert i_resp.json()["summary"]["by_triage"]["confirmed"] == 1
    assert i_resp.json()["summary"]["by_triage"]["ignored"] == 1

    # Default GET /audit excludes ignored; include_ignored=true returns all
    active_list = client.get(
        f"/api/v1/chrome/sites/{site_id}/audit?project_id=default&category=sast"
    ).json()["findings"]
    assert any(f["id"] == xss_f["id"] and f["triage_status"] == "confirmed" for f in active_list)
    assert all(f["id"] != eval_f["id"] for f in active_list)

    all_list = client.get(
        f"/api/v1/chrome/sites/{site_id}/audit?project_id=default&category=sast&include_ignored=true"
    ).json()["findings"]
    assert any(f["id"] == eval_f["id"] and f["triage_status"] == "ignored" for f in all_list)

    # Re-running audit must preserve triage statuses & notes via fingerprint
    run2 = client.post(
        f"/api/v1/chrome/sites/{site_id}/audit/run?project_id=default",
        headers=UI_SYNC_HEADERS,
    )
    assert run2.status_code == 200
    after_rerun = client.get(
        f"/api/v1/chrome/sites/{site_id}/audit?project_id=default&category=sast&include_ignored=true"
    ).json()["findings"]
    rerun_xss = next(f for f in after_rerun if f["rule_id"] == "dom_xss_sink")
    rerun_eval = next(f for f in after_rerun if f["rule_id"] == "code_eval_sink")
    assert rerun_xss["triage_status"] == "confirmed"
    assert rerun_xss["triage_note"] == "Verified unsanitized prop"
    assert rerun_eval["triage_status"] == "ignored"

    # Markdown report must exclude ignored findings and annotate confirmed finding + note
    rep = client.get(
        f"/api/v1/projects/default/report/preview?site_id={site_id}&include_audit=true"
    )
    assert rep.status_code == 200
    rep_json = rep.json()
    assert rep_json["stats"]["audit_ignored_total"] == 1
    assert rep_json["stats"]["audit_confirmed_total"] == 1
    md = rep_json["markdown"]
    assert "오탐 무시 1건 제외" in md
    assert "[확정]" in md
    assert "Verified unsanitized prop" in md
    assert "code_eval_sink" not in md


def test_audit_targets_coverage_and_single_target_audit(client: TestClient) -> None:
    """GET /audit deduplicates JS/HTML targets, filters vendor-react/rolldown, and scans single targets cleanly."""
    from backend.app.analyzers.resources import is_vendor_script

    assert is_vendor_script("https://ex.test/assets/vendor-react-B1xxGXMi.js") is True
    assert is_vendor_script("https://ex.test/assets/rolldown-runtime-QTnfLwEv.js") is True
    assert is_vendor_script("https://ex.test/assets/app-main.js") is False

    sess = create_session(client, scope_origin="https://targets-audit.example.co.kr")

    # 1. HTTP API record with missing security headers & CORS wildcard + PII in response
    rrn = _make_valid_kr_rrn()
    r_api = post_capture_record(
        client,
        sess,
        {
            "seq": 1,
            "url": "https://targets-audit.example.co.kr/api/me",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "response_headers": {"Access-Control-Allow-Origin": "*"},
            "response_body": json.dumps({"rrn": rrn}),
        },
    )
    site_id = r_api.json()["site_id"]
    rec_api_id = r_api.json()["record_id"]

    # 2. Clean HTTP API record (strict headers, no PII)
    r_clean = post_capture_record(
        client,
        sess,
        {
            "seq": 2,
            "url": "https://targets-audit.example.co.kr/api/health",
            "method": "GET",
            "status": 200,
            "mime_type": "application/json",
            "response_headers": {
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
            },
            "response_body": '{"ok":true}',
        },
    )
    rec_clean_id = r_clean.json()["record_id"]

    # 3. JS record with SAST sink + hardcoded AWS key secret
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    r_js = post_capture_record(
        client,
        sess,
        {
            "seq": 3,
            "url": "https://targets-audit.example.co.kr/assets/app.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": f'const awsKey = "{fake_aws}";\nfunction f(el,x){{ el.innerHTML = x; }}\n',
        },
    )
    rec_js_id = r_js.json()["record_id"]

    # 4. Vendor & bundler runtime JS must be excluded from default targets (including their HTTP records)
    post_capture_record(
        client,
        sess,
        {
            "seq": 4,
            "url": "https://targets-audit.example.co.kr/assets/vendor-react-B1xxGXMi.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": "export const React={};",
        },
    )
    post_capture_record(
        client,
        sess,
        {
            "seq": 5,
            "url": "https://targets-audit.example.co.kr/assets/rolldown-runtime-QTnfLwEv.js",
            "method": "GET",
            "status": 200,
            "mime_type": "application/javascript",
            "response_body": "export var r=(t)=>()=>t;",
        },
    )
    client.post(f"/api/v1/chrome/sessions/{sess['id']}/flush", headers=UI_SYNC_HEADERS)

    # Before passive audit: 2 pure HTTP records + 1 unified app.js script = 3 targets (no duplicate HTTP for JS)
    before_audit = client.get(f"/api/v1/chrome/sites/{site_id}/audit?project_id=default").json()
    cov0 = before_audit["coverage"]
    assert cov0["total"] == 3
    assert cov0["audited"] == 0
    assert cov0["unaudited"] == 3
    assert all("vendor-react" not in t["target_url"] and "rolldown-runtime" not in t["target_url"] for t in before_audit["targets"])
    assert sum(1 for t in before_audit["targets"] if "assets/app.js" in t["target_url"]) == 1

    with_vendor = client.get(
        f"/api/v1/chrome/sites/{site_id}/audit?project_id=default&include_vendor=true"
    ).json()
    assert any("vendor-react" in t["target_url"] and t["is_vendor"] is True for t in with_vendor["targets"])

    recs0 = client.get(f"/api/v1/chrome/sites/{site_id}/records?project_id=default").json()["records"]
    assert all(r["audited_at"] == "" for r in recs0)

    # Single-target audit on /api/me record only -> /api/me audited, others remain unaudited
    t_res = client.post(
        f"/api/v1/chrome/sites/{site_id}/audit/target?project_id=default",
        headers=UI_SYNC_HEADERS,
        json={"target_kind": "record", "target_id": rec_api_id},
    )
    assert t_res.status_code == 200
    assert t_res.json()["coverage"]["audited"] == 1
    assert t_res.json()["coverage"]["unaudited"] == 2

    mid_audit = client.get(f"/api/v1/chrome/sites/{site_id}/audit?project_id=default").json()
    by_tgt = {(t["target_kind"], t["target_id"]): t for t in mid_audit["targets"]}
    assert by_tgt[("record", rec_api_id)]["audit_status"] == "findings"
    assert by_tgt[("record", rec_api_id)]["finding_count"] >= 1
    assert by_tgt[("record", rec_clean_id)]["audit_status"] == "unaudited"

    # Unified JS target links back to rec_js_id; auditing script+linked_record_id stamps both
    js_rec_row = next(r for r in recs0 if r["id"] == rec_js_id)
    assert js_rec_row["script_id"]
    js_tgt = by_tgt[("script", js_rec_row["script_id"])]
    assert js_tgt["linked_record_id"] == rec_js_id
    assert js_tgt["passive_audited"] is False
    assert js_tgt["finding_count"] >= 1

    t_js = client.post(
        f"/api/v1/chrome/sites/{site_id}/audit/target?project_id=default",
        headers=UI_SYNC_HEADERS,
        json={
            "target_kind": "script",
            "target_id": js_rec_row["script_id"],
            "linked_record_id": rec_js_id,
        },
    )
    assert t_js.status_code == 200
    assert t_js.json()["coverage"]["audited"] == 2

    recs_after = client.get(f"/api/v1/chrome/sites/{site_id}/records?project_id=default").json()["records"]
    by_rec_id = {r["id"]: r for r in recs_after}
    assert by_rec_id[rec_api_id]["audited_at"] != ""
    assert by_rec_id[rec_js_id]["audited_at"] != ""
    assert by_rec_id[rec_clean_id]["audited_at"] == ""

    # Full site audit stamps remaining clean record -> all 3 targets audited
    full_res = client.post(
        f"/api/v1/chrome/sites/{site_id}/audit/run?project_id=default",
        headers=UI_SYNC_HEADERS,
    )
    assert full_res.status_code == 200
    assert full_res.json()["coverage"]["audited"] == 3
    assert full_res.json()["coverage"]["unaudited"] == 0

    # Invalid target_kind -> 400
    bad_res = client.post(
        f"/api/v1/chrome/sites/{site_id}/audit/target?project_id=default",
        headers=UI_SYNC_HEADERS,
        json={"target_kind": "invalid", "target_id": "x"},
    )
    assert bad_res.status_code == 400


def test_presidio_missing_spacy_model_and_system_exit_fallback(monkeypatch) -> None:
    """Presidio without a locally installed spaCy model or raising SystemExit must fall back to builtin cleanly."""
    from backend.app.analyzers import http_privacy

    # 1. presidio_analyzer installed, but no spaCy en_core_web_* model installed -> presidio_available() is False
    monkeypatch.setattr(
        http_privacy.importlib.util,
        "find_spec",
        lambda name: object() if name == "presidio_analyzer" else None,
    )
    assert http_privacy.presidio_available() is False

    # 2. Even if presidio_available() returns True and _get_presidio_analyzer raises SystemExit(1)
    #    (like spacy.cli.download under PEP 668 externally-managed-environment), scan_pii must not crash.
    monkeypatch.setattr(http_privacy, "presidio_available", lambda: True)

    def _boom():
        raise SystemExit(1)

    monkeypatch.setattr(http_privacy, "_get_presidio_analyzer", _boom)
    res = http_privacy.scan_pii("contact admin@corp.co.kr for details")
    assert res["engine"] == "builtin"
    assert any(f["rule_id"] == "pii_email" for f in res["findings"])
