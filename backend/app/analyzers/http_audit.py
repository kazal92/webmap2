"""Passive HTTP security audit: JWT decoding, Set-Cookie flags, CORS, and security headers."""

from __future__ import annotations

import base64
import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_SENSITIVE_CLAIM_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "private_key",
        "ssn",
        "rrn",
        "jumin",
        "pin",
        "credit_card",
        "card_number",
        "api_key",
    }
)
_SESSION_COOKIE_RE = re.compile(
    r"(?:sess|sid|jsessionid|phpsessid|aspsessionid|token|jwt|auth|access|refresh|csrf|xsrf)",
    re.IGNORECASE,
)
_EXPIRES_COMMA_RE = re.compile(r"(Expires\s*=\s*[A-Za-z]{3}),\s*", re.IGNORECASE)


def _b64url_decode_json(segment: str) -> dict[str, Any] | None:
    if not segment:
        return None
    pad = "=" * ((4 - len(segment) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((segment + pad).encode("ascii"))
        loaded = json.loads(raw.decode("utf-8"))
        return loaded if isinstance(loaded, dict) else None
    except Exception:
        return None


def decode_jwt(token: str) -> dict[str, Any] | None:
    """Decode a JWT without signature verification and inspect claims/alg/expiry."""
    parts = (token or "").strip().split(".")
    if len(parts) != 3:
        return None
    header = _b64url_decode_json(parts[0])
    payload = _b64url_decode_json(parts[1])
    if header is None or payload is None:
        return None

    alg = str(header.get("alg") or "")
    exp_raw = payload.get("exp")
    is_expired = False
    exp_iso = ""
    if isinstance(exp_raw, (int, float)) and exp_raw > 0:
        try:
            dt = datetime.fromtimestamp(float(exp_raw), tz=timezone.utc)
            exp_iso = dt.isoformat()
            is_expired = dt.timestamp() < datetime.now(timezone.utc).timestamp()
        except (OSError, OverflowError, ValueError):
            pass

    sensitive = sorted(k for k in payload.keys() if str(k).lower() in _SENSITIVE_CLAIM_KEYS)
    return {
        "header": header,
        "payload": payload,
        "alg": alg,
        "signature_present": bool(parts[2]),
        "is_expired": is_expired,
        "exp_iso": exp_iso,
        "sensitive_claims": sensitive,
    }


def mask_token(token: str) -> str:
    if len(token) <= 20:
        return token[:6] + "****"
    return f"{token[:14]}...{token[-6:]}"


def _header_values(headers: dict[str, Any], name: str) -> list[str]:
    target = name.lower()
    out: list[str] = []
    for k, v in (headers or {}).items():
        if str(k).lower() == target:
            if isinstance(v, list):
                for item in v:
                    out.extend(str(item).splitlines())
            else:
                out.extend(str(v).splitlines())
    return [x.strip() for x in out if x.strip()]


def split_set_cookie_values(raw_values: list[str]) -> list[str]:
    """Split joined Set-Cookie header lines safely without breaking `Expires=Wed, 21 Oct ...`."""
    cookies: list[str] = []
    for line in raw_values:
        protected = _EXPIRES_COMMA_RE.sub(r"\1__COMMA__", line)
        for part in re.split(r",\s*(?=[A-Za-z0-9_!#$%&'*+.^`|~-]+=)", protected):
            restored = part.replace("__COMMA__", ", ").strip()
            if restored:
                cookies.append(restored)
    return cookies


def audit_http_record(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Audit a single captured HTTP record for JWT, Set-Cookie, CORS, and security headers."""
    findings: list[dict[str, Any]] = []
    rec_id = str(record.get("id") or "")
    url = str(record.get("url") or "")
    parsed = urlsplit(url)
    origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}" if parsed.scheme and parsed.netloc else url
    is_https = parsed.scheme.lower() == "https"
    status = record.get("status")
    mime_type = str(record.get("mime_type") or "").lower()

    wire_req = record.get("wire_request_headers") or record.get("request_headers") or {}
    resp_headers = record.get("response_headers") or {}
    req_body = str(record.get("request_body") or "")
    resp_body = str(record.get("response_body") or "")

    # 1. JWT scanning across headers & bodies
    jwt_sources = [
        ("req_header", json.dumps(wire_req, ensure_ascii=False)),
        ("resp_header", json.dumps(resp_headers, ensure_ascii=False)),
        ("req_body", req_body[:100_000]),
        ("resp_body", resp_body[:200_000]),
    ]
    seen_jwts: set[str] = set()
    for loc_name, blob in jwt_sources:
        for m in _JWT_RE.finditer(blob):
            tok = m.group(0)
            if tok in seen_jwts:
                continue
            decoded = decode_jwt(tok)
            if not decoded:
                continue
            seen_jwts.add(tok)
            alg = decoded["alg"]
            masked = mask_token(tok)
            if alg.lower() == "none" or not decoded["signature_present"]:
                sev = "critical"
                rule_id = "jwt_alg_none"
                title = f"서명 없는 JWT 발견 (alg={alg or 'empty'})"
                detail = f"위치: {loc_name} — 서명 검증 우회 가능성을 즉시 점검하세요."
            elif decoded["sensitive_claims"]:
                sev = "high"
                rule_id = "jwt_sensitive_claim"
                title = f"JWT 페이로드 민감 클레임 포함 ({', '.join(decoded['sensitive_claims'])})"
                detail = f"위치: {loc_name} — JWT는 base64url 인코딩만 되므로 평문 노출됩니다."
            else:
                sev = "info"
                rule_id = "jwt_decoded"
                title = f"JWT 토큰 디코딩 (alg={alg or '?'}, {loc_name})"
                detail = "만료시간(exp), 권한 클레임(role/admin/sub), 서명 알고리즘을 확인하세요."

            findings.append(
                {
                    "category": "jwt",
                    "rule_id": rule_id,
                    "severity": sev,
                    "title": title,
                    "detail": detail,
                    "target_kind": "record",
                    "target_id": rec_id,
                    "target_url": url,
                    "line": 1,
                    "col": 0,
                    "start_offset": m.start() if loc_name == "resp_body" else 0,
                    "end_offset": m.end() if loc_name == "resp_body" else 0,
                    "snippet": masked,
                    "masked_value": masked,
                    "engine": "builtin",
                    "metadata": {
                        "location": loc_name,
                        "alg": alg,
                        "header": decoded["header"],
                        "payload": decoded["payload"],
                        "is_expired": decoded["is_expired"],
                        "exp_iso": decoded["exp_iso"],
                    },
                    "fingerprint_hint": f"jwt|{masked}",
                }
            )

    # 1b. Authorization: Basic base64 credential decoding
    for auth_val in _header_values(wire_req, "authorization"):
        if auth_val.lower().startswith("basic "):
            b64_part = auth_val[6:].strip()
            try:
                decoded_creds = base64.b64decode(b64_part + "=" * ((4 - len(b64_part) % 4) % 4)).decode(
                    "utf-8", errors="replace"
                )
            except Exception:
                decoded_creds = ""
            if ":" in decoded_creds:
                user_part = decoded_creds.split(":", 1)[0]
                masked_basic = f"{user_part}:****"
                findings.append(
                    {
                        "category": "jwt",
                        "rule_id": "auth_basic_credentials",
                        "severity": "high",
                        "title": f"HTTP Basic 인증 자격 증명 전송 ({user_part})",
                        "detail": "Authorization: Basic 헤더는 단순 Base64 인코딩이므로 재사용/노출 위험이 높습니다.",
                        "target_kind": "record",
                        "target_id": rec_id,
                        "target_url": url,
                        "snippet": f"Authorization: Basic ({masked_basic})",
                        "masked_value": masked_basic,
                        "engine": "builtin",
                        "metadata": {"username": user_part},
                        "fingerprint_hint": f"basic_auth|{origin}|{user_part}",
                    }
                )

    # 2. Set-Cookie security attributes
    raw_cookies = split_set_cookie_values(_header_values(resp_headers, "set-cookie"))
    for cookie_str in raw_cookies:
        parts = [p.strip() for p in cookie_str.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        c_name = parts[0].split("=", 1)[0].strip()
        attrs = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else "") for p in parts[1:]}
        is_session_like = bool(_SESSION_COOKIE_RE.search(c_name))
        missing: list[str] = []
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if is_https and "secure" not in attrs:
            missing.append("Secure")
        samesite = attrs.get("samesite", "").lower()
        if not samesite:
            missing.append("SameSite")
        elif samesite == "none" and "secure" not in attrs:
            missing.append("Secure(SameSite=None)")

        if missing:
            sev = "high" if (is_session_like and ("HttpOnly" in missing or "Secure" in missing)) else "medium" if is_session_like else "low"
            findings.append(
                {
                    "category": "cookie",
                    "rule_id": "cookie_missing_flags",
                    "severity": sev,
                    "title": f"Set-Cookie 보안 속성 누락: {c_name} ({', '.join(missing)})",
                    "detail": f"{'인증/세션 쿠키로 추정됨. ' if is_session_like else ''}누락 속성: {', '.join(missing)}",
                    "target_kind": "record",
                    "target_id": rec_id,
                    "target_url": url,
                    "line": 1,
                    "col": 0,
                    "start_offset": 0,
                    "end_offset": 0,
                    "snippet": f"{c_name}=***; {'; '.join(parts[1:])}"[:240],
                    "masked_value": c_name,
                    "engine": "builtin",
                    "metadata": {"cookie_name": c_name, "missing": missing, "is_session": is_session_like},
                    "fingerprint_hint": f"cookie|{origin}|{c_name}|{','.join(sorted(missing))}",
                }
            )

    # 3. CORS misconfiguration
    acao_vals = _header_values(resp_headers, "access-control-allow-origin")
    acac_vals = _header_values(resp_headers, "access-control-allow-credentials")
    req_origins = _header_values(wire_req, "origin")
    has_auth = bool(
        _header_values(wire_req, "authorization")
        or _header_values(wire_req, "cookie")
        or _header_values(wire_req, "x-api-key")
    )
    if acao_vals:
        acao = acao_vals[0]
        acac_true = any(v.lower() == "true" for v in acac_vals)
        req_orig = req_origins[0] if req_origins else ""
        if acao == "*" and acac_true:
            findings.append(
                {
                    "category": "cors",
                    "rule_id": "cors_wildcard_credentials",
                    "severity": "high",
                    "title": "위험한 CORS 설정: ACAO: * + ACAC: true",
                    "detail": "임의 Origin에서 인증 쿠키/자격 증명을 포함한 요청 응답을 읽을 수 있는지 확인하세요.",
                    "target_kind": "record",
                    "target_id": rec_id,
                    "target_url": url,
                    "snippet": f"Access-Control-Allow-Origin: {acao} | Allow-Credentials: true",
                    "masked_value": acao,
                    "engine": "builtin",
                    "metadata": {"acao": acao, "acac": True},
                    "fingerprint_hint": f"cors_wc_cred|{origin}{parsed.path}",
                }
            )
        elif acao.lower() == "null" and acac_true:
            findings.append(
                {
                    "category": "cors",
                    "rule_id": "cors_null_credentials",
                    "severity": "high",
                    "title": "위험한 CORS 설정: ACAO: null + ACAC: true",
                    "detail": "sandboxed iframe(Origin: null)을 통한 CORS 우회 가능성을 점검하세요.",
                    "target_kind": "record",
                    "target_id": rec_id,
                    "target_url": url,
                    "snippet": "Access-Control-Allow-Origin: null | Allow-Credentials: true",
                    "masked_value": "null",
                    "engine": "builtin",
                    "metadata": {"acao": "null", "acac": True},
                    "fingerprint_hint": f"cors_null|{origin}{parsed.path}",
                }
            )
        elif req_orig and acao == req_orig and req_orig.lower() != origin and acac_true:
            findings.append(
                {
                    "category": "cors",
                    "rule_id": "cors_reflected_origin",
                    "severity": "high",
                    "title": f"크로스 Origin 반사 + ACAC: true ({req_orig})",
                    "detail": "요청 Origin 헤더를 검증 없이 ACAO에 반사하는지 임의 Origin으로 재검증하세요.",
                    "target_kind": "record",
                    "target_id": rec_id,
                    "target_url": url,
                    "snippet": f"Origin: {req_orig} -> ACAO: {acao}",
                    "masked_value": acao,
                    "engine": "builtin",
                    "metadata": {"req_origin": req_orig, "acao": acao, "acac": True},
                    "fingerprint_hint": f"cors_refl|{origin}{parsed.path}|{acao}",
                }
            )
        elif acao == "*" and has_auth:
            findings.append(
                {
                    "category": "cors",
                    "rule_id": "cors_wildcard_auth",
                    "severity": "medium",
                    "title": "인증 헤더 포함 요청에 ACAO: * 응답",
                    "detail": "Authorization/Cookie 기반 엔드포인트에 와일드카드 CORS가 허용되어 있습니다.",
                    "target_kind": "record",
                    "target_id": rec_id,
                    "target_url": url,
                    "snippet": "Access-Control-Allow-Origin: *",
                    "masked_value": "*",
                    "engine": "builtin",
                    "metadata": {"acao": "*", "has_auth": True},
                    "fingerprint_hint": f"cors_wc_auth|{origin}{parsed.path}",
                }
            )

    # 4. Security headers summary on 2xx HTML/API responses (deduped per origin)
    if status is not None and 200 <= int(status) < 300 and ("html" in mime_type or "json" in mime_type):
        csp_vals = _header_values(resp_headers, "content-security-policy")
        hsts_vals = _header_values(resp_headers, "strict-transport-security")
        xfo_vals = _header_values(resp_headers, "x-frame-options")
        xcto_vals = _header_values(resp_headers, "x-content-type-options")

        missing_hdrs: list[str] = []
        if "html" in mime_type:
            if not csp_vals:
                missing_hdrs.append("Content-Security-Policy")
            else:
                csp_l = csp_vals[0].lower()
                if "'unsafe-inline'" in csp_l or "'unsafe-eval'" in csp_l:
                    findings.append(
                        {
                            "category": "http_header",
                            "rule_id": "csp_unsafe_directive",
                            "severity": "medium",
                            "title": "약한 CSP 지시자 ('unsafe-inline' / 'unsafe-eval')",
                            "detail": "CSP가 설정되어 있으나 unsafe-inline 또는 unsafe-eval이 허용되어 XSS 방어력이 약화됩니다.",
                            "target_kind": "record",
                            "target_id": rec_id,
                            "target_url": url,
                            "snippet": csp_vals[0][:240],
                            "masked_value": "CSP-unsafe",
                            "engine": "builtin",
                            "metadata": {"csp": csp_vals[0]},
                            "fingerprint_hint": f"csp_unsafe|{origin}",
                        }
                    )
            has_frame_anc = bool(csp_vals and "frame-ancestors" in csp_vals[0].lower())
            if not xfo_vals and not has_frame_anc:
                missing_hdrs.append("X-Frame-Options / frame-ancestors")
        if is_https and not hsts_vals:
            missing_hdrs.append("Strict-Transport-Security")
        if not any(v.lower() == "nosniff" for v in xcto_vals):
            missing_hdrs.append("X-Content-Type-Options: nosniff")

        if missing_hdrs:
            findings.append(
                {
                    "category": "http_header",
                    "rule_id": "missing_security_headers",
                    "severity": "low",
                    "title": f"보안 헤더 누락 ({len(missing_hdrs)}종): {', '.join(missing_hdrs)}",
                    "detail": f"Origin {origin} 응답에서 표준 방어 헤더가 확인되지 않았습니다.",
                    "target_kind": "record",
                    "target_id": rec_id,
                    "target_url": url,
                    "snippet": ", ".join(missing_hdrs),
                    "masked_value": origin,
                    "engine": "builtin",
                    "metadata": {"origin": origin, "missing": missing_hdrs},
                    "fingerprint_hint": f"sec_hdrs|{origin}|{'|'.join(sorted(missing_hdrs))}",
                }
            )

    return findings
