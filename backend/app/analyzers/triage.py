"""Attack-surface automatic priority tagging and risk scoring for discovered routes."""

from __future__ import annotations

import re
from typing import Any

# Canonical tag order: (code, ko_label, score_weight)
TRIAGE_TAG_META: tuple[tuple[str, str, int], ...] = (
    ("UNINVOKED", "미호출 API", 25),
    ("ADMIN", "관리자", 30),
    ("AUTH", "인증", 15),
    ("FILE", "파일", 20),
    ("IDOR", "IDOR 후보", 20),
    ("AUTHZ_DENIED", "401/403", 25),
)

TRIAGE_TAG_LABELS: dict[str, str] = {code: label for code, label, _ in TRIAGE_TAG_META}
TRIAGE_TAG_WEIGHTS: dict[str, int] = {code: weight for code, _, weight in TRIAGE_TAG_META}
AUTO_TRIAGE_TAG_CODES: frozenset[str] = frozenset(TRIAGE_TAG_LABELS.keys())

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Split camelCase/PascalCase tokens before matching segment keywords
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_SPLIT_RE = re.compile(r"[^a-zA-Z0-9]+")

_ADMIN_EXACT = frozenset(
    {
        "admin",
        "admins",
        "adm",
        "manage",
        "manager",
        "mng",
        "backoffice",
        "console",
        "cms",
        "internal",
        "staff",
        "operator",
        "sysadmin",
        "superuser",
        "system",
        "mngr",
        "actuator",
        "settings",
        "config",
        "audit",
        "backstage",
    }
)

_AUTH_EXACT = frozenset(
    {
        "login",
        "logout",
        "signin",
        "signout",
        "signup",
        "register",
        "auth",
        "oauth",
        "oauth2",
        "sso",
        "saml",
        "oidc",
        "token",
        "refresh",
        "session",
        "password",
        "passwd",
        "pwd",
        "pw",
        "jwt",
        "apikey",
        "secret",
        "whoami",
        "reset",
        "verify",
        "otp",
        "mfa",
        "2fa",
        "role",
        "roles",
        "permission",
        "permissions",
        "grant",
        "impersonate",
        "account",
        "profile",
        "me",
    }
)

_FILE_EXACT = frozenset(
    {
        "upload",
        "uploads",
        "download",
        "downloads",
        "attach",
        "attachment",
        "attachments",
        "file",
        "files",
        "export",
        "import",
        "excel",
        "csv",
        "pdf",
        "report",
        "reports",
        "avatar",
        "media",
        "storage",
        "blob",
        "presign",
        "signedurl",
        "backup",
        "zip",
        "archive",
    }
)

_FILE_PARAM_KEYS = frozenset(
    {
        "filepath",
        "filename",
        "savepath",
        "downloadurl",
        "file",
        "attachment",
        "upload",
        "document",
    }
)

_IDOR_PARAM_KEYS = frozenset(
    {
        "userid",
        "user_id",
        "memberid",
        "member_id",
        "accountid",
        "account_id",
        "ownerid",
        "owner_id",
        "orgid",
        "org_id",
        "tenantid",
        "tenant_id",
        "orderid",
        "order_id",
        "docid",
        "doc_id",
        "fileid",
        "file_id",
        "boardid",
        "board_id",
        "postid",
        "post_id",
        "profileid",
        "profile_id",
        "targetid",
        "target_id",
        "companyid",
        "company_id",
        "projectid",
        "project_id",
        "empno",
        "emp_no",
        "mbrno",
        "mbr_no",
        "custno",
        "cust_no",
        "boardno",
        "board_no",
        "userno",
        "user_no",
        "docno",
        "doc_no",
        "orderno",
        "order_no",
        "noticeno",
        "notice_no",
        "bbsno",
        "bbs_no",
        "atchfileid",
        "atch_file_id",
        "uid",
        "uuid",
        "seq",
        "idx",
        "no",
        "id",
    }
)

_IDOR_PARAM_SUFFIXES = ("_id", "_no", "_seq", "_uid")

_STATIC_FILE_EXT_RE = re.compile(r"\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot)$", re.I)
_PATH_ID_PLACEHOLDER_RE = re.compile(r"\{[^}]+\}")


def _tokenize(text: str) -> list[str]:
    expanded = _CAMEL_RE.sub(r"\1 \2", text or "")
    return [tok.lower() for tok in _TOKEN_SPLIT_RE.split(expanded) if tok]


def _flatten_param_keys(params: dict[str, Any] | None) -> list[str]:
    keys: list[str] = []
    if not isinstance(params, dict):
        return keys
    for bucket in ("query", "body", "form", "js"):
        vals = params.get(bucket)
        if isinstance(vals, list):
            for v in vals:
                if isinstance(v, str) and v.strip():
                    keys.append(v.strip())
    return keys


def compute_route_triage(
    *,
    path_template: str,
    method: str,
    has_http: bool,
    has_call: bool,
    has_template: bool,
    has_form: bool,
    has_string: bool = False,
    has_page: bool = False,
    last_status: int | None = None,
    params: dict[str, Any] | None = None,
) -> tuple[list[str], int]:
    """Compute canonical auto triage tags and 0..100 risk score for a route."""
    path_raw = (path_template or "").strip()
    norm_method = (method or "GET").upper()
    param_keys = _flatten_param_keys(params)

    # Separate path and optional GraphQL #OperationName
    base_path, _, gql_op = path_raw.partition("#")
    is_static_asset_get = norm_method == "GET" and bool(_STATIC_FILE_EXT_RE.search(base_path))
    base_path_stripped = _STATIC_FILE_EXT_RE.sub("", base_path)

    # Strip known action suffixes like .do, .jsp, .aspx, .php before tokenizing filename segments
    clean_path = re.sub(r"\.(?:do|jsp|jspx|php|aspx?|ashx|action)$", "", base_path_stripped, flags=re.I)

    # Check if any segment explicitly pairs "dashboard" and "admin"
    path_tokens = _tokenize(clean_path)
    op_tokens = _tokenize(gql_op)
    all_target_tokens = set(path_tokens) | set(op_tokens)

    param_tokens: set[str] = set()
    param_keys_lower: set[str] = set()
    for pk in param_keys:
        param_keys_lower.add(pk.lower())
        param_tokens.update(_tokenize(pk))

    tags: list[str] = []

    # 1. UNINVOKED: static JS/HTML route reference (call, template, form, or non-asset string) without observed HTTP or visited SPA page
    if (
        not is_static_asset_get
        and not has_http
        and not has_page
        and (has_call or has_template or has_form or has_string)
    ):
        tags.append("UNINVOKED")

    if not is_static_asset_get:
        # 2. ADMIN: admin/management endpoints or GraphQL admin operations (exclude administrator-guide etc.)
        if all_target_tokens & _ADMIN_EXACT:
            tags.append("ADMIN")

        # 3. AUTH: auth/session/password/permission paths or params
        if (all_target_tokens | param_tokens) & _AUTH_EXACT:
            tags.append("AUTH")

        # 4. FILE: file upload/download/export/attachment paths or params
        is_file = bool(all_target_tokens & _FILE_EXACT) or bool(param_keys_lower & _FILE_PARAM_KEYS)
        if "signed-url" in clean_path.lower() or "signed_url" in clean_path.lower():
            is_file = True
        if is_file:
            tags.append("FILE")

        # 5. IDOR: templated object ID or ownership parameter keys (skip bare root "/")
        is_idor = False
        if path_raw and path_raw != "/":
            if _PATH_ID_PLACEHOLDER_RE.search(base_path) or (
                gql_op.startswith("/") and _PATH_ID_PLACEHOLDER_RE.search(gql_op)
            ):
                is_idor = True
            elif any((pk.lower() in _IDOR_PARAM_KEYS) or pk.lower().endswith(_IDOR_PARAM_SUFFIXES) for pk in param_keys):
                is_idor = True
        if is_idor:
            tags.append("IDOR")

    # 6. AUTHZ_DENIED: last observed HTTP status 401/403
    if last_status in (401, 403):
        tags.append("AUTHZ_DENIED")

    score = sum(TRIAGE_TAG_WEIGHTS.get(t, 0) for t in tags)
    if "UNINVOKED" in tags and not (has_call or has_template or has_form):
        # String-only candidates are still uninvoked clues, weighted lighter than executable call/form refs
        score -= 15
    if norm_method in _MUTATING_METHODS:
        score += 10
    if len(set(param_keys)) >= 3:
        score += 5
    score = min(100, score)

    return tags, score


def sanitize_manual_tags(raw_tags: list[str] | None) -> list[str]:
    """Normalize user-supplied manual triage tags (deduped, max 20 tags, <=32 chars)."""
    if not raw_tags:
        return []
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_tags:
        if not isinstance(item, str):
            continue
        # Strip control characters and collapse whitespace
        norm = re.sub(r"[\x00-\x1f\x7f]+", "", item).strip()
        norm = re.sub(r"\s+", " ", norm)[:32].strip()
        if not norm:
            continue
        key = norm.lower()
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(norm)
        if len(cleaned) >= 20:
            break
    return cleaned
