"""Route URL resolution, path template normalization, noise filtering, and param extraction."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qs, urljoin, urlsplit

from .resources import is_static_asset_path

_XML_NS_PREFIXES = (
    "http://www.w3.org/",
    "https://www.w3.org/",
    "http://schemas.",
    "https://schemas.",
    "http://purl.org/",
    "http://ns.adobe.com/",
    "http://xml.org/",
)

_NOISE_SCHEMES = ("data:", "mailto:", "javascript:", "tel:", "blob:", "about:", "urn:", "cid:", "chrome-extension:")

_MIME_LIKE_RE = re.compile(
    r"^(?:application|text|image|audio|video|font|multipart|model)/[a-z0-9.+_-]+$",
    re.IGNORECASE,
)

_DATE_SLASH_RE = re.compile(r"^/?\d{2,4}/\d{1,2}(?:/\d{1,4})?$")
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_HEX_ID_RE = re.compile(r"^[0-9a-f]{24,64}$", re.IGNORECASE)
_NUM_RE = re.compile(r"^\d+$")
_TEMPLATE_EXPR_RE = re.compile(r"^\$\{([^}]+)\}$")
_COLON_PARAM_RE = re.compile(r"^:([A-Za-z_][A-Za-z0-9_]*)$")
_BRACED_PARAM_RE = re.compile(r"^\{([A-Za-z_][A-Za-z0-9_]*)\}$")
_NEXT_BRACKET_PARAM_RE = re.compile(r"^\[{1,2}(?:\.\.\.)?([A-Za-z_][A-Za-z0-9_]*)\]{1,2}$")

_NOISE_EXACT = frozenset(
    {
        "/",
        "//",
        "/*",
        "*/",
        "/favicon.ico",
        "/robots.txt",
        "/__webpack_hmr",
        "/@vite/client",
        "/@react-refresh",
        "/sockjs-node",
        "/_app",
        "/_error",
        "/_document",
    }
)


_RELATIVE_BASE_PATH_RE = re.compile(r"^[A-Za-z0-9_.\-/${}?=&%@:+~]+$")


def is_noise_target(raw_target: str, *, has_base_url: bool = False, ref_kind: str = "") -> bool:
    """Return True if a raw string/URL target is non-endpoint noise."""
    if not raw_target or not isinstance(raw_target, str):
        return True
    s = raw_target.strip()
    if not s or len(s) > 512:
        return True
    lower = s.lower()
    if lower in _NOISE_EXACT:
        return True
    if any(lower.startswith(p) for p in _NOISE_SCHEMES):
        return True
    if any(lower.startswith(ns) for ns in _XML_NS_PREFIXES):
        return True
    if lower.startswith("#") or lower.startswith("data:"):
        return True
    if _MIME_LIKE_RE.match(s):
        return True
    if _DATE_SLASH_RE.match(s):
        return True
    if any(ch in s for ch in ("\n", "\r", "\t", "  ", "<", ">", '"', "'", "\\")):
        return True
    if "/node_modules/" in lower or lower.startswith(("webpack://", "//#", "//@")):
        return True
    if re.match(r"^/[a-zA-Z]$", s):
        return True
    if is_static_asset_path(s):
        return True
    try:
        clean_path = urlsplit(s).path.lower()
    except ValueError:
        clean_path = lower.split("?", 1)[0].split("#", 1)[0]
    if clean_path.endswith(".map"):
        return True
    if has_base_url and _RELATIVE_BASE_PATH_RE.match(s) and not s.isdigit():
        return False
    if (
        ref_kind.upper() in {"CALL", "TEMPLATE"}
        and "/" in s
        and not s.startswith(".")
        and _RELATIVE_BASE_PATH_RE.match(s)
    ):
        return False
    # Reject bare strings without slash or extension unless query/relative endpoint
    if not (
        lower.startswith(("http://", "https://", "ws://", "wss://", "//", "/", "./", "../"))
        or ".do" in lower
        or ".jsp" in lower
        or ".aspx" in lower
        or ".php" in lower
        or ".action" in lower
    ):
        return True
    return False


def resolve_target_url(
    raw_target: str,
    *,
    base_url: str = "",
    page_url: str = "",
) -> str:
    """Resolve relative, protocol-relative, or root-relative target against base/page URL."""
    s = (raw_target or "").strip()
    if not s:
        return ""
    if s.startswith(("http://", "https://", "ws://", "wss://")):
        return s

    effective_base = (base_url or "").strip()
    if effective_base and not effective_base.startswith(("http://", "https://")):
        if page_url:
            effective_base = urljoin(page_url, effective_base)

    anchor = effective_base or page_url
    if not anchor:
        return s

    if s.startswith("//"):
        scheme = urlsplit(anchor).scheme or "https"
        return f"{scheme}:{s}"

    if effective_base and effective_base != (page_url or "").strip():
        parsed_base = urlsplit(effective_base)
        base_path = (parsed_base.path or "").rstrip("/")
        is_api_base = bool(base_path) and not base_path.lower().endswith(
            (".html", ".htm", ".jsp", ".do", ".php", ".aspx", ".js")
        )
        if s.startswith("/"):
            # Only treat `base_url` as a path-prefixing API baseURL when it is distinct from `page_url`
            # (e.g. axios.create({ baseURL: "https://api.example.com/v2" }) + "/users" -> "/v2/users").
            if is_api_base and not s.startswith(base_path + "/") and s != base_path:
                return f"{parsed_base.scheme}://{parsed_base.netloc}{base_path}{s}"
            return urljoin(effective_base, s)
        if is_api_base and not s.startswith(("./", "../")):
            # Axios combineURLs: baseURL="https://api.example.com/api" + "login" -> ".../api/login"
            return f"{parsed_base.scheme}://{parsed_base.netloc}{base_path}/{s}"

    if s.startswith("/"):
        return urljoin(anchor, s)

    # Relative path ('updateProfile.do', './check.jsp', '../api/save')
    if anchor and not anchor.endswith("/") and "/" not in anchor.split("://", 1)[-1]:
        anchor = anchor + "/"
    return urljoin(anchor, s)


def _clean_param_token(expr: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", expr.strip()).strip("_")
    if not cleaned:
        return "param"
    # Keep last identifier if dotted like user.id -> id
    if "." in expr:
        tail = expr.rsplit(".", 1)[-1].strip()
        tail_clean = re.sub(r"[^A-Za-z0-9_]", "_", tail).strip("_")
        if tail_clean:
            return tail_clean
    return cleaned[:32]


def normalize_path_template(path: str) -> str:
    """Normalize URL path into stable route template while preserving .do/.jsp/.aspx/.php."""
    if not path:
        return "/"
    raw = path.split("?", 1)[0].split("#", 1)[0].strip()
    if not raw.startswith("/"):
        raw = "/" + raw

    # Collapse duplicate slashes
    raw = re.sub(r"/{2,}", "/", raw)
    if len(raw) > 1 and raw.endswith("/"):
        raw = raw.rstrip("/")

    segments = raw.split("/")
    out: list[str] = [""]
    for seg in segments[1:]:
        if not seg:
            continue
        tpl_m = _TEMPLATE_EXPR_RE.match(seg)
        if tpl_m:
            out.append("{" + _clean_param_token(tpl_m.group(1)) + "}")
            continue
        if "${" in seg:
            replaced = re.sub(
                r"\$\{([^}]+)\}",
                lambda m: "{" + _clean_param_token(m.group(1)) + "}",
                seg,
            )
            out.append(replaced)
            continue
        colon_m = _COLON_PARAM_RE.match(seg)
        if colon_m:
            out.append("{" + colon_m.group(1) + "}")
            continue
        braced_m = _BRACED_PARAM_RE.match(seg)
        if braced_m:
            out.append("{" + braced_m.group(1) + "}")
            continue
        next_m = _NEXT_BRACKET_PARAM_RE.match(seg)
        if next_m:
            out.append("{" + next_m.group(1) + "}")
            continue
        if _NUM_RE.match(seg):
            out.append("{id}")
            continue
        if _UUID_RE.match(seg):
            out.append("{uuid}")
            continue
        if _HEX_ID_RE.match(seg):
            out.append("{hex}")
            continue
        out.append(seg)

    return "/".join(out) if len(out) > 1 else "/"


def _collect_json_keys(obj: Any, prefix: str = "", depth: int = 0, out: set[str] | None = None) -> set[str]:
    if out is None:
        out = set()
    if depth > 2:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k).strip()
            if not key_str:
                continue
            full = f"{prefix}.{key_str}" if prefix else key_str
            out.add(full)
            if isinstance(v, (dict, list)) and depth < 2:
                _collect_json_keys(v, full, depth + 1, out)
    elif isinstance(obj, list) and obj:
        _collect_json_keys(obj[0], prefix, depth + 1, out)
    return out


def extract_http_params(url: str, content_type: str = "", body: str = "") -> dict[str, list[str]]:
    """Extract query, JSON body, and x-www-form-urlencoded parameter keys."""
    params: dict[str, list[str]] = {}
    try:
        parsed = urlsplit(url or "")
        if parsed.query:
            q_dict = parse_qs(parsed.query, keep_blank_values=True)
            if q_dict:
                params["query"] = sorted(q_dict.keys())
    except ValueError:
        pass

    ct = (content_type or "").lower()
    raw_body = (body or "").strip()
    if not raw_body:
        return params

    if "application/x-www-form-urlencoded" in ct or (
        not ct and "=" in raw_body and not raw_body.startswith(("{", "[", "<"))
    ):
        form_dict = parse_qs(raw_body, keep_blank_values=True)
        if form_dict:
            params["form"] = sorted(form_dict.keys())
            return params

    if "json" in ct or raw_body.startswith(("{", "[")):
        try:
            loaded = json.loads(raw_body)
            keys = _collect_json_keys(loaded)
            if keys:
                params["body"] = sorted(keys)
        except json.JSONDecodeError:
            pass

    return params


def classify_document_kind(url: str, mime_type: str = "", content: str = "") -> str | None:
    """Classify HTTP response into 'js', 'html', 'sourcemap', or None."""
    mt = (mime_type or "").split(";", 1)[0].strip().lower()
    path = ""
    try:
        path = (urlsplit(url).path or "").lower()
    except ValueError:
        path = (url or "").lower()

    if path.endswith(".map") or path.endswith(".js.map") or path.endswith(".mjs.map"):
        return "sourcemap"

    if mt in {
        "application/javascript",
        "text/javascript",
        "application/x-javascript",
        "application/ecmascript",
        "text/ecmascript",
    } or path.endswith((".js", ".mjs", ".cjs")):
        return "js"

    if mt in {"text/html", "application/xhtml+xml"} or path.endswith(
        (".html", ".htm", ".jsp", ".jspx", ".do", ".php", ".asp", ".aspx", ".action")
    ):
        head = (content or "").lstrip()[:256].lower()
        if head.startswith(("{", "[")) and mt != "text/html":
            return None
        return "html"

    # Sniff fallback when mime missing
    head = (content or "").lstrip()[:512]
    head_lower = head.lower()
    if head_lower.startswith(("<!doctype html", "<html")):
        return "html"
    if head.startswith("{") and '"sources"' in head and '"version"' in head:
        return "sourcemap"
    return None
