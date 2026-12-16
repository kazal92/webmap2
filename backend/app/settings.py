"""Security, origin, ccTLD domain scope, and token verification helpers."""

from __future__ import annotations

import hmac
import ipaddress
import re
from urllib.parse import urlsplit

TWO_LEVEL_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.kr",
        "or.kr",
        "go.kr",
        "ac.kr",
        "ne.kr",
        "re.kr",
        "pe.kr",
        "mil.kr",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "net.uk",
        "co.jp",
        "ne.jp",
        "or.jp",
        "go.jp",
        "ac.jp",
        "ed.jp",
        "gr.jp",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "edu.cn",
        "com.tw",
        "org.tw",
        "net.tw",
        "com.sg",
        "org.sg",
        "com.hk",
        "org.hk",
        "co.nz",
        "org.nz",
        "com.br",
        "org.br",
        "co.in",
        "org.in",
        "net.in",
        "co.th",
        "com.vn",
    }
)

_EXT_ORIGIN_RE = re.compile(r"^chrome-extension://[a-p]{32}$")
_HOST_HEADER_RE = re.compile(
    r"^(?P<host>\[[0-9a-fA-F:]+\]|[^:\[\]\s/\\]+)(?::(?P<port>\d{1,5}))?$"
)


def _strip_brackets(host: str) -> str:
    h = host.strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        return h[1:-1]
    return h


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(_strip_brackets(host))
        return True
    except ValueError:
        return False


def origin_of(url: str) -> str:
    """Return canonical `<scheme>://<host>[:port]` for http/https/ws/wss URLs, or empty string."""
    if not url or not isinstance(url, str):
        return ""
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return ""
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https", "ws", "wss"}:
        return ""
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""

    host_repr = f"[{hostname}]" if ":" in hostname else hostname
    if port is None:
        return f"{scheme}://{host_repr}"
    if (scheme in {"http", "ws"} and port == 80) or (scheme in {"https", "wss"} and port == 443):
        return f"{scheme}://{host_repr}"
    return f"{scheme}://{host_repr}:{port}"


def http_origin_of(url: str) -> str:
    """Normalize ws:// -> http:// and wss:// -> https:// for site storage."""
    orig = origin_of(url)
    if orig.startswith("wss://"):
        return "https://" + orig[6:]
    if orig.startswith("ws://"):
        return "http://" + orig[5:]
    return orig


def normalize_origin(origin: str) -> str:
    """Normalize an origin string (accepts host-only with implied https? No, requires scheme)."""
    return origin_of(origin)


def host_of(url_or_origin: str) -> str:
    """Extract lowercase hostname without port from a URL or origin."""
    if not url_or_origin:
        return ""
    try:
        parsed = urlsplit(url_or_origin.strip())
    except ValueError:
        return ""
    return (parsed.hostname or "").lower().rstrip(".")


def site_domain(host: str) -> str:
    """Return eTLD+1 domain for host, supporting 2-level ccTLDs, IPs, and localhost."""
    clean = _strip_brackets(host)
    if not clean:
        return ""
    if clean == "localhost" or _is_ip_literal(clean):
        return clean

    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 1:
        return clean
    last_two = f"{parts[-2]}.{parts[-1]}"
    if last_two in TWO_LEVEL_PUBLIC_SUFFIXES:
        if len(parts) >= 3:
            return f"{parts[-3]}.{last_two}"
        return last_two
    return last_two


def in_capture_scope(
    target_url: str,
    scope_origin: str,
    include_subdomains: bool = True,
) -> bool:
    """Return True if `target_url` falls inside `scope_origin` capture scope (supports ws/wss)."""
    norm_scope = http_origin_of(scope_origin)
    norm_target = http_origin_of(target_url)
    if not norm_scope or not norm_target:
        return False
    if norm_target == norm_scope:
        return True
    if not include_subdomains:
        return False

    scope_host = host_of(norm_scope)
    target_host = host_of(norm_target)
    if not scope_host or not target_host:
        return False

    if scope_host in TWO_LEVEL_PUBLIC_SUFFIXES:
        return target_host == scope_host

    scope_dom = site_domain(scope_host)
    target_dom = site_domain(target_host)
    if not scope_dom or scope_dom != target_dom:
        return False

    return target_host == scope_dom or target_host.endswith(f".{scope_dom}")


def _is_private_or_link_local_ip(host: str) -> bool:
    try:
        addr = ipaddress.ip_address(_strip_brackets(host))
        return bool((addr.is_private or addr.is_link_local) and not addr.is_unspecified and not addr.is_multicast)
    except ValueError:
        return False


def is_lan_bind_host(bind_host: str | None) -> bool:
    """Return True when server bind host explicitly exposes the app beyond loopback."""
    clean = _strip_brackets(bind_host or "")
    if not clean or clean in {"127.0.0.1", "localhost", "::1"}:
        return False
    if clean in {"0.0.0.0", "::"}:
        return True
    try:
        addr = ipaddress.ip_address(clean)
        return not addr.is_loopback and not addr.is_multicast
    except ValueError:
        return True


def valid_host_header(
    host_header: str | None,
    *,
    allow_test_host: bool = False,
    bind_host: str = "127.0.0.1",
) -> bool:
    """Validate HTTP Host header against allowed local or configured LAN hosts."""
    if not host_header:
        return False
    match = _HOST_HEADER_RE.match(host_header.strip())
    if not match:
        return False
    raw_host = _strip_brackets(match.group("host"))
    port_str = match.group("port")
    if port_str is not None:
        port = int(port_str)
        if port < 1 or port > 65535:
            return False

    allowed = {"127.0.0.1", "localhost", "::1"}
    if allow_test_host:
        allowed.add("testserver")
    if raw_host in allowed:
        return True

    norm_bind = _strip_brackets(bind_host or "")
    if norm_bind in {"0.0.0.0", "::"}:
        return _is_private_or_link_local_ip(raw_host)
    if norm_bind and norm_bind not in {"127.0.0.1", "localhost", "::1"}:
        return raw_host == norm_bind
    return False


def is_loopback_client(client_host: str | None) -> bool:
    """Return True if remote peer IP is loopback."""
    if not client_host:
        return False
    clean = _strip_brackets(client_host)
    if clean in {"localhost", "testclient"}:
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def is_allowed_client(client_host: str | None, *, bind_host: str = "127.0.0.1") -> bool:
    """Allow loopback clients always, plus private/link-local LAN clients when LAN-bound."""
    if is_loopback_client(client_host):
        return True
    if not client_host or not is_lan_bind_host(bind_host):
        return False
    return _is_private_or_link_local_ip(client_host)


def is_valid_extension_origin(origin: str | None) -> bool:
    """Validate Chrome MV3 extension origin (`chrome-extension://<32 a-p chars>`)."""
    if not origin:
        return False
    return bool(_EXT_ORIGIN_RE.match(origin.strip()))


def verify_browser_token(expected: str | None, provided: str | None) -> bool:
    """Constant-time token comparison for capture extension requests."""
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))
