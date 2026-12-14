"""Static resource and vendor script classifiers."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

STATIC_ASSET_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".ico",
        ".bmp",
        ".tif",
        ".tiff",
        ".avif",
        ".css",
        ".scss",
        ".sass",
        ".less",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".mp3",
        ".mp4",
        ".m4a",
        ".m4v",
        ".webm",
        ".ogg",
        ".wav",
        ".avi",
        ".mov",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".7z",
        ".rar",
        ".wasm",
    }
)

_VENDOR_PATH_RE = re.compile(
    r"(?:^|[/._-])("
    r"jquery|dhtmlx|lodash|underscore|moment|dayjs|bootstrap|popper|"
    r"datatables|select2|ckeditor|tinymce|fontawesome|font-awesome|"
    r"chunk-vendors|vendors?[.-]|polyfill|core-js|regenerator-runtime|"
    r"react-dom|vue\.runtime|angular(?:\.min)?|echarts|chart(?:\.min)?|"
    r"highcharts|sweetalert|swal|toastr|prism|highlight\.pack|"
    r"axios(?:\.min)?|handlebars|mustache|backbone|knockout|ext-all|"
    r"kendo|tui-|codemirror|monaco-editor|pdf\.worker|xlsx\.full"
    r")(?:[/._@-]|$)",
    re.IGNORECASE,
)

_VENDOR_HEADER_RE = re.compile(
    r"(?:/\*!\s*(?:jQuery|DHTMLX|Lodash|Bootstrap|Moment\.js|DataTables|Select2|Chart\.js|Axios|React|Vue\.js)|"
    r"@license\s+(?:jQuery|MIT\s+-\s+DHTMLX|Lodash))",
    re.IGNORECASE,
)


def is_static_asset_path(path_or_url: str) -> bool:
    """Return True if URL or path points to a static non-endpoint asset."""
    if not path_or_url:
        return False
    clean = path_or_url.strip()
    if clean.startswith(("data:", "blob:")):
        return True
    try:
        parsed = urlsplit(clean)
        path = parsed.path or clean
    except ValueError:
        path = clean.split("?", 1)[0].split("#", 1)[0]
    lower = path.lower()
    dot_idx = lower.rfind(".")
    if dot_idx == -1:
        return False
    slash_idx = lower.rfind("/")
    if slash_idx > dot_idx:
        return False
    ext = lower[dot_idx:]
    return ext in STATIC_ASSET_EXTENSIONS


def is_vendor_script(url: str, content: str = "") -> bool:
    """Heuristically identify third-party vendor/library scripts."""
    if url:
        try:
            path = urlsplit(url).path or url
        except ValueError:
            path = url
        if _VENDOR_PATH_RE.search(path):
            return True
    if content:
        head = content[:1024]
        if _VENDOR_HEADER_RE.search(head):
            return True
    return False
