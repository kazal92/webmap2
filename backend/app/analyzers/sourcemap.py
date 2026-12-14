"""SourceMap (.map v3 & inline data URI) parser and virtual path sanitizer."""

from __future__ import annotations

import base64
import json
import posixpath
import re
from typing import Any
from urllib.parse import unquote

_SCHEME_PREFIX_RE = re.compile(
    r"^(?:webpack://[^/]*/|webpack://|vite:///|vite://|ng:///|rsc://|file:///?)",
    re.IGNORECASE,
)

_INLINE_MAP_RE = re.compile(
    r"(?://|/\*)[#@]\s*sourceMappingURL=(data:application/json[^;\s*]*;[^,\s*]+,[^\s*]+)",
    re.IGNORECASE,
)


def normalize_source_path(raw_path: str, source_root: str = "") -> tuple[str, bool]:
    """Normalize bundler virtual source paths and prevent directory traversal."""
    s = (raw_path or "").replace("\x00", "").strip().replace("\\", "/")
    s = s.split("?", 1)[0].split("#", 1)[0]
    s = _SCHEME_PREFIX_RE.sub("", s)
    # Remove leading webpack namespace leftovers like "./" or "/./"
    root = _SCHEME_PREFIX_RE.sub("", (source_root or "").replace("\x00", "").strip().replace("\\", "/"))

    if root and not s.startswith("/") and not s.startswith(root.rstrip("/") + "/"):
        combined = f"{root.rstrip('/')}/{s}"
    else:
        combined = s

    # Strip leading slashes and resolve dot segments cleanly without allowing upward escapes
    parts: list[str] = []
    for seg in combined.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)

    clean = posixpath.normpath("/".join(parts)) if parts else "unknown"
    if clean == ".":
        clean = "unknown"
    lower_parts = [p.lower() for p in clean.split("/")]
    is_nm = "node_modules" in lower_parts or clean.lower().startswith("webpack/")
    return clean, is_nm


def extract_inline_sourcemap(js_text: str) -> str | None:
    """Extract and decode inline base64/url-encoded data URI sourcemap from JS text."""
    if not js_text:
        return None
    # Check tail 256 KB first for performance; fallback to full if smaller
    tail = js_text[-262144:] if len(js_text) > 262144 else js_text
    matches = list(_INLINE_MAP_RE.finditer(tail))
    if not matches:
        return None
    data_uri = matches[-1].group(1)
    if "," not in data_uri:
        return None
    header, encoded = data_uri.split(",", 1)
    if ";base64" in header.lower():
        try:
            raw_bytes = base64.b64decode(encoded.strip(), validate=False)
            return raw_bytes.decode("utf-8", errors="replace")
        except Exception:
            return None
    try:
        return unquote(encoded.strip())
    except Exception:
        return None


def parse_sourcemap_json(raw_text: str) -> dict[str, Any] | None:
    """Parse a v3 SourceMap JSON payload into normalized source file records."""
    if not raw_text or not raw_text.strip():
        return None
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    # Support index maps (`sections`) as well as standard v3 maps
    raw_sources: list[str] = []
    raw_contents: list[str | None] = []
    source_root = str(data.get("sourceRoot") or "")

    if isinstance(data.get("sections"), list):
        for sec in data["sections"]:
            if not isinstance(sec, dict) or not isinstance(sec.get("map"), dict):
                continue
            m = sec["map"]
            srcs = m.get("sources") or []
            cnts = m.get("sourcesContent") or []
            for idx, sp in enumerate(srcs):
                if not isinstance(sp, str) or not sp.strip():
                    continue
                raw_sources.append(sp)
                c = cnts[idx] if idx < len(cnts) and isinstance(cnts[idx], str) else None
                raw_contents.append(c)
    else:
        srcs = data.get("sources")
        if not isinstance(srcs, list):
            return None
        cnts = data.get("sourcesContent") if isinstance(data.get("sourcesContent"), list) else []
        for idx, sp in enumerate(srcs):
            if not isinstance(sp, str) or not sp.strip():
                continue
            raw_sources.append(sp)
            c = cnts[idx] if idx < len(cnts) and isinstance(cnts[idx], str) else None
            raw_contents.append(c)

    seen_paths: set[str] = set()
    sources_out: list[dict[str, Any]] = []
    content_count = 0

    for idx, raw_sp in enumerate(raw_sources):
        clean_path, is_nm = normalize_source_path(raw_sp, source_root)
        unique_path = clean_path
        if unique_path in seen_paths:
            unique_path = f"{clean_path}#{idx}"
        seen_paths.add(unique_path)

        content = raw_contents[idx]
        has_content = isinstance(content, str) and len(content) > 0
        if has_content:
            content_count += 1
        body_str = content if isinstance(content, str) else ""
        sources_out.append(
            {
                "source_path": unique_path,
                "is_node_modules": is_nm,
                "has_content": has_content,
                "content": body_str,
                "size_bytes": len(body_str.encode("utf-8", errors="replace")),
            }
        )

    return {
        "file_name": str(data.get("file") or ""),
        "source_root": source_root,
        "sources": sources_out,
        "source_count": len(sources_out),
        "content_count": content_count,
    }
