"""GraphQL operation extraction (POST JSON, GET query, batched) and SSE frame parser."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .route_catalog import _collect_json_keys

_OP_HEADER_RE = re.compile(
    r"^\s*(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)
_ANON_OP_RE = re.compile(
    r"^\s*(query|mutation|subscription)?\s*(?:\([^)]*\)\s*)?\{\s*([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE | re.DOTALL,
)


def _looks_like_graphql_query(query_text: str) -> bool:
    if not isinstance(query_text, str):
        return False
    stripped = query_text.lstrip()
    if not stripped:
        return False
    if re.match(r"^(?:query|mutation|subscription|fragment)\b", stripped, re.IGNORECASE):
        return "{" in stripped
    if stripped.startswith("{") and "}" in stripped:
        return bool(_ANON_OP_RE.match(stripped))
    return False


def _infer_op_name_and_type(query_text: str, explicit_name: str | None) -> tuple[str, str]:
    clean_explicit = (explicit_name or "").strip()
    op_type = "query"
    if isinstance(query_text, str):
        m = _OP_HEADER_RE.match(query_text)
        if m:
            op_type = m.group(1).lower()
            if not clean_explicit:
                clean_explicit = m.group(2)
        else:
            m2 = _ANON_OP_RE.match(query_text)
            if m2:
                if m2.group(1):
                    op_type = m2.group(1).lower()
                if not clean_explicit:
                    clean_explicit = f"{op_type}:{m2.group(2)}"
    return (clean_explicit or "anonymous", op_type)


def _parse_single_gql_item(
    item: dict[str, Any],
    *,
    is_gql_endpoint: bool,
) -> dict[str, Any] | None:
    query_text = item.get("query")
    op_name_raw = item.get("operationName")
    extensions = item.get("extensions")
    has_persisted = isinstance(extensions, dict) and "persistedQuery" in extensions

    if isinstance(query_text, str):
        if not is_gql_endpoint and not _looks_like_graphql_query(query_text):
            return None
    elif has_persisted or (is_gql_endpoint and isinstance(op_name_raw, str) and op_name_raw.strip()):
        query_text = ""
    else:
        return None

    op_name, op_type = _infer_op_name_and_type(
        query_text if isinstance(query_text, str) else "",
        str(op_name_raw) if op_name_raw is not None else None,
    )
    variables = item.get("variables")
    if isinstance(variables, str):
        try:
            variables = json.loads(variables)
        except json.JSONDecodeError:
            variables = {}
    var_keys = sorted(_collect_json_keys(variables)) if isinstance(variables, dict) else []

    return {
        "operation_name": op_name,
        "operation_type": op_type,
        "variables_keys": var_keys,
        "query_text": query_text if isinstance(query_text, str) else "",
    }


def extract_graphql_operations(
    url: str,
    content_type: str = "",
    body: str = "",
    method: str = "POST",
) -> list[dict[str, Any]]:
    """Extract GraphQL operations from POST JSON (single/batched) or GET query string."""
    parsed_url = urlsplit(url or "")
    path_lower = (parsed_url.path or "").lower()
    ct_lower = (content_type or "").lower()
    is_gql_endpoint = "graphql" in path_lower or "application/graphql" in ct_lower

    # 1) GET /graphql?query=...&operationName=...&variables=...
    if method.upper() == "GET" and parsed_url.query:
        qs = parse_qs(parsed_url.query, keep_blank_values=True)
        q_val = qs.get("query", [""])[0]
        op_val = qs.get("operationName", [None])[0]
        vars_val = qs.get("variables", [None])[0]
        if q_val or (is_gql_endpoint and op_val):
            item: dict[str, Any] = {"query": q_val or None}
            if op_val:
                item["operationName"] = op_val
            if vars_val:
                item["variables"] = vars_val
            parsed_op = _parse_single_gql_item(item, is_gql_endpoint=is_gql_endpoint)
            return [parsed_op] if parsed_op else []
        return []

    raw_body = (body or "").strip()
    if not raw_body:
        return []

    # 2) Raw application/graphql body
    if "application/graphql" in ct_lower and not raw_body.startswith(("{", "[")):
        if _looks_like_graphql_query(raw_body):
            op_name, op_type = _infer_op_name_and_type(raw_body, None)
            return [
                {
                    "operation_name": op_name,
                    "operation_type": op_type,
                    "variables_keys": [],
                    "query_text": raw_body,
                }
            ]
        return []

    if not raw_body.startswith(("{", "[")):
        return []

    try:
        loaded = json.loads(raw_body)
    except json.JSONDecodeError:
        return []

    items = loaded if isinstance(loaded, list) else [loaded]
    ops: list[dict[str, Any]] = []
    for entry in items:
        if not isinstance(entry, dict):
            continue
        parsed_op = _parse_single_gql_item(entry, is_gql_endpoint=is_gql_endpoint)
        if parsed_op:
            ops.append(parsed_op)
    return ops


def parse_sse_frames(response_body: str) -> list[dict[str, str]]:
    """Parse `text/event-stream` response text into structured SSE message frames."""
    if not response_body or not response_body.strip():
        return []
    frames: list[dict[str, str]] = []
    normalized = response_body.replace("\r\n", "\n").replace("\r", "\n")
    for block in normalized.split("\n\n"):
        if not block.strip():
            continue
        event_type = "message"
        data_lines: list[str] = []
        event_id = ""
        for line in block.split("\n"):
            if not line or line.startswith(":"):
                continue
            if ":" in line:
                field, val = line.split(":", 1)
                if val.startswith(" "):
                    val = val[1:]
            else:
                field, val = line, ""
            if field == "event":
                event_type = val.strip() or "message"
            elif field == "data":
                data_lines.append(val)
            elif field == "id":
                event_id = val.strip()
        if data_lines or event_id:
            frames.append(
                {
                    "event_type": event_type,
                    "event_id": event_id,
                    "payload": "\n".join(data_lines),
                }
            )
    return frames
