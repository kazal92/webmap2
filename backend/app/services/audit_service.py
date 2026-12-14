"""Passive security audit orchestration across HTTP records, JS/HTML, and SourceMaps."""

from __future__ import annotations

import json
from typing import Any

from ..analyzers.betterleaks import find_betterleaks_binary, scan_secrets
from ..analyzers.html_analyzer import analyze_html_document
from ..analyzers.http_audit import audit_http_record
from ..analyzers.http_privacy import presidio_available, scan_json_sensitive_fields, scan_pii
from ..analyzers.js_parser import analyze_js_code
from ..launcher_config import AnalysisConfig
from ..store.audit_store import clear_site_findings, clear_target_findings, summarize_findings, upsert_finding
from ..store.project_store import ProjectStore
from ..store.route_store import get_site
from ..store.sqlite_base import db_session
from .reanalyze import SAST_SCHEMA_VERSION


def _json_loads(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


def run_site_audit_sync(
    project_store: ProjectStore,
    *,
    project_id: str,
    site_id: str,
    analysis_cfg: AnalysisConfig | None = None,
) -> dict[str, Any]:
    """Run passive HTTP, PII, Secret, and SAST-backfill audits for `site_id`."""
    db_path = project_store.db_path(project_id)
    cfg = analysis_cfg or AnalysisConfig()
    timeout_sec = cfg.timeout_sec
    betterleaks_bin = find_betterleaks_binary()

    # Read phase: load rows into plain dicts before releasing DB connection
    with db_session(db_path) as conn:
        site = get_site(conn, site_id)
        if not site:
            raise FileNotFoundError(f"Site '{site_id}' not found")

        rec_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM chrome_records WHERE site_id = ? ORDER BY created_at DESC LIMIT 1000",
                (site_id,),
            ).fetchall()
        ]
        script_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, url, path, source_kind, is_vendor, content, analysis_json FROM chrome_scripts WHERE site_id = ?",
                (site_id,),
            ).fetchall()
        ]
        sm_rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT src.id, src.source_path, src.content, sm.url AS sourcemap_url
                FROM chrome_sourcemap_sources src
                JOIN chrome_sourcemaps sm ON sm.id = src.sourcemap_id
                WHERE sm.site_id = ? AND src.is_node_modules = 0 AND src.has_content = 1
                """,
                (site_id,),
            ).fetchall()
        ]

    # SAST backfill phase (outside DB lock): analyze pre-Phase-3 scripts missing sast_version
    sast_backfills: list[tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]] = []
    for sc in script_rows:
        parsed_meta = _json_loads(sc.get("analysis_json"), {})
        analysis_data = parsed_meta if isinstance(parsed_meta, dict) else {}
        try:
            current_sast_ver = int(analysis_data.get("sast_version") or 0)
        except (TypeError, ValueError):
            current_sast_ver = 0
        content_str = str(sc.get("content") or "")
        if current_sast_ver >= SAST_SCHEMA_VERSION or not content_str.strip():
            continue
        try:
            if sc.get("source_kind") == "html":
                res = analyze_html_document(
                    content_str,
                    page_url=str(sc["url"]),
                    node_bin=cfg.node_bin,
                    timeout_sec=cfg.timeout_sec,
                    max_string_refs=cfg.max_js_url_strings,
                )
            else:
                res = analyze_js_code(
                    content_str,
                    url=str(sc["url"]),
                    node_bin=cfg.node_bin,
                    timeout_sec=cfg.timeout_sec,
                    max_string_refs=cfg.max_js_url_strings,
                )
            updated_meta = {**analysis_data, "sast_version": SAST_SCHEMA_VERSION}
            sast_backfills.append((sc, list(res.get("sast_hints", [])), updated_meta))
        except Exception:
            # Skip single broken script so passive audit continues smoothly
            continue

    pii_engine_used = "presidio+builtin" if presidio_available() else "builtin"
    secret_engine_used = "betterleaks" if betterleaks_bin else "builtin"

    # Write phase: persist SAST backfills + refresh HTTP, PII, and Secret findings
    with db_session(db_path) as conn:
        for sc, hints, updated_meta in sast_backfills:
            sc_id = str(sc["id"])
            is_vendor = bool(sc["is_vendor"])
            clear_target_findings(conn, site_id, "script", sc_id, category="sast")
            for hint in hints:
                rule_id = str(hint.get("rule_id") or "sast_hint")
                upsert_finding(
                    conn,
                    site_id=site_id,
                    category="sast",
                    rule_id=rule_id,
                    severity=str(hint.get("severity") or "medium"),
                    title=str(hint.get("title") or "클라이언트 보안 힌트"),
                    detail=str(hint.get("detail") or ""),
                    target_kind="script",
                    target_id=sc_id,
                    target_url=str(sc["url"]),
                    is_vendor=is_vendor,
                    line=int(hint.get("line", 1)),
                    col=int(hint.get("col", 0)),
                    start_offset=int(hint.get("start_offset", 0)),
                    end_offset=int(hint.get("end_offset", 0)),
                    snippet=str(hint.get("snippet", "")),
                    masked_value=rule_id,
                    engine="babel-ast",
                    metadata={"source_kind": sc.get("source_kind", "js")},
                )
            conn.execute(
                "UPDATE chrome_scripts SET analysis_json = ? WHERE id = ?",
                (json.dumps(updated_meta, ensure_ascii=False), sc_id),
            )

        # Refresh HTTP, PII, and Secret findings cleanly while preserving Babel AST 'sast' findings
        clear_site_findings(
            conn,
            site_id,
            categories=["jwt", "cookie", "cors", "http_header", "pii", "secret"],
        )

        # 1. HTTP records (JWT / Cookie / CORS / Headers / PII / Secret)
        for r in rec_rows:
            rec_dict = {
                "id": r["id"],
                "url": r["url"],
                "method": r["method"],
                "status": r["status"],
                "mime_type": r["mime_type"],
                "wire_request_headers": _json_loads(r["wire_request_headers_json"], {}),
                "request_headers": _json_loads(r["request_headers_json"], {}),
                "response_headers": _json_loads(r["response_headers_json"], {}),
                "request_body": r["request_body"],
                "response_body": r["response_body"],
            }
            for item in audit_http_record(rec_dict):
                upsert_finding(conn, site_id=site_id, **item)

            # Scan non-JS/HTML HTTP bodies (e.g. JSON APIs, XML, text) for PII & Secrets
            mime_l = str(r["mime_type"] or "").lower()
            if "javascript" not in mime_l and "html" not in mime_l:
                for body_kind, body_text in (
                    ("req_body", str(r["request_body"] or "")),
                    ("resp_body", str(r["response_body"] or "")),
                ):
                    if not body_text.strip():
                        continue
                    pii_res = scan_pii(body_text)
                    pii_engine_used = pii_res["engine"]
                    for pf in pii_res["findings"]:
                        upsert_finding(
                            conn,
                            site_id=site_id,
                            target_kind="record",
                            target_id=str(r["id"]),
                            target_url=str(r["url"]),
                            engine=pii_res["engine"],
                            metadata={"body_part": body_kind},
                            **pf,
                        )
                    sec_res = scan_secrets(body_text, binary_path=betterleaks_bin, timeout_sec=timeout_sec)
                    secret_engine_used = sec_res["engine"]
                    for sf in sec_res["findings"]:
                        upsert_finding(
                            conn,
                            site_id=site_id,
                            target_kind="record",
                            target_id=str(r["id"]),
                            target_url=str(r["url"]),
                            engine=sec_res["engine"],
                            metadata={"body_part": body_kind},
                            **sf,
                        )
                    if body_kind == "resp_body":
                        for jf in scan_json_sensitive_fields(body_text):
                            upsert_finding(
                                conn,
                                site_id=site_id,
                                target_kind="record",
                                target_id=str(r["id"]),
                                target_url=str(r["url"]),
                                engine="builtin",
                                metadata={"body_part": body_kind},
                                **jf,
                            )

        # 2. Scripts & HTML documents (PII + Secrets)
        for sc in script_rows:
            content = str(sc["content"] or "")
            if not content.strip():
                continue
            is_vendor = bool(sc["is_vendor"])
            sec_res = scan_secrets(content, binary_path=betterleaks_bin, timeout_sec=timeout_sec)
            secret_engine_used = sec_res["engine"]
            for sf in sec_res["findings"]:
                upsert_finding(
                    conn,
                    site_id=site_id,
                    target_kind="script",
                    target_id=str(sc["id"]),
                    target_url=str(sc["url"]),
                    is_vendor=is_vendor,
                    engine=sec_res["engine"],
                    **sf,
                )
            if not is_vendor:
                pii_res = scan_pii(content)
                pii_engine_used = pii_res["engine"]
                for pf in pii_res["findings"]:
                    upsert_finding(
                        conn,
                        site_id=site_id,
                        target_kind="script",
                        target_id=str(sc["id"]),
                        target_url=str(sc["url"]),
                        is_vendor=False,
                        engine=pii_res["engine"],
                        **pf,
                    )

        # 3. SourceMap app sources (Secrets + PII)
        for src in sm_rows:
            content = str(src["content"] or "")
            if not content.strip():
                continue
            src_url = f"{src['sourcemap_url']} -> {src['source_path']}"
            sec_res = scan_secrets(content, binary_path=betterleaks_bin, timeout_sec=timeout_sec)
            secret_engine_used = sec_res["engine"]
            for sf in sec_res["findings"]:
                upsert_finding(
                    conn,
                    site_id=site_id,
                    target_kind="sourcemap_source",
                    target_id=str(src["id"]),
                    target_url=src_url,
                    is_vendor=False,
                    engine=sec_res["engine"],
                    metadata={"source_path": src["source_path"]},
                    **sf,
                )
            pii_res = scan_pii(content)
            for pf in pii_res["findings"]:
                upsert_finding(
                    conn,
                    site_id=site_id,
                    target_kind="sourcemap_source",
                    target_id=str(src["id"]),
                    target_url=src_url,
                    is_vendor=False,
                    engine=pii_res["engine"],
                    metadata={"source_path": src["source_path"]},
                    **pf,
                )

        summary = summarize_findings(conn, site_id, include_vendor=False)

    return {
        "site_id": site_id,
        "engines": {
            "pii": pii_engine_used,
            "secret": secret_engine_used,
            "sast": "babel-ast",
            "http": "builtin",
        },
        "scanned": {
            "records": len(rec_rows),
            "scripts": len(script_rows),
            "sourcemap_sources": len(sm_rows),
        },
        "summary": summary,
    }
