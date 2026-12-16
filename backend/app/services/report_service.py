"""Pentest-quality Markdown evidence report generator for WebMap2 projects and sites."""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from ..analyzers.triage import TRIAGE_TAG_LABELS, TRIAGE_TAG_META
from ..store.audit_store import SEVERITY_ORDER, list_findings, summarize_findings
from ..store.route_store import export_routes, get_route_detail, list_sites
from ..store.sqlite_base import utc_now_iso

_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "proxy-authorization",
    }
)

_PRIORITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "normal": 2,
    "low": 3,
}

_STATUS_KO: dict[str, str] = {
    "todo": "확인 필요",
    "investigating": "점검 중",
    "done": "검토 완료",
}

_PRIORITY_KO: dict[str, str] = {
    "critical": "긴급",
    "high": "높음",
    "normal": "보통",
    "low": "낮음",
}


def _mask_secret_token(tok: str) -> str:
    clean = tok.strip()
    if len(clean) <= 8:
        return "****"
    return f"{clean[:4]}...{clean[-4:]}"


def mask_header_value(header_name: str, value: str) -> str:
    """Mask sensitive credential/cookie header values while preserving format clues."""
    raw = str(value or "")
    if header_name.strip().lower() not in _SENSITIVE_HEADERS:
        return raw

    hl = header_name.strip().lower()
    if hl == "authorization" or hl == "proxy-authorization":
        parts = raw.strip().split(None, 1)
        if len(parts) == 2:
            return f"{parts[0]} {_mask_secret_token(parts[1])}"
        return _mask_secret_token(raw)

    if hl in ("cookie", "set-cookie"):
        masked_parts: list[str] = []
        for seg in raw.split(";"):
            seg_s = seg.strip()
            if "=" in seg_s:
                k, v = seg_s.split("=", 1)
                kl = k.strip().lower()
                # Keep non-secret cookie attributes unmasked in Set-Cookie
                if kl in ("path", "domain", "expires", "max-age", "samesite"):
                    masked_parts.append(seg_s)
                else:
                    masked_parts.append(f"{k.strip()}={_mask_secret_token(v)}")
            elif seg_s:
                masked_parts.append(seg_s)
        return "; ".join(masked_parts)

    return _mask_secret_token(raw)


def safe_md_cell(text: Any, max_len: int = 120) -> str:
    """Escape pipes and collapse whitespace so text cannot break Markdown tables."""
    s = str(text if text is not None else "")
    s = re.sub(r"[\r\n\t]+", " ", s).strip()
    s = s.replace("|", "\\|")
    if len(s) > max_len:
        s = s[: max_len - 3] + "..."
    return s


def fenced_code_block(code: str, lang: str = "") -> str:
    """Wrap `code` in a Markdown fence strictly longer than any backtick run inside `code`."""
    raw = str(code or "").rstrip("\r\n")
    runs = re.findall(r"`{3,}", raw)
    max_run = max((len(r) for r in runs), default=2)
    fence = "`" * max(3, max_run + 1)
    header = f"{fence}{lang}".rstrip()
    return f"{header}\n{raw}\n{fence}"


def _format_tags_display(route: dict[str, Any]) -> str:
    labels: list[str] = []
    for t in route.get("tags", []):
        if t in TRIAGE_TAG_LABELS:
            labels.append(f"[{TRIAGE_TAG_LABELS[t]}]")
        else:
            labels.append(f"[{t}]")
    return " ".join(labels) if labels else "-"


def _route_sort_key(route: dict[str, Any]) -> tuple[int, int, str, str]:
    prio = str(route.get("review_priority") or "normal").lower()
    score = int(route.get("triage_score") or 0)
    return (
        _PRIORITY_RANK.get(prio, 2),
        -score,
        str(route.get("path_template") or ""),
        str(route.get("method") or ""),
    )


def _format_headers_text(headers: dict[str, Any], *, mask_sensitive: bool) -> str:
    if not headers:
        return "(헤더 없음)"
    lines: list[str] = []
    for k, v in headers.items():
        val = mask_header_value(str(k), str(v)) if mask_sensitive else str(v)
        lines.append(f"{k}: {val}")
    return "\n".join(lines)


def _truncate_text(text: str, limit: int = 1500) -> str:
    raw = str(text or "")
    if len(raw) <= limit:
        return raw
    return f"{raw[:limit]}\n... (총 {len(raw):,}자 중 {limit:,}자까지 표시)"


def _route_matches_scope(route: dict[str, Any], scope: str) -> bool:
    has_review_activity = (
        route.get("review_status", "todo") != "todo"
        or bool(str(route.get("review_note") or "").strip())
        or str(route.get("review_priority") or "normal").lower() in ("high", "critical")
        or bool(route.get("manual_tags"))
    )
    if scope == "reviewed":
        return has_review_activity
    if scope == "priority":
        return has_review_activity or int(route.get("triage_score") or 0) >= 25
    return True


def generate_markdown_report(
    conn: sqlite3.Connection,
    *,
    project_id: str,
    site_id: str | None = None,
    scope: str = "all",
    include_audit: bool = True,
    include_http_samples: bool = True,
    mask_sensitive: bool = True,
    include_vendor: bool = False,
) -> dict[str, Any]:
    """Generate a structured pentest Markdown evidence report from project SQLite data."""
    norm_scope = scope if scope in ("all", "priority", "reviewed") else "all"

    meta_row = conn.execute(
        "SELECT value FROM project_meta WHERE key = 'project_name'"
    ).fetchone()
    project_name = str(meta_row["value"]) if meta_row else project_id

    all_sites = list_sites(conn)
    if site_id:
        target_sites = [s for s in all_sites if s["id"] == site_id]
        if not target_sites:
            raise FileNotFoundError(f"Site '{site_id}' not found")
    else:
        target_sites = all_sites

    all_routes_raw = export_routes(conn, site_id=site_id)
    visible_routes = [
        r
        for r in all_routes_raw
        if not r.get("hidden") and (include_vendor or not r.get("vendor_only") or r.get("has_http"))
    ]
    selected_routes = sorted(
        [r for r in visible_routes if _route_matches_scope(r, norm_scope)],
        key=_route_sort_key,
    )

    audit_findings: list[dict[str, Any]] = []
    audit_sev_totals: dict[str, int] = {k: 0 for k in SEVERITY_ORDER}
    audit_cat_totals: dict[str, int] = {}
    audit_ignored_total = 0
    audit_confirmed_total = 0
    if include_audit:
        for s in target_sites:
            audit_findings.extend(
                list_findings(conn, s["id"], include_vendor=include_vendor, include_ignored=False, limit=500)
            )
            summ = summarize_findings(conn, s["id"], include_vendor=include_vendor, include_ignored=False)
            for sev_k, cnt in summ.get("by_severity", {}).items():
                audit_sev_totals[sev_k] = audit_sev_totals.get(sev_k, 0) + int(cnt)
            for cat_k, cnt in summ.get("by_category", {}).items():
                audit_cat_totals[cat_k] = audit_cat_totals.get(cat_k, 0) + int(cnt)
            by_tri = summ.get("by_triage", {})
            audit_ignored_total += int(by_tri.get("ignored", 0))
            audit_confirmed_total += int(by_tri.get("confirmed", 0))
        audit_findings.sort(
            key=lambda f: (
                0 if f.get("triage_status") == "confirmed" else 1,
                SEVERITY_ORDER.get(str(f.get("severity") or "info").lower(), 4),
                str(f.get("category") or ""),
                str(f.get("target_url") or ""),
                int(f.get("line") or 1),
            )
        )

    http_count = sum(1 for r in visible_routes if r.get("has_http"))
    uninvoked_count = sum(1 for r in visible_routes if "UNINVOKED" in r.get("tags", []))
    gql_count = sum(1 for r in visible_routes if "GQL" in r.get("tags", []) or "#" in str(r.get("path_template", "")))
    reviewed_done = sum(1 for r in visible_routes if r.get("review_status") == "done")
    reviewed_active = sum(1 for r in visible_routes if r.get("review_status") == "investigating")
    sm_count = sum(int(s.get("sourcemap_count") or 0) for s in target_sites)
    ws_count = sum(int(s.get("ws_frame_count") or 0) for s in target_sites)

    origins_text = ", ".join(s["origin"] for s in target_sites) if target_sites else "(대상 없음)"
    scope_ko = {
        "all": "전체 활성 경로",
        "priority": "우선순위/트리아지 후보 (점수 >= 25 또는 검토·태그 지정)",
        "reviewed": "검토 진행·완료·메모/수동태그 경로만",
    }[norm_scope]

    lines: list[str] = [
        "# WebMap2 모의해킹 Recon · 증적 리포트",
        "",
        f"- **프로젝트**: `{project_name}` (`{project_id}`)",
        f"- **생성 시각 (UTC)**: `{utc_now_iso()}`",
        f"- **대상 Origin**: {origins_text}",
        f"- **추출 범위**: {scope_ko}",
        f"- **민감 헤더 마스킹**: {'적용 (Authorization/Cookie 마스킹)' if mask_sensitive else '미적용 (원문 헤더)'}",
        "",
        "---",
        "",
        "## 1. 요약 통계",
        "",
        "| 항목 | 수치 |",
        "| --- | ---: |",
        f"| 활성 엔드포인트 수 (포함 / 전체) | {len(selected_routes)} / {len(visible_routes)} |",
        f"| HTTP 트래픽 관측 경로 | {http_count} |",
        f"| 미호출 JS/HTML API 후보 (`UNINVOKED`) | {uninvoked_count} |",
        f"| GraphQL 오퍼레이션 경로 | {gql_count} |",
        f"| 수집된 소스맵 / WS·SSE 프레임 | {sm_count} / {ws_count} |",
        f"| 점검 완료 / 점검 중 | {reviewed_done} / {reviewed_active} |",
        f"| 패시브 감사 탐지 (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW`) | {audit_sev_totals.get('critical', 0)} / {audit_sev_totals.get('high', 0)} / {audit_sev_totals.get('medium', 0)} / {audit_sev_totals.get('low', 0)} |",
        "",
        "## 2. 공격 표면 트리아지 요약",
        "",
        "| 트리아지 태그 | 코드 | 건수 | 설명 |",
        "| --- | --- | ---: | --- |",
    ]

    tag_descs = {
        "UNINVOKED": "JS/HTML 호출·폼은 존재하나 브라우저 HTTP 트래픽이 관측되지 않은 미호출 후보",
        "ADMIN": "관리자/백오피스/시스템 설정 경로 또는 GraphQL 관리 오퍼레이션",
        "AUTH": "인증·세션·토큰·비밀번호·권한 관련 경로/파라미터",
        "FILE": "파일 업로드/다운로드/내보내기·첨부·스토리지 관련 경로",
        "IDOR": "경로 ID 템플릿 또는 객체 식별 파라미터 보유(권한 우회 점검 대상)",
        "AUTHZ_DENIED": "최근 HTTP 응답 401/403 반환(접근통제 우회·파라미터 변조 검토)",
    }
    tag_counts: dict[str, int] = {code: 0 for code, _, _ in TRIAGE_TAG_META}
    for r in visible_routes:
        for t in r.get("auto_tags", []):
            tag_counts[t] = tag_counts.get(t, 0) + 1
    for code, label, _ in TRIAGE_TAG_META:
        lines.append(f"| **{label}** | `{code}` | {tag_counts.get(code, 0)} | {tag_descs[code]} |")

    if selected_routes:
        multi_origin = len(target_sites) > 1
        top_n = 30
        lines.extend(
            [
                "",
                f"### 우선순위 엔드포인트 목록 ({f'전체 {len(selected_routes)}건 중 상위 {top_n}건' if len(selected_routes) > top_n else f'{len(selected_routes)}건'})",
                "",
                "| 우선순위 | 점수 | 메서드 | " + ("Origin | " if multi_origin else "") + "경로 템플릿 | 상태 | 태그 | 검토 상태 |",
                "| --- | ---: | --- | " + ("--- | " if multi_origin else "") + "--- | ---: | --- | --- |",
            ]
        )
        for r in selected_routes[:top_n]:
            prio_ko = _PRIORITY_KO.get(str(r.get("review_priority") or "normal"), "보통")
            stat_ko = _STATUS_KO.get(str(r.get("review_status") or "todo"), "확인 필요")
            origin_cell = f"`{safe_md_cell(r.get('origin', ''), 48)}` | " if multi_origin else ""
            lines.append(
                "| {prio} | {score} | `{method}` | {origin}`{path}` | {status} | {tags} | {rev} |".format(
                    prio=safe_md_cell(prio_ko, 20),
                    score=int(r.get("triage_score") or 0),
                    method=safe_md_cell(r.get("method"), 16),
                    origin=origin_cell,
                    path=safe_md_cell(r.get("path_template"), 100),
                    status=r.get("last_status") if r.get("last_status") is not None else "-",
                    tags=safe_md_cell(_format_tags_display(r), 80),
                    rev=safe_md_cell(stat_ko, 20),
                )
            )
        if len(selected_routes) > top_n:
            lines.extend(["", f"_요약 표는 상위 {top_n}건만 표시하며, 전체 {len(selected_routes)}건의 상세 증적은 3절에 포함됩니다._"])

    lines.extend(["", "---", "", f"## 3. 엔드포인트별 상세 증적 ({len(selected_routes)}건)", ""])
    if not selected_routes:
        lines.append("_선택한 추출 범위에 해당하는 엔드포인트가 없습니다._")
    else:
        for idx, r in enumerate(selected_routes, start=1):
            detail = get_route_detail(conn, str(r["site_id"]), str(r["id"]))
            if not detail:
                continue
            route_info = detail["route"]
            prio_ko = _PRIORITY_KO.get(str(route_info.get("review_priority") or "normal"), "보통")
            stat_ko = _STATUS_KO.get(str(route_info.get("review_status") or "todo"), "확인 필요")
            lines.append(f"### 3.{idx}. `{route_info['method']} {route_info['path_template']}`")
            lines.append("")
            lines.append(
                f"- **Origin**: `{r.get('origin', '')}` · **트리아지 점수**: `{route_info['triage_score']}` · **태그**: {_format_tags_display(route_info)}"
            )
            lines.append(
                f"- **검토 상태**: `{stat_ko}` (우선순위: `{prio_ko}`) · **HTTP 관측**: {'예 (' + str(route_info['hit_count']) + '회, 최근 상태 ' + str(route_info['last_status'] or '-') + ')' if route_info['has_http'] else '아니오 (정적 분석 후보)'}"
            )
            if route_info.get("review_note"):
                lines.append("")
                for note_line in str(route_info["review_note"]).splitlines():
                    lines.append(f"> **검토 메모**: {note_line}" if note_line == str(route_info["review_note"]).splitlines()[0] else f"> {note_line}")

            # Parameters table
            params = route_info.get("params") or {}
            param_rows: list[tuple[str, str]] = []
            for bucket, b_lbl in (("query", "Query"), ("body", "Body(JSON)"), ("form", "HTML Form"), ("js", "JS 추출")):
                vals = params.get(bucket) or []
                if vals:
                    param_rows.append((b_lbl, ", ".join(f"`{v}`" for v in vals)))
            if param_rows:
                lines.extend(["", "| 파라미터 출처 | 키 목록 |", "| --- | --- |"])
                for b_lbl, keys_md in param_rows:
                    lines.append(f"| {b_lbl} | {safe_md_cell(keys_md, 240)} |")

            # JS / HTML static locations (prefer non-vendor, max 5)
            locs = detail.get("locations") or []
            if not include_vendor:
                non_vendor = [l for l in locs if not l.get("script_is_vendor")]
                show_locs = (non_vendor or locs)[:5]
            else:
                show_locs = locs[:5]
            if show_locs:
                lines.extend(["", "**JS · HTML 분석 근거:**"])
                for loc in show_locs:
                    callee_txt = f" · 호출: `{loc['callee']}`" if loc.get("callee") else ""
                    lines.append(
                        f"- `[{loc['ref_kind']}]` `{loc['source_origin']}{loc['script_path']}` (L{loc['line']}:{loc['col']}){callee_txt}"
                    )
                    if loc.get("snippet"):
                        lines.append("")
                        lines.append(fenced_code_block(_truncate_text(loc["snippet"], 400), "javascript"))

            # Latest HTTP sample
            records = detail.get("records") or []
            if include_http_samples and records:
                rec = records[0]
                req_hdrs = rec.get("wire_request_headers") or rec.get("request_headers") or {}
                req_block = (
                    f"{rec['method']} {rec['url']}\n"
                    f"{_format_headers_text(req_hdrs, mask_sensitive=mask_sensitive)}"
                )
                if rec.get("request_body"):
                    req_block += f"\n\n{_truncate_text(str(rec['request_body']), 1500)}"
                resp_block = (
                    f"HTTP {rec.get('status') if rec.get('status') is not None else '-'}\n"
                    f"{_format_headers_text(rec.get('response_headers') or {}, mask_sensitive=mask_sensitive)}"
                )
                if rec.get("response_body"):
                    resp_block += f"\n\n{_truncate_text(str(rec['response_body']), 1500)}"
                lines.extend(["", "**최신 HTTP 요청 요약:**", "", fenced_code_block(req_block, "http")])
                lines.extend(["", "**최신 HTTP 응답 요약:**", "", fenced_code_block(resp_block, "http")])
            lines.append("")

    if include_audit:
        ignored_note = f" · 오탐 무시 {audit_ignored_total}건 제외" if audit_ignored_total > 0 else ""
        lines.extend(["---", "", f"## 4. 패시브 보안 감사 결과 ({len(audit_findings)}건{ignored_note})", ""])
        if not audit_findings:
            lines.append("_저장된 패시브 보안 감사 탐지 결과가 없습니다._")
        else:
            lines.extend(
                [
                    "| 심각도 | 카테고리 | 규칙 | 대상 URL | 라인 |",
                    "| --- | --- | --- | --- | ---: |",
                ]
            )
            for f in audit_findings[:100]:
                conf_mark = " (확정)" if f.get("triage_status") == "confirmed" else ""
                lines.append(
                    "| `{sev}`{conf} | `{cat}` | `{rule}` | {target} | L{line}:{col} |".format(
                        sev=str(f.get("severity") or "info").upper(),
                        conf=conf_mark,
                        cat=safe_md_cell(f.get("category"), 24),
                        rule=safe_md_cell(f.get("rule_id"), 48),
                        target=safe_md_cell(f.get("target_url"), 90),
                        line=int(f.get("line") or 1),
                        col=int(f.get("col") or 0),
                    )
                )
            lines.append("")
            for f_idx, f in enumerate(audit_findings[:60], start=1):
                sev_u = str(f.get("severity") or "info").upper()
                conf_prefix = "[확정] " if f.get("triage_status") == "confirmed" else ""
                lines.append(f"### 4.{f_idx}. {conf_prefix}[{sev_u}] {f.get('title')}")
                lines.append("")
                lines.append(
                    f"- **규칙 / 엔진**: `{f.get('rule_id')}` (`{f.get('engine')}`) · **대상**: `{f.get('target_url')}` (L{f.get('line')}:{f.get('col')})"
                )
                if f.get("triage_note"):
                    lines.append(f"> **분석 메모**: {f['triage_note']}")
                if f.get("masked_value"):
                    lines.append(f"- **식별값(마스킹)**: `{f['masked_value']}`")
                if f.get("detail"):
                    lines.append(f"- **설명**: {f['detail']}")
                if f.get("snippet"):
                    lines.extend(["", fenced_code_block(_truncate_text(str(f["snippet"]), 600), "")])
                meta = f.get("metadata") or {}
                if f.get("category") == "jwt" and isinstance(meta, dict) and meta.get("payload"):
                    jwt_json = json.dumps(
                        {"alg": meta.get("alg"), "header": meta.get("header"), "payload": meta.get("payload")},
                        ensure_ascii=False,
                        indent=2,
                    )
                    lines.extend(["", fenced_code_block(jwt_json, "json")])
                lines.append("")
            if len(audit_findings) > 60:
                lines.append(f"_요약 표는 최대 100건, 상세 증적은 전체 {len(audit_findings)}건 중 상위 60건만 표시합니다._")
                lines.append("")

    markdown = "\n".join(lines).rstrip() + "\n"
    return {
        "markdown": markdown,
        "stats": {
            "project_id": project_id,
            "site_count": len(target_sites),
            "routes_total": len(visible_routes),
            "routes_included": len(selected_routes),
            "uninvoked_count": uninvoked_count,
            "audit_total": len(audit_findings),
            "audit_confirmed_total": audit_confirmed_total,
            "audit_ignored_total": audit_ignored_total,
            "audit_by_severity": audit_sev_totals,
            "scope": norm_scope,
            "mask_sensitive": mask_sensitive,
        },
    }
