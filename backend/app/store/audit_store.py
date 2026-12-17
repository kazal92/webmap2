"""SQLite persistence and query helpers for passive security audit findings."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from typing import Any

from ..analyzers.resources import is_vendor_script
from .sqlite_base import utc_now_iso

SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

VALID_TRIAGE_STATUSES: tuple[str, ...] = ("open", "confirmed", "ignored")


def _json_loads(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return fallback


def compute_finding_fingerprint(
    *,
    site_id: str,
    category: str,
    rule_id: str,
    target_kind: str,
    target_id: str,
    start_offset: int,
    masked_value: str,
    fingerprint_hint: str = "",
) -> str:
    if fingerprint_hint:
        raw = f"{site_id}|{category}|{rule_id}|{fingerprint_hint}"
    else:
        raw = f"{site_id}|{category}|{rule_id}|{target_kind}|{target_id}|{int(start_offset)}|{masked_value}"
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:32]


def upsert_finding(
    conn: sqlite3.Connection,
    *,
    site_id: str,
    category: str,
    rule_id: str,
    severity: str,
    title: str,
    detail: str = "",
    target_kind: str = "record",
    target_id: str = "",
    target_url: str = "",
    is_vendor: bool = False,
    line: int = 1,
    col: int = 0,
    start_offset: int = 0,
    end_offset: int = 0,
    snippet: str = "",
    masked_value: str = "",
    engine: str = "builtin",
    metadata: dict[str, Any] | None = None,
    fingerprint_hint: str = "",
) -> str:
    clean_sev = severity.lower() if severity and severity.lower() in SEVERITY_ORDER else "info"
    fp = compute_finding_fingerprint(
        site_id=site_id,
        category=category,
        rule_id=rule_id,
        target_kind=target_kind,
        target_id=target_id,
        start_offset=start_offset,
        masked_value=masked_value,
        fingerprint_hint=fingerprint_hint,
    )
    existing = conn.execute(
        "SELECT id FROM chrome_audit_findings WHERE site_id = ? AND fingerprint = ?",
        (site_id, fp),
    ).fetchone()
    now = utc_now_iso()
    meta_json = json.dumps(metadata or {}, ensure_ascii=False)
    if existing:
        fid = str(existing["id"])
        conn.execute(
            """
            UPDATE chrome_audit_findings
            SET severity = ?, title = ?, detail = ?, target_url = ?, is_vendor = ?,
                line = ?, col = ?, start_offset = ?, end_offset = ?,
                snippet = ?, masked_value = ?, engine = ?, metadata_json = ?
            WHERE id = ?
            """,
            (
                clean_sev,
                title[:240],
                detail[:1000],
                target_url[:512],
                1 if is_vendor else 0,
                int(line),
                int(col),
                int(start_offset),
                int(end_offset),
                snippet[:400],
                masked_value[:240],
                engine[:64],
                meta_json,
                fid,
            ),
        )
        return fid

    fid = uuid.uuid4().hex
    conn.execute(
        """
        INSERT INTO chrome_audit_findings(
            id, site_id, category, rule_id, severity, title, detail,
            target_kind, target_id, target_url, is_vendor,
            line, col, start_offset, end_offset, snippet, masked_value,
            engine, metadata_json, fingerprint, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            fid,
            site_id,
            category,
            rule_id,
            clean_sev,
            title[:240],
            detail[:1000],
            target_kind,
            target_id,
            target_url[:512],
            1 if is_vendor else 0,
            int(line),
            int(col),
            int(start_offset),
            int(end_offset),
            snippet[:400],
            masked_value[:240],
            engine[:64],
            meta_json,
            fp,
            now,
        ),
    )
    return fid


def clear_site_findings(
    conn: sqlite3.Connection,
    site_id: str,
    *,
    categories: list[str] | None = None,
) -> None:
    if categories:
        placeholders = ",".join("?" for _ in categories)
        conn.execute(
            f"DELETE FROM chrome_audit_findings WHERE site_id = ? AND category IN ({placeholders})",
            [site_id, *categories],
        )
    else:
        conn.execute("DELETE FROM chrome_audit_findings WHERE site_id = ?", (site_id,))


def clear_target_findings(
    conn: sqlite3.Connection,
    site_id: str,
    target_kind: str,
    target_id: str,
    *,
    category: str | None = None,
) -> None:
    if category:
        conn.execute(
            """
            DELETE FROM chrome_audit_findings
            WHERE site_id = ? AND target_kind = ? AND target_id = ? AND category = ?
            """,
            (site_id, target_kind, target_id, category),
        )
    else:
        conn.execute(
            "DELETE FROM chrome_audit_findings WHERE site_id = ? AND target_kind = ? AND target_id = ?",
            (site_id, target_kind, target_id),
        )


def set_finding_triage(
    conn: sqlite3.Connection,
    site_id: str,
    finding_id: str,
    *,
    status: str,
    note: str | None = None,
) -> dict[str, Any] | None:
    clean_status = str(status or "open").strip().lower()
    if clean_status not in VALID_TRIAGE_STATUSES:
        raise ValueError(f"Invalid audit triage status: {status}")

    row = conn.execute(
        "SELECT id, fingerprint FROM chrome_audit_findings WHERE site_id = ? AND id = ?",
        (site_id, finding_id),
    ).fetchone()
    if not row:
        return None
    fp = str(row["fingerprint"])

    if note is None:
        prev = conn.execute(
            "SELECT note FROM chrome_audit_triage WHERE site_id = ? AND fingerprint = ?",
            (site_id, fp),
        ).fetchone()
        clean_note = str(prev["note"] or "").strip()[:1000] if prev else ""
    else:
        clean_note = str(note).strip()[:1000]

    now = utc_now_iso()
    if clean_status == "open" and not clean_note:
        conn.execute(
            "DELETE FROM chrome_audit_triage WHERE site_id = ? AND fingerprint = ?",
            (site_id, fp),
        )
    else:
        conn.execute(
            """
            INSERT INTO chrome_audit_triage(site_id, fingerprint, status, note, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(site_id, fingerprint) DO UPDATE SET
                status = excluded.status,
                note = excluded.note,
                updated_at = excluded.updated_at
            """,
            (site_id, fp, clean_status, clean_note, now),
        )

    return {
        "finding_id": finding_id,
        "fingerprint": fp,
        "triage_status": clean_status,
        "triage_note": clean_note,
        "updated_at": now,
    }


def list_findings(
    conn: sqlite3.Connection,
    site_id: str,
    *,
    category: str = "",
    severity: str = "",
    search: str = "",
    include_vendor: bool = False,
    include_ignored: bool = False,
    triage_status: str = "",
    limit: int = 500,
) -> list[dict[str, Any]]:
    clauses = ["f.site_id = ?"]
    args: list[Any] = [site_id]

    if not include_vendor:
        clauses.append("f.is_vendor = 0")
    if category.strip() and category.strip().lower() != "all":
        clauses.append("f.category = ?")
        args.append(category.strip().lower())
    if severity.strip() and severity.strip().lower() != "all":
        clauses.append("f.severity = ?")
        args.append(severity.strip().lower())

    norm_triage = str(triage_status or "").strip().lower()
    if norm_triage in VALID_TRIAGE_STATUSES:
        clauses.append("COALESCE(t.status, 'open') = ?")
        args.append(norm_triage)
    elif not include_ignored:
        clauses.append("COALESCE(t.status, 'open') != 'ignored'")

    if search.strip():
        like = f"%{search.strip()}%"
        clauses.append(
            "(f.title LIKE ? OR f.detail LIKE ? OR f.rule_id LIKE ? OR f.target_url LIKE ? OR f.snippet LIKE ? OR f.masked_value LIKE ?)"
        )
        args.extend([like, like, like, like, like, like])

    where_sql = " AND ".join(clauses)
    rows = conn.execute(
        f"""
        SELECT f.*,
            COALESCE(t.status, 'open') AS triage_status,
            COALESCE(t.note, '') AS triage_note,
            CASE f.severity
                WHEN 'critical' THEN 0
                WHEN 'high' THEN 1
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 3
                ELSE 4
            END AS sev_rank
        FROM chrome_audit_findings f
        LEFT JOIN chrome_audit_triage t
            ON t.site_id = f.site_id AND t.fingerprint = f.fingerprint
        WHERE {where_sql}
        ORDER BY
            CASE WHEN COALESCE(t.status, 'open') = 'ignored' THEN 1 ELSE 0 END ASC,
            sev_rank ASC,
            f.category ASC,
            f.target_url ASC,
            f.line ASC
        LIMIT ?
        """,
        [*args, max(1, min(limit, 2000))],
    ).fetchall()

    return [
        {
            "id": r["id"],
            "site_id": r["site_id"],
            "category": r["category"],
            "rule_id": r["rule_id"],
            "severity": r["severity"],
            "title": r["title"],
            "detail": r["detail"],
            "target_kind": r["target_kind"],
            "target_id": r["target_id"],
            "target_url": r["target_url"],
            "is_vendor": bool(r["is_vendor"]),
            "line": int(r["line"]),
            "col": int(r["col"]),
            "start_offset": int(r["start_offset"]),
            "end_offset": int(r["end_offset"]),
            "snippet": r["snippet"],
            "masked_value": r["masked_value"],
            "engine": r["engine"],
            "metadata": _json_loads(r["metadata_json"], {}),
            "fingerprint": str(r["fingerprint"] or ""),
            "triage_status": str(r["triage_status"] or "open"),
            "triage_note": str(r["triage_note"] or ""),
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def summarize_findings(
    conn: sqlite3.Connection,
    site_id: str,
    *,
    include_vendor: bool = False,
    include_ignored: bool = False,
) -> dict[str, Any]:
    vendor_clause = "" if include_vendor else "AND f.is_vendor = 0"
    active_clause = "" if include_ignored else "AND COALESCE(t.status, 'open') != 'ignored'"
    sev_rows = conn.execute(
        f"""
        SELECT f.severity, COUNT(*) AS cnt
        FROM chrome_audit_findings f
        LEFT JOIN chrome_audit_triage t
            ON t.site_id = f.site_id AND t.fingerprint = f.fingerprint
        WHERE f.site_id = ? {vendor_clause} {active_clause}
        GROUP BY f.severity
        """,
        (site_id,),
    ).fetchall()
    cat_rows = conn.execute(
        f"""
        SELECT f.category, COUNT(*) AS cnt
        FROM chrome_audit_findings f
        LEFT JOIN chrome_audit_triage t
            ON t.site_id = f.site_id AND t.fingerprint = f.fingerprint
        WHERE f.site_id = ? {vendor_clause} {active_clause}
        GROUP BY f.category
        """,
        (site_id,),
    ).fetchall()
    triage_rows = conn.execute(
        f"""
        SELECT COALESCE(t.status, 'open') AS triage_status, COUNT(*) AS cnt
        FROM chrome_audit_findings f
        LEFT JOIN chrome_audit_triage t
            ON t.site_id = f.site_id AND t.fingerprint = f.fingerprint
        WHERE f.site_id = ? {vendor_clause}
        GROUP BY COALESCE(t.status, 'open')
        """,
        (site_id,),
    ).fetchall()

    by_severity = {k: 0 for k in SEVERITY_ORDER}
    total = 0
    for r in sev_rows:
        sev = str(r["severity"]).lower()
        cnt = int(r["cnt"])
        by_severity[sev] = cnt
        total += cnt

    by_category = {str(r["category"]): int(r["cnt"]) for r in cat_rows}
    by_triage = {k: 0 for k in VALID_TRIAGE_STATUSES}
    for r in triage_rows:
        st = str(r["triage_status"] or "open").lower()
        if st in by_triage:
            by_triage[st] = int(r["cnt"])
    return {
        "total": total,
        "by_severity": by_severity,
        "by_category": by_category,
        "by_triage": by_triage,
    }


def list_audit_targets(
    conn: sqlite3.Connection,
    site_id: str,
    *,
    include_vendor: bool = False,
) -> dict[str, Any]:
    """Return scannable audit targets (records, scripts, sourcemap sources) with per-target audit status & coverage."""
    vendor_clause = "" if include_vendor else "AND f.is_vendor = 0"
    finding_rows = conn.execute(
        f"""
        SELECT
            f.id,
            f.target_kind,
            f.target_id,
            f.severity,
            COALESCE(t.status, 'open') AS triage_status
        FROM chrome_audit_findings f
        LEFT JOIN chrome_audit_triage t
            ON t.site_id = f.site_id AND t.fingerprint = f.fingerprint
        WHERE f.site_id = ? {vendor_clause}
        ORDER BY f.created_at DESC
        """,
        (site_id,),
    ).fetchall()

    stats_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for fr in finding_rows:
        t_kind = str(fr["target_kind"] or "")
        t_id = str(fr["target_id"] or "")
        if not t_kind or not t_id:
            continue
        key = (t_kind, t_id)
        entry = stats_by_key.get(key)
        if entry is None:
            entry = {
                "finding_count": 0,
                "max_sev_rank": 99,
                "max_severity": "",
                "top_finding_id": "",
                "confirmed_count": 0,
                "ignored_count": 0,
            }
            stats_by_key[key] = entry
        t_stat = str(fr["triage_status"] or "open").lower()
        if t_stat == "ignored":
            entry["ignored_count"] += 1
            continue
        if t_stat == "confirmed":
            entry["confirmed_count"] += 1
        entry["finding_count"] += 1
        sev = str(fr["severity"] or "info").lower()
        rank = SEVERITY_ORDER.get(sev, 4)
        if rank < entry["max_sev_rank"]:
            entry["max_sev_rank"] = rank
            entry["max_severity"] = sev
            entry["top_finding_id"] = str(fr["id"])

    def _merge_stats(keys: list[tuple[str, str]]) -> dict[str, Any]:
        merged = {
            "finding_count": 0,
            "max_sev_rank": 99,
            "max_severity": "",
            "top_finding_id": "",
            "confirmed_count": 0,
            "ignored_count": 0,
        }
        for key in keys:
            st = stats_by_key.get(key)
            if not st:
                continue
            merged["finding_count"] += int(st["finding_count"] or 0)
            merged["confirmed_count"] += int(st["confirmed_count"] or 0)
            merged["ignored_count"] += int(st["ignored_count"] or 0)
            if int(st["finding_count"] or 0) > 0 and int(st["max_sev_rank"]) < merged["max_sev_rank"]:
                merged["max_sev_rank"] = int(st["max_sev_rank"])
                merged["max_severity"] = str(st["max_severity"] or "")
                merged["top_finding_id"] = str(st["top_finding_id"] or "")
        return merged

    targets: list[dict[str, Any]] = []
    by_kind = {
        "record": {"total": 0, "audited": 0},
        "script": {"total": 0, "audited": 0},
        "sourcemap_source": {"total": 0, "audited": 0},
    }
    last_audited_at = ""

    def _push_target(
        *,
        target_kind: str,
        target_id: str,
        label: str,
        target_url: str,
        audited_at: str,
        stat_keys: list[tuple[str, str]],
        is_vendor: bool = False,
        extra: dict[str, Any] | None = None,
    ) -> None:
        nonlocal last_audited_at
        st = _merge_stats(stat_keys)
        f_cnt = int(st.get("finding_count") or 0)
        aud_str = str(audited_at or "")
        if aud_str and aud_str > last_audited_at:
            last_audited_at = aud_str
        audit_status = "findings" if f_cnt > 0 else ("clean" if aud_str else "unaudited")
        if target_kind in by_kind:
            by_kind[target_kind]["total"] += 1
            if aud_str:
                by_kind[target_kind]["audited"] += 1
        item: dict[str, Any] = {
            "target_kind": target_kind,
            "target_id": target_id,
            "label": label,
            "target_url": target_url,
            "is_vendor": is_vendor,
            "audited_at": aud_str,
            "passive_audited": bool(aud_str),
            "audit_status": audit_status,
            "finding_count": f_cnt,
            "max_severity": str(st.get("max_severity") or ""),
            "top_finding_id": str(st.get("top_finding_id") or ""),
            "confirmed_count": int(st.get("confirmed_count") or 0),
            "ignored_count": int(st.get("ignored_count") or 0),
        }
        if extra:
            item.update(extra)
        targets.append(item)

    sc_rows = conn.execute(
        """
        SELECT id, url, path, source_kind, size_bytes, is_vendor, audited_at
        FROM chrome_scripts
        WHERE site_id = ?
        ORDER BY is_vendor ASC, updated_at DESC
        """,
        (site_id,),
    ).fetchall()
    all_script_urls: set[str] = set()
    for sc in sc_rows:
        u = str(sc["url"] or "")
        if u:
            all_script_urls.add(u)

    rec_rows = conn.execute(
        """
        SELECT id, method, url, path, query_string, status, mime_type, resource_type, audited_at, created_at
        FROM chrome_records
        WHERE site_id = ?
        ORDER BY created_at DESC, seq DESC
        LIMIT 1000
        """,
        (site_id,),
    ).fetchall()

    rec_ids_by_url: dict[str, list[str]] = {}
    pure_http_groups: dict[tuple[str, str], list[sqlite3.Row]] = {}
    for r in rec_rows:
        r_url = str(r["url"] or "")
        r_id = str(r["id"])
        if r_url:
            rec_ids_by_url.setdefault(r_url, []).append(r_id)
        if r_url in all_script_urls:
            continue
        method = str(r["method"] or "GET").upper()
        pure_http_groups.setdefault((method, r_url), []).append(r)

    for (method, _), grp in pure_http_groups.items():
        newest = grp[0]
        qs = f"?{newest['query_string']}" if newest["query_string"] else ""
        rec_ids = [str(x["id"]) for x in grp]
        max_audited = max((str(x["audited_at"] or "") for x in grp), default="")
        _push_target(
            target_kind="record",
            target_id=str(newest["id"]),
            label=f"{method} {newest['path']}{qs}",
            target_url=str(newest["url"] or ""),
            audited_at=max_audited,
            stat_keys=[("record", rid) for rid in rec_ids],
            is_vendor=False,
            extra={
                "method": method,
                "status": newest["status"],
                "mime_type": str(newest["mime_type"] or ""),
                "resource_type": str(newest["resource_type"] or ""),
                "capture_count": len(grp),
                "linked_record_ids": rec_ids,
            },
        )

    for sc in sc_rows:
        sc_url = str(sc["url"] or "")
        eff_vendor = bool(sc["is_vendor"]) or is_vendor_script(sc_url)
        if not include_vendor and eff_vendor:
            continue
        sc_id = str(sc["id"])
        linked_rec_ids = rec_ids_by_url.get(sc_url, [])
        stat_keys: list[tuple[str, str]] = [("script", sc_id)]
        for rid in linked_rec_ids:
            stat_keys.append(("record", rid))
        _push_target(
            target_kind="script",
            target_id=sc_id,
            label=str(sc["path"] or sc_url or ""),
            target_url=sc_url,
            audited_at=str(sc["audited_at"] or ""),
            stat_keys=stat_keys,
            is_vendor=eff_vendor,
            extra={
                "source_kind": str(sc["source_kind"] or "js"),
                "size_bytes": int(sc["size_bytes"] or 0),
                "linked_record_id": linked_rec_ids[0] if linked_rec_ids else "",
                "linked_record_ids": linked_rec_ids,
            },
        )

    sm_rows = conn.execute(
        """
        SELECT src.id, src.source_path, src.size_bytes, src.audited_at, sm.url AS sourcemap_url
        FROM chrome_sourcemap_sources src
        JOIN chrome_sourcemaps sm ON sm.id = src.sourcemap_id
        WHERE sm.site_id = ? AND src.is_node_modules = 0 AND src.has_content = 1
        ORDER BY sm.url ASC, src.source_path ASC
        """,
        (site_id,),
    ).fetchall()
    for sm in sm_rows:
        sm_id = str(sm["id"])
        sm_url = f"{sm['sourcemap_url']} -> {sm['source_path']}"
        _push_target(
            target_kind="sourcemap_source",
            target_id=sm_id,
            label=str(sm["source_path"] or ""),
            target_url=sm_url,
            audited_at=str(sm["audited_at"] or ""),
            stat_keys=[("sourcemap_source", sm_id)],
            is_vendor=False,
            extra={
                "size_bytes": int(sm["size_bytes"] or 0),
            },
        )

    def _sort_key(it: dict[str, Any]) -> tuple[int, int, int, str]:
        f_cnt = int(it["finding_count"] or 0)
        if f_cnt > 0:
            group_rank = 0
            sev_r = SEVERITY_ORDER.get(str(it["max_severity"] or "info"), 4)
        elif not it["audited_at"]:
            group_rank = 1
            sev_r = 99
        else:
            group_rank = 2
            sev_r = 99
        return (group_rank, sev_r, -f_cnt, str(it["target_url"] or ""))

    targets.sort(key=_sort_key)

    total_targets = len(targets)
    audited_cnt = sum(1 for t in targets if t["audited_at"])
    with_findings_cnt = sum(1 for t in targets if int(t["finding_count"] or 0) > 0)
    return {
        "targets": targets,
        "coverage": {
            "total": total_targets,
            "audited": audited_cnt,
            "unaudited": max(0, total_targets - audited_cnt),
            "with_findings": with_findings_cnt,
            "last_audited_at": last_audited_at,
            "by_kind": by_kind,
        },
    }
