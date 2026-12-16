"""SQLite persistence and query helpers for passive security audit findings."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from typing import Any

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
