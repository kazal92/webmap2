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


def list_findings(
    conn: sqlite3.Connection,
    site_id: str,
    *,
    category: str = "",
    severity: str = "",
    search: str = "",
    include_vendor: bool = False,
    limit: int = 500,
) -> list[dict[str, Any]]:
    clauses = ["site_id = ?"]
    args: list[Any] = [site_id]

    if not include_vendor:
        clauses.append("is_vendor = 0")
    if category.strip() and category.strip().lower() != "all":
        clauses.append("category = ?")
        args.append(category.strip().lower())
    if severity.strip() and severity.strip().lower() != "all":
        clauses.append("severity = ?")
        args.append(severity.strip().lower())
    if search.strip():
        like = f"%{search.strip()}%"
        clauses.append(
            "(title LIKE ? OR detail LIKE ? OR rule_id LIKE ? OR target_url LIKE ? OR snippet LIKE ? OR masked_value LIKE ?)"
        )
        args.extend([like, like, like, like, like, like])

    where_sql = " AND ".join(clauses)
    rows = conn.execute(
        f"""
        SELECT *,
            CASE severity
                WHEN 'critical' THEN 0
                WHEN 'high' THEN 1
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 3
                ELSE 4
            END AS sev_rank
        FROM chrome_audit_findings
        WHERE {where_sql}
        ORDER BY sev_rank ASC, category ASC, target_url ASC, line ASC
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
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def summarize_findings(
    conn: sqlite3.Connection,
    site_id: str,
    *,
    include_vendor: bool = False,
) -> dict[str, Any]:
    vendor_clause = "" if include_vendor else "AND is_vendor = 0"
    sev_rows = conn.execute(
        f"""
        SELECT severity, COUNT(*) AS cnt
        FROM chrome_audit_findings
        WHERE site_id = ? {vendor_clause}
        GROUP BY severity
        """,
        (site_id,),
    ).fetchall()
    cat_rows = conn.execute(
        f"""
        SELECT category, COUNT(*) AS cnt
        FROM chrome_audit_findings
        WHERE site_id = ? {vendor_clause}
        GROUP BY category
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
    return {"total": total, "by_severity": by_severity, "by_category": by_category}
