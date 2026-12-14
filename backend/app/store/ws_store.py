"""WebSocket and Server-Sent Events (SSE) frame persistence and query helpers."""

from __future__ import annotations

import sqlite3
import uuid
from typing import Any

from .sqlite_base import utc_now_iso


def insert_ws_frame(
    conn: sqlite3.Connection,
    *,
    site_id: str,
    session_id: str | None,
    connection_id: str,
    url: str,
    protocol: str = "ws",
    direction: str = "received",
    opcode: int = 1,
    event_type: str = "",
    payload: str = "",
    payload_truncated: bool = False,
    timestamp_iso: str = "",
) -> str:
    frame_id = uuid.uuid4().hex
    now = utc_now_iso()
    clean_proto = "sse" if protocol == "sse" else "ws"
    clean_dir = "sent" if direction == "sent" else "received"
    raw_payload = payload or ""
    conn.execute(
        """
        INSERT INTO chrome_ws_frames(
            id, site_id, session_id, connection_id, url, protocol, direction,
            opcode, event_type, payload, payload_size, payload_truncated,
            timestamp_iso, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            frame_id,
            site_id,
            session_id,
            connection_id or "default",
            url,
            clean_proto,
            clean_dir,
            int(opcode),
            event_type or "",
            raw_payload,
            len(raw_payload.encode("utf-8", errors="replace")),
            1 if payload_truncated else 0,
            timestamp_iso or now,
            now,
        ),
    )
    return frame_id


def list_ws_connections(conn: sqlite3.Connection, site_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT
            connection_id,
            url,
            protocol,
            COUNT(*) AS frame_count,
            SUM(CASE WHEN direction = 'sent' THEN 1 ELSE 0 END) AS sent_count,
            SUM(CASE WHEN direction = 'received' THEN 1 ELSE 0 END) AS received_count,
            MIN(created_at) AS first_seen_at,
            MAX(created_at) AS last_seen_at
        FROM chrome_ws_frames
        WHERE site_id = ?
        GROUP BY connection_id, url, protocol
        ORDER BY last_seen_at DESC
        """,
        (site_id,),
    ).fetchall()
    return [
        {
            "connection_id": r["connection_id"],
            "url": r["url"],
            "protocol": r["protocol"],
            "frame_count": int(r["frame_count"]),
            "sent_count": int(r["sent_count"] or 0),
            "received_count": int(r["received_count"] or 0),
            "first_seen_at": r["first_seen_at"],
            "last_seen_at": r["last_seen_at"],
        }
        for r in rows
    ]


def list_ws_frames(
    conn: sqlite3.Connection,
    site_id: str,
    *,
    connection_id: str = "",
    protocol: str = "",
    direction: str = "",
    search: str = "",
    limit: int = 500,
    offset: int = 0,
) -> list[dict[str, Any]]:
    clauses = ["site_id = ?"]
    args: list[Any] = [site_id]

    if connection_id.strip():
        clauses.append("connection_id = ?")
        args.append(connection_id.strip())
    if protocol.strip().lower() in {"ws", "sse"}:
        clauses.append("protocol = ?")
        args.append(protocol.strip().lower())
    if direction.strip().lower() in {"sent", "received"}:
        clauses.append("direction = ?")
        args.append(direction.strip().lower())
    if search.strip():
        like = f"%{search.strip()}%"
        clauses.append("(payload LIKE ? OR url LIKE ? OR event_type LIKE ?)")
        args.extend([like, like, like])

    where_sql = " AND ".join(clauses)
    rows = conn.execute(
        f"""
        SELECT * FROM chrome_ws_frames
        WHERE {where_sql}
        ORDER BY created_at ASC, rowid ASC
        LIMIT ? OFFSET ?
        """,
        [*args, max(1, min(limit, 2000)), max(0, offset)],
    ).fetchall()
    return [
        {
            "id": r["id"],
            "site_id": r["site_id"],
            "session_id": r["session_id"],
            "connection_id": r["connection_id"],
            "url": r["url"],
            "protocol": r["protocol"],
            "direction": r["direction"],
            "opcode": int(r["opcode"]),
            "event_type": r["event_type"],
            "payload": r["payload"],
            "payload_size": int(r["payload_size"]),
            "payload_truncated": bool(r["payload_truncated"]),
            "timestamp_iso": r["timestamp_iso"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]
