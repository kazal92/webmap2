"""SQLite WAL connection helper and schema initialization."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

SCHEMA_VERSION = 10

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS project_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chrome_sites (
    id TEXT PRIMARY KEY,
    origin TEXT UNIQUE NOT NULL,
    site_domain TEXT NOT NULL,
    hidden INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chrome_records (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES chrome_sites(id) ON DELETE CASCADE,
    session_id TEXT,
    role_label TEXT NOT NULL DEFAULT '',
    seq INTEGER NOT NULL DEFAULT 0,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    path TEXT NOT NULL,
    path_template TEXT NOT NULL,
    query_string TEXT NOT NULL DEFAULT '',
    status INTEGER,
    mime_type TEXT NOT NULL DEFAULT '',
    resource_type TEXT NOT NULL DEFAULT '',
    request_headers_json TEXT NOT NULL DEFAULT '{}',
    wire_request_headers_json TEXT NOT NULL DEFAULT '{}',
    request_body TEXT NOT NULL DEFAULT '',
    response_headers_json TEXT NOT NULL DEFAULT '{}',
    response_body TEXT NOT NULL DEFAULT '',
    body_truncated INTEGER NOT NULL DEFAULT 0,
    redirect_chain_json TEXT NOT NULL DEFAULT '[]',
    initiator_url TEXT NOT NULL DEFAULT '',
    page_url TEXT NOT NULL DEFAULT '',
    menu_name TEXT NOT NULL DEFAULT '',
    trigger_label TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    duration_ms REAL NOT NULL DEFAULT 0,
    dedupe_key TEXT NOT NULL,
    audited_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chrome_scripts (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES chrome_sites(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    content TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    mime_type TEXT NOT NULL DEFAULT '',
    is_vendor INTEGER NOT NULL DEFAULT 0,
    analysis_status TEXT NOT NULL DEFAULT 'pending',
    analysis_limited INTEGER NOT NULL DEFAULT 0,
    analysis_json TEXT NOT NULL DEFAULT '{}',
    error_text TEXT NOT NULL DEFAULT '',
    audited_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(site_id, url, sha256)
);

CREATE TABLE IF NOT EXISTS chrome_routes (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES chrome_sites(id) ON DELETE CASCADE,
    path_template TEXT NOT NULL,
    method TEXT NOT NULL,
    has_http INTEGER NOT NULL DEFAULT 0,
    has_call INTEGER NOT NULL DEFAULT 0,
    has_template INTEGER NOT NULL DEFAULT 0,
    has_form INTEGER NOT NULL DEFAULT 0,
    has_string INTEGER NOT NULL DEFAULT 0,
    has_page INTEGER NOT NULL DEFAULT 0,
    last_status INTEGER,
    hit_count INTEGER NOT NULL DEFAULT 0,
    params_json TEXT NOT NULL DEFAULT '{}',
    tags_json TEXT NOT NULL DEFAULT '[]',
    manual_tags_json TEXT NOT NULL DEFAULT '[]',
    hidden INTEGER NOT NULL DEFAULT 0,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE(site_id, path_template, method)
);

CREATE TABLE IF NOT EXISTS chrome_locations (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES chrome_sites(id) ON DELETE CASCADE,
    route_id TEXT NOT NULL REFERENCES chrome_routes(id) ON DELETE CASCADE,
    script_id TEXT NOT NULL REFERENCES chrome_scripts(id) ON DELETE CASCADE,
    source_site_id TEXT NOT NULL REFERENCES chrome_sites(id) ON DELETE CASCADE,
    ref_kind TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    raw_target TEXT NOT NULL,
    resolved_url TEXT NOT NULL,
    line INTEGER NOT NULL DEFAULT 1,
    col INTEGER NOT NULL DEFAULT 0,
    end_line INTEGER NOT NULL DEFAULT 1,
    end_col INTEGER NOT NULL DEFAULT 0,
    start_offset INTEGER NOT NULL DEFAULT 0,
    end_offset INTEGER NOT NULL DEFAULT 0,
    snippet TEXT NOT NULL DEFAULT '',
    callee TEXT NOT NULL DEFAULT '',
    fields_json TEXT NOT NULL DEFAULT '[]',
    query_fields_json TEXT NOT NULL DEFAULT '[]',
    confidence TEXT NOT NULL DEFAULT 'medium',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chrome_reviews (
    route_id TEXT PRIMARY KEY REFERENCES chrome_routes(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'todo',
    priority TEXT NOT NULL DEFAULT 'normal',
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chrome_sourcemaps (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES chrome_sites(id) ON DELETE CASCADE,
    script_id TEXT REFERENCES chrome_scripts(id) ON DELETE SET NULL,
    url TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    file_name TEXT NOT NULL DEFAULT '',
    source_root TEXT NOT NULL DEFAULT '',
    source_count INTEGER NOT NULL DEFAULT 0,
    content_count INTEGER NOT NULL DEFAULT 0,
    raw_size_bytes INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(site_id, url, sha256)
);

CREATE TABLE IF NOT EXISTS chrome_sourcemap_sources (
    id TEXT PRIMARY KEY,
    sourcemap_id TEXT NOT NULL REFERENCES chrome_sourcemaps(id) ON DELETE CASCADE,
    source_path TEXT NOT NULL,
    is_node_modules INTEGER NOT NULL DEFAULT 0,
    has_content INTEGER NOT NULL DEFAULT 0,
    content TEXT NOT NULL DEFAULT '',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    audited_at TEXT NOT NULL DEFAULT '',
    UNIQUE(sourcemap_id, source_path)
);

CREATE TABLE IF NOT EXISTS chrome_ws_frames (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES chrome_sites(id) ON DELETE CASCADE,
    session_id TEXT,
    connection_id TEXT NOT NULL,
    url TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'ws',
    direction TEXT NOT NULL,
    opcode INTEGER NOT NULL DEFAULT 1,
    event_type TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL DEFAULT '',
    payload_size INTEGER NOT NULL DEFAULT 0,
    payload_truncated INTEGER NOT NULL DEFAULT 0,
    timestamp_iso TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chrome_audit_findings (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES chrome_sites(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL DEFAULT '',
    target_url TEXT NOT NULL DEFAULT '',
    is_vendor INTEGER NOT NULL DEFAULT 0,
    line INTEGER NOT NULL DEFAULT 1,
    col INTEGER NOT NULL DEFAULT 0,
    start_offset INTEGER NOT NULL DEFAULT 0,
    end_offset INTEGER NOT NULL DEFAULT 0,
    snippet TEXT NOT NULL DEFAULT '',
    masked_value TEXT NOT NULL DEFAULT '',
    engine TEXT NOT NULL DEFAULT 'builtin',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(site_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS chrome_audit_triage (
    site_id TEXT NOT NULL REFERENCES chrome_sites(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (site_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS chrome_pages (
    id TEXT PRIMARY KEY,
    site_id TEXT NOT NULL REFERENCES chrome_sites(id) ON DELETE CASCADE,
    page_path TEXT NOT NULL,
    sample_url TEXT NOT NULL DEFAULT '',
    menu_name TEXT NOT NULL DEFAULT '',
    custom_menu_name TEXT NOT NULL DEFAULT '',
    page_title TEXT NOT NULL DEFAULT '',
    heading TEXT NOT NULL DEFAULT '',
    breadcrumb_json TEXT NOT NULL DEFAULT '[]',
    visit_count INTEGER NOT NULL DEFAULT 1,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE(site_id, page_path)
);

CREATE TABLE IF NOT EXISTS chrome_page_routes (
    id TEXT PRIMARY KEY,
    page_id TEXT NOT NULL REFERENCES chrome_pages(id) ON DELETE CASCADE,
    route_id TEXT NOT NULL REFERENCES chrome_routes(id) ON DELETE CASCADE,
    route_site_id TEXT NOT NULL REFERENCES chrome_sites(id) ON DELETE CASCADE,
    trigger_label TEXT NOT NULL DEFAULT '',
    trigger_kind TEXT NOT NULL DEFAULT 'load',
    source_kind TEXT NOT NULL DEFAULT 'RUNTIME',
    hit_count INTEGER NOT NULL DEFAULT 1,
    last_status INTEGER,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE(page_id, route_id, trigger_label)
);

CREATE INDEX IF NOT EXISTS idx_records_site_created
    ON chrome_records(site_id, created_at);
CREATE INDEX IF NOT EXISTS idx_records_site_dedupe
    ON chrome_records(site_id, dedupe_key);
CREATE INDEX IF NOT EXISTS idx_scripts_site_url
    ON chrome_scripts(site_id, url);
CREATE INDEX IF NOT EXISTS idx_routes_site_hidden_path
    ON chrome_routes(site_id, hidden, path_template);
CREATE INDEX IF NOT EXISTS idx_locations_route
    ON chrome_locations(route_id);
CREATE INDEX IF NOT EXISTS idx_locations_script
    ON chrome_locations(script_id);
CREATE INDEX IF NOT EXISTS idx_sourcemaps_site
    ON chrome_sourcemaps(site_id, url);
CREATE INDEX IF NOT EXISTS idx_sm_sources_sm
    ON chrome_sourcemap_sources(sourcemap_id, is_node_modules, source_path);
CREATE INDEX IF NOT EXISTS idx_ws_frames_site_created
    ON chrome_ws_frames(site_id, created_at);
CREATE INDEX IF NOT EXISTS idx_ws_frames_conn
    ON chrome_ws_frames(site_id, connection_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_site_cat_sev
    ON chrome_audit_findings(site_id, category, severity);
CREATE INDEX IF NOT EXISTS idx_audit_site_target
    ON chrome_audit_findings(site_id, target_kind, target_id);
CREATE INDEX IF NOT EXISTS idx_pages_site_path
    ON chrome_pages(site_id, page_path);
CREATE INDEX IF NOT EXISTS idx_page_routes_page
    ON chrome_page_routes(page_id);
CREATE INDEX IF NOT EXISTS idx_page_routes_route
    ON chrome_page_routes(route_id);
"""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Idempotently migrate existing DBs to the latest schema version."""
    conn.executescript(SCHEMA_SQL)
    site_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(chrome_sites)").fetchall()}
    if "hidden" not in site_cols:
        conn.execute("ALTER TABLE chrome_sites ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0")
    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(chrome_routes)").fetchall()}
    if "manual_tags_json" not in cols:
        conn.execute("ALTER TABLE chrome_routes ADD COLUMN manual_tags_json TEXT NOT NULL DEFAULT '[]'")
    if "has_page" not in cols:
        conn.execute("ALTER TABLE chrome_routes ADD COLUMN has_page INTEGER NOT NULL DEFAULT 0")
    rec_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(chrome_records)").fetchall()}
    for col_name in ("page_url", "menu_name", "trigger_label", "audited_at", "role_label"):
        if col_name not in rec_cols:
            conn.execute(f"ALTER TABLE chrome_records ADD COLUMN {col_name} TEXT NOT NULL DEFAULT ''")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_records_site_role ON chrome_records(site_id, role_label, created_at)"
    )
    sc_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(chrome_scripts)").fetchall()}
    if "audited_at" not in sc_cols:
        conn.execute("ALTER TABLE chrome_scripts ADD COLUMN audited_at TEXT NOT NULL DEFAULT ''")
    sm_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(chrome_sourcemap_sources)").fetchall()}
    if "audited_at" not in sm_cols:
        conn.execute("ALTER TABLE chrome_sourcemap_sources ADD COLUMN audited_at TEXT NOT NULL DEFAULT ''")
    _backfill_audited_at(conn)
    _backfill_visited_pages_to_routes(conn)
    conn.execute(
        "INSERT OR REPLACE INTO project_meta(key, value) VALUES ('schema_version', ?)",
        (str(SCHEMA_VERSION),),
    )
    conn.commit()


def _backfill_audited_at(conn: sqlite3.Connection) -> None:
    """Populate audited_at for existing targets that already have passive audit findings."""
    conn.execute(
        """
        UPDATE chrome_records
        SET audited_at = COALESCE(
            (SELECT MAX(f.created_at) FROM chrome_audit_findings f
             WHERE f.site_id = chrome_records.site_id
               AND f.target_kind = 'record'
               AND f.target_id = chrome_records.id
               AND f.category != 'sast'),
            ''
        )
        WHERE audited_at = ''
          AND EXISTS (
              SELECT 1 FROM chrome_audit_findings f
              WHERE f.site_id = chrome_records.site_id
                AND f.target_kind = 'record'
                AND f.target_id = chrome_records.id
                AND f.category != 'sast'
          )
        """
    )
    conn.execute(
        """
        UPDATE chrome_scripts
        SET audited_at = COALESCE(
            (SELECT MAX(f.created_at) FROM chrome_audit_findings f
             WHERE f.site_id = chrome_scripts.site_id
               AND f.target_kind = 'script'
               AND f.target_id = chrome_scripts.id
               AND f.category != 'sast'),
            ''
        )
        WHERE audited_at = ''
          AND EXISTS (
              SELECT 1 FROM chrome_audit_findings f
              WHERE f.site_id = chrome_scripts.site_id
                AND f.target_kind = 'script'
                AND f.target_id = chrome_scripts.id
                AND f.category != 'sast'
          )
        """
    )
    conn.execute(
        """
        UPDATE chrome_sourcemap_sources
        SET audited_at = COALESCE(
            (SELECT MAX(f.created_at) FROM chrome_audit_findings f
             WHERE f.target_kind = 'sourcemap_source'
               AND f.target_id = chrome_sourcemap_sources.id
               AND f.category != 'sast'),
            ''
        )
        WHERE audited_at = ''
          AND EXISTS (
              SELECT 1 FROM chrome_audit_findings f
              WHERE f.target_kind = 'sourcemap_source'
                AND f.target_id = chrome_sourcemap_sources.id
                AND f.category != 'sast'
          )
        """
    )


def _backfill_visited_pages_to_routes(conn: sqlite3.Connection) -> None:
    """Idempotently sync visited chrome_pages rows into chrome_routes with has_page=1."""
    from ..analyzers.triage import AUTO_TRIAGE_TAG_CODES, compute_route_triage

    page_rows = conn.execute(
        "SELECT site_id, page_path, first_seen_at, last_seen_at FROM chrome_pages"
    ).fetchall()
    if not page_rows:
        return
    now = utc_now_iso()
    for p in page_rows:
        site_id = str(p["site_id"])
        page_path = str(p["page_path"] or "/").strip() or "/"
        existing = conn.execute(
            "SELECT * FROM chrome_routes WHERE site_id = ? AND path_template = ? AND method = 'GET'",
            (site_id, page_path),
        ).fetchone()
        if existing:
            if not existing["has_page"]:
                try:
                    params_obj = json.loads(existing["params_json"] or "{}")
                except json.JSONDecodeError:
                    params_obj = {}
                try:
                    existing_tags = json.loads(existing["tags_json"] or "[]")
                except json.JSONDecodeError:
                    existing_tags = []
                system_tags = {
                    str(t)
                    for t in existing_tags
                    if str(t).strip() and str(t) not in AUTO_TRIAGE_TAG_CODES
                }
                auto_tags, _ = compute_route_triage(
                    path_template=page_path,
                    method="GET",
                    has_http=bool(existing["has_http"]),
                    has_call=bool(existing["has_call"]),
                    has_template=bool(existing["has_template"]),
                    has_form=bool(existing["has_form"]),
                    has_string=bool(existing["has_string"]),
                    has_page=True,
                    last_status=existing["last_status"],
                    params=params_obj if isinstance(params_obj, dict) else {},
                )
                merged_tags = sorted(system_tags | set(auto_tags))
                conn.execute(
                    "UPDATE chrome_routes SET has_page = 1, tags_json = ? WHERE id = ?",
                    (json.dumps(merged_tags, ensure_ascii=False), str(existing["id"])),
                )
        else:
            auto_tags, _ = compute_route_triage(
                path_template=page_path,
                method="GET",
                has_http=False,
                has_call=False,
                has_template=False,
                has_form=False,
                has_string=False,
                has_page=True,
                last_status=None,
                params={},
            )
            first_seen = str(p["first_seen_at"] or now)
            last_seen = str(p["last_seen_at"] or first_seen)
            conn.execute(
                """
                INSERT INTO chrome_routes(
                    id, site_id, path_template, method,
                    has_http, has_call, has_template, has_form, has_string, has_page,
                    last_status, hit_count, params_json, tags_json, manual_tags_json,
                    hidden, first_seen_at, last_seen_at
                ) VALUES (?, ?, ?, 'GET', 0, 0, 0, 0, 0, 1, NULL, 0, '{}', ?, '[]', 0, ?, ?)
                """,
                (
                    uuid.uuid4().hex,
                    site_id,
                    page_path,
                    json.dumps(sorted(auto_tags), ensure_ascii=False),
                    first_seen,
                    last_seen,
                ),
            )


def open_db(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite connection configured with WAL, NORMAL sync, and busy_timeout=5000."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    has_meta = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='project_meta'"
    ).fetchone()
    if has_meta:
        ver_row = conn.execute(
            "SELECT value FROM project_meta WHERE key = 'schema_version'"
        ).fetchone()
        cur_ver = int(ver_row["value"]) if ver_row and str(ver_row["value"]).isdigit() else 1
        if cur_ver < SCHEMA_VERSION:
            ensure_schema(conn)
    return conn


def init_schema(conn: sqlite3.Connection, project_id: str, project_name: str) -> None:
    """Idempotently initialize WebMap2 project tables and metadata."""
    ensure_schema(conn)
    now = utc_now_iso()
    conn.execute(
        "INSERT OR IGNORE INTO project_meta(key, value) VALUES ('project_id', ?)",
        (project_id,),
    )
    conn.execute(
        "INSERT OR IGNORE INTO project_meta(key, value) VALUES ('project_name', ?)",
        (project_name,),
    )
    conn.execute(
        "INSERT OR IGNORE INTO project_meta(key, value) VALUES ('created_at', ?)",
        (now,),
    )
    conn.commit()


@contextmanager
def db_session(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Context manager that opens, commits/rolls back, and closes a SQLite connection."""
    conn = open_db(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
