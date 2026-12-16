"""Project-level SQLite database lifecycle and isolation management."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

from .sqlite_base import db_session, init_schema, open_db, utc_now_iso

_PROJECT_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


def validate_project_id(project_id: str) -> str:
    """Validate project slug to prevent path traversal."""
    clean = (project_id or "").strip()
    if not _PROJECT_ID_RE.match(clean):
        raise ValueError(
            "Project ID must match ^[a-zA-Z0-9_-]{1,64}$"
        )
    return clean


class ProjectStore:
    """Manages per-project SQLite database files under `projects_dir`."""

    def __init__(self, projects_dir: Path) -> None:
        self.projects_dir = Path(projects_dir).resolve()
        self.projects_dir.mkdir(parents=True, exist_ok=True)

    def db_path(self, project_id: str) -> Path:
        pid = validate_project_id(project_id)
        candidate = (self.projects_dir / f"{pid}.sqlite3").resolve()
        if candidate.parent != self.projects_dir:
            raise ValueError("Invalid project database path")
        return candidate

    def exists(self, project_id: str) -> bool:
        return self.db_path(project_id).is_file()

    def create_project(self, project_id: str, name: str | None = None) -> dict[str, Any]:
        pid = validate_project_id(project_id)
        display_name = (name or pid).strip() or pid
        path = self.db_path(pid)
        conn = open_db(path)
        try:
            init_schema(conn, pid, display_name)
            conn.execute(
                "INSERT OR REPLACE INTO project_meta(key, value) VALUES ('project_name', ?)",
                (display_name,),
            )
            conn.commit()
        finally:
            conn.close()
        return self.get_project(pid)

    def ensure_project(self, project_id: str = "default", name: str | None = None) -> dict[str, Any]:
        pid = validate_project_id(project_id)
        if not self.exists(pid):
            return self.create_project(pid, name or ("Default Project" if pid == "default" else pid))
        # Ensure schema is up to date
        with db_session(self.db_path(pid)) as conn:
            init_schema(conn, pid, name or pid)
        return self.get_project(pid)

    def get_project(self, project_id: str) -> dict[str, Any]:
        pid = validate_project_id(project_id)
        path = self.db_path(pid)
        if not path.is_file():
            raise FileNotFoundError(f"Project '{pid}' not found")
        with db_session(path) as conn:
            meta_rows = conn.execute("SELECT key, value FROM project_meta").fetchall()
            meta = {r["key"]: r["value"] for r in meta_rows}
            site_count = conn.execute("SELECT COUNT(*) FROM chrome_sites").fetchone()[0]
            route_count = conn.execute("SELECT COUNT(*) FROM chrome_routes").fetchone()[0]
            record_count = conn.execute("SELECT COUNT(*) FROM chrome_records").fetchone()[0]
            script_count = conn.execute("SELECT COUNT(*) FROM chrome_scripts").fetchone()[0]
        return {
            "id": pid,
            "name": meta.get("project_name", pid),
            "created_at": meta.get("created_at", utc_now_iso()),
            "schema_version": int(meta.get("schema_version", "1")),
            "counts": {
                "sites": site_count,
                "routes": route_count,
                "records": record_count,
                "scripts": script_count,
            },
        }

    def list_projects(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for path in sorted(self.projects_dir.glob("*.sqlite3")):
            pid = path.stem
            if not _PROJECT_ID_RE.match(pid):
                continue
            try:
                results.append(self.get_project(pid))
            except sqlite3.DatabaseError:
                continue
        return results

    def update_project(
        self,
        project_id: str,
        *,
        new_id: str | None = None,
        name: str | None = None,
    ) -> dict[str, Any]:
        old_id = validate_project_id(project_id)
        old_path = self.db_path(old_id)
        if not old_path.is_file():
            raise FileNotFoundError(f"Project '{old_id}' not found")

        target_id = (
            validate_project_id(new_id)
            if (new_id is not None and str(new_id).strip())
            else old_id
        )
        rename_needed = target_id != old_id
        target_path = self.db_path(target_id)

        if rename_needed:
            same_ci = old_id.lower() == target_id.lower()
            if not same_ci and target_path.exists():
                raise FileExistsError(f"Project '{target_id}' already exists")

            conn = open_db(old_path)
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                conn.commit()
            finally:
                conn.close()

            if same_ci:
                tmp_path = old_path.with_name(f".{old_id}.renaming.sqlite3")
                if tmp_path.exists():
                    tmp_path.unlink()
                old_path.rename(tmp_path)
                for suffix in ("-wal", "-shm"):
                    old_side = Path(f"{old_path}{suffix}")
                    tmp_side = Path(f"{tmp_path}{suffix}")
                    if tmp_side.exists():
                        tmp_side.unlink()
                    if old_side.exists():
                        old_side.rename(tmp_side)
                tmp_path.rename(target_path)
                for suffix in ("-wal", "-shm"):
                    tmp_side = Path(f"{tmp_path}{suffix}")
                    tgt_side = Path(f"{target_path}{suffix}")
                    if tmp_side.exists():
                        tmp_side.rename(tgt_side)
            else:
                old_path.rename(target_path)
                for suffix in ("-wal", "-shm"):
                    old_side = Path(f"{old_path}{suffix}")
                    if old_side.exists():
                        old_side.rename(Path(f"{target_path}{suffix}"))

            with db_session(target_path) as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO project_meta(key, value) VALUES ('project_id', ?)",
                    (target_id,),
                )

        if name is not None:
            eff_name = name.strip() or target_id
            with db_session(target_path) as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO project_meta(key, value) VALUES ('project_name', ?)",
                    (eff_name,),
                )

        return self.get_project(target_id)

    def delete_project(self, project_id: str) -> bool:
        pid = validate_project_id(project_id)
        path = self.db_path(pid)
        if not path.is_file():
            return False
        try:
            conn = open_db(path)
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                conn.commit()
            finally:
                conn.close()
        except sqlite3.DatabaseError:
            pass
        for suffix in ("", "-wal", "-shm"):
            target = Path(f"{path}{suffix}")
            if target.exists():
                target.unlink()
        return True
