"""Configuration loader for WebMap2 (TOML + environment overrides)."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = REPO_ROOT / "backend"
WEB_ROOT = BACKEND_ROOT / "web"
PRISM_ROOT = BACKEND_ROOT / "node_modules" / "prismjs"
CYTOSCAPE_ROOT = BACKEND_ROOT / "node_modules" / "cytoscape"


@dataclass(slots=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 9000


@dataclass(slots=True)
class StorageConfig:
    projects_dir: Path = field(default_factory=lambda: REPO_ROOT / "projects")


@dataclass(slots=True)
class AnalysisConfig:
    node_bin: str = "node"
    timeout_sec: int = 20
    max_body_bytes: int = 5 * 1024 * 1024
    max_js_url_strings: int = 2000


@dataclass(slots=True)
class AppConfig:
    server: ServerConfig = field(default_factory=ServerConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    analysis: AnalysisConfig = field(default_factory=AnalysisConfig)
    config_path: Path | None = None
    allow_test_host: bool = False


def _resolve_projects_dir(raw_value: str | Path, base_dir: Path) -> Path:
    path = Path(raw_value).expanduser()
    if not path.is_absolute():
        path = (base_dir / path).resolve()
    return path


def load_config(config_path: str | Path | None = None) -> AppConfig:
    """Load configuration from TOML (`WEBMAP_CONFIG`) and environment variables."""
    env_cfg = os.environ.get("WEBMAP_CONFIG", "").strip()
    chosen_path: Path | None = None
    if config_path is not None:
        chosen_path = Path(config_path).expanduser().resolve()
    elif env_cfg:
        chosen_path = Path(env_cfg).expanduser().resolve()
    elif (REPO_ROOT / "config.toml").is_file():
        chosen_path = (REPO_ROOT / "config.toml").resolve()

    data: dict = {}
    base_dir = REPO_ROOT
    if chosen_path and chosen_path.is_file():
        base_dir = chosen_path.parent
        with chosen_path.open("rb") as fh:
            loaded = tomllib.load(fh)
        if isinstance(loaded, dict):
            data = loaded

    server_raw = data.get("server", {}) if isinstance(data.get("server"), dict) else {}
    storage_raw = data.get("storage", {}) if isinstance(data.get("storage"), dict) else {}
    analysis_raw = data.get("analysis", {}) if isinstance(data.get("analysis"), dict) else {}

    host = str(os.environ.get("WEBMAP_HOST") or server_raw.get("host") or "127.0.0.1").strip()
    port_raw = os.environ.get("WEBMAP_PORT") or server_raw.get("port") or 9000
    port = int(port_raw)

    env_projects = os.environ.get("WEBMAP_CHROME_PROJECTS", "").strip()
    if env_projects:
        projects_dir = _resolve_projects_dir(env_projects, Path.cwd())
    else:
        raw_dir = storage_raw.get("projects_dir") or "./projects"
        projects_dir = _resolve_projects_dir(raw_dir, base_dir)

    node_bin = str(os.environ.get("WEBMAP_NODE_BIN") or analysis_raw.get("node_bin") or "node").strip()
    timeout_sec = int(analysis_raw.get("timeout_sec") or 20)
    max_body_bytes = int(analysis_raw.get("max_body_bytes") or (5 * 1024 * 1024))
    raw_max_str = analysis_raw.get("max_js_url_strings")
    if raw_max_str is None:
        max_js_url_strings = 2000
    else:
        parsed_max_str = int(raw_max_str)
        max_js_url_strings = 0 if parsed_max_str == 0 else max(10, parsed_max_str)

    return AppConfig(
        server=ServerConfig(host=host, port=port),
        storage=StorageConfig(projects_dir=projects_dir),
        analysis=AnalysisConfig(
            node_bin=node_bin,
            timeout_sec=max(1, timeout_sec),
            max_body_bytes=max(1024, max_body_bytes),
            max_js_url_strings=max_js_url_strings,
        ),
        config_path=chosen_path if chosen_path and chosen_path.is_file() else None,
        allow_test_host=os.environ.get("WEBMAP_ALLOW_TEST_HOST", "").strip() == "1",
    )
