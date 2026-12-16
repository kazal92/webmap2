"""Pytest fixtures for isolated WebMap2 backend testing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from backend.app.launcher_config import AnalysisConfig, AppConfig, ServerConfig, StorageConfig
from backend.app.main import create_app

VALID_EXT_ORIGIN = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
UI_SYNC_HEADERS = {"x-webmap-action": "sync"}
UI_REVIEW_HEADERS = {"x-webmap-action": "review"}


@pytest.fixture()
def isolated_projects_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    projects_dir = tmp_path / "projects"
    projects_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("WEBMAP_CHROME_PROJECTS", str(projects_dir))
    monkeypatch.setenv("WEBMAP_ALLOW_TEST_HOST", "1")
    return projects_dir


@pytest.fixture()
def make_app(isolated_projects_dir: Path):
    def _factory(max_js_url_strings: int = 2000):
        cfg = AppConfig(
            server=ServerConfig(host="127.0.0.1", port=9000),
            storage=StorageConfig(projects_dir=isolated_projects_dir),
            analysis=AnalysisConfig(
                node_bin="node",
                timeout_sec=20,
                max_body_bytes=5 * 1024 * 1024,
                max_js_url_strings=max_js_url_strings,
            ),
            allow_test_host=True,
        )
        return create_app(cfg)

    return _factory


@pytest.fixture()
def client(make_app) -> TestClient:
    app = make_app()
    with TestClient(app) as tc:
        yield tc


def create_session(
    client: TestClient,
    *,
    project_id: str = "default",
    scope_origin: str = "https://app.example.co.kr",
    include_subdomains: bool = True,
) -> dict[str, Any]:
    resp = client.post(
        "/api/v1/chrome/sessions",
        headers=UI_SYNC_HEADERS,
        json={
            "project_id": project_id,
            "scope_origin": scope_origin,
            "include_subdomains": include_subdomains,
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["session"]


def post_capture_record(
    client: TestClient,
    session: dict[str, Any],
    payload: dict[str, Any],
    *,
    origin: str = VALID_EXT_ORIGIN,
    token: str | None = None,
):
    return client.post(
        f"/api/v1/chrome/capture/{session['id']}/record",
        headers={
            "Origin": origin,
            "X-WebMap-Browser-Token": token if token is not None else session["browser_token"],
        },
        json=payload,
    )
