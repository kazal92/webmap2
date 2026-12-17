"""Tests for launcher Node dependency checks and JS parser missing-module hints."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.app import launcher
from backend.app.analyzers import js_parser


def _create_pkg(root: Path, pkg: str) -> None:
    pkg_dir = root / "node_modules" / Path(*pkg.split("/"))
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "package.json").write_text(f'{{"name": "{pkg}"}}', encoding="utf-8")


def test_find_missing_node_packages(tmp_path: Path) -> None:
    assert launcher.find_missing_node_packages(tmp_path) == list(launcher.REQUIRED_NODE_PACKAGES)

    for pkg in launcher.REQUIRED_NODE_PACKAGES[:2]:
        _create_pkg(tmp_path, pkg)
    assert launcher.find_missing_node_packages(tmp_path) == list(launcher.REQUIRED_NODE_PACKAGES[2:])

    for pkg in launcher.REQUIRED_NODE_PACKAGES[2:]:
        _create_pkg(tmp_path, pkg)
    assert launcher.find_missing_node_packages(tmp_path) == []


def test_ensure_node_dependencies_auto_install_success(tmp_path: Path, monkeypatch, capsys) -> None:
    (tmp_path / "package.json").write_text('{"name":"test"}', encoding="utf-8")
    calls: list[tuple[list[str], str]] = []

    def fake_run(cmd, *, cwd=None, check=False):
        calls.append((list(cmd), str(cwd)))
        for pkg in launcher.REQUIRED_NODE_PACKAGES:
            _create_pkg(tmp_path, pkg)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(launcher, "resolve_npm_bin", lambda: "npm")
    monkeypatch.setattr(launcher.subprocess, "run", fake_run)

    remaining = launcher.ensure_node_dependencies(tmp_path, auto_install=True)
    assert remaining == []
    assert calls == [(["npm", "install"], str(tmp_path))]
    out = capsys.readouterr().out
    assert "npm install을 자동 실행" in out


def test_ensure_node_dependencies_no_auto_install_warns(tmp_path: Path, monkeypatch, capsys) -> None:
    (tmp_path / "package.json").write_text('{"name":"test"}', encoding="utf-8")
    ran = False

    def fail_if_called(*args, **kwargs):
        nonlocal ran
        ran = True
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(launcher.subprocess, "run", fail_if_called)

    remaining = launcher.ensure_node_dependencies(tmp_path, auto_install=False)
    assert remaining == list(launcher.REQUIRED_NODE_PACKAGES)
    assert ran is False
    out = capsys.readouterr().out
    assert "npm install" in out
    assert "@babel/parser" in out


def test_launcher_check_fails_when_node_packages_missing(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(launcher, "BACKEND_ROOT", tmp_path)
    monkeypatch.setattr(launcher, "PRISM_ROOT", tmp_path / "node_modules" / "prismjs")
    monkeypatch.setattr(launcher, "CYTOSCAPE_ROOT", tmp_path / "node_modules" / "cytoscape")
    monkeypatch.setattr(launcher.shutil, "which", lambda _bin: "node")

    rc = launcher.main(["--check"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "node_packages: MISSING" in out
    assert "@babel/parser" in out


def test_js_parser_missing_babel_hint(monkeypatch) -> None:
    def fake_run(*args, **kwargs):
        return SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="Error: Cannot find module '@babel/parser'\nRequire stack:\n- js-analysis.cjs",
        )

    monkeypatch.setattr(js_parser.subprocess, "run", fake_run)

    with pytest.raises(RuntimeError) as exc_info:
        js_parser.analyze_js_code("const x = 1;", url="https://example.com/app.js")
    msg = str(exc_info.value)
    assert "Cannot find module '@babel/parser'" in msg
    assert "npm install" in msg
