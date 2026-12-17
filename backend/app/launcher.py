"""CLI launcher for WebMap2 local workbench."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Sequence

import uvicorn

from .launcher_config import BACKEND_ROOT, CYTOSCAPE_ROOT, PRISM_ROOT, WEB_ROOT, load_config

REQUIRED_NODE_PACKAGES = ("@babel/parser", "@babel/traverse", "cytoscape", "prismjs")


def find_missing_node_packages(backend_root: Path = BACKEND_ROOT) -> list[str]:
    """Return required Node package names missing from `backend/node_modules`."""
    node_modules = backend_root / "node_modules"
    return [
        pkg
        for pkg in REQUIRED_NODE_PACKAGES
        if not (node_modules / Path(*pkg.split("/")) / "package.json").is_file()
    ]


def resolve_npm_bin() -> str | None:
    """Resolve `npm` executable path across Windows and POSIX."""
    if sys.platform.startswith("win"):
        return shutil.which("npm.cmd") or shutil.which("npm")
    return shutil.which("npm")


def _print_missing_node_warning(backend_root: Path, missing: list[str]) -> None:
    print(f"[WebMap2][경고] Node 패키지 미설치: {', '.join(missing)}")
    print("  JS AST 분석 및 그래프/구문강조를 사용하려면 아래 명령을 실행하세요:")
    print(f"    cd {backend_root}")
    print("    npm install")


def ensure_node_dependencies(
    backend_root: Path = BACKEND_ROOT,
    *,
    auto_install: bool = True,
) -> list[str]:
    """Verify `backend/node_modules` dependencies and optionally run `npm install`."""
    missing = find_missing_node_packages(backend_root)
    if not missing:
        return []

    if auto_install and (backend_root / "package.json").is_file():
        npm_bin = resolve_npm_bin()
        if npm_bin:
            print(
                f"[WebMap2] 누락된 Node 패키지 감지 ({', '.join(missing)})"
                f" -> '{backend_root}'에서 npm install을 자동 실행합니다..."
            )
            subprocess.run([npm_bin, "install"], cwd=str(backend_root), check=False)
            missing = find_missing_node_packages(backend_root)
            if not missing:
                print("[WebMap2] Node 패키지 설치가 완료되었습니다.")
                return []

    _print_missing_node_warning(backend_root, missing)
    return missing


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="WebMap2 local Recon workbench")
    parser.add_argument("--host", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, help="Bind port (default: 9000)")
    parser.add_argument("--config", help="Path to config TOML")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate configuration, Node.js availability, and storage directory then exit",
    )
    parser.add_argument(
        "--no-auto-install",
        action="store_true",
        help="Skip automatic `npm install` when `backend/node_modules` is missing",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    cfg = load_config(args.config)

    if args.host:
        cfg.server.host = args.host
    if args.port:
        cfg.server.port = args.port

    cfg.storage.projects_dir.mkdir(parents=True, exist_ok=True)
    node_resolved = shutil.which(cfg.analysis.node_bin)

    if args.check:
        missing_pkgs = find_missing_node_packages(BACKEND_ROOT)
        pkg_summary = "OK" if not missing_pkgs else f"MISSING ({', '.join(missing_pkgs)})"
        print("WebMap2 check OK" if not missing_pkgs and WEB_ROOT.is_dir() and node_resolved else "WebMap2 check WARN")
        print(f"  bind: http://{cfg.server.host}:{cfg.server.port}")
        print(f"  projects_dir: {cfg.storage.projects_dir}")
        print(f"  web_root: {WEB_ROOT} (exists={WEB_ROOT.is_dir()})")
        print(f"  prism_root: {PRISM_ROOT} (exists={PRISM_ROOT.is_dir()})")
        print(f"  cytoscape_root: {CYTOSCAPE_ROOT} (exists={CYTOSCAPE_ROOT.is_dir()})")
        print(f"  node_bin: {cfg.analysis.node_bin} (resolved={node_resolved})")
        print(f"  node_packages: {pkg_summary}")
        return 0 if WEB_ROOT.is_dir() and node_resolved and not missing_pkgs else 1

    if not node_resolved:
        print(
            f"[WebMap2][경고] Node.js 실행 파일({cfg.analysis.node_bin})을 PATH에서 찾지 못했습니다. "
            "JS 정적 분석이 실패할 수 있습니다."
        )
    ensure_node_dependencies(BACKEND_ROOT, auto_install=not args.no_auto_install)

    from .main import create_app

    app = create_app(cfg)
    print(f"WebMap2 starting on http://{cfg.server.host}:{cfg.server.port}")
    uvicorn.run(app, host=cfg.server.host, port=cfg.server.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
