"""CLI launcher for WebMap2 local workbench."""

from __future__ import annotations

import argparse
import shutil
import sys
from typing import Sequence

import uvicorn

from .launcher_config import PRISM_ROOT, WEB_ROOT, load_config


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
        print(f"WebMap2 check OK")
        print(f"  bind: http://{cfg.server.host}:{cfg.server.port}")
        print(f"  projects_dir: {cfg.storage.projects_dir}")
        print(f"  web_root: {WEB_ROOT} (exists={WEB_ROOT.is_dir()})")
        print(f"  prism_root: {PRISM_ROOT} (exists={PRISM_ROOT.is_dir()})")
        print(f"  node_bin: {cfg.analysis.node_bin} (resolved={node_resolved})")
        return 0 if WEB_ROOT.is_dir() and node_resolved else 1

    from .main import create_app

    app = create_app(cfg)
    print(f"WebMap2 starting on http://{cfg.server.host}:{cfg.server.port}")
    uvicorn.run(app, host=cfg.server.host, port=cfg.server.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
