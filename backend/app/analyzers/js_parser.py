"""Python subprocess wrapper for Babel AST analyzer (`js-analysis.cjs`)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

JS_ANALYZER_SCRIPT = Path(__file__).resolve().with_name("js-analysis.cjs")


def analyze_js_code(
    code: str,
    *,
    url: str = "",
    node_bin: str = "node",
    timeout_sec: int = 20,
    max_string_refs: int = 2000,
    known_prefixes: list[dict[str, str]] | None = None,
    imported_symbols: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run `js-analysis.cjs` over `code` via Node.js subprocess and return structured refs."""
    if not code or not code.strip():
        return {
            "refs": [],
            "strings": [],
            "sast_hints": [],
            "unresolved_sinks": [],
            "exports": {},
            "stats": {
                "ref_count": 0,
                "string_count": 0,
                "sast_count": 0,
                "unresolved_sink_count": 0,
                "total_string_candidates": 0,
                "limited": False,
            },
        }

    payload = json.dumps(
        {
            "code": code,
            "url": url,
            "maxStringRefs": int(max_string_refs),
            "knownPrefixes": known_prefixes or [],
            "importedSymbols": imported_symbols or {},
        },
        ensure_ascii=False,
    )

    try:
        proc = subprocess.run(
            [node_bin, str(JS_ANALYZER_SCRIPT)],
            input=payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1, int(timeout_sec)),
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"JS analysis timed out after {timeout_sec}s") from exc
    except OSError as exc:
        raise RuntimeError(f"Failed to launch Node.js analyzer ({node_bin}): {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        hint = " (해결: backend 폴더에서 'npm install' 실행)" if "Cannot find module '@babel/" in err else ""
        raise RuntimeError(f"JS analyzer failed (exit {proc.returncode}): {err[:400]}{hint}")

    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON from JS analyzer: {exc}") from exc

    return {
        "refs": parsed.get("refs", []),
        "strings": parsed.get("strings", []),
        "sast_hints": parsed.get("sast_hints", []),
        "unresolved_sinks": parsed.get("unresolved_sinks", []),
        "exports": parsed.get("exports") or {},
        "stats": parsed.get(
            "stats",
            {
                "ref_count": 0,
                "string_count": 0,
                "sast_count": 0,
                "unresolved_sink_count": 0,
                "total_string_candidates": 0,
                "limited": False,
            },
        ),
    }
