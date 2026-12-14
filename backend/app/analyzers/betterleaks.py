"""Offline secret scanning with Betterleaks CLI adapter + SHA-256 verification and builtin fallback."""

from __future__ import annotations

import hashlib
import json
import math
import shutil
import subprocess
import tempfile
from pathlib import Path
import re
from typing import Any

_MAX_SECRET_SCAN_CHARS = 1_500_000

_PLACEHOLDER_SUBSTRINGS = (
    "example",
    "changeme",
    "placeholder",
    "your_",
    "your-",
    "dummy",
    "sample",
    "test_key",
    "xxxx",
    "000000",
    "123456",
    "abcdef",
)

_HIGH_CONF_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "secret_private_key",
        "critical",
        "비공개 암호화 키(PEM Private Key) 노출",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ),
    (
        "secret_aws_access_key",
        "critical",
        "AWS Access Key ID 노출",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    ),
    (
        "secret_github_token",
        "critical",
        "GitHub Access Token 노출",
        re.compile(r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82}|gh[ous]_[A-Za-z0-9]{36})\b"),
    ),
    (
        "secret_stripe_live_key",
        "critical",
        "Stripe Live API Key 노출",
        re.compile(r"\b([sr]k_live_[0-9a-zA-Z]{24,})\b"),
    ),
    (
        "secret_ai_api_key",
        "critical",
        "AI 서비스 API Key 노출",
        re.compile(r"\b(sk-(?:ant-api03-|proj-)[A-Za-z0-9_-]{20,})\b"),
    ),
    (
        "secret_google_api_key",
        "high",
        "Google API Key 노출",
        re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
    ),
    (
        "secret_slack_token",
        "high",
        "Slack 토큰 노출",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,80})\b"),
    ),
    (
        "secret_db_uri",
        "critical",
        "자격 증명이 포함된 DB/브로커 접속 URI 노출",
        re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s\"'@<>]+:[^@\s\"'<>]{3,}@[^\s\"'/<>]+)"
        ),
    ),
]

_GENERIC_ASSIGN_RE = re.compile(
    r"(?i)\b([a-z0-9_.-]*(?:api_?key|secret_?key|client_?secret|access_?token|auth_?token|private_?token|signing_?key))\s*[:=]\s*[\"']([A-Za-z0-9+/=_-]{16,120})[\"']"
)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in freq.values())


def find_betterleaks_binary() -> str | None:
    return shutil.which("betterleaks")


def verify_binary_sha256(binary_path: str | Path, expected_sha256: str) -> bool:
    """Verify SHA-256 digest of an external scanner binary before execution."""
    path = Path(binary_path)
    if not path.is_file() or not expected_sha256:
        return False
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower() == expected_sha256.strip().lower()


def _mask_secret(val: str) -> str:
    if len(val) <= 10:
        return val[:2] + "****"
    return f"{val[:4]}****{val[-4:]}"


def _line_and_snippet(text: str, start: int, end: int, raw_secret: str, masked: str) -> tuple[int, int, str]:
    line = text.count("\n", 0, start) + 1
    line_start = text.rfind("\n", 0, start) + 1
    col = start - line_start
    ctx_start = max(line_start, start - 50)
    ctx_end = min(len(text), end + 50)
    nl = text.find("\n", end)
    if nl != -1 and nl < ctx_end:
        ctx_end = nl
    snippet = text[ctx_start:ctx_end].replace(raw_secret, masked).strip()
    return line, col, snippet[:240]


def _scan_builtin_secrets(text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_offsets: set[int] = set()
    chunk = text[:_MAX_SECRET_SCAN_CHARS]

    for rule_id, severity, title, pattern in _HIGH_CONF_RULES:
        for m in pattern.finditer(chunk):
            secret_val = m.group(1) if m.lastindex else m.group(0)
            if m.start() in seen_offsets:
                continue
            seen_offsets.add(m.start())
            masked = _mask_secret(secret_val)
            line, col, snippet = _line_and_snippet(chunk, m.start(), m.end(), secret_val, masked)
            findings.append(
                {
                    "category": "secret",
                    "rule_id": rule_id,
                    "severity": severity,
                    "title": title,
                    "detail": "실제 운영 자격 증명인지 확인하고 즉시 폐기/교체 여부를 점검하세요.",
                    "line": line,
                    "col": col,
                    "start_offset": m.start(),
                    "end_offset": m.end(),
                    "snippet": snippet,
                    "masked_value": masked,
                }
            )

    for m in _GENERIC_ASSIGN_RE.finditer(chunk):
        var_name = m.group(1)
        secret_val = m.group(2)
        lower_val = secret_val.lower()
        if any(p in lower_val for p in _PLACEHOLDER_SUBSTRINGS):
            continue
        if shannon_entropy(secret_val) < 3.4:
            continue
        if m.start() in seen_offsets:
            continue
        seen_offsets.add(m.start())
        masked = _mask_secret(secret_val)
        line, col, snippet = _line_and_snippet(chunk, m.start(), m.end(), secret_val, masked)
        findings.append(
            {
                "category": "secret",
                "rule_id": "secret_generic_assignment",
                "severity": "high",
                "title": f"고엔트로피 시크릿/API 키 할당 의심 ({var_name})",
                "detail": f"Shannon entropy {shannon_entropy(secret_val):.2f} — 하드코딩된 키/토큰인지 확인하세요.",
                "line": line,
                "col": col,
                "start_offset": m.start(),
                "end_offset": m.end(),
                "snippet": snippet,
                "masked_value": masked,
            }
        )

    return findings


def scan_secrets(
    text: str,
    *,
    binary_path: str | None = None,
    timeout_sec: int = 15,
) -> dict[str, Any]:
    """Scan text for secrets using Betterleaks CLI if available, with builtin engine fallback."""
    if not text or not text.strip():
        return {"engine": "builtin", "findings": []}

    resolved_bin = binary_path or find_betterleaks_binary()
    if resolved_bin:
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".txt", delete=True) as tmp:
                tmp.write(text[:_MAX_SECRET_SCAN_CHARS])
                tmp.flush()
                proc = subprocess.run(
                    [resolved_bin, "detect", "--no-git", "--source", tmp.name, "--report-format", "json", "--report-path", "-"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                    check=False,
                )
            if proc.stdout.strip().startswith(("[", "{")):
                parsed = json.loads(proc.stdout)
                items = parsed if isinstance(parsed, list) else parsed.get("findings", [])
                out: list[dict[str, Any]] = []
                for item in items[:200]:
                    secret_raw = str(item.get("Secret") or item.get("secret") or "")
                    masked = _mask_secret(secret_raw) if secret_raw else "***"
                    out.append(
                        {
                            "category": "secret",
                            "rule_id": str(item.get("RuleID") or item.get("rule_id") or "betterleaks"),
                            "severity": "high",
                            "title": str(item.get("Description") or "Betterleaks Secret 탐지"),
                            "detail": "Betterleaks 로컬 스캐너 탐지 결과입니다.",
                            "line": int(item.get("StartLine") or 1),
                            "col": int(item.get("StartColumn") or 0),
                            "start_offset": 0,
                            "end_offset": 0,
                            "snippet": masked,
                            "masked_value": masked,
                        }
                    )
                return {"engine": "betterleaks", "findings": out}
        except Exception:
            pass

    return {"engine": "builtin", "findings": _scan_builtin_secrets(text)}
