"""Offline PII detection with optional Microsoft Presidio integration and builtin checksums."""

from __future__ import annotations

import importlib.util
import re
from typing import Any

_MAX_PII_SCAN_CHARS = 1_200_000

_KR_RRN_RE = re.compile(r"(?<![0-9])(\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))-([1-8]\d{6})(?![0-9])")
_KR_PHONE_RE = re.compile(r"(?<![0-9])(01[016789]|02|0[3-6][1-5])-(\d{3,4})-(\d{4})(?![0-9])")
_KR_BIZNO_RE = re.compile(r"(?<![0-9])(\d{3})-(\d{2})-(\d{5})(?![0-9])")
_CARD_RE = re.compile(
    r"(?<![0-9A-Za-z])((?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011|65\d{2}|35\d{2})[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{3,4})(?![0-9A-Za-z])"
)
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,12})\b")

_IGNORED_EMAIL_DOMAINS = frozenset(
    {
        "w3.org",
        "schemas.openxmlformats.org",
        "purl.org",
        "example.com",
        "example.org",
        "example.net",
        "sentry.io",
        "localhost",
    }
)
_ASSET_EMAIL_TLDS = frozenset({"png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "css", "js", "map", "woff", "woff2"})


_SPACY_EN_MODELS = ("en_core_web_lg", "en_core_web_md", "en_core_web_sm")
_PRESIDIO_ANALYZER_CACHE: Any = None
_PRESIDIO_INIT_FAILED = False


def _find_installed_spacy_en_model() -> str | None:
    """Return the first locally installed spaCy English model without triggering downloads."""
    for model_name in _SPACY_EN_MODELS:
        try:
            if importlib.util.find_spec(model_name) is not None:
                return model_name
        except (ValueError, ModuleNotFoundError):
            continue
    return None


def presidio_available() -> bool:
    if importlib.util.find_spec("presidio_analyzer") is None:
        return False
    return _find_installed_spacy_en_model() is not None


def _get_presidio_analyzer() -> Any:
    """Lazily initialize and cache Presidio AnalyzerEngine using a locally installed spaCy model."""
    global _PRESIDIO_ANALYZER_CACHE, _PRESIDIO_INIT_FAILED
    if _PRESIDIO_ANALYZER_CACHE is not None:
        return _PRESIDIO_ANALYZER_CACHE
    if _PRESIDIO_INIT_FAILED:
        return None
    model_name = _find_installed_spacy_en_model()
    if not model_name:
        _PRESIDIO_INIT_FAILED = True
        return None
    try:
        from presidio_analyzer import AnalyzerEngine  # type: ignore
        from presidio_analyzer.nlp_engine import NlpEngineProvider  # type: ignore

        nlp_engine = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": model_name}],
            }
        ).create_engine()
        _PRESIDIO_ANALYZER_CACHE = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
        return _PRESIDIO_ANALYZER_CACHE
    except (Exception, SystemExit):
        _PRESIDIO_INIT_FAILED = True
        return None


def _is_valid_kr_rrn(front: str, back: str) -> bool:
    digits = [int(ch) for ch in (front + back)]
    if len(digits) != 13:
        return False
    weights = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
    total = sum(d * w for d, w in zip(digits[:12], weights))
    check = (11 - (total % 11)) % 10
    return check == digits[12]


def _is_valid_kr_bizno(raw_digits: str) -> bool:
    if len(raw_digits) != 10 or not raw_digits.isdigit():
        return False
    digits = [int(ch) for ch in raw_digits]
    weights = (1, 3, 7, 1, 3, 7, 1, 3, 5)
    total = sum(d * w for d, w in zip(digits[:9], weights))
    total += (digits[8] * 5) // 10
    check = (10 - (total % 10)) % 10
    return check == digits[9]


def _passes_luhn(digits_str: str) -> bool:
    if not digits_str.isdigit() or not (13 <= len(digits_str) <= 19):
        return False
    if len(set(digits_str)) <= 1:
        return False
    total = 0
    rev = digits_str[::-1]
    for idx, ch in enumerate(rev):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _line_and_snippet(text: str, start: int, end: int) -> tuple[int, int, str]:
    line = text.count("\n", 0, start) + 1
    line_start = text.rfind("\n", 0, start) + 1
    col = start - line_start
    ctx_start = max(line_start, start - 60)
    ctx_end = min(len(text), end + 60)
    nl = text.find("\n", end)
    if nl != -1 and nl < ctx_end:
        ctx_end = nl
    snippet = text[ctx_start:ctx_end].strip()
    return line, col, snippet[:240]


def _mask_middle(val: str, keep_head: int = 3, keep_tail: int = 2) -> str:
    if len(val) <= keep_head + keep_tail + 2:
        return val[:2] + "****"
    return f"{val[:keep_head]}****{val[-keep_tail:]}"


def _scan_builtin_pii(text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_offsets: set[tuple[str, int]] = set()
    chunk = text[:_MAX_PII_SCAN_CHARS]

    for m in _KR_RRN_RE.finditer(chunk):
        front, back = m.group(1), m.group(2)
        if not _is_valid_kr_rrn(front, back):
            continue
        key = ("pii_kr_rrn", m.start())
        if key in seen_offsets:
            continue
        seen_offsets.add(key)
        line, col, snippet = _line_and_snippet(chunk, m.start(), m.end())
        masked = f"{front}-{back[0]}******"
        findings.append(
            {
                "category": "pii",
                "rule_id": "pii_kr_rrn",
                "severity": "high",
                "title": "주민등록번호(RRN) 패턴 노출",
                "detail": "체크섬 검증을 통과한 한국 주민등록번호 형식 문자열입니다.",
                "line": line,
                "col": col,
                "start_offset": m.start(),
                "end_offset": m.end(),
                "snippet": snippet.replace(m.group(0), masked),
                "masked_value": masked,
            }
        )

    for m in _CARD_RE.finditer(chunk):
        raw = m.group(1)
        digits = re.sub(r"[-\s]", "", raw)
        # Skip unformatted 13-digit numbers unless separated by '-' or ' ' (reduces timestamp/ID noise)
        if "-" not in raw and " " not in raw and len(digits) <= 13:
            continue
        if not _passes_luhn(digits):
            continue
        key = ("pii_credit_card", m.start())
        if key in seen_offsets:
            continue
        seen_offsets.add(key)
        line, col, snippet = _line_and_snippet(chunk, m.start(), m.end())
        masked = f"{digits[:4]}-****-****-{digits[-4:]}"
        findings.append(
            {
                "category": "pii",
                "rule_id": "pii_credit_card",
                "severity": "high",
                "title": "신용카드 번호 패턴 노출 (Luhn 검증 통과)",
                "detail": "카드사 IIN 프리픽스 및 Luhn 체크섬을 통과했습니다.",
                "line": line,
                "col": col,
                "start_offset": m.start(),
                "end_offset": m.end(),
                "snippet": snippet.replace(raw, masked),
                "masked_value": masked,
            }
        )

    for m in _KR_PHONE_RE.finditer(chunk):
        key = ("pii_kr_phone", m.start())
        if key in seen_offsets:
            continue
        seen_offsets.add(key)
        line, col, snippet = _line_and_snippet(chunk, m.start(), m.end())
        masked = f"{m.group(1)}-****-{m.group(3)}"
        findings.append(
            {
                "category": "pii",
                "rule_id": "pii_kr_phone",
                "severity": "medium",
                "title": "전화번호/휴대전화 번호 노출",
                "detail": "응답 또는 소스에 한국 전화번호 형식이 포함되어 있습니다.",
                "line": line,
                "col": col,
                "start_offset": m.start(),
                "end_offset": m.end(),
                "snippet": snippet.replace(m.group(0), masked),
                "masked_value": masked,
            }
        )

    for m in _KR_BIZNO_RE.finditer(chunk):
        digits = m.group(1) + m.group(2) + m.group(3)
        if not _is_valid_kr_bizno(digits):
            continue
        key = ("pii_kr_bizno", m.start())
        if key in seen_offsets:
            continue
        seen_offsets.add(key)
        line, col, snippet = _line_and_snippet(chunk, m.start(), m.end())
        masked = f"{m.group(1)}-{m.group(2)}-****{m.group(3)[-1]}"
        findings.append(
            {
                "category": "pii",
                "rule_id": "pii_kr_bizno",
                "severity": "low",
                "title": "사업자등록번호 노출",
                "detail": "한국 사업자등록번호 체크섬을 통과한 번호입니다.",
                "line": line,
                "col": col,
                "start_offset": m.start(),
                "end_offset": m.end(),
                "snippet": snippet.replace(m.group(0), masked),
                "masked_value": masked,
            }
        )

    seen_emails: set[str] = set()
    for m in _EMAIL_RE.finditer(chunk):
        email = m.group(1)
        local, domain = email.rsplit("@", 1)
        domain_l = domain.lower()
        tld = domain_l.rsplit(".", 1)[-1]
        if tld in _ASSET_EMAIL_TLDS or domain_l in _IGNORED_EMAIL_DOMAINS:
            continue
        if len(local) < 2 or local.isdigit():
            continue
        if email.lower() in seen_emails:
            continue
        seen_emails.add(email.lower())
        if len(seen_emails) > 30:
            break
        line, col, snippet = _line_and_snippet(chunk, m.start(), m.end())
        masked = f"{_mask_middle(local, 2, 1)}@{domain}"
        findings.append(
            {
                "category": "pii",
                "rule_id": "pii_email",
                "severity": "low",
                "title": f"이메일 주소 노출 ({domain})",
                "detail": "내부 관리자 또는 사용자 이메일 주소가 노출되었는지 확인하세요.",
                "line": line,
                "col": col,
                "start_offset": m.start(),
                "end_offset": m.end(),
                "snippet": snippet.replace(email, masked),
                "masked_value": masked,
            }
        )

    return findings


def scan_pii(text: str, *, use_presidio: bool = True) -> dict[str, Any]:
    """Scan text for PII using Microsoft Presidio if installed, plus deterministic builtin rules."""
    if not text or not text.strip():
        return {"engine": "builtin", "findings": []}

    findings = _scan_builtin_pii(text)
    engine = "builtin"

    if use_presidio and presidio_available():
        try:
            analyzer = _get_presidio_analyzer()
            if analyzer is not None:
                sample = text[:200_000]
                results = analyzer.analyze(
                    text=sample,
                    entities=["EMAIL_ADDRESS", "CREDIT_CARD", "PHONE_NUMBER"],
                    language="en",
                )
                engine = "presidio+builtin"
                existing_offsets = {(f["start_offset"], f["end_offset"]) for f in findings}
                for res in results[:50]:
                    if (res.start, res.end) in existing_offsets:
                        continue
                    val = sample[res.start : res.end]
                    line, col, snippet = _line_and_snippet(sample, res.start, res.end)
                    masked = _mask_middle(val)
                    findings.append(
                        {
                            "category": "pii",
                            "rule_id": f"presidio_{res.entity_type.lower()}",
                            "severity": "medium" if res.score >= 0.7 else "low",
                            "title": f"Presidio PII 탐지: {res.entity_type}",
                            "detail": f"신뢰도 {res.score:.2f}",
                            "line": line,
                            "col": col,
                            "start_offset": res.start,
                            "end_offset": res.end,
                            "snippet": snippet.replace(val, masked),
                            "masked_value": masked,
                        }
                    )
        except (Exception, SystemExit):
            engine = "builtin"

    return {"engine": engine, "findings": findings}


_SENSITIVE_JSON_FIELD_RE = re.compile(
    r'"(password|passwd|secret_?key|private_?key)"\s*:\s*"([^"\r\n]{3,120})"',
    re.IGNORECASE,
)


def scan_json_sensitive_fields(text: str) -> list[dict[str, Any]]:
    """Detect non-empty plaintext password/secret fields in JSON HTTP responses."""
    if not text or not text.lstrip().startswith(("{", "[")):
        return []
    out: list[dict[str, Any]] = []
    chunk = text[:_MAX_PII_SCAN_CHARS]
    for m in _SENSITIVE_JSON_FIELD_RE.finditer(chunk):
        key_name, val = m.group(1), m.group(2)
        if val.strip("*•xX") == "":
            continue
        line, col, snippet = _line_and_snippet(chunk, m.start(), m.end())
        masked = _mask_middle(val, 1, 1)
        out.append(
            {
                "category": "pii",
                "rule_id": "pii_plaintext_password_field",
                "severity": "high",
                "title": f"JSON 응답 내 평문 민감 필드 노출 ({key_name})",
                "detail": "API 응답 본문에 마스킹되지 않은 비밀번호/시크릿 필드가 포함되어 있습니다.",
                "line": line,
                "col": col,
                "start_offset": m.start(),
                "end_offset": m.end(),
                "snippet": snippet.replace(val, masked),
                "masked_value": f"{key_name}={masked}",
            }
        )
    return out
