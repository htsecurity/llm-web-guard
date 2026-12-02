from __future__ import annotations

import os
import re
import time
from pathlib import Path

from .models import Finding, Report
from .rules import (
    AI_CALL_PATTERN,
    AI_OUTPUT_NAME_PATTERN,
    AI_USAGE_PATTERN,
    AUTH_PATTERN,
    CORS_WILDCARD_PATTERN,
    DANGEROUS_HTML_PATTERN,
    PROVIDER_KEY_PATTERNS,
    PUBLIC_AI_ENV_PATTERN,
    RATE_LIMIT_PATTERN,
    RULES,
    SKIP_DIRECTORIES,
    SOURCE_EXTENSIONS,
    TIMEOUT_PATTERN,
    TOKEN_CAP_PATTERN,
)

MAX_FILE_BYTES = 512_000
MAX_FINDINGS_PER_RULE_PER_FILE = 5


def scan_project(path: str | Path) -> Report:
    started = time.perf_counter()
    target = Path(path).expanduser().resolve()
    if not target.exists():
        raise ValueError(f"Path does not exist: {target}")

    if target.is_file():
        root = target.parent
        candidates = [target]
    else:
        root = target
        candidates = list(_iter_source_files(root))

    contents: dict[Path, str] = {}
    for file_path in candidates:
        try:
            if file_path.stat().st_size > MAX_FILE_BYTES:
                continue
            contents[file_path] = file_path.read_text(
                encoding="utf-8",
                errors="replace",
            )
        except OSError:
            continue

    project_has_ai = any(
        re.search(AI_USAGE_PATTERN, text) for text in contents.values()
    )
    project_has_auth_middleware = any(
        _is_middleware(file_path) and re.search(AUTH_PATTERN, text, re.IGNORECASE)
        for file_path, text in contents.items()
    )
    project_has_rate_limit = any(
        re.search(RATE_LIMIT_PATTERN, text) for text in contents.values()
    )

    findings: list[Finding] = []
    ai_files = 0

    for file_path, text in contents.items():
        relative = file_path.relative_to(root).as_posix()
        is_ai_file = bool(re.search(AI_USAGE_PATTERN, text))
        if is_ai_file:
            ai_files += 1

        _check_provider_keys(findings, relative, text)
        _check_public_ai_env(findings, relative, text)

        if is_ai_file:
            _check_token_caps(findings, relative, text)
            _check_timeout(findings, relative, text)
            _check_system_prompt(findings, relative, text)
            _check_cors(findings, relative, text)
            if _is_route(file_path, text):
                if not project_has_auth_middleware and not re.search(
                    AUTH_PATTERN, text, re.IGNORECASE
                ):
                    _add_finding(
                        findings,
                        "LWG007",
                        relative,
                        text,
                        0,
                        "Model call found in a route without an obvious auth check.",
                    )
                if not project_has_rate_limit and not re.search(
                    RATE_LIMIT_PATTERN, text
                ):
                    _add_finding(
                        findings,
                        "LWG008",
                        relative,
                        text,
                        0,
                        "Model call found in a route without an obvious quota or rate limit.",
                    )

        if project_has_ai:
            _check_model_output_html(findings, relative, text)

    unique_findings: list[Finding] = []
    seen: set[tuple[str, str, int, int, str]] = set()
    for finding in findings:
        key = (
            finding.rule_id,
            finding.path,
            finding.line,
            finding.column,
            finding.evidence,
        )
        if key in seen:
            continue
        seen.add(key)
        unique_findings.append(finding)

    duration_ms = round((time.perf_counter() - started) * 1000)
    return Report(
        root=str(root),
        files_scanned=len(contents),
        ai_files=ai_files,
        findings=unique_findings,
        duration_ms=duration_ms,
    )


def _iter_source_files(root: Path) -> list[Path]:
    result: list[Path] = []
    for directory, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            name
            for name in dirnames
            if name not in SKIP_DIRECTORIES and not name.startswith(".")
        ]
        for filename in filenames:
            file_path = Path(directory) / filename
            if file_path.suffix.lower() in SOURCE_EXTENSIONS:
                result.append(file_path)
    return result


def _check_provider_keys(
    findings: list[Finding],
    relative: str,
    text: str,
) -> None:
    for pattern in PROVIDER_KEY_PATTERNS:
        for match in list(re.finditer(pattern, text))[:MAX_FINDINGS_PER_RULE_PER_FILE]:
            _add_finding(
                findings,
                "LWG001",
                relative,
                text,
                match.start(),
                _line_at(text, match.start()),
            )


def _check_public_ai_env(
    findings: list[Finding],
    relative: str,
    text: str,
) -> None:
    for match in list(re.finditer(PUBLIC_AI_ENV_PATTERN, text, re.IGNORECASE))[
        :MAX_FINDINGS_PER_RULE_PER_FILE
    ]:
        _add_finding(
            findings,
            "LWG002",
            relative,
            text,
            match.start(),
            _line_at(text, match.start()),
        )


def _check_token_caps(
    findings: list[Finding],
    relative: str,
    text: str,
) -> None:
    if re.search(TOKEN_CAP_PATTERN, text, re.IGNORECASE):
        return
    for match in list(re.finditer(AI_CALL_PATTERN, text))[
        :MAX_FINDINGS_PER_RULE_PER_FILE
    ]:
        _add_finding(
            findings,
            "LWG003",
            relative,
            text,
            match.start(),
            _line_at(text, match.start()),
        )


def _check_timeout(
    findings: list[Finding],
    relative: str,
    text: str,
) -> None:
    if not re.search(AI_CALL_PATTERN, text):
        return
    if re.search(TIMEOUT_PATTERN, text, re.IGNORECASE):
        return
    match = re.search(AI_CALL_PATTERN, text)
    if match:
        _add_finding(
            findings,
            "LWG004",
            relative,
            text,
            match.start(),
            _line_at(text, match.start()),
        )


def _check_system_prompt(
    findings: list[Finding],
    relative: str,
    text: str,
) -> None:
    pattern = re.compile(
        r"(?:role\s*:\s*[\"']system[\"']|system\s*:|system_prompt\s*=|systemPrompt\s*=)",
        re.IGNORECASE,
    )
    for match in list(pattern.finditer(text))[:MAX_FINDINGS_PER_RULE_PER_FILE]:
        window = text[match.start() : match.start() + 800]
        if _has_untrusted_interpolation(window):
            _add_finding(
                findings,
                "LWG005",
                relative,
                text,
                match.start(),
                _line_at(text, match.start()),
            )


def _has_untrusted_interpolation(window: str) -> bool:
    if re.search(r"\$\{[^}]+\}", window):
        return True
    if re.search(r"\bf[\"'][^\"']*\{[^}]+\}", window, re.DOTALL):
        return True
    if re.search(r"\.format\(", window):
        return True
    return bool(
        re.search(
            r"(?:content|prompt|system)\s*:\s*[\"'][^\"']*[\"']\s*\+\s*"
            r"(?:req|request|body|input|user|message|query|params)[\w.\[\]'\"]*",
            window,
            re.IGNORECASE,
        )
    )


def _check_model_output_html(
    findings: list[Finding],
    relative: str,
    text: str,
) -> None:
    for match in re.finditer(DANGEROUS_HTML_PATTERN, text, re.DOTALL):
        expression = match.group(1)
        if re.search(r"sanitize|purify|escape|DOMPurify", expression, re.IGNORECASE):
            continue
        if re.search(AI_OUTPUT_NAME_PATTERN, expression, re.IGNORECASE):
            _add_finding(
                findings,
                "LWG006",
                relative,
                text,
                match.start(),
                _line_at(text, match.start()),
            )


def _check_cors(
    findings: list[Finding],
    relative: str,
    text: str,
) -> None:
    match = re.search(CORS_WILDCARD_PATTERN, text, re.IGNORECASE)
    if match:
        _add_finding(
            findings,
            "LWG009",
            relative,
            text,
            match.start(),
            _line_at(text, match.start()),
        )


def _add_finding(
    findings: list[Finding],
    rule_id: str,
    relative: str,
    text: str,
    position: int,
    evidence: str,
) -> None:
    rule = RULES[rule_id]
    line, column = _line_column(text, position)
    findings.append(
        Finding(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            confidence="high" if rule_id not in {"LWG007", "LWG008"} else "medium",
            category=rule.category,
            path=relative,
            line=line,
            column=column,
            evidence=_redact(evidence.strip())[:300],
            recommendation=rule.recommendation,
            references=rule.references,
        )
    )


def _line_column(text: str, position: int) -> tuple[int, int]:
    line = text.count("\n", 0, position) + 1
    line_start = text.rfind("\n", 0, position) + 1
    return line, position - line_start + 1


def _line_at(text: str, position: int) -> str:
    line_start = text.rfind("\n", 0, position) + 1
    line_end = text.find("\n", position)
    if line_end == -1:
        line_end = len(text)
    return text[line_start:line_end].strip()


def _redact(text: str) -> str:
    for pattern in PROVIDER_KEY_PATTERNS:
        text = re.sub(
            pattern,
            lambda match: f"{match.group()[:8]}…{match.group()[-4:]}",
            text,
        )
    return text


def _is_route(file_path: Path, text: str) -> bool:
    if "api" in file_path.parts:
        return True
    if file_path.name.startswith("route."):
        return True
    return bool(re.search(r"@(?:app|router)\.(?:get|post|put|patch|delete)\(", text))


def _is_middleware(file_path: Path) -> bool:
    return file_path.stem in {"middleware", "proxy"} and file_path.suffix in {
        ".ts",
        ".js",
        ".mjs",
        ".cjs",
    }
