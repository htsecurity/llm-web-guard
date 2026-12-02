from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any

from ._version import __version__
from .models import Finding, Report
from .rules import RULES

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLORS = {
    "critical": "91",
    "high": "31",
    "medium": "33",
    "low": "36",
    "info": "90",
}


def report_to_dict(report: Report) -> dict[str, Any]:
    data = report.model_dump(mode="json")
    data["summary"] = report.summary
    data["ai_prompt_tokens"] = report.ai_prompt_tokens
    data["ai_completion_tokens"] = report.ai_completion_tokens
    return data


def render_json(report: Report) -> str:
    return json.dumps(report_to_dict(report), indent=2, ensure_ascii=False)


def use_color() -> bool:
    return (
        not os.environ.get("NO_COLOR")
        and sys.stdout.isatty()
        and os.environ.get("TERM") != "dumb"
    )


def render_text(report: Report, *, color: bool | None = None) -> str:
    if color is None:
        color = use_color()
    lines = [
        f"llm-web-guard {__version__}",
        (
            f"Scanned {report.files_scanned} files · {report.ai_files} use AI · "
            f"{report.duration_ms} ms"
        ),
        "",
    ]

    if not report.findings:
        lines.append(
            "No findings in the checks that ran. This is not a full security audit."
        )
        _append_run_notes(lines, report)
        return "\n".join(lines)

    summary = report.summary
    lines.append(
        " · ".join(
            f"{summary[severity]} {severity}"
            for severity in ("critical", "high", "medium", "low", "info")
            if summary[severity]
        )
    )
    lines.append("")

    for finding in sorted(
        report.findings,
        key=lambda item: (
            SEVERITY_ORDER[item.severity],
            item.path,
            item.line,
        ),
    ):
        severity = finding.severity.upper()
        if color:
            severity = f"\033[{SEVERITY_COLORS[finding.severity]}m{severity}\033[0m"
        lines.append(f"{severity:<8} {finding.rule_id}  {finding.title}")
        lines.append(f"         {finding.path}:{finding.line}:{finding.column}")
        lines.append(f"         {finding.evidence}")
        lines.append(f"         Fix: {finding.recommendation}")
        if finding.ai_review:
            review = finding.ai_review
            lines.append(
                f"         AI ({review.provider}/{review.model}): "
                f"{review.verdict} ({review.confidence:.0%}) — {review.rationale}"
            )
        lines.append("")

    _append_run_notes(lines, report)
    return "\n".join(lines)


def _append_run_notes(lines: list[str], report: Report) -> None:
    if report.ai_reviewed:
        lines.append(
            f"AI reviewed {report.ai_reviewed} finding"
            f"{'s' if report.ai_reviewed != 1 else ''} · "
            f"{report.ai_prompt_tokens} prompt + "
            f"{report.ai_completion_tokens} completion tokens."
        )
    if report.suppressed or report.baseline_suppressed:
        lines.append(
            f"Suppressed {report.suppressed + report.baseline_suppressed} "
            f"finding(s): {report.suppressed} inline, "
            f"{report.baseline_suppressed} from baseline."
        )
        lines.append("")
    if lines and lines[-1] == "":
        lines.pop()


def render_markdown(report: Report) -> str:
    summary = report.summary
    lines = [
        "## llm-web-guard",
        "",
        (
            f"**{len(report.findings)} finding(s)** · "
            f"{summary['critical']} critical · {summary['high']} high · "
            f"{summary['medium']} medium · {summary['low']} low"
        ),
        "",
    ]
    if report.suppressed or report.baseline_suppressed:
        lines.append(
            f"_{report.suppressed + report.baseline_suppressed} finding(s) "
            f"suppressed ({report.suppressed} inline, "
            f"{report.baseline_suppressed} baseline)._"
        )
        lines.append("")

    if not report.findings:
        lines.append("No findings in the checks that ran.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severity | Rule | Location | Finding |",
            "| --- | --- | --- | --- |",
        ]
    )
    for finding in sorted(
        report.findings,
        key=lambda item: (
            SEVERITY_ORDER[item.severity],
            item.path,
            item.line,
        ),
    ):
        location = f"`{finding.path}:{finding.line}`"
        evidence = finding.evidence.replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {finding.severity.upper()} | {finding.rule_id} | "
            f"{location} | {evidence} |"
        )
        if finding.ai_review:
            review = finding.ai_review
            rationale = review.rationale.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| AI review | {review.provider}/{review.model} | "
                f"{review.verdict} ({review.confidence:.0%}) | {rationale} |"
            )
    return "\n".join(lines)


def render_sarif(report: Report) -> str:
    rule_index = {rule_id: index for index, rule_id in enumerate(sorted(RULES))}
    rules = [
        {
            "id": rule.id,
            "name": rule.title,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.recommendation},
            "defaultConfiguration": {
                "level": _sarif_level(rule.severity),
            },
            "properties": {
                "category": rule.category,
                "severity": rule.severity,
            },
        }
        for rule in sorted(RULES.values(), key=lambda item: item.id)
    ]

    results = []
    for finding in report.findings:
        fingerprint = hashlib.sha256(
            f"{finding.rule_id}:{finding.path}:{finding.line}:{finding.evidence}".encode()
        ).hexdigest()
        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "ruleIndex": rule_index[finding.rule_id],
            "level": _sarif_level(finding.severity),
            "message": {"text": f"{finding.title}: {finding.evidence}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.path},
                        "region": {
                            "startLine": finding.line,
                            "startColumn": finding.column,
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "llmWebGuard/v1": fingerprint,
            },
            "properties": {
                "severity": finding.severity,
                "confidence": finding.confidence,
                "category": finding.category,
                "recommendation": finding.recommendation,
            },
        }
        if finding.ai_review:
            result["properties"]["aiReview"] = finding.ai_review.model_dump(mode="json")
        results.append(result)

    payload = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "llm-web-guard",
                        "version": __version__,
                        "informationUri": "https://github.com/htsecurity/llm-web-guard",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _sarif_level(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def finding_label(finding: Finding) -> str:
    return f"{finding.rule_id} {finding.path}:{finding.line}"
