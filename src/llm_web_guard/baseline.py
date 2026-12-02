from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError

from .models import Finding, Report


class BaselineEntry(BaseModel):
    fingerprint: str
    rule_id: str
    path: str


class Baseline(BaseModel):
    version: int = 1
    created_at: str
    entries: list[BaselineEntry] = Field(default_factory=list)


def fingerprint(finding: Finding) -> str:
    evidence_hash = hashlib.sha256(finding.evidence.encode()).hexdigest()[:16]
    return f"{finding.rule_id}:{finding.path}:{evidence_hash}"


def create_baseline(report: Report) -> Baseline:
    return Baseline(
        created_at=datetime.now(UTC).isoformat(),
        entries=[
            BaselineEntry(
                fingerprint=fingerprint(finding),
                rule_id=finding.rule_id,
                path=finding.path,
            )
            for finding in report.findings
        ],
    )


def write_baseline(report: Report, path: Path) -> Path:
    baseline = create_baseline(report)
    path.write_text(
        json.dumps(baseline.model_dump(mode="json"), indent=2, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )
    return path


def load_baseline(path: Path) -> Baseline:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return Baseline.model_validate(data)
    except OSError as error:
        raise ValueError(f"Could not read baseline {path}: {error}") from error
    except (json.JSONDecodeError, ValidationError) as error:
        raise ValueError(f"Invalid baseline {path}: {error}") from error


def apply_baseline(report: Report, baseline: Baseline) -> int:
    known = {entry.fingerprint for entry in baseline.entries}
    active: list[Finding] = []
    suppressed = 0
    for finding in report.findings:
        if fingerprint(finding) in known:
            suppressed += 1
        else:
            active.append(finding)
    report.findings = active
    report.baseline_suppressed = suppressed
    return suppressed
