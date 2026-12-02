from __future__ import annotations

import json
from pathlib import Path

from llm_web_guard.cli import main
from llm_web_guard.render import render_sarif
from llm_web_guard.scanner import scan_project

FIXTURES = Path(__file__).parent / "fixtures"


def test_vulnerable_next_app_finds_ai_specific_risks() -> None:
    report = scan_project(FIXTURES / "vulnerable-next-app")
    rule_ids = {finding.rule_id for finding in report.findings}

    assert {
        "LWG001",
        "LWG002",
        "LWG003",
        "LWG004",
        "LWG005",
        "LWG006",
        "LWG007",
        "LWG008",
        "LWG009",
    } <= rule_ids

    serialized = report.model_dump_json()
    assert "sk-or-v1-abcdefghijklmnopqrstuvwxyz123456" not in serialized
    assert "sk-or-v1…3456" in serialized
    assert report.summary["critical"] >= 2


def test_safe_fixture_has_no_findings() -> None:
    report = scan_project(FIXTURES / "safe-next-app")

    assert report.findings == []


def test_sarif_has_rules_and_results() -> None:
    report = scan_project(FIXTURES / "vulnerable-next-app")
    payload = json.loads(render_sarif(report))

    run = payload["runs"][0]
    assert payload["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "llm-web-guard"
    assert len(run["tool"]["driver"]["rules"]) == 13
    assert run["results"]
    assert all(
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for result in run["results"]
    )


def test_cli_exit_code_and_json_output(
    capsys: object,
) -> None:
    exit_code = main(
        [
            "scan",
            str(FIXTURES / "vulnerable-next-app"),
            "--format",
            "json",
        ]
    )
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    payload = json.loads(captured.out)

    assert exit_code == 1
    assert payload["summary"]["critical"] >= 2
    assert payload["ai_reviewed"] == 0
