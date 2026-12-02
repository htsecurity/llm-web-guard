from __future__ import annotations

import json
import textwrap
from pathlib import Path

from llm_web_guard.cli import main
from llm_web_guard.render import render_markdown
from llm_web_guard.scanner import scan_project

KEY_ONE = "sk-or-v1-abcdefghijklmnopqrstuvwxyz123456"
KEY_TWO = "sk-ant-abcdefghijklmnopqrstuvwxyz123456"


def write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content), encoding="utf-8")


def test_inline_suppressions(tmp_path: Path) -> None:
    write(
        tmp_path / "app.ts",
        f'''\
        const first = "{KEY_ONE}"; // llm-web-guard-disable-line LWG001
        // llm-web-guard-disable-next-line LWG001
        const second = "{KEY_TWO}";
        ''',
    )

    report = scan_project(tmp_path)

    assert report.findings == []
    assert report.suppressed == 2


def test_config_disables_rules_and_excludes_paths(tmp_path: Path) -> None:
    write(tmp_path / "app.ts", f'const key = "{KEY_ONE}";\n')
    write(tmp_path / "generated" / "client.ts", f'const key = "{KEY_TWO}";\n')
    write(
        tmp_path / "llm-web-guard.toml",
        """\
        disable = ["LWG001"]
        exclude = ["generated"]
        """,
    )

    report = scan_project(tmp_path)

    assert report.findings == []
    assert report.files_scanned == 1


def test_pyproject_config_is_supported(tmp_path: Path) -> None:
    write(tmp_path / "app.ts", f'const key = "{KEY_ONE}";\n')
    write(
        tmp_path / "pyproject.toml",
        """\
        [tool.llm-web-guard]
        disable = ["LWG001"]
        """,
    )

    assert scan_project(tmp_path).findings == []


def test_baseline_only_reports_new_findings(
    tmp_path: Path,
    capsys: object,
) -> None:
    write(tmp_path / "old.ts", f'const key = "{KEY_ONE}";\n')
    assert main(["baseline", str(tmp_path)]) == 0
    baseline = tmp_path / ".llm-web-guard-baseline.json"
    assert baseline.is_file()
    assert len(json.loads(baseline.read_text())["entries"]) == 1
    capsys.readouterr()  # type: ignore[attr-defined]

    write(tmp_path / "new.ts", f'const key = "{KEY_TWO}";\n')
    exit_code = main(
        [
            "scan",
            str(tmp_path),
            "--baseline",
            ".llm-web-guard-baseline.json",
            "--format",
            "json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]

    assert exit_code == 1
    assert payload["baseline_suppressed"] == 1
    assert [finding["path"] for finding in payload["findings"]] == ["new.ts"]


def test_markdown_output_contains_table() -> None:
    report = scan_project(Path(__file__).parent / "fixtures" / "vulnerable-next-app")

    output = render_markdown(report)

    assert output.startswith("## llm-web-guard")
    assert "| Severity | Rule | Location | Finding |" in output
    assert "LWG001" in output


def test_agent_risk_fixture_detects_new_rules() -> None:
    report = scan_project(Path(__file__).parent / "fixtures" / "agent-risk-app")
    rule_ids = {finding.rule_id for finding in report.findings}

    assert {"LWG010", "LWG011", "LWG012", "LWG013"} <= rule_ids
