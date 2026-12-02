from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from dotenv import load_dotenv

from ._version import __version__
from .ai import AIError, list_models, review_report
from .baseline import apply_baseline, load_baseline, write_baseline
from .config import load_config
from .models import Report
from .render import render_json, render_markdown, render_sarif, render_text, use_color
from .rules import RULES
from .scanner import scan_project


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-web-guard",
        description=(
            "Defensive static checks for LLM-powered web apps. "
            "Find exposed provider keys, prompt-injection patterns, unsafe "
            "model-output rendering and missing AI endpoint controls."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="scan a project or file")
    scan.add_argument("path", nargs="?", default=".", help="project path")
    scan.add_argument(
        "--format",
        choices=("text", "json", "sarif", "markdown"),
        default="text",
        help="output format (default: text)",
    )
    scan.add_argument("--output", type=Path, help="write output to a file")
    scan.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high", "critical"),
        default=None,
        help="exit 1 at this severity or above (default: config or high)",
    )
    scan.add_argument("--config", help="path to llm-web-guard.toml")
    scan.add_argument(
        "--baseline",
        help="suppress findings recorded in a baseline file",
    )
    scan.add_argument(
        "--disable",
        action="append",
        default=[],
        metavar="RULE",
        help="disable a rule for this run; repeat as needed",
    )
    scan.add_argument(
        "--ai-review",
        action="store_true",
        help="ask a real LLM to review the highest-severity findings",
    )
    scan.add_argument(
        "--ai-provider",
        choices=("auto", "ollama", "openrouter"),
        default=None,
        help="AI provider for --ai-review (default: config or auto)",
    )
    scan.add_argument("--model", help="model ID for --ai-review")
    scan.add_argument(
        "--ai-max",
        type=int,
        default=None,
        metavar="N",
        help="maximum findings to send to the model (default: config or 3)",
    )
    scan.add_argument(
        "--ai-budget",
        type=int,
        default=None,
        metavar="TOKENS",
        help="stop AI review after this many tokens (0 = unlimited)",
    )

    models = subparsers.add_parser("models", help="list available AI models")
    models.add_argument(
        "--provider",
        choices=("auto", "ollama", "openrouter"),
        default="auto",
    )

    subparsers.add_parser("rules", help="list deterministic checks")

    baseline = subparsers.add_parser(
        "baseline",
        help="record current findings so CI only fails on new ones",
    )
    baseline.add_argument("path", nargs="?", default=".", help="project path")
    baseline.add_argument("--config", help="path to llm-web-guard.toml")
    baseline.add_argument(
        "--output",
        type=Path,
        help="baseline path (default: .llm-web-guard-baseline.json in the project)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    load_dotenv()
    args_list = list(argv) if argv is not None else sys.argv[1:]
    if args_list and args_list[0] not in {
        "scan",
        "models",
        "rules",
        "baseline",
        "-h",
        "--help",
        "--version",
    }:
        args_list.insert(0, "scan")

    parser = build_parser()
    args = parser.parse_args(args_list)

    if args.command == "rules":
        _print_rules()
        return 0
    if args.command == "models":
        return _print_models(args.provider)
    if args.command == "baseline":
        return _run_baseline(args)
    if args.command != "scan":
        parser.print_help()
        return 0

    return _run_scan(args)


def _run_scan(args: argparse.Namespace) -> int:
    root = _root_for(args.path)
    try:
        config = load_config(root, args.config)
    except ValueError as error:
        print(f"llm-web-guard: {error}", file=sys.stderr)
        return 2

    if args.disable:
        config = config.model_copy(update={"disable": [*config.disable, *args.disable]})

    ai_max = args.ai_max if args.ai_max is not None else config.ai_max
    ai_budget = args.ai_budget if args.ai_budget is not None else config.ai_budget
    ai_provider = args.ai_provider or config.ai_provider
    ai_model = args.model or config.ai_model
    fail_on = args.fail_on or config.fail_on
    if not 1 <= ai_max <= 20:
        print("llm-web-guard: --ai-max must be between 1 and 20", file=sys.stderr)
        return 2
    if ai_budget < 0:
        print("llm-web-guard: --ai-budget must be 0 or greater", file=sys.stderr)
        return 2

    try:
        report = scan_project(args.path, config=config)
        baseline_path = _baseline_path(root, args.baseline or config.baseline)
        if baseline_path:
            apply_baseline(report, load_baseline(baseline_path))
    except ValueError as error:
        print(f"llm-web-guard: {error}", file=sys.stderr)
        return 2

    ai_errors: list[str] = []
    if args.ai_review and report.findings:
        try:
            report, ai_errors = review_report(
                report,
                provider=ai_provider,
                model=ai_model,
                max_findings=ai_max,
                token_budget=ai_budget,
            )
        except AIError as error:
            print(f"llm-web-guard: AI review failed: {error}", file=sys.stderr)
            return 2

    if args.format == "json":
        output = render_json(report)
    elif args.format == "sarif":
        output = render_sarif(report)
    elif args.format == "markdown":
        output = render_markdown(report)
    else:
        output = render_text(report, color=use_color() and not args.output)

    if args.output:
        args.output.write_text(output + "\n", encoding="utf-8")
        print(f"Wrote {args.output}")
    else:
        print(output)

    for error in ai_errors:
        print(f"AI review skipped: {error}", file=sys.stderr)

    if fail_on != "none" and report.has_at_least(fail_on):
        return 1
    return 0


def _run_baseline(args: argparse.Namespace) -> int:
    root = _root_for(args.path)
    try:
        config = load_config(root, args.config)
        report = scan_project(args.path, config=config)
        output = args.output or root / ".llm-web-guard-baseline.json"
        write_baseline(report, output)
    except (OSError, ValueError) as error:
        print(f"llm-web-guard: {error}", file=sys.stderr)
        return 2
    print(
        f"Recorded {len(report.findings)} finding(s) in {output}. "
        "Future scans will only report new issues."
    )
    return 0


def _root_for(path: str) -> Path:
    target = Path(path).expanduser().resolve()
    return target.parent if target.is_file() else target


def _baseline_path(root: Path, value: str | None) -> Path | None:
    if not value:
        return None
    path = Path(value)
    return path if path.is_absolute() else root / path


def _print_models(provider: str) -> int:
    result = list_models(provider)
    for error in result["errors"]:
        print(f"warning: {error}", file=sys.stderr)

    models = result["models"]
    if not any(models.values()):
        print("No models found. Start Ollama or configure OpenRouter.")
        return 0

    for provider_name, provider_models in models.items():
        print(f"\n{provider_name}")
        for model in provider_models[:20]:
            context = f" · {model.context_length:,} ctx" if model.context_length else ""
            print(f"  {model.id:<52} {model.price_label()}{context}")
    return 0


def _print_rules() -> None:
    for rule in RULES.values():
        print(f"{rule.id}  {rule.severity.upper():<8} {rule.title}")
        print(f"         {rule.category}")
        print(f"         {rule.recommendation}")


def report_exit_code(report: Report, fail_on: str) -> int:
    if fail_on == "none":
        return 0
    return 1 if report.has_at_least(fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
