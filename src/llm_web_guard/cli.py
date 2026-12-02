from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from dotenv import load_dotenv

from ._version import __version__
from .ai import AIError, list_models, review_report
from .models import Report
from .render import render_json, render_sarif, render_text, use_color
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
        choices=("text", "json", "sarif"),
        default="text",
        help="output format (default: text)",
    )
    scan.add_argument("--output", type=Path, help="write output to a file")
    scan.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high", "critical"),
        default="high",
        help="exit 1 at this severity or above (default: high)",
    )
    scan.add_argument(
        "--ai-review",
        action="store_true",
        help="ask a real LLM to review the highest-severity findings",
    )
    scan.add_argument(
        "--ai-provider",
        choices=("auto", "ollama", "openrouter"),
        default="auto",
        help="AI provider for --ai-review (default: auto, local Ollama first)",
    )
    scan.add_argument("--model", help="model ID for --ai-review")
    scan.add_argument(
        "--ai-max",
        type=int,
        default=3,
        metavar="N",
        help="maximum findings to send to the model (default: 3)",
    )

    models = subparsers.add_parser("models", help="list available AI models")
    models.add_argument(
        "--provider",
        choices=("auto", "ollama", "openrouter"),
        default="auto",
    )

    subparsers.add_parser("rules", help="list deterministic checks")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    load_dotenv()
    args_list = list(argv) if argv is not None else sys.argv[1:]
    if args_list and args_list[0] not in {
        "scan",
        "models",
        "rules",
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
    if args.command != "scan":
        parser.print_help()
        return 0

    return _run_scan(args)


def _run_scan(args: argparse.Namespace) -> int:
    if not 1 <= args.ai_max <= 20:
        print("llm-web-guard: --ai-max must be between 1 and 20", file=sys.stderr)
        return 2

    try:
        report = scan_project(args.path)
    except ValueError as error:
        print(f"llm-web-guard: {error}", file=sys.stderr)
        return 2

    ai_errors: list[str] = []
    if args.ai_review and report.findings:
        try:
            report, ai_errors = review_report(
                report,
                provider=args.ai_provider,
                model=args.model,
                max_findings=args.ai_max,
            )
        except AIError as error:
            print(f"llm-web-guard: AI review failed: {error}", file=sys.stderr)
            return 2

    if args.format == "json":
        output = render_json(report)
    elif args.format == "sarif":
        output = render_sarif(report)
    else:
        output = render_text(report, color=use_color() and not args.output)

    if args.output:
        args.output.write_text(output + "\n", encoding="utf-8")
        print(f"Wrote {args.output}")
    else:
        print(output)

    for error in ai_errors:
        print(f"AI review skipped: {error}", file=sys.stderr)

    if args.fail_on != "none" and report.has_at_least(args.fail_on):
        return 1
    return 0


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
