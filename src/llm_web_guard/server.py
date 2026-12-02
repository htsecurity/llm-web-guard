from __future__ import annotations

from typing import Any

from dotenv import load_dotenv
from mcp.server import MCPServer

from ._version import __version__
from .ai import AIError, list_models, review_finding
from .models import Finding
from .render import report_to_dict
from .rules import RULES
from .scanner import scan_project

mcp = MCPServer(
    "llm-web-guard",
    version=__version__,
    instructions=(
        "Defensive security checks for LLM-powered web applications. "
        "Scan a local project, then ask for an AI review only when the user "
        "wants a second opinion. Never send whole files to a model; only the "
        "finding and the relevant code context."
    ),
)


@mcp.tool()
def scan(path: str = ".") -> dict[str, Any]:
    """Scan a local project for LLM web security issues. Read-only, no AI calls."""
    try:
        report = scan_project(path)
    except ValueError as error:
        return {"ok": False, "error": str(error)}
    return {"ok": True, **report_to_dict(report)}


@mcp.tool()
def review(
    finding: dict[str, Any],
    code_context: str,
    provider: str = "auto",
    model: str | None = None,
) -> dict[str, Any]:
    """Ask a real LLM to review one finding and a small code snippet.

    The snippet is sent to the selected provider. Use provider=ollama to keep
    it on this machine. The default is local Ollama first, then OpenRouter.
    """
    try:
        parsed = Finding.model_validate(finding)
        result = review_finding(
            parsed,
            code_context,
            provider=provider,
            model=model,
        )
    except (ValueError, AIError) as error:
        return {"ok": False, "error": str(error)}
    return {"ok": True, "review": result.model_dump(mode="json")}


@mcp.tool()
def models(provider: str = "auto") -> dict[str, Any]:
    """List available Ollama models and current OpenRouter models with prices."""
    result = list_models(provider)
    return {
        "ok": True,
        "models": {
            name: [model.model_dump(mode="json") for model in items]
            for name, items in result["models"].items()
        },
        "errors": result["errors"],
    }


@mcp.tool()
def rules() -> dict[str, Any]:
    """List the deterministic checks and their OWASP LLM mappings."""
    return {
        "ok": True,
        "rules": [rule.model_dump(mode="json") for rule in RULES.values()],
    }


def main() -> None:
    load_dotenv()
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
