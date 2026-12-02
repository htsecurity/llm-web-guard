from __future__ import annotations

import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

PROJECT_ROOT = Path(__file__).parents[1]
FIXTURE = PROJECT_ROOT / "tests" / "fixtures" / "vulnerable-next-app"


@pytest.mark.asyncio
async def test_stdio_server_lists_tools_and_scans() -> None:
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "llm_web_guard.server"],
        cwd=PROJECT_ROOT,
    )
    async with Client(params) as client:
        tools = await client.list_tools()
        assert {tool.name for tool in tools.tools} == {
            "scan",
            "review",
            "models",
            "rules",
        }

        result = await client.call_tool("scan", {"path": str(FIXTURE)})
        assert result.structured_content is not None
        assert result.structured_content["ok"] is True
        assert result.structured_content["summary"]["critical"] >= 2
        assert result.structured_content["ai_reviewed"] == 0

        rules = await client.call_tool("rules", {})
        assert rules.structured_content is not None
        assert len(rules.structured_content["rules"]) == 13
