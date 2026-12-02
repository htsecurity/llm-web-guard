# Run

## First time

```sh
uv sync
cp .env.example .env   # optional, only for AI review
```

## CLI

```sh
uv run llm-web-guard scan .
uv run llm-web-guard scan tests/fixtures/vulnerable-next-app
uv run llm-web-guard scan --format json .
uv run llm-web-guard scan --format markdown .
uv run llm-web-guard baseline .
uv run llm-web-guard scan --baseline .llm-web-guard-baseline.json
uv run llm-web-guard scan --ai-review --ai-budget 4000
uv run llm-web-guard models --provider ollama
```

## MCP server

```sh
uv run llm-web-guard-mcp
```

The server speaks MCP over stdio. Register it with a client using:

```json
{
  "mcpServers": {
    "llm-web-guard": {
      "command": "uv",
      "args": ["run", "--project", "/absolute/path/to/llm-web-guard", "llm-web-guard-mcp"]
    }
  }
}
```

## Checks

```sh
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
```

## Build

```sh
uv build
```

The wheel and source archive are written to `dist/`.