# Contributing

Thanks for helping make LLM-powered web apps safer.

## Development

1. Install [uv](https://docs.astral.sh/uv/).
2. Run `uv sync`.
3. Run `uv run pytest`, `uv run ruff check .` and
   `uv run ruff format --check .`.

## Adding a check

1. Add the rule metadata in `src/llm_web_guard/rules.py`.
2. Implement the deterministic check in `scanner.py`.
3. Add a vulnerable and a safe fixture under `tests/fixtures/`.
4. Add tests that prove both the finding and the absence of the finding.
5. Document the check in the README table.

Keep checks honest: label heuristics, include confidence and never claim a
finding is exploitable without evidence. AI review must be optional and must
use a real model call, never hardcoded output.

## Pull requests

- Keep changes focused and include tests.
- Do not add telemetry or send source code to a third party by default.
- Do not include real API keys or private user data in fixtures.