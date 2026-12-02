# Decisions

- 2026-12-02: Focus on LLM-powered web apps rather than another generic header
  scanner. The checks target provider-key exposure, prompt construction,
  model-output handling and unbounded consumption.
- 2026-12-02: Keep deterministic checks as the default. AI review is opt-in and
  uses real Ollama/OpenRouter calls with structured output and token accounting.
- 2026-12-02: Try local Ollama before OpenRouter to keep code private and avoid
  cost. The OpenRouter model list is fetched live and cached for one hour.
- 2026-12-02: Mark auth/rate-limit checks as heuristic. Static analysis cannot
  prove a route is unprotected when controls live in custom middleware.
- 2026-12-02: Expose both a CLI and an MCP stdio server so the same checks work
  in CI and inside Claude, Cursor and other assistants.