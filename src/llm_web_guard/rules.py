from __future__ import annotations

from .models import Rule

OWASP_LLM = "https://genai.owasp.org/llm-top-10/"
OWASP_LLM01 = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
OWASP_LLM06 = "https://genai.owasp.org/llmrisk/llm06-unbounded-consumption/"
OWASP_LLM10 = "https://genai.owasp.org/llmrisk/llm10-improper-output-handling/"
OWASP_HEADERS = (
    "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"
)

RULES: dict[str, Rule] = {
    rule.id: rule
    for rule in [
        Rule(
            id="LWG001",
            title="Hardcoded AI provider key",
            severity="critical",
            category="LLM02 · Sensitive information disclosure",
            description="A provider API key is embedded in source code.",
            recommendation=(
                "Remove the key, rotate it at the provider, and read it from a "
                "server-only environment variable or secret manager."
            ),
            references=[OWASP_LLM],
        ),
        Rule(
            id="LWG002",
            title="AI provider key exposed to the browser",
            severity="critical",
            category="LLM02 · Sensitive information disclosure",
            description=(
                "A provider key is referenced through a public client-side "
                "environment variable or a browser bundle."
            ),
            recommendation=(
                "Move the call to a server route. Public env prefixes such as "
                "NEXT_PUBLIC_ and VITE_ are shipped to every visitor."
            ),
            references=[OWASP_LLM],
        ),
        Rule(
            id="LWG003",
            title="LLM call has no output token limit",
            severity="medium",
            category="LLM06 · Unbounded consumption",
            description=(
                "The model call does not set max_tokens, max_completion_tokens, "
                "maxOutputTokens or maxTokens."
            ),
            recommendation=(
                "Set a deliberate output cap and add per-user quotas or rate limits."
            ),
            references=[OWASP_LLM06],
        ),
        Rule(
            id="LWG004",
            title="LLM call has no timeout",
            severity="low",
            category="LLM06 · Unbounded consumption",
            description="No request timeout or abort signal was found near the model call.",
            recommendation=(
                "Configure a provider timeout and an AbortSignal so hung requests "
                "do not consume workers indefinitely."
            ),
            references=[OWASP_LLM06],
        ),
        Rule(
            id="LWG005",
            title="User input is interpolated into a system prompt",
            severity="high",
            category="LLM01 · Prompt injection",
            description=(
                "Untrusted request data appears to be concatenated or interpolated "
                "into a system instruction."
            ),
            recommendation=(
                "Keep system instructions static. Put user content in a separate "
                "user message with explicit delimiters and treat it as untrusted."
            ),
            references=[OWASP_LLM01],
        ),
        Rule(
            id="LWG006",
            title="Model output is rendered as HTML",
            severity="high",
            category="LLM10 · Improper output handling",
            description=(
                "A value that looks like model output reaches dangerouslySetInnerHTML."
            ),
            recommendation=(
                "Render model output as text or sanitize it with a well-maintained "
                "allowlist sanitizer before inserting HTML."
            ),
            references=[OWASP_LLM10],
        ),
        Rule(
            id="LWG007",
            title="AI route may be missing authentication",
            severity="medium",
            category="LLM06 · Unbounded consumption",
            description=(
                "An API route calls a model but no authentication check was found "
                "in the route or project middleware. This is a heuristic finding."
            ),
            recommendation=(
                "Require a user/session check before the model call and enforce "
                "authorization on the server, not only in the UI."
            ),
            references=[OWASP_LLM06],
        ),
        Rule(
            id="LWG008",
            title="AI route may be missing rate limiting",
            severity="medium",
            category="LLM06 · Unbounded consumption",
            description=(
                "An API route calls a model but no rate limit, quota or credit check "
                "was found. This is a heuristic finding."
            ),
            recommendation=(
                "Add per-user and per-IP rate limits, a request budget and a hard "
                "spending cap before calling the provider."
            ),
            references=[OWASP_LLM06],
        ),
        Rule(
            id="LWG009",
            title="Wildcard CORS on an AI endpoint",
            severity="high",
            category="LLM02 · Sensitive information disclosure",
            description=(
                "An AI route appears to allow every origin, which can expose the "
                "endpoint to untrusted websites."
            ),
            recommendation=(
                "Allow only known origins and never combine wildcard origins with "
                "credentials."
            ),
            references=[OWASP_HEADERS],
        ),
    ]
}

AI_USAGE_PATTERN = (
    r"\b(?:openai|anthropic|openrouter|@ai-sdk|google/generative-ai|"
    r"ChatOpenAI|ChatAnthropic|chat\.completions\.create|responses\.create|"
    r"messages\.create|generateText|streamText|generateContent|"
    r"GoogleGenerativeAI|GenerativeModel)\b"
)

AI_CALL_PATTERN = (
    r"\b(?:chat\.completions\.create|responses\.create|messages\.create|"
    r"generateText|streamText|generateContent)\s*\("
)

PROVIDER_KEY_PATTERNS = (
    r"\bsk-or-v1-[A-Za-z0-9]{20,}\b",
    r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
    r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b",
    r"\bAIza[0-9A-Za-z_-]{35}\b",
    r"\bgsk_[A-Za-z0-9]{20,}\b",
    r"\bpplx-[A-Za-z0-9]{20,}\b",
    r"\bxai-[A-Za-z0-9]{20,}\b",
)

PUBLIC_AI_ENV_PATTERN = (
    r"\b(?:process\.env|import\.meta\.env)\."
    r"(?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]*(?:OPENAI|ANTHROPIC|OPENROUTER|GEMINI|"
    r"GOOGLE_AI|CLAUDE|GPT|LLM)[A-Z0-9_]*"
)

AUTH_PATTERN = (
    r"\b(?:auth|getServerSession|currentUser|clerk|supabase\.auth|verifyToken|"
    r"jwt\.verify|jwt\.decode|requireAuth|getSession|withAuth|Authorization|"
    r"Depends|require_user|current_user|verify_token|login_required)\b"
)

RATE_LIMIT_PATTERN = (
    r"\b(?:rateLimit|ratelimit|RateLimit|Ratelimit|upstash|limiter|throttle|"
    r"quota|credits|usageLimit|checkRateLimit)\b"
)

TIMEOUT_PATTERN = r"\b(?:timeout|AbortSignal\.timeout|signal\s*:|with_options\()"

TOKEN_CAP_PATTERN = (
    r"\b(?:max_tokens|maxTokens|max_completion_tokens|maxOutputTokens)\b"
)

DANGEROUS_HTML_PATTERN = (
    r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+?)\s*\}\}"
)

AI_OUTPUT_NAME_PATTERN = (
    r"\b(?:ai|gpt|llm|completion|response|answer|output|message|chat|generated)\b"
)

CORS_WILDCARD_PATTERN = (
    r"(?:Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|"
    r"origin\s*:\s*[\"']\*[\"'])"
)

SKIP_DIRECTORIES = {
    ".git",
    ".next",
    ".nuxt",
    ".output",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "coverage",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".turbo",
}

SOURCE_EXTENSIONS = {
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".py",
}
