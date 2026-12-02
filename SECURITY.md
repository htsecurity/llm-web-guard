# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories:
https://github.com/htsecurity/llm-web-guard/security/advisories/new

Do not open a public issue for a vulnerability that could put users at risk.

## Scope and safety

`llm-web-guard` is a defensive, read-only static analysis tool. It does not:

- execute the scanned project,
- send network requests to the scanned application,
- exfiltrate source code or secrets,
- run AI review without an explicit request.

The AI review feature sends the selected finding and a small code window to the
configured provider. Use Ollama for local-only review. Treat model output as
advice, not proof, and review it before applying changes.