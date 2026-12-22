---
name: llm-security
version: 1.0.0
description: Security guidelines for LLM applications based on OWASP Top 10 for LLM 2026. Use when building LLM apps, reviewing AI security, implementing RAG systems, building agents or MCP servers, or asking about LLM vulnerabilities like "prompt injection" or "check LLM security".
homepage: https://github.com/PrismorSec/prismor
metadata: {"openclaw":{"emoji":"🤖","category":"security"}}
attribution: Curated and enhanced for Prismor, structured around the OWASP Top 10 for LLM applications.
---

# LLM Security Guidelines (OWASP Top 10 for LLM 2026)

Comprehensive security rules for building secure LLM applications. Based on the OWASP Top 10 for Large Language Model Applications 2026 — the authoritative guide to LLM security risks.

> **Note:** These rules are curated and enhanced for Prismor, and structured around the [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/).

## How to Use This Skill

1. When building or reviewing LLM applications, reference these security guidelines automatically.
2. Each rule file includes vulnerable patterns and secure implementations.
3. Rules cover the complete LLM application lifecycle: training, deployment, and inference.
4. When a user asks about "prompt injection", "LLM security", "RAG security", or "AI agent security" — consult the relevant rules below.

## Rule Directories

| File | Vulnerability | Impact |
|------|--------------|--------|
| `rules/prompt-injection.md` | LLM01: Prompt Injection | CRITICAL |
| `rules/sensitive-disclosure.md` | LLM02: Sensitive Information Disclosure | CRITICAL |
| `rules/excessive-agency.md` | LLM03: Excessive Agency | HIGH |
| `rules/supply-chain.md` | LLM04: Supply Chain | CRITICAL |
| `rules/data-poisoning.md` | LLM05: Data and Model Poisoning | CRITICAL |
| `rules/unbounded-consumption.md` | LLM06: Unbounded Consumption | HIGH |
| `rules/misinformation.md` | LLM07: Misinformation | MEDIUM |
| `rules/system-prompt-leakage.md` | LLM08: Hidden Context Exposure | HIGH |
| `rules/vector-embedding.md` | LLM09: Vector and Embedding Weaknesses | HIGH |
| `rules/output-handling.md` | LLM10: Improper Output Handling | CRITICAL |
| `rules/agentic-applications.md` | ASI01–ASI10: Agentic applications | CRITICAL |
| `rules/mcp-security.md` | MCP servers and clients | CRITICAL |

> **IDs changed in 2026.** OWASP renumbered eight of the ten entries, so `LLM03` means Supply Chain in 2025 and Excessive Agency in 2026. Include the year when you report one, for example `LLM03:2026`.
>
> 2025 → 2026: 03→04, 04→05, 05→10, 06→03, 07→08, 08→09, 09→07, 10→06. 01 and 02 are unchanged.

## Categories

### Critical Impact

- **LLM01: Prompt Injection** — Assume it can succeed; enforce limits outside the model and separate reading untrusted text from acting
- **LLM02: Sensitive Information Disclosure** — Load only what this user may see, and redact before text reaches the model or the logs
- **LLM04: Supply Chain** — Pin models by commit, use safetensors, and leave remote code off
- **LLM05: Data and Model Poisoning** — Control who can write to training data and indexes, and test before promoting a model
- **LLM10: Improper Output Handling** — Escape, bind or validate model output exactly as you would a form field
- **Agentic applications** — Enforce permissions outside the model; separate private data, untrusted content and outbound access
- **MCP** — Check token audience, authorize inside each tool, pin tool definitions

### High Impact

- **LLM03: Excessive Agency** — Give few, narrow tools, and ask a person before actions that are hard to undo
- **LLM06: Unbounded Consumption** — Cap input size, output tokens, agent steps and spend for each user
- **LLM08: Hidden Context Exposure** — Keep keys and must-hold rules out of anything the model can read
- **LLM09: Vector and Embedding Weaknesses** — Filter by tenant inside the search, then recheck the live permission

### Medium Impact

- **LLM07: Misinformation** — Show sources, and have a person check answers that matter

## Agent Instructions

When reviewing or building LLM applications, automatically apply these checks:

1. **User input passed to LLM** → Read `rules/prompt-injection.md`
2. **PII or credentials in model context** → Read `rules/sensitive-disclosure.md`
3. **Third-party models or fine-tuning pipelines** → Read `rules/supply-chain.md`
4. **Training data ingestion** → Read `rules/data-poisoning.md`
5. **LLM output used in code, SQL, or HTML** → Read `rules/output-handling.md`
6. **LLM tools or function calling** → Read `rules/excessive-agency.md`
7. **System prompt design** → Read `rules/system-prompt-leakage.md`
8. **RAG or embedding pipelines** → Read `rules/vector-embedding.md`
9. **LLM model results** → Read `rules/misinformation.md`
10. **API endpoints exposed by LLM apps** → Read `rules/unbounded-consumption.md`
11. **Agents that use tools, memory or other agents** → Read `rules/agentic-applications.md`
12. **MCP servers, clients or configuration** → Read `rules/mcp-security.md`

If a vulnerability is detected, report it with:
- **OWASP category with its year** (such as `LLM01:2026` or `ASI02`)
- **Severity level** (CRITICAL / HIGH / MEDIUM)
- **Specific pattern** that is vulnerable
- **Recommended fix** with a code example from the relevant rule file

## Key Principles

1. **The model is not a security boundary** — every control that matters runs in ordinary code
2. **Everything the model reads can steer it** — and everything it writes needs checking
3. **Act with the user's rights** — never with more than the person asking has
4. **Make mistakes cheap** — prefer drafts, limits and actions that can be undone
5. **Leave a trail** — record the user, prompt version, model, tool calls and results

## References

- [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/)
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [OWASP MCP Top 10 (beta)](https://owasp.org/www-project-mcp-top-10/)
- [MITRE ATLAS — Adversarial Threat Landscape for AI Systems](https://atlas.mitre.org/)
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)
- [Prismor](https://github.com/PrismorSec/prismor)
