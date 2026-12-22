---
name: llm-security
version: 2.0.0
description: Security rules for LLM apps, RAG, agents and MCP, mapped to the OWASP LLM Top 10 2026 and Agentic Top 10 2026. Use when building or reviewing anything that sends text to a model, gives a model tools, or installs an MCP server.
homepage: https://github.com/PrismorSec/security-playbook
---

# LLM Security

The model is not a security boundary. Anything it reads can steer it, so controls that matter run in ordinary code, with the rights of the person asking.

Find the rows that match, and read only those rules.

| Rule | Read it when | OWASP | Impact |
|------|--------------|-------|--------|
| [`prompt-injection`](rules/prompt-injection.md) | Any outside text reaches a model | LLM01 | CRITICAL |
| [`sensitive-disclosure`](rules/sensitive-disclosure.md) | Personal data or credentials are near a model | LLM02 | CRITICAL |
| [`excessive-agency`](rules/excessive-agency.md) | A model can call tools or functions | LLM03 | HIGH |
| [`supply-chain`](rules/supply-chain.md) | Downloads or loads models, adapters or datasets | LLM04 | CRITICAL |
| [`data-poisoning`](rules/data-poisoning.md) | Trains, fine-tunes or collects feedback | LLM05 | CRITICAL |
| [`unbounded-consumption`](rules/unbounded-consumption.md) | Exposes a model endpoint or runs an agent loop | LLM06 | HIGH |
| [`misinformation`](rules/misinformation.md) | People rely on the model's answers | LLM07 | MEDIUM |
| [`system-prompt-leakage`](rules/system-prompt-leakage.md) | Writes a system prompt or fills a context | LLM08 | HIGH |
| [`vector-embedding`](rules/vector-embedding.md) | Uses embeddings, RAG or a vector store | LLM09 | HIGH |
| [`output-handling`](rules/output-handling.md) | Model output reaches SQL, HTML, a shell or a URL | LLM10 | CRITICAL |
| [`agentic-applications`](rules/agentic-applications.md) | An agent has memory, sub-agents or outbound tools | ASI01–ASI10 | CRITICAL |
| [`mcp-security`](rules/mcp-security.md) | Builds, installs or configures an MCP server or client | MCP (beta) | CRITICAL |

**OWASP renumbered this list in 2026**, so always give the year, as in `LLM03:2026`. From 2025 to 2026: 03→04, 04→05, 05→10, 06→03, 07→08, 08→09, 09→07, 10→06. 01 and 02 did not move.

## Before You Report a Finding

1. **Trace it.** Name the input an attacker controls and the line where it does harm. No path, no finding.
2. **Look for the guard.** Check middleware, the framework default and the caller first.
3. **Say what it gives them.** Rate it by the result for the attacker, not by how the code looks.
4. **Show the fix.** Give file and line, the OWASP ID with its year, and the smallest change that closes it.

If you could not confirm something, say so and list it separately.
