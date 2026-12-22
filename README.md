# Security Playbook

**37 security rules that teach your coding agent to write safe code.** Plain Markdown, mapped to the current OWASP lists. Works with Claude Code, Cursor, Codex and anything else that reads files.

```text
/plugin marketplace add PrismorSec/security-playbook
/plugin install security-playbook@prismor-security
```

Then run a review:

```text
/security-playbook:code-security review this branch
```

To use the rules while the agent writes code too, add this line to your `CLAUDE.md`:

```text
Before writing or reviewing code, use the security-playbook skill that matches it.
```

## What a rule looks like

Each rule shows the bug next to the fix. Shortened from [`access-control`](code-security/rules/access-control.md):

```python
# Vulnerable: any signed-in user can read any invoice
invoice = db.session.get(Invoice, invoice_id)

# Secure: ownership is part of the query
invoice = Invoice.query.filter_by(id=invoice_id, tenant_id=current_user.tenant_id).first_or_404()
```

## What's inside

| Skill | Covers |
|-------|--------|
| [`code-security`](code-security/SKILL.md) | 25 rules: injection, access control, secrets, crypto, supply chain, Docker, Kubernetes, Terraform, GitHub Actions |
| [`llm-security`](llm-security/SKILL.md) | 12 rules: prompt injection, RAG, agents, MCP servers |
| [`behavioral-security`](behavioral-security/SKILL.md) | One page of guardrails for the agent itself |

- **Small on purpose.** The agent reads a short index, then only the rules that match the code in front of it.
- **Current.** OWASP Top 10:2025, LLM Top 10 **2026** (which renumbered eight of its ten entries) and Agentic Top 10 2026.
- **Asks for evidence.** The agent is told to trace a finding from input to harm before reporting it.

## Other agents

Copy the playbook into your project, so the rules change only when you update them:

```bash
git clone --depth 1 https://github.com/PrismorSec/security-playbook .security-playbook
rm -rf .security-playbook/.git
```

Then add this line to `AGENTS.md` or `.cursorrules`:

```text
Before writing or reviewing code, read .security-playbook/security.md and follow it.
```

## Rules guide. Prismor enforces.

An agent can ignore a Markdown file. [Prismor](https://github.com/PrismorSec/prismor) checks its actions as they happen and can block the dangerous ones.

## Contributing

Found a mistake or a missing rule? Open a pull request with one file in `rules/` and one row in that skill's `SKILL.md`. Write it in your own words, and show both the bug and the fix.

## License

[Apache-2.0](LICENSE)
