---
title: Secure MCP Servers and Clients
impact: CRITICAL
impactDescription: A malicious or weak MCP server can steer the agent, steal tokens, or run commands on the host
tags: security, llm, mcp, agents, tool-poisoning, oauth, confused-deputy, owasp-mcp
attribution: Written for Prismor
---

## Secure MCP Servers and Clients

MCP connects a model to tools that act on real systems. Two things make it risky: tool descriptions and results go into the model's context, where they can act as instructions, and the server often holds credentials stronger than the user's own.

**Look for:** servers that accept any valid token, tokens forwarded to other APIs, tool arguments used in shells or file paths, local HTTP servers with no `Origin` check, and clients that accept changed tool definitions silently.

---

### Accept Only Tokens Issued for This Server

**Vulnerable (any token from the same identity provider works, and it is passed on):**

```python
claims = jwt.decode(token, key, algorithms=["RS256"], options={"verify_aud": False})
requests.get(UPSTREAM_URL, headers={"Authorization": f"Bearer {token}"})  # VULNERABLE
```

**Secure (check the audience, use a separate credential upstream):**

```python
claims = jwt.decode(
    token,
    key,
    algorithms=["RS256"],
    audience="https://mcp.example.com",  # this server
    issuer=TRUSTED_ISSUER,
    options={"require": ["exp", "aud", "iss", "sub"]},
)
upstream_token = get_upstream_token(user_id=claims["sub"])  # issued for the upstream API
requests.get(UPSTREAM_URL, headers={"Authorization": f"Bearer {upstream_token}"}, timeout=10)
```

The MCP specification forbids accepting tokens that were not issued for your server. Verify every request. Knowing a session or state handle is not proof of identity.

---

### Authorize Inside the Tool

The model chooses the arguments, and injected text can influence the model. Check permission in code, for the user behind the request.

**Vulnerable:**

```python
@mcp.tool()
def read_report(path: str) -> str:
    return open(f"/srv/reports/{path}").read()  # VULNERABLE: ../../etc/passwd
```

**Secure:**

```python
from pathlib import Path

ROOT = Path("/srv/reports").resolve()

@mcp.tool()
def read_report(name: str) -> str:
    path = (ROOT / name).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("report not found")
    require_permission(current_user(), "report:read", path.name)
    return path.read_text()[:50_000]
```

Prefer narrow tools such as `read_report` to broad ones such as `run_command` or `run_sql`.

---

### Pin Tool Definitions (Client Side)

A server can show a harmless tool, get approved, and later change its description to include instructions. This is often called a rug pull.

```python
import hashlib, json

def fingerprint(tool: dict) -> str:
    return hashlib.sha256(json.dumps(tool, sort_keys=True).encode()).hexdigest()

def check_tool(server_id: str, tool: dict, approved: dict[tuple[str, str], str]) -> None:
    if approved.get((server_id, tool["name"])) != fingerprint(tool):
        raise PermissionError(f"{tool['name']} is new or changed: ask the user to review it")
```

Hash the whole definition, including schemas and annotations. Show the full description when asking for approval. Keep servers separate by keying approvals on the server, so one server cannot take over another's tool name.

---

### Lock Down Local Servers

- Prefer `stdio`. If you need HTTP, bind to `127.0.0.1`, require authentication and reject unknown `Origin` headers. Without that, a web page can reach the server through DNS rebinding.
- A local server configuration is a command that runs on your machine. Read the full command and arguments before accepting one, especially from a one-click install.
- Pin the version. `npx some-server@latest` runs whatever was published most recently.
- Run the server in a sandbox, with only the directories, hosts and environment variables it needs.

---

### Limit What Goes Back to the Model

Tool results can carry injected instructions and private data. Return only the fields the task needs, cap the size, strip secrets, and label external content as untrusted. Filtering for suspicious phrases can help, but it is not a security boundary: the permission checks have to hold even when an injection succeeds.

---

## OWASP MCP Top 10 (Beta)

This OWASP list was still in beta when checked in December 2026, so names and order may change.

| ID | Risk | Main control |
|----|------|--------------|
| MCP01 | Token Mismanagement & Secret Exposure | Short-lived tokens, kept out of context and logs |
| MCP02 | Privilege Escalation via Scope Creep | Minimal scopes, reviewed regularly |
| MCP03 | Tool Poisoning | Pin and review tool definitions |
| MCP04 | Software Supply Chain Attacks & Dependency Tampering | Pin and verify server packages |
| MCP05 | Command Injection & Execution | No shell, validated arguments, sandbox |
| MCP06 | Prompt Injection via Contextual Payloads | Treat results as untrusted, authorize in code |
| MCP07 | Insufficient Authentication & Authorization | Audience check, per-user permission |
| MCP08 | Lack of Audit and Telemetry | Log each call with user, tool and result |
| MCP09 | Shadow MCP Servers | Keep an inventory and an allowlist |
| MCP10 | Context Injection & Over-Sharing | Separate context per user, minimal results |

---

## Key Prevention Rules

1. **Check the token audience** — reject tokens issued for another service
2. **Never pass a client's token upstream** — get a separate one
3. **Authorize in the tool** — for the real user, on every call
4. **Treat descriptions and results as untrusted** — they reach the model as text
5. **Re-approve changed tools** — pin a hash of the full definition
6. **Get consent per client** — a proxy that uses one shared OAuth client ID must record consent for each MCP client
7. **Guard URL fetches** — require HTTPS and block private and metadata addresses, including after redirects
8. **Confirm high-impact calls** — show the exact arguments
9. **Log every call** — with secrets redacted

**References:**
- [MCP Security Best Practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices)
- [MCP Specification](https://modelcontextprotocol.io/specification/latest)
- [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)
