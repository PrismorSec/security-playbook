---
title: Secure Agentic Applications
impact: CRITICAL
impactDescription: Injected content can redirect an agent that holds real permissions, and the damage spreads through memory and other agents
tags: security, llm, agents, multi-agent, memory-poisoning, tool-misuse, owasp-asi
attribution: Written for Prismor
---

## Secure Agentic Applications

An agent plans, calls tools, remembers things and may hand work to other agents. Assume that someone will eventually get instructions into its context, and design so that a hijacked agent still cannot do serious harm.

**Look for:** agents running with a developer's or admin's full credentials, tools that both read untrusted content and send data out, memory written from web pages or email, and agents that trust messages because another agent sent them.

---

### Break Up the Dangerous Combination

An agent can leak data when it has all three of these: access to private data, exposure to untrusted content, and a way to send data out. Remove one, or put a person in between.

**Vulnerable (reads the inbox, then may email anyone):**

```python
agent = Agent(tools=[read_inbox, search_crm, send_email])
```

**Secure (code outside the model decides, based on what the session has read):**

```python
READS_UNTRUSTED = {"read_inbox", "fetch_url"}
SENDS_OUT = {"send_email", "http_post", "fetch_url"}  # a URL can carry data out too
ALLOWED = READS_UNTRUSTED | SENDS_OUT | {"search_crm"}

def call_tool(session, name, args):
    if name not in ALLOWED:
        raise PermissionError(name)
    if name in SENDS_OUT and session.saw_untrusted:
        # Shows the real recipient and body, not the model's summary of them
        if not ask_user_to_approve(session.user, name, args):
            raise PermissionError("not approved")
    if name in READS_UNTRUSTED:
        session.saw_untrusted = True  # stays set for the rest of the session
    return TOOLS[name](session.user, **args)
```

---

### Give the Agent Its Own Narrow Identity

**Vulnerable:** every agent shares one long-lived admin key.

**Secure:** each run gets a short-lived credential limited to the task and to what the user could do themselves. Logs then show which agent acted, and for whom. Revoking one agent does not break the others.

---

### Protect Memory

Text saved to memory is loaded into later sessions, so one injection can keep working for weeks.

```python
def remember(user_id: str, text: str, source: str) -> None:
    if source != "user":  # web pages, files, tool results and other agents
        raise PermissionError("only the user's own statements are saved automatically")
    memory.insert(user_id=user_id, text=text[:2000], source=source, expires_in_days=90)
```

Keep memory separate for each user, store where each entry came from, and let users see and delete entries. Apply the same care to files the agent loads as instructions, such as `CLAUDE.md`, `AGENTS.md`, rules and skills.

---

### Treat Other Agents as Untrusted Callers

A message from another agent is input, not authority. Authenticate the sender, validate the message against a schema, and check permission for the original user. An agent must not be able to gain rights by asking a stronger agent to act for it.

---

### Contain Failures

- Run generated code in a sandbox with no credentials and no network by default.
- Cap steps, time, spend and the number of sub-agents for each task.
- Keep a kill switch that works without the agent's cooperation.
- Stop after repeated failures. Do not let agents retry each other in a loop.
- Prefer reversible actions, such as a draft, a branch or a soft delete.

---

## OWASP Top 10 for Agentic Applications 2026

| ID | Risk | Main control |
|----|------|--------------|
| ASI01 | Agent Goal Hijack | Treat content as data, gate actions outside the model |
| ASI02 | Tool Misuse and Exploitation | Narrow tools, checked arguments |
| ASI03 | Identity and Privilege Abuse | Short-lived identity for each agent and task |
| ASI04 | Agentic Supply Chain Vulnerabilities | Review and pin tools, skills, plugins and MCP servers |
| ASI05 | Unexpected Code Execution (RCE) | Sandbox without secrets or open network |
| ASI06 | Memory & Context Poisoning | Track sources, separate users, expire entries |
| ASI07 | Insecure Inter-Agent Communication | Authenticate and validate messages |
| ASI08 | Cascading Failures | Limits, circuit breakers, isolation |
| ASI09 | Human-Agent Trust Exploitation | Show real parameters, ask rarely and clearly |
| ASI10 | Rogue Agents | Inventory, monitoring, kill switch |

---

## Key Prevention Rules

1. **Enforce outside the model** — a system prompt is guidance, not access control
2. **Do not combine private data, untrusted content and outbound access** — without approval in between
3. **Limit the agent to the user's rights** — and to the task at hand
4. **Record where content came from** — and use it when deciding what is allowed
5. **Ask for approval sparingly** — people stop reading constant prompts, so save them for actions that matter
6. **Log the full chain** — user, agent, sub-agent, tool, arguments and result
7. **Test with injections** — plant instructions in a page, file and tool result, then confirm the action is still blocked

For single-tool permissions see `excessive-agency.md`. For MCP see `mcp-security.md`.

**References:**
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [The lethal trifecta for AI agents (Simon Willison)](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)
