---
title: Prevent Code Injection
impact: CRITICAL
impactDescription: Evaluating text that a user influenced gives them the full power of the application process
tags: security, code-injection, eval, ssti, rce, cwe-94, cwe-95, cwe-1336, owasp-a05
attribution: Written for Prismor
---

## Prevent Code Injection

`eval` is almost always standing in for something smaller: a parser, a lookup table or a template. Find out what the code needs and use that instead.

**Look for:** `eval`, `exec`, `new Function`, `setTimeout` with a string, `instance_eval`, `ScriptEngine`, templates compiled from user text, and names from a request passed to `getattr`, `send` or `import`.

---

### Replace `eval` With the Right Tool

| The code wants to | Use |
|-------------------|-----|
| Read structured data | A JSON parser |
| Read a Python literal | `ast.literal_eval`, with a size limit |
| Pick an operation by name | A dictionary of functions |
| Work out a formula | A small expression parser that has no function calls |
| Fill in a message | A template you wrote, with values passed in |

**Vulnerable (a discount rule typed by a merchant):**

```python
price = eval(rule, {"price": price})  # the globals dict is not a sandbox
```

**Secure (the merchant picks a rule and supplies a number):**

```python
from decimal import Decimal

RULES = {
    "percent_off": lambda price, n: price * (100 - n) / 100,
    "amount_off": lambda price, n: max(price - n, Decimal(0)),
}

def apply_rule(name: str, price: Decimal, n: Decimal) -> Decimal:
    if name not in RULES or not 0 <= n <= 100:
        raise ValueError("unknown rule")
    return RULES[name](price, n)
```

---

### Do Not Dispatch on Raw Names

**Vulnerable (inherited methods such as `constructor` are reachable):**

```javascript
const result = reports[req.params.action](req.body);
```

**Secure:**

```javascript
const ACTIONS = new Map([
  ['summary', buildSummary],
  ['export', buildExport],
]);

app.post('/reports/:action', (req, res) => {
  const action = ACTIONS.get(req.params.action);
  if (!action) return res.sendStatus(404);
  res.json(action(req.body));
});
```

In Ruby, `public_send(params[:m])` has the same flaw. In Python, so does calling the result of `getattr` with a name from the request.

---

### Never Compile User Text as a Template

**Vulnerable (a name containing `{{ }}` becomes template code):**

```python
render_template_string("Hello " + display_name)
```

**Secure:**

```python
render_template_string("Hello {{ name }}", name=display_name)
```

If customers must write templates, use a language with no code access, such as Liquid or Mustache.

---

### When Running User Code Is the Product

Notebooks, plugins and agent code tools need a real boundary: a separate container, microVM or WebAssembly runtime with no secrets, no network by default, and limits on CPU, memory and time. Language-level sandboxes are not enough. Node's own documentation says that its `vm` module is not a security mechanism.

---

## Key Prevention Rules

1. **Remove `eval`** — there is nearly always a parser or a table that fits
2. **Do not filter for bad words** — encodings and aliases defeat blocklists
3. **Look names up in a map** — do not reach for attributes directly
4. **Keep templates constant** — users supply values only
5. **Isolate code you must run** — at the operating system level
6. **Treat model-written code as user code** — see `llm-security/rules/output-handling.md`

**References:**
- [CWE-94: Code Injection](https://cwe.mitre.org/data/definitions/94.html)
- [CWE-95: Eval Injection](https://cwe.mitre.org/data/definitions/95.html)
- [CWE-1336: Template Injection](https://cwe.mitre.org/data/definitions/1336.html)
- [OWASP A05:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/)
