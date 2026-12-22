---
title: LLM08 - Prevent Hidden Context Exposure
impact: HIGH
impactDescription: Anything placed in the context can end up in an answer, including keys, internal rules and other people's data
tags: security, llm, system-prompt, context, secrets, owasp-llm08
attribution: Written for Prismor
---

## LLM08: Prevent Hidden Context Exposure

Users see the chat. The model also sees the system prompt, tool definitions, retrieved documents, memory and earlier tool results. Work on the basis that a determined user can get any of it repeated back, translated, or encoded. OWASP called this risk System Prompt Leakage until 2026, and the wider name fits better.

**The test:** if the whole context appeared on a public page tomorrow, what would have to change? Whatever comes to mind should not be in there.

---

### Keep Credentials in the Tool

**Vulnerable:**

```python
SYSTEM = f"Look up parcels at {TRACKING_URL} using the key {TRACKING_KEY}."
```

**Secure (the model gets a function, and the function has the key):**

```python
SYSTEM = "Use track_parcel to look up a parcel."

def track_parcel(session, parcel_id: str) -> dict:
    parcel = parcels.get_for_customer(parcel_id, session.customer_id)
    if parcel is None:
        return {"error": "not found"}
    r = requests.get(
        f"{TRACKING_URL}/{parcel.carrier_ref}",
        headers={"Authorization": f"Bearer {TRACKING_KEY}"},
        timeout=10,
    )
    r.raise_for_status()
    data = r.json()
    return {"status": data["status"], "eta": data["eta"]}  # not the whole response
```

Check error paths as well. An exception message with the request URL or headers in it goes back into the context.

---

### Do Not Hide Rules That Must Hold

**Vulnerable (leaking the prompt reveals the code, and anyone can use it):**

```text
If the customer says the staff code HERON-20, apply a 20% discount.
```

**Secure:** the checkout service decides who gets a discount, from the signed-in account. The prompt says nothing about it.

A prompt that leaks should be embarrassing at worst. If it would be a breach, a control is in the wrong place.

---

### Load Only What This User May See

Do not give the model data and ask it to keep quiet about it.

**Vulnerable:**

```python
context = {"customer": customer.to_dict(), "note": "Never mention the fraud score."}
```

**Secure:**

```python
context = {"customer": {"name": customer.first_name, "plan": customer.plan}}
```

Start a new context for each user. Do not reuse a conversation, an agent process or a cached prompt that holds another person's data.

---

### Use Canaries to Notice Leaks

Put a random marker in the system prompt and look for it in the output.

```python
CANARY = "ctx-" + secrets.token_hex(8)

def check(answer: str) -> str:
    if CANARY in answer:
        alert("system prompt appeared in output")
        return "Sorry, I can't help with that."
    return answer
```

This catches word-for-word copies only. A paraphrase or an encoded copy gets past it, so use it as an alarm and not as the protection.

---

## Key Prevention Rules

1. **Keep secrets out of the context** — in prompts, tool descriptions, examples and memory
2. **Trim tool results** — return the fields the task needs
3. **Enforce rules in code** — so that knowing the prompt gives no advantage
4. **Load data with the user's own permissions** — rather than asking the model to withhold it
5. **Separate sessions** — no context shared between users
6. **Clean up error messages** — before the model sees them
7. **Replace any secret that was ever in a prompt** — logs and traces have a copy

**References:**
- [OWASP LLM08:2026 Hidden Context Exposure](https://genai.owasp.org/top-10-for-llm-applications-2026/)
- [CWE-200: Exposure of Sensitive Information](https://cwe.mitre.org/data/definitions/200.html)
- [CWE-522: Insufficiently Protected Credentials](https://cwe.mitre.org/data/definitions/522.html)
