---
title: Fail Closed and Log Security Events
impact: HIGH
impactDescription: Errors skip security checks or leak internals, and attacks go unnoticed because nothing useful was logged
tags: security, error-handling, exceptions, fail-closed, logging, cwe-636, cwe-209, cwe-117, cwe-532, cwe-778, owasp-a09, owasp-a10
attribution: Written for Prismor
---

## Fail Closed and Log Security Events

When a security check cannot finish, the answer must be "no". Attackers can cause errors on purpose with a timeout, an oversized value or a missing field, so an error path that allows access is a way around the check.

**Look for:** `except` or `catch` blocks around an auth check that continue or return true, ignored error values, stack traces in responses, and logs that hold tokens or raw user input.

---

### Fail Closed

**Vulnerable (a policy service outage lets everyone in):**

```python
def is_allowed(user, action):
    try:
        return policy_client.check(user.id, action)
    except Exception:
        return True  # VULNERABLE: fails open
```

**Secure:**

```python
def is_allowed(user, action):
    try:
        return policy_client.check(user.id, action, timeout=2) is True
    except Exception:
        logger.exception("policy check failed", extra={"user_id": user.id, "action": action})
        return False
```

**Vulnerable (Go, error ignored):**

```go
claims, _ := verifyToken(token) // VULNERABLE: claims may be empty or nil
serve(w, claims.UserID)
```

**Secure:**

```go
claims, err := verifyToken(token)
if err != nil {
    http.Error(w, "unauthorized", http.StatusUnauthorized)
    return
}
serve(w, claims.UserID)
```

---

### Undo Partial Work

An error halfway through a multi-step change can leave money moved or access granted with no record. Put the steps in one transaction.

```python
with db.transaction():  # rolls back everything if any step raises
    debit(source, amount)
    credit(target, amount)
    record_audit(source, target, amount)
```

---

### Keep Internals Out of Responses

**Vulnerable:**

```javascript
app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message, stack: err.stack });
});
```

**Secure (details go to the log, the user gets a reference):**

```javascript
const { randomUUID } = require('node:crypto');

app.use((err, req, res, next) => {
  const errorId = randomUUID();
  logger.error({ errorId, err }, 'unhandled error');
  res.status(500).json({ error: 'Something went wrong', errorId });
});
```

Turn off framework debug modes in production. For login and password reset, return the same message whether or not the account exists.

---

### Log Events an Investigator Needs

**Vulnerable (stores a token, and a newline in `username` can forge an entry):**

```python
logger.info(f"login failed for {username} with token {token}")
```

**Secure (structured fields, no secret, JSON formatter escapes newlines):**

```python
logger.warning("login_failed", extra={
    "username": username[:128],
    "source_ip": request.remote_addr,
    "request_id": g.request_id,
})
```

Record at least:

- Login success and failure, MFA changes and password resets
- Access denials
- Changes to roles, permissions, API keys and security settings
- Bulk reads, exports and deletes
- Actions an AI agent took, with the user it acted for

Each entry needs who, what, which resource, when, from where, and the result. Never log passwords, tokens, session IDs, full card numbers or complete request bodies.

---

## Key Prevention Rules

1. **Deny on error** — a check that throws, times out or returns something unexpected has failed
2. **Handle every returned error** — do not discard one from a security or data-changing call
3. **Make multi-step changes atomic** — roll back on failure
4. **Show users a reference ID** — keep stack traces, queries and paths in the log
5. **Log structured fields** — do not build log lines from raw input
6. **Keep secrets out of logs** — redact in the logger so one call site cannot forget
7. **Alert on the logs** — entries that nobody sees do not stop an attack
8. **Store logs away from the app** — so an attacker on the host cannot erase them
9. **Test the failure path** — make the dependency time out and assert that access is denied

**References:**
- [OWASP A10:2025 Mishandling of Exceptional Conditions](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/)
- [OWASP A09:2025 Security Logging and Alerting Failures](https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [CWE-636: Not Failing Securely](https://cwe.mitre.org/data/definitions/636.html)
- [CWE-532: Insertion of Sensitive Information into Log File](https://cwe.mitre.org/data/definitions/532.html)
