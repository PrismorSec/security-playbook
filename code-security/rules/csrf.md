---
title: Prevent Cross-Site Request Forgery (CSRF)
impact: HIGH
impactDescription: Another website can use a signed-in visitor's browser to change data in your application
tags: security, csrf, cookies, samesite, cwe-352, owasp-a01
attribution: Written for Prismor
---

## Prevent Cross-Site Request Forgery (CSRF)

Browsers attach your cookies to requests that other sites start. If a cookie alone is enough to change something, a hostile page can make that change for any visitor who is signed in to your site.

**It applies when** the browser sends the credential by itself: cookies, HTTP Basic or client certificates. An API that only accepts an `Authorization` header set by your own code is not exposed.

**Look for:** CSRF checks switched off to make a webhook or mobile client work, `GET` routes that change data, and `SameSite=None` cookies.

---

### Keep the Framework's Protection On

Django, Rails, Laravel and Spring Security ship with CSRF protection. The usual bug is an exemption that is too wide.

**Vulnerable (one webhook needed an exemption, so everything lost protection):**

```java
http.csrf(csrf -> csrf.disable());
```

**Secure (exempt only the route that checks a signature instead):**

```java
http.csrf(csrf -> csrf.ignoringRequestMatchers("/webhooks/payments"));
```

---

### Where the Framework Has None

Express has no built-in protection, and the once-common `csurf` package is deprecated. Current browsers say where a request came from, so the server can refuse cross-site changes:

```javascript
const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);
const OWN_ORIGIN = 'https://app.example.com';

function blockCrossSite(req, res, next) {
  if (SAFE.has(req.method)) return next();
  const site = req.get('Sec-Fetch-Site');
  // Older browsers do not send Sec-Fetch-Site, so fall back to Origin
  const ok = site ? site === 'same-origin' : req.get('Origin') === OWN_ORIGIN;
  return ok ? next() : res.sendStatus(403);
}

app.use(blockCrossSite);
```

Mount it before the routes. Never treat a missing `Sec-Fetch-Site` as same-origin: check `Origin`, and refuse the request if that is missing too. Clients that are not browsers send neither header, so give them token authentication on separate routes.

Go 1.25 and later include the same idea as `http.CrossOriginProtection`.

---

### Set the Cookie Attributes

```http
Set-Cookie: __Host-session=<random>; Path=/; Secure; HttpOnly; SameSite=Lax
```

`SameSite=Lax` stops cookies on cross-site `POST` requests. Use it as a second layer: it does not protect against a compromised sibling subdomain, and it still sends cookies when a user follows a link.

---

### Never Change Data on GET

**Vulnerable (an image tag on any site can trigger it):**

```python
@app.get("/team/<int:team_id>/leave")
def leave_team(team_id): ...
```

**Secure:**

```python
@app.post("/team/<int:team_id>/leave")
def leave_team(team_id): ...
```

---

## Key Prevention Rules

1. **Leave the default on** — and exempt single routes, never the whole application
2. **Use `POST`, `PUT`, `PATCH` or `DELETE` for changes** — `GET` must be safe to repeat
3. **Check the request's origin or a token** — on every request that changes data
4. **Set `SameSite`** — as an extra layer, not the only one
5. **Protect the login form too** — otherwise an attacker can sign a victim in to the attacker's account
6. **Ask again for the password or a passkey** — before email, password or payout changes
7. **Fix XSS first** — a script on your own page passes every CSRF check

**References:**
- [CWE-352: Cross-Site Request Forgery](https://cwe.mitre.org/data/definitions/352.html)
- [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [MDN: Sec-Fetch-Site](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Site)
- [OWASP A01:2025 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/)
