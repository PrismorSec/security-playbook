---
title: Secure JWT Authentication
impact: HIGH
impactDescription: A token that is read but not verified lets anyone sign in as anyone
tags: security, authentication, jwt, oauth, cwe-287, cwe-347, cwe-613, owasp-a07
attribution: Written for Prismor
---

## Secure JWT Authentication

A JWT is readable text with a signature attached. Until you verify that signature, the claims are only what the sender typed. After you verify it, you still need to know who issued the token, which service it was meant for, and whether it is still valid.

**Look for:** `decode` where `verify` was meant, an algorithm taken from the token's own header, no audience check, and tokens that last for weeks.

---

### Verify Before Reading

**Vulnerable (`decode` never looks at the signature):**

```javascript
app.use((req, res, next) => {
  req.user = jwt.decode(req.cookies.session);
  next();
});
```

**Secure:**

```javascript
app.use((req, res, next) => {
  try {
    req.user = jwt.verify(req.cookies.session, PUBLIC_KEY, {
      algorithms: ['ES256'],
      issuer: 'https://login.example.com',
      audience: 'billing-api',
    });
    next();
  } catch {
    res.sendStatus(401);
  }
});
```

---

### Fix the Algorithm Yourself

The token's header names an algorithm, but the sender wrote that header. If your code follows it, an attacker can choose `none`, or can switch from RS256 to HS256 so that your public key is used as a shared secret.

**Vulnerable:**

```python
alg = jwt.get_unverified_header(token)["alg"]
claims = jwt.decode(token, key, algorithms=[alg])
```

**Secure:**

```python
claims = jwt.decode(
    token,
    key,
    algorithms=["ES256"],
    issuer="https://login.example.com",
    audience="billing-api",
    options={"require": ["exp", "iss", "aud", "sub"]},
)
```

The Java equivalent with `com.auth0:java-jwt`:

```java
JWTVerifier verifier = JWT.require(Algorithm.ECDSA256(publicKey))
    .withIssuer("https://login.example.com")
    .withAudience("billing-api")
    .build();
String userId = verifier.verify(token).getSubject();
```

If you select a key by `kid`, look it up in your own list. Never use `kid`, `jku` or `x5u` as a path, a query value or a URL to fetch.

---

### Plan for Revocation

A signed token stays valid until it expires, even after the user signs out or is removed.

- Keep access tokens short, around 5 to 15 minutes.
- Keep refresh tokens on the server, replace them on each use, and end the whole session if an old one appears again.
- Recheck roles in the database for sensitive actions, because the token shows what was true when it was issued.

If one web application is both the issuer and the only consumer, a plain server-side session is simpler and can be revoked at once.

---

### Store Tokens Carefully

In browsers, prefer a cookie set with `HttpOnly`, `Secure` and `SameSite=Lax`, and add CSRF protection (see `csrf.md`). Any script on the page can read `localStorage`. Do not put secrets or personal data in claims, since anyone who holds the token can read them.

---

## Key Prevention Rules

1. **Call the verifying function** — and reject the request if it throws
2. **Hard-code the accepted algorithms** — one is usually enough
3. **Check issuer, audience and expiry** — a valid token for another service is not valid for yours
4. **Use strong keys** — asymmetric keys, or at least 256 random bits for HS256
5. **Rotate keys** — accept the old and new keys for a short overlap
6. **Keep access tokens short-lived** — and make refresh tokens revocable
7. **Test bad tokens** — expired, wrong audience, changed payload and `alg: none` must all return 401

**References:**
- [RFC 8725: JWT Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [CWE-347: Improper Verification of Cryptographic Signature](https://cwe.mitre.org/data/definitions/347.html)
- [CWE-613: Insufficient Session Expiration](https://cwe.mitre.org/data/definitions/613.html)
- [OWASP A07:2025 Authentication Failures](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/)
