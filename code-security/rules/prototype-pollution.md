---
title: Prevent Prototype Pollution
impact: HIGH
impactDescription: A crafted key can add a property to every object in the process, changing security checks far from the bug
tags: security, prototype-pollution, javascript, typescript, nodejs, cwe-1321
attribution: Written for Prismor
---

## Prevent Prototype Pollution

Most JavaScript objects inherit from `Object.prototype`. Code that writes to a path chosen by the user can be steered there through `__proto__` or `constructor.prototype`. After that, `{}.isAdmin` may be `true` everywhere.

**Look for:** recursive merge, clone and "set by path" helpers, query parsers that build nested objects, and plain objects used as dictionaries with user-supplied keys.

---

### Deep Merge Is the Usual Cause

**Vulnerable:**

```javascript
function merge(into, from) {
  for (const k in from) {
    if (from[k] && typeof from[k] === 'object') merge((into[k] ??= {}), from[k]);
    else into[k] = from[k];
  }
}
merge(settings, JSON.parse('{"__proto__": {"isAdmin": true}}'));
({}).isAdmin; // true, for every object
```

**Secure (copy the fields you know about):**

```javascript
function readSettings(input) {
  return {
    theme: input?.theme === 'dark' ? 'dark' : 'light',
    pageSize: Math.min(Math.max(Number(input?.pageSize) || 25, 10), 100),
  };
}
```

A schema library that drops unknown keys does the same job for larger objects.

---

### If You Need a Generic Merge

```javascript
const BLOCKED = new Set(['__proto__', 'constructor', 'prototype']);

function safeMerge(into, from) {
  for (const [k, v] of Object.entries(from)) {
    if (BLOCKED.has(k)) continue;
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const base = Object.hasOwn(into, k) && typeof into[k] === 'object' ? into[k] : null;
      into[k] = safeMerge(base ?? {}, v);
    } else {
      into[k] = v;
    }
  }
  return into;
}
```

Block all three names. Blocking `__proto__` alone leaves the `constructor.prototype` route open.

---

### Use `Map` for User-Supplied Keys

**Vulnerable:**

```javascript
const votes = {};
votes[req.body.option] = (votes[req.body.option] || 0) + 1;
```

**Secure:**

```javascript
const votes = new Map();
votes.set(req.body.option, (votes.get(req.body.option) ?? 0) + 1);
```

`Object.create(null)` also works, because that object has no prototype to reach.

---

### Make the Check Itself Robust

Pollution does harm when code reads a property that was never set. Check for the object's own property in security decisions:

```javascript
if (Object.hasOwn(user, 'isAdmin') && user.isAdmin === true) showAdminTools();
```

As a safety net, start Node with `--disable-proto=delete`, or call `Object.freeze(Object.prototype)` at startup. Test first, because some older packages rely on changing it.

---

## Key Prevention Rules

1. **Copy named fields** — generic merging of request data is rarely needed
2. **Use `Map` for dictionaries** — when the keys come from users
3. **Block all three key names** — in any code that writes by path
4. **Read own properties** — in permission and configuration checks
5. **Keep merge libraries updated** — many have had this bug
6. **Test with a real payload** — send `{"__proto__": {"polluted": 1}}`, then assert that `({}).polluted` is `undefined`

**References:**
- [CWE-1321: Prototype Pollution](https://cwe.mitre.org/data/definitions/1321.html)
- [OWASP Prototype Pollution Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html)
- [MDN: Object.hasOwn](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/hasOwn)
