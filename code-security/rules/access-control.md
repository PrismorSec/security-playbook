---
title: Enforce Access Control
impact: CRITICAL
impactDescription: Users can read or change other users' data, cross tenant boundaries, or give themselves admin rights
tags: security, authorization, idor, bola, multitenancy, mass-assignment, cwe-639, cwe-862, cwe-863, cwe-915, owasp-a01
attribution: Written for Prismor
---

## Enforce Access Control

Being logged in proves who the caller is. It does not prove they may touch this record. Most access control bugs are a missing check: the endpoint works, the tests pass, and nobody tried it with a second user's ID.

**Look for:** an ID from the request used in a lookup with no owner or tenant condition, a role or tenant read from the request body, request bodies passed straight into a model, and admin routes protected only by a hidden button.

---

### Scope Every Lookup to the Caller (IDOR / BOLA)

**Vulnerable (any logged-in user can read any invoice):**

```python
@app.get("/invoices/<uuid:invoice_id>")
@login_required
def get_invoice(invoice_id):
    invoice = db.session.get(Invoice, invoice_id)  # VULNERABLE: no owner check
    return jsonify(invoice.to_dict())
```

**Secure (ownership is part of the query):**

```python
@app.get("/invoices/<uuid:invoice_id>")
@login_required
def get_invoice(invoice_id):
    invoice = Invoice.query.filter_by(
        id=invoice_id,
        tenant_id=current_user.tenant_id,  # from the session, never the request
    ).first_or_404()
    return jsonify(invoice.to_dict())
```

Return the same 404 for "does not exist" and "not yours", so the response does not confirm that an ID is valid. Random IDs slow down guessing but are not a permission check: IDs leak through logs, links and referrers.

Check child records too. `/projects/1/files/99` must confirm that file 99 belongs to project 1, as well as that the caller can see project 1.

---

### Do Not Trust Identity From the Request

**Vulnerable:**

```javascript
app.post('/api/reports', requireLogin, async (req, res) => {
  // VULNERABLE: the caller picks their own tenant
  res.json(await reports.list({ tenantId: req.body.tenantId }));
});
```

**Secure:**

```javascript
app.post('/api/reports', requireLogin, async (req, res) => {
  res.json(await reports.list({ tenantId: req.user.tenantId }));
});
```

If users can belong to several tenants, accept the requested tenant and then verify membership on the server before using it.

---

### Block Mass Assignment

**Vulnerable (a caller adds `"role": "admin"` to the JSON):**

```javascript
await User.update(req.body, { where: { id: req.user.id } });
```

**Secure (only named fields can change):**

```javascript
const { displayName, timezone } = req.body;
await User.update({ displayName, timezone }, { where: { id: req.user.id } });
```

---

### Deny by Default

Protect the whole router and open up exceptions, so a new route is closed until someone decides otherwise.

**Vulnerable (each route must remember its own check):**

```javascript
app.get('/admin/users', requireAdmin, listUsers);
app.delete('/admin/users/:id', deleteUser);  // VULNERABLE: check forgotten
```

**Secure:**

```javascript
const admin = express.Router();
admin.use(requireLogin, requireAdmin);  // applies to every route below
admin.get('/users', listUsers);
admin.delete('/users/:id', deleteUser);
app.use('/admin', admin);
```

---

### Test With Two Users

A test with one user cannot find these bugs. For each resource, create it as user A and request it as user B.

```python
def test_other_tenant_cannot_read_invoice(client_b, invoice_owned_by_a):
    assert client_b.get(f"/invoices/{invoice_owned_by_a.id}").status_code == 404
```

Repeat for update, delete, list, export and search. Lists and exports are often missed.

---

## Key Prevention Rules

1. **Check the record as well as the login** — put the owner or tenant condition in the query itself
2. **Take identity from the session** — never from a body, query string or custom header the client controls
3. **Name the writable fields** — do not bind request bodies to models
4. **Deny by default** — apply checks at the router or policy layer
5. **Enforce on the server** — hiding a control in the UI protects nothing
6. **Cover every path to the data** — background jobs, exports, GraphQL resolvers, WebSockets and file links need the same check
7. **Test as a second user** — for reads, writes, lists and exports
8. **Log denials** — repeated denials across many IDs are a sign of enumeration

**References:**
- [OWASP A01:2025 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [CWE-862: Missing Authorization](https://cwe.mitre.org/data/definitions/862.html)
- [CWE-915: Mass Assignment](https://cwe.mitre.org/data/definitions/915.html)
