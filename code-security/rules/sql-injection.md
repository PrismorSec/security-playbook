---
title: Prevent SQL Injection
impact: CRITICAL
impactDescription: An attacker who can change the shape of a query can read, alter or destroy the data behind it
tags: security, sql, database, orm, cwe-89, owasp-a05
attribution: Written for Prismor
---

## Prevent SQL Injection

A database cannot tell which part of a query string you wrote and which part came from a user. Bound parameters solve this by sending the two separately, so a value stays a value whatever characters it contains.

**Look for:** any SQL text built with string joins, templates or format calls, `raw` and `execute` escape hatches in an ORM, and column names or sort orders taken from the request.

---

### Bind Every Value

**Vulnerable (a search term containing a quote can add its own `UNION`):**

```python
rows = db.execute(f"SELECT title, price FROM listings WHERE title LIKE '%{q}%'")
```

**Secure:**

```python
rows = db.execute(
    "SELECT title, price FROM listings WHERE title LIKE ?",
    (f"%{q}%",),  # the wildcard belongs to the value, not the SQL
)
```

The placeholder differs by driver, but the rule is the same:

| Stack | Bound form |
|-------|------------|
| Python `sqlite3` | `execute("... WHERE sku = ?", (sku,))` |
| Python `psycopg` | `execute("... WHERE sku = %s", (sku,))` (a separate argument, not the `%` operator) |
| Node `pg` | `query("... WHERE sku = $1", [sku])` |
| Node `mysql2` | `execute("... WHERE sku = ?", [sku])` |
| Go `database/sql` | `QueryContext(ctx, "... WHERE sku = $1", sku)` (`?` for MySQL) |
| Java JDBC | `prepareStatement("... WHERE sku = ?")`, then `setString(1, sku)` |
| C# | `cmd.Parameters.Add("@sku", SqlDbType.VarChar, 32).Value = sku` |
| Ruby `pg` | `exec_params("... WHERE sku = $1", [sku])` |
| PHP PDO | `prepare("... WHERE sku = :sku")`, then `execute(["sku" => $sku])` |

---

### Choose Identifiers From a Fixed Map

Placeholders cannot stand in for table names, column names or `ASC`/`DESC`. Translate the request into SQL that you wrote.

**Vulnerable:**

```javascript
const rows = await pool.query(`SELECT * FROM shipments ORDER BY ${req.query.sort}`);
```

**Secure:**

```javascript
const SORTS = new Map([
  ['newest', 'created_at DESC'],
  ['cheapest', 'cost_cents ASC'],
]);
const orderBy = SORTS.get(req.query.sort) ?? 'created_at DESC';
const rows = await pool.query(`SELECT * FROM shipments ORDER BY ${orderBy}`);
```

---

### Build `IN` Lists With Placeholders

```python
def shipments_by_id(db, ids: list[int]):
    if not ids:
        return []
    marks = ",".join("?" for _ in ids)  # only question marks reach the SQL text
    return db.execute(f"SELECT id, status FROM shipments WHERE id IN ({marks})", ids).fetchall()
```

---

### Watch the ORM Escape Hatches

ORMs bind values for you until you hand them raw text.

**Vulnerable:**

```python
Listing.objects.raw(f"SELECT * FROM listings WHERE region = '{region}'")
```

**Secure:**

```python
Listing.objects.filter(region=region)
Listing.objects.raw("SELECT * FROM listings WHERE region = %s", [region])  # when raw is needed
```

The same applies to `whereRaw`, `$queryRawUnsafe`, `text()` and to stored procedures that build SQL inside the database.

---

## Key Prevention Rules

1. **Bind values, always** — including values read back from your own database, which a user may have written earlier
2. **Map identifiers** — never accept a table, column or sort direction directly
3. **Do not escape by hand** — quoting rules differ by database and by character set
4. **Review raw calls** — search for them in every change that touches data access
5. **Limit the database account** — an app that only reads one schema should not be able to drop tables
6. **Hide database errors** — they tell an attacker how the query is built

**References:**
- [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html)
- [OWASP Query Parameterization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
- [OWASP A05:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/)
