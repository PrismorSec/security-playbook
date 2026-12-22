---
title: Prevent Insecure Deserialization
impact: CRITICAL
impactDescription: Object formats can name the classes to build, so loading hostile bytes can run code before your checks start
tags: security, deserialization, pickle, yaml, rce, cwe-502, owasp-a08
attribution: Written for Prismor
---

## Prevent Insecure Deserialization

Data formats describe values. Object formats describe how to rebuild objects, including which classes to create and which hooks to call. An attacker who controls the bytes chooses those classes, and the damage is done while loading, before you see the result.

**Look for:** object loaders reading cookies, caches, queues, uploads or request bodies, and JSON libraries configured to honour a type name inside the document.

---

### Know the Dangerous Loaders

| Language | Avoid for untrusted bytes | Use instead |
|----------|---------------------------|-------------|
| Python | `pickle`, `shelve`, `joblib`, `yaml.load` with an unsafe loader | `json`, `yaml.safe_load` |
| Java | `ObjectInputStream`, `XMLDecoder` | Jackson or Gson, bound to one class |
| C# | `BinaryFormatter`, `NetDataContractSerializer`, Json.NET `TypeNameHandling` | `System.Text.Json` |
| PHP | `unserialize` | `json_decode` |
| Ruby | `Marshal.load`, `YAML.unsafe_load` | `JSON.parse`, `YAML.safe_load` |
| Node | `node-serialize`, `funcster` | `JSON.parse` |

---

### Use a Data Format, Then Validate

**Vulnerable (a saved-cart cookie):**

```python
cart = pickle.loads(base64.b64decode(request.cookies["cart"]))
```

**Secure:**

```python
def read_cart(raw: str) -> list[dict]:
    if len(raw) > 4096:
        raise ValueError("cart too large")
    items = json.loads(raw)
    if not isinstance(items, list):
        raise ValueError("bad cart")
    return [{"sku": str(i["sku"])[:32], "qty": min(max(int(i["qty"]), 1), 99)} for i in items]
```

Safe parsing only means that no code ran. The values still need checking, and prices should come from your database.

---

### Do Not Let the Document Choose the Type

**Vulnerable (Jackson builds whichever class the JSON names):**

```java
ObjectMapper mapper = new ObjectMapper();
mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance);
Object event = mapper.readValue(body, Object.class);
```

**Secure (one known target):**

```java
record ShipmentEvent(String shipmentId, String status) {}

ShipmentEvent event = new ObjectMapper().readValue(body, ShipmentEvent.class);
```

---

### If You Cannot Change the Format Yet

Sign the bytes with a server-side key, and check the signature before loading.

```python
def load_signed(blob: bytes, key: bytes):
    mac, body = blob[:32], blob[32:]
    if not hmac.compare_digest(mac, hmac.new(key, body, hashlib.sha256).digest()):
        raise ValueError("bad signature")
    return pickle.loads(body)  # only bytes that this service signed get here
```

This holds only while the key stays secret, so treat it as a step on the way to JSON. On Java, also set an `ObjectInputFilter` that allows named classes and rejects the rest.

---

## Key Prevention Rules

1. **Exchange data, not objects** — JSON, Protocol Buffers or similar
2. **Bind to one known type** — turn off polymorphic type names
3. **Check size before parsing, and values after** — nesting depth too
4. **Do not trust internal sources blindly** — caches and queues are targets once an attacker is inside
5. **Sign what you must keep** — and verify before loading
6. **Treat model files as code** — many are pickles; see `llm-security/rules/supply-chain.md`

**References:**
- [CWE-502: Deserialization of Untrusted Data](https://cwe.mitre.org/data/definitions/502.html)
- [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [OWASP A08:2025 Software or Data Integrity Failures](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/)
