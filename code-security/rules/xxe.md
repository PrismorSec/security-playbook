---
title: Prevent XML External Entity (XXE) Injection
impact: CRITICAL
impactDescription: A crafted XML file can make the parser read local files, call internal services or exhaust memory
tags: security, xxe, xml, svg, cwe-611, cwe-776, owasp-a02
attribution: Written for Prismor
---

## Prevent XML External Entity (XXE) Injection

XML documents may carry a DTD, and a DTD may define entities that load a file or a URL. If the parser follows them, this document reads a file from your server:

```xml
<!DOCTYPE order [ <!ENTITY note SYSTEM "file:///etc/hostname"> ]>
<order><comment>&note;</comment></order>
```

**Look for:** XML from uploads, SOAP, SAML or webhooks, and formats that are XML underneath, such as SVG, DOCX, XLSX and RSS.

---

### Turn DTDs Off

Rejecting any document that has a DTD is the simplest complete fix. It also stops "billion laughs" expansion attacks.

**Vulnerable (Java, default settings):**

```java
XMLStreamReader reader = XMLInputFactory.newFactory().createXMLStreamReader(upload);
```

**Secure:**

```java
XMLInputFactory factory = XMLInputFactory.newFactory();
factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
XMLStreamReader reader = factory.createXMLStreamReader(upload);
```

Java has several XML APIs, and each needs its own setting. For DOM and SAX factories, enable the `disallow-doctype-decl` feature. For transformers, schemas and validators, set `ACCESS_EXTERNAL_DTD` and its companions to an empty string.

---

### Python

**Vulnerable:**

```python
parser = lxml.etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False)
order = lxml.etree.fromstring(body, parser)
```

**Secure:**

```python
import defusedxml.ElementTree as SafeET

order = SafeET.fromstring(body, forbid_dtd=True)
```

If you need `lxml`, create the parser with `resolve_entities=False, load_dtd=False, no_network=True`.

---

### Other Platforms

| Platform | What to do |
|----------|------------|
| .NET | `new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }` |
| Go | `encoding/xml` does not load external entities. With libxml2 bindings, leave the entity-substitution option off |
| Node | With libxml bindings, leave `noent` and `dtdload` off |
| PHP | Do not pass `LIBXML_NOENT` or `LIBXML_DTDLOAD` |
| Ruby | With Nokogiri, do not enable `noent` or `dtdload`, and keep `nonet` on |

The libxml2 option `noent` is easy to misread. It means "substitute entities", so switching it on is what creates the hole.

---

### Test It

```python
def test_xml_with_dtd_is_rejected(client):
    body = '<!DOCTYPE o [<!ENTITY x SYSTEM "file:///etc/hostname">]><o>&x;</o>'
    assert client.post("/orders/import", data=body).status_code == 400
```

---

## Key Prevention Rules

1. **Reject DTDs** — business documents rarely need them
2. **Configure every parser** — one safe factory does not protect the others, so share a helper
3. **Prefer JSON** — when you control both sides
4. **Block outbound traffic from parsers** — it limits blind XXE
5. **Limit upload size** — before parsing
6. **Handle SVG and Office files as XML** — convert or parse them in an isolated worker

**References:**
- [CWE-611: XML External Entity Reference](https://cwe.mitre.org/data/definitions/611.html)
- [CWE-776: XML Entity Expansion](https://cwe.mitre.org/data/definitions/776.html)
- [OWASP XXE Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)
- [OWASP A02:2025 Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/)
