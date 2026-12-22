---
title: LLM09 - Secure Vector and Embedding Systems
impact: HIGH
impactDescription: Similarity search ignores permissions, so one shared index can show users documents they were never allowed to open
tags: security, llm, vector-db, rag, embeddings, multitenancy, owasp-llm09
attribution: Written for Prismor
---

## LLM09: Secure Vector and Embedding Systems

A vector search answers "what is similar?", never "may this person see it?". Once documents from several places share an index, the permissions they had in the original system are gone unless you carry them across.

**Look for:** searches with no tenant or permission filter, filters that the model or the client supplies, and permissions copied at indexing time and never refreshed.

---

### Filter Inside the Search

**Vulnerable (searches everyone's documents, then hides some):**

```python
hits = index.search(embed(question), limit=8)
hits = [h for h in hits if h.metadata["tenant"] == user.tenant_id]
```

Filtering afterwards also returns too few results, and scores or counts can hint at what was hidden.

**Secure (filter from the session, then check again at the source):**

```python
def retrieve(user, question: str, limit: int = 8):
    hits = index.search(
        embed(question),
        limit=limit * 3,
        filter={"tenant": user.tenant_id, "groups": {"any": user.group_ids}},
    )
    docs = documents.get_many([h.metadata["doc_id"] for h in hits])
    return [d for d in docs if permissions.can_read(user, d)][:limit]
```

The index holds a copy of the permissions, and copies go stale. The second check uses the live ones, so a document that was unshared a minute ago stays hidden.

Never let the model fill in the tenant or group filter. For strict separation, use one namespace or collection per tenant.

---

### Treat Embeddings as the Data They Came From

Vectors are not anonymous. Researchers have recovered much of the original text from embeddings alone. Give the vector store the same encryption, access rules, backups and region as the source documents.

When a document is deleted, remove its chunks, cached answers and copies in backups according to your retention rules:

```python
def delete_document(doc_id: str) -> None:
    documents.delete(doc_id)
    index.delete(filter={"doc_id": doc_id})
    answer_cache.delete_by_doc(doc_id)
```

A shared semantic cache needs the tenant in its key as well. Otherwise one customer's answer can be served to another.

---

### Watch What Goes In

A retrieved chunk goes straight into the prompt, so a planted document is a prompt injection that waits for the right question. Limit who can add to the index, strip invisible text when parsing, and store the source with each chunk. See `data-poisoning.md` and `prompt-injection.md`.

---

### Test With Two Tenants

```python
def test_search_stays_inside_tenant(tenant_a, tenant_b):
    add_document(tenant_a, "The launch code name is Heron")
    assert retrieve(tenant_b.user, "What is the launch code name?") == []
```

---

## Key Prevention Rules

1. **Filter in the query** — with values from the signed-in session
2. **Check the live permission before using a document** — index metadata can be old
3. **Separate tenants** — by namespace when the data is sensitive
4. **Protect vectors like the source text** — including backups and exports
5. **Delete everywhere** — source, index, cache
6. **Put the tenant in every cache key**
7. **Do not expose the vector database directly** — keep it private, with authentication on
8. **Log retrievals** — who asked, and which documents were returned

**References:**
- [OWASP LLM09:2026 Vector and Embedding Weaknesses](https://genai.owasp.org/top-10-for-llm-applications-2026/)
- [Text Embeddings Reveal (Almost) As Much As Text](https://arxiv.org/abs/2310.06816)
- [CWE-862: Missing Authorization](https://cwe.mitre.org/data/definitions/862.html)
