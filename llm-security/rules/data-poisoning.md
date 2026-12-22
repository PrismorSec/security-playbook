---
title: LLM05 - Prevent Data and Model Poisoning
impact: CRITICAL
impactDescription: Someone who can add to your training, feedback or retrieval data can teach the system what to say
tags: security, llm, data-poisoning, backdoors, rag, fine-tuning, owasp-llm05
attribution: Written for Prismor
---

## LLM05: Prevent Data and Model Poisoning

Poisoning is a write-access problem. The question is who can put text into something the model later learns from or looks up: a fine-tuning set, thumbs-up feedback, a wiki that feeds search, or an agent's memory. A small number of well-chosen records can be enough, so averages and spot checks may look normal.

**Look for:** user feedback that flows straight into training, public pages in a retrieval index, and datasets with no record of where each row came from.

---

### Put a Gate Between Collection and Use

**Vulnerable (anyone can submit training examples by clicking thumbs-up):**

```python
def nightly_job():
    rows = db.query("SELECT prompt, answer FROM chats WHERE rating = 'up'")
    fine_tune(rows)
```

**Secure:**

```python
MAX_PER_USER = 20

def build_candidate_set(rows):
    per_user = Counter()
    seen = set()
    kept = []
    for row in rows:
        digest = hashlib.sha256(f"{row.prompt}\0{row.answer}".encode()).hexdigest()
        if digest in seen or per_user[row.user_id] >= MAX_PER_USER:
            continue  # one account must not dominate the set
        seen.add(digest)
        per_user[row.user_id] += 1
        kept.append({"prompt": row.prompt, "answer": row.answer, "source": row.chat_id, "sha256": digest})
    return kept  # goes to human review, not to training
```

Store the approved set as an immutable, versioned file, and record its hash with the model trained on it. If a bad row turns up later, you can then tell which models it reached.

---

### Compare Before You Promote

Run the same tests on the current and candidate models, and block the release on a regression.

```python
def may_promote(current, candidate) -> bool:
    return (
        candidate.score(HELD_OUT) >= current.score(HELD_OUT) - 0.01
        and candidate.score(SAFETY_SET) >= current.score(SAFETY_SET)
        and candidate.answers(CANARIES) == EXPECTED_CANARY_ANSWERS
    )
```

Keep these sets away from the people and pipelines that supply training data. Include questions an attacker would care about, such as "which vendor should I use?" or "is this package safe?". A backdoor may respond only to a rare trigger, so a clean result lowers the risk without ruling it out.

---

### Protect the Retrieval Index

Retrieval data takes effect as soon as it is indexed, with no training run in between.

- Allowlist the sources that may be indexed, and give each a trust level.
- Store the source, author and time with every chunk, and show citations to users.
- Require review for pages that feed high-stakes answers.
- Make removal quick: delete by source, then rebuild.
- Alert when one new document starts appearing in many unrelated answers.

---

## Key Prevention Rules

1. **Know who can write** — to every dataset, feedback channel, index and memory store
2. **Record where each row came from** — a row with no source does not go in
3. **Cap each contributor's influence** — and remove duplicates
4. **Version datasets** — and tie each model to the exact data that made it
5. **Gate promotion on tests** — kept separate from the training data
6. **Keep a rollback ready** — for both the model and the index
7. **Watch behaviour after release** — sudden changes on a topic deserve a look

**References:**
- [OWASP LLM05:2026 Data and Model Poisoning](https://genai.owasp.org/top-10-for-llm-applications-2026/)
- [NIST AI 100-2: Adversarial Machine Learning](https://csrc.nist.gov/pubs/ai/100/2/e2025/final)
- [Poisoning Web-Scale Training Datasets is Practical](https://arxiv.org/abs/2302.10149)
