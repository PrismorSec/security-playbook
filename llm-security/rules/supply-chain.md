---
title: LLM04 - Secure LLM Supply Chain
impact: CRITICAL
impactDescription: A downloaded model, adapter or dataset can run code when loaded or carry behaviour someone else planted
tags: security, llm, supply-chain, models, safetensors, pickle, owasp-llm04
attribution: Written for Prismor
---

## LLM04: Secure LLM Supply Chain

A model repository can hold weights, configuration, tokenizer files and Python code. Downloading one is closer to installing a package than to opening a data file, so use the same care: know the publisher, pin the version, check the contents and run it with few privileges.

**Look for:** `trust_remote_code=True`, a model name with no revision, `.bin`, `.pt`, `.ckpt` or `.pkl` weights, and adapters from accounts nobody checked.

For ordinary packages, see `code-security/rules/dependency-supply-chain.md`.

---

### Pin the Revision and Refuse Remote Code

**Vulnerable (loads whatever is on `main` today, and may run its Python files):**

```python
model = AutoModelForCausalLM.from_pretrained(name, trust_remote_code=True)
```

**Secure:**

```python
model = AutoModelForCausalLM.from_pretrained(
    "example-org/invoice-reader",
    revision="<full-commit-sha>",  # a branch or tag can move
    use_safetensors=True,          # fail rather than fall back to pickle
    trust_remote_code=False,
)
```

If a model needs its own code, copy that code into your repository and review it like any other change.

---

### Prefer Formats That Cannot Run Code

| Format | On load |
|--------|---------|
| `.safetensors` | Reads tensors only |
| `.gguf`, `.onnx` | No pickle, but parsers have had memory bugs, so keep them updated |
| `.pt`, `.pth`, `.bin`, `.ckpt`, `.pkl`, `.joblib` | Often pickle, which can run code |
| Keras files with `Lambda` layers | Can contain Python code |

If you must open a PyTorch checkpoint, use `torch.load(path, weights_only=True)`, keep PyTorch updated, and do it in a container with no credentials or network. Convert the result to safetensors and use that from then on.

---

### Serve From Your Own Copy

Approve a model once, record its hashes, and have production load only from internal storage.

```python
import hashlib, json
from pathlib import Path

def verify_model(folder: Path, manifest: Path) -> None:
    expected = json.loads(manifest.read_text())  # {"model.safetensors": "<sha256>", ...}
    actual = {}
    for path in folder.rglob("*"):
        if path.is_file():
            with path.open("rb") as f:
                actual[str(path.relative_to(folder))] = hashlib.file_digest(f, "sha256").hexdigest()
    if actual != expected:  # also catches extra and missing files
        raise RuntimeError("model files do not match the approved manifest")
```

Keep the manifest in version control, apart from the weights. A hash proves that the file has not changed since you approved it. It does not prove that the model was safe to begin with.

---

### Hosted Models Are Suppliers Too

- Pin a dated model version where the provider offers one, and run your evaluations before moving.
- Find out what the provider keeps, for how long, and whether it trains on your data.
- Record which model version produced each important output.
- Have a plan for the day the model is retired.

---

## Key Prevention Rules

1. **Check the publisher** — look-alike organization names are common on model hubs
2. **Pin by commit** — for models, tokenizers, adapters and datasets
3. **Leave `trust_remote_code` off** — unless you have reviewed and vendored the code
4. **Use safetensors** — and treat pickle-based weights as programs
5. **Verify hashes at load time** — against a manifest you control
6. **Evaluate before release** — including behaviour on trigger phrases and refusals
7. **Keep an inventory** — model, version, licence, source, owner and where it is used
8. **Review prompts, skills and MCP servers as well** — they shape behaviour just as weights do

**References:**
- [OWASP LLM04:2026 Supply Chain](https://genai.owasp.org/top-10-for-llm-applications-2026/)
- [Safetensors](https://huggingface.co/docs/safetensors/)
- [Hugging Face: Pickle Scanning](https://huggingface.co/docs/hub/security-pickle)
- [PyTorch: `torch.load`](https://docs.pytorch.org/docs/stable/generated/torch.load.html)
