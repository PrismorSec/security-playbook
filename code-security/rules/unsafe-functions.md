---
title: Avoid Unsafe Functions
impact: HIGH
impactDescription: Some standard functions cannot be called safely, or are safe only with care that is easy to forget
tags: security, unsafe-functions, c, cpp, php, python, go, rust, cwe-120, cwe-242, cwe-377, cwe-676
attribution: Written for Prismor
---

## Avoid Unsafe Functions

Some functions have a design flaw that no amount of care repairs. Others work only when the caller remembers an extra step. Replace the first kind on sight, and wrap the second kind once.

For the reasoning behind buffer and lifetime bugs, see `memory-safety.md`.

---

### C Replacements

| Avoid | Why | Use |
|-------|-----|-----|
| `gets` | Has no size parameter, and was removed in C11 | `fgets` |
| `strcpy`, `strcat`, `sprintf` | Write until the source ends | `snprintf`, and check its result |
| `strncpy` | May leave the result without a terminator | `snprintf`, or `strlcpy` where available |
| `scanf("%s")` | Has no limit | `fgets`, then parse |
| `atoi`, `atol` | Cannot report an error | `strtol`, checking `errno` and the end pointer |
| `strtok` | Keeps hidden global state | `strtok_r`, or `strtok_s` on Windows |
| `rand` for secrets | Predictable | `getrandom` or `arc4random_buf` |
| `tmpnam`, `mktemp` | Another process can take the name first | `mkstemp` |

**Vulnerable:**

```c
char label[32];
sprintf(label, "%s/%s", region, host);
```

**Secure (a cut-off value is an error, not a surprise):**

```c
char label[32];
int n = snprintf(label, sizeof label, "%s/%s", region, host);
if (n < 0 || (size_t)n >= sizeof label) return -1;
```

**Parsing a number properly:**

```c
int read_port(const char *s, long *out) {
    char *end;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < 1 || v > 65535) return -1;
    *out = v;
    return 0;
}
```

---

### Other Languages

| Language | Avoid | Use |
|----------|-------|-----|
| Python | `tempfile.mktemp` | `tempfile.NamedTemporaryFile` or `mkstemp` |
| Python | `random` for tokens | `secrets` |
| Python | `assert` for security checks (removed by `python -O`) | `if` and `raise` |
| Python | `tarfile.extractall` with no filter | `extractall(path, filter="data")` |
| PHP | `extract($_POST)`, `==` on hashes | Named variables, `hash_equals` |
| PHP | The `mcrypt_*` functions | `sodium_*` |
| JavaScript | `Math.random` for tokens | `crypto.randomUUID` or `crypto.getRandomValues` |
| Go | `math/rand` for tokens, `unsafe.Pointer` in application code | `crypto/rand`, ordinary conversions |
| Rust | `unsafe` blocks with no stated reason | Safe APIs, or a `// SAFETY:` comment that a reviewer can check |

---

### Enforce It

A list in a document is forgotten, so make the build fail instead. In C, one header can do it:

```c
#include <stdio.h>
#include <string.h>
#pragma GCC poison gets strcpy strcat sprintf strtok
```

Elsewhere, use a linter: Ruff's `S` rules for Python, `gosec` for Go, and ESLint's `no-restricted-syntax` for JavaScript.

---

## Key Prevention Rules

1. **Replace on sight** — do not argue that this one call is fine
2. **Check return values** — a safer function that fails silently is not safer
3. **Treat truncation as failure** — a shortened path or hostname can mean something else
4. **Use the platform's secure random source** — for tokens, IDs and keys
5. **Ban the function in CI** — so it does not come back

**References:**
- [CWE-242: Use of Inherently Dangerous Function](https://cwe.mitre.org/data/definitions/242.html)
- [CWE-676: Use of Potentially Dangerous Function](https://cwe.mitre.org/data/definitions/676.html)
- [CWE-377: Insecure Temporary File](https://cwe.mitre.org/data/definitions/377.html)
- [Python `tarfile` extraction filters](https://docs.python.org/3/library/tarfile.html#extraction-filters)
