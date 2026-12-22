---
title: Ensure Memory Safety
impact: CRITICAL
impactDescription: Memory errors in C and C++ let crafted input corrupt program state and often run code
tags: security, memory-safety, c, cpp, integer-overflow, cwe-119, cwe-190, cwe-415, cwe-416, cwe-787, cwe-134
attribution: Written for Prismor
---

## Ensure Memory Safety

In C and C++, the compiler trusts you about sizes and lifetimes. Two questions find most bugs: who owns this memory, and what proves that this index or length fits?

**Look for:** lengths read from a file or packet, arithmetic inside `malloc`, several exits from a function that frees memory, and raw `new` and `delete`.

For replacements for individual library calls, see `unsafe-functions.md`.

---

### Check Lengths Before Using Them

**Vulnerable (the sender picks `len`):**

```c
struct frame { uint8_t payload[512]; size_t used; };

void frame_fill(struct frame *f, const uint8_t *pkt) {
    uint16_t len = (uint16_t)(pkt[0] << 8 | pkt[1]);
    memcpy(f->payload, pkt + 2, len);  /* up to 65535 bytes into 512 */
    f->used = len;
}
```

**Secure (check against both the source and the destination):**

```c
int frame_fill(struct frame *f, const uint8_t *pkt, size_t pkt_len) {
    if (pkt_len < 2) return -1;
    size_t len = (size_t)pkt[0] << 8 | pkt[1];
    if (len > pkt_len - 2 || len > sizeof f->payload) return -1;
    memcpy(f->payload, pkt + 2, len);
    f->used = len;
    return 0;
}
```

Checking only the destination still leaves a read past the end of the packet, which can leak memory.

---

### Guard Size Arithmetic

**Vulnerable (`count * sizeof` wraps, giving a tiny buffer):**

```c
struct point *pts = malloc(count * sizeof *pts);
```

**Secure:**

```c
struct point *pts = calloc(count, sizeof *pts);  /* fails if the product overflows */
if (pts == NULL) return -1;
```

---

### Give Every Allocation One Owner

Double frees and use after free come from two pieces of code that both think they own a block, or from an error path that frees early.

**Vulnerable:**

```c
if (parse(buf) != 0) free(buf);
log_result(buf);  /* use after free when parse failed */
free(buf);        /* and then a double free */
```

**Secure (one cleanup point):**

```c
int rc = parse(buf);
if (rc == 0) log_result(buf);
free(buf);
return rc;
```

In C++, let types hold ownership, so there is no `delete` to get wrong:

```cpp
auto session = std::make_unique<Session>(socket);
sessions.emplace(id, std::move(session));  // the map now owns it
```

`std::string_view`, `std::span`, references and iterators do not own anything. Do not keep one after its container is resized or destroyed.

---

### Keep Format Strings Constant

**Vulnerable:**

```c
syslog(LOG_INFO, client_message);  /* %n and %s are interpreted */
```

**Secure:**

```c
syslog(LOG_INFO, "%s", client_message);
```

---

### Let Tools Find the Rest

```bash
clang -g -O1 -fsanitize=address,undefined -Wall -Wextra -Wformat-security -Werror app.c -o app_test
```

Run the test suite and a fuzzer against that build. Ship release builds with `-D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie`, which makes the remaining bugs harder to exploit.

---

## Key Prevention Rules

1. **Treat every external length as hostile** — compare it with the source and the destination
2. **Pass sizes with pointers** — a function cannot check what it does not know
3. **Watch signed and unsigned mixes** — a negative length becomes a huge one
4. **Keep one owner per block** — and one place that frees it
5. **Use RAII in C++** — containers and smart pointers, not raw `new`
6. **Test with sanitizers and fuzzing** — in CI, for every parser
7. **Consider a memory-safe language** — for new components that parse untrusted input

**References:**
- [CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html)
- [CWE-416: Use After Free](https://cwe.mitre.org/data/definitions/416.html)
- [CWE-190: Integer Overflow](https://cwe.mitre.org/data/definitions/190.html)
- [AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html)
