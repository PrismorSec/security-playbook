---
title: Prevent Command Injection
impact: CRITICAL
impactDescription: Input that reaches a shell can run any program the application account can run
tags: security, command-injection, argument-injection, shell, cwe-78, cwe-88, owasp-a05
attribution: Written for Prismor
---

## Prevent Command Injection

A shell gives meaning to characters such as `;`, `|` and `$( )`. If user input passes through a shell, the user can write shell. The dependable fix is to leave the shell out, and often to leave the external program out too.

**Look for:** `shell=True`, `os.system`, `child_process.exec`, `sh -c`, backticks in Ruby and PHP, and user input placed in an argument list with no check for a leading dash.

---

### First Choice: Use a Library

**Vulnerable:**

```python
os.system(f"mkdir -p /srv/albums/{album} && cp {upload.path} /srv/albums/{album}/")
```

**Secure (no subprocess at all):**

```python
target = (ALBUMS_ROOT / album).resolve()  # ALBUMS_ROOT is an already resolved Path
if not target.is_relative_to(ALBUMS_ROOT):
    raise ValueError("bad album name")
target.mkdir(parents=True, exist_ok=True)
shutil.copy2(upload.path, target)
```

---

### Otherwise: Pass a List, Without a Shell

**Vulnerable (a semicolon in the file name starts a second command):**

```javascript
const { exec } = require('node:child_process');
exec(`convert ${file} -resize 400x400 ${out}`);
```

**Secure:**

```javascript
const { execFile } = require('node:child_process');
const { randomUUID } = require('node:crypto');

// The upload was saved under a name we generated. The client's file name is never used.
const input = `/srv/uploads/${uploadId}.png`; // uploadId came from randomUUID() at upload time
const output = `/srv/thumbs/${randomUUID()}.png`;
execFile('convert', [input, '-resize', '400x400', output], { timeout: 10_000 }, done);
```

| Language | No-shell form |
|----------|---------------|
| Python | `subprocess.run(["convert", src, dst], check=True, timeout=10)` |
| Node | `execFile(cmd, args)` or `spawn(cmd, args)`, with `shell` left off |
| Go | `exec.CommandContext(ctx, "convert", src, dst)` |
| Java | `new ProcessBuilder("convert", src, dst)` |
| Ruby | `system("convert", src, dst)` |
| PHP | `proc_open(["convert", $src, $dst], $spec, $pipes)` |

The list form is no help if the program is itself a shell. `["sh", "-c", userInput]` is as dangerous as the original.

---

### Block Argument Injection

Without a shell, input can still be read as an option. Git, for example, has options that name a program to run, so a "repository URL" that starts with a dash can execute code.

**Vulnerable:**

```go
exec.Command("git", "clone", repoURL, dest).Run()
```

**Secure (validate the value, then end option parsing with `--`):**

```go
u, err := url.Parse(repoURL)
if err != nil || u.Scheme != "https" || u.Host != "github.com" {
    return errors.New("unsupported repository URL")
}
return exec.CommandContext(ctx, "git", "clone", "--", u.String(), dest).Run()
```

Check that the program supports `--`. If it does not, reject values that start with `-`.

---

### When a Shell Is Unavoidable

Pass input as data through an environment variable or standard input, and keep the script text constant.

```python
subprocess.run(
    ["sh", "-c", 'sort | uniq -c > "$REPORT"'],  # fixed script
    env={"REPORT": str(report_path), "PATH": "/usr/bin:/bin"},
    input=lines,
    text=True,
    check=True,
)
```

---

## Key Prevention Rules

1. **Prefer a library call** — it removes the problem instead of filtering it
2. **Use argument lists** — never build one command string
3. **Fix the program name** — users may supply arguments, never the executable
4. **Guard against leading dashes** — use `--` or reject them
5. **Allowlist narrow values** — such as a set of formats or a `^[a-z0-9-]{1,40}$` pattern
6. **Set a timeout and a low-privilege account** — so that a mistake costs less
7. **Remember Windows** — `.bat` and `.cmd` files are run through `cmd.exe`, which parses arguments again

**References:**
- [CWE-78: OS Command Injection](https://cwe.mitre.org/data/definitions/78.html)
- [CWE-88: Argument Injection](https://cwe.mitre.org/data/definitions/88.html)
- [OWASP OS Command Injection Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html)
- [OWASP A05:2025 Injection](https://top10.owasp.org/2025/A05_2025-Injection/)
