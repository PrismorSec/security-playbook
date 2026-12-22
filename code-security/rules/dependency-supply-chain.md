---
title: Secure the Dependency Supply Chain
impact: CRITICAL
impactDescription: Installing a malicious or swapped package runs attacker code on developer machines and CI runners, with their credentials
tags: security, supply-chain, dependencies, lockfile, typosquatting, slopsquatting, dependency-confusion, cwe-1357, cwe-494, owasp-a03
attribution: Written for Prismor
---

## Secure the Dependency Supply Chain

Installing a package can run its code straight away, before anything imports it. Treat "add a dependency" as "run a stranger's code here", because that is what it is.

**Look for:** installs in CI that can change the lockfile, unpinned versions, private package names that also resolve publicly, `curl | sh` in build steps, and new dependencies nobody looked up.

---

### Verify a Package Before Adding It

This rule is aimed at AI agents. Models sometimes invent plausible package names, and attackers register those names ("slopsquatting"). A successful install does not show that the package is the right one.

Before adding a dependency, an agent should:

1. Check whether the standard library or an existing dependency already does the job.
2. Get the name from the project's official documentation or repository, not from memory.
3. Look at the registry entry: publisher, linked repository, first release date and release history.
4. Stop and ask the user if the package is very new, has no source repository, or is one edit away from a popular name.

```bash
npm view <package> name repository.url time.created maintainers
```

---

### Install Exactly What Was Reviewed

**Vulnerable (the build may resolve different versions than you tested):**

```bash
npm install
pip install -r requirements.txt   # with entries such as: requests>=2
```

**Secure (fails if the lockfile and manifest disagree):**

| Ecosystem | Command for CI |
|-----------|----------------|
| npm | `npm ci` |
| pnpm | `pnpm install --frozen-lockfile` |
| Yarn 2+ | `yarn install --immutable` |
| uv | `uv sync --locked` |
| pip | `pip install --require-hashes -r requirements.txt` |
| Cargo | `cargo build --locked` |

Commit the lockfile, and review its changes. A `resolved` URL that moves to another host deserves a question.

---

### Stop Install Scripts From Running

**Vulnerable (every package in the tree can run `postinstall`):**

```bash
npm ci
```

**Secure (no scripts, then rebuild only what needs one):**

```bash
npm ci --ignore-scripts
npm rebuild <package-that-needs-a-native-build>
```

For Python, `--only-binary :all:` avoids running a source package's build code. Install in a step that has no deploy keys or cloud credentials in its environment.

---

### Prevent Dependency Confusion

If an internal name is free on the public registry, an attacker can publish it there with a higher version.

**Vulnerable (pip compares versions across both indexes):**

```bash
pip install --extra-index-url https://pypi.internal.example.com/simple internal-utils
```

**Secure (one index, which proxies approved public packages):**

```bash
pip install --index-url https://pypi.internal.example.com/simple internal-utils
```

For npm, use a scope and bind it to your registry in `.npmrc`:

```ini
@example:registry=https://npm.internal.example.com/
```

---

### Wait Before Taking New Releases

Hijacked releases are often found and pulled within days. A short delay on routine updates avoids many of them. pnpm has `minimumReleaseAge`, uv has `exclude-newer`, and update bots have similar settings. Allow exceptions for urgent security fixes.

---

## Key Prevention Rules

1. **Look up every new package** — never install a name that came only from a model
2. **Commit lockfiles and enforce them in CI** — use the commands above
3. **Turn install scripts off by default** — allow the few packages that need them
4. **Bind internal names to an internal registry** — do not use `--extra-index-url` for private packages
5. **Keep credentials out of install steps** — a malicious package takes whatever it can read
6. **Scan continuously** — run `osv-scanner`, `npm audit` or `pip-audit` on a schedule, since a clean package can become vulnerable later
7. **Pin what is not a package too** — container images by digest, CI actions by commit SHA, downloaded binaries by checksum
8. **Publish with provenance** — prefer trusted publishing from CI to long-lived publish tokens

For models, datasets and adapters, see `llm-security/rules/supply-chain.md`.

**References:**
- [OWASP A03:2025 Software Supply Chain Failures](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/)
- [OSV: Open Source Vulnerabilities](https://osv.dev/)
- [SLSA](https://slsa.dev/)
- [CWE-1357: Reliance on Insufficiently Trustworthy Component](https://cwe.mitre.org/data/definitions/1357.html)
- [CWE-494: Download of Code Without Integrity Check](https://cwe.mitre.org/data/definitions/494.html)
