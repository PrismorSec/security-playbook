---
title: Secure GitHub Actions
impact: HIGH
impactDescription: Compromised CI/CD pipelines lead to supply chain attacks and unauthorized code deployment
tags: security, github-actions, cicd, supply-chain, yaml
attribution: Curated and enhanced for Prismor
---

## Secure GitHub Actions

GitHub Actions security focuses on preventing unauthorized access to secrets, stopping code injection in workflows, and ensuring third-party actions are trusted.

---

### Prevent Script Injection via Contexts

Using untrusted input (like issue titles or PR branch names) in scripts allows code injection.

**Incorrect:**
```yaml
- name: Log message
  run: |
    echo "Processing issue: ${{ github.event.issue.title }}" # VULNERABLE: Title can contain $(whoami)
```

**Correct (use environment variables):**
```yaml
- id: log
  run: |
    echo "Processing issue: $TITLE"
  env:
    TITLE: ${{ github.event.issue.title }} # Safe: Bash handles as data
```

---

### Pin Actions to Full SHA

Tag names (v1) and branch names (main) can be moved by action authors. Shas are immutable.

**Incorrect:**
```yaml
- uses: actions/checkout@v3  # VULNERABLE: tag can be hijacked
```

**Correct:**
```yaml
- uses: actions/checkout@8e5e7e5ab8b370d6c329ec480221332ada57f0ab # v3.5.2
```

---

### Restrict GITHUB_TOKEN Permissions

By default, the `GITHUB_TOKEN` may have excessive permissions (read/write).

**Incorrect:**
```yaml
# Use default permissions (can be dangerous)
```

**Correct (Principle of Least Privilege):**
```yaml
permissions:
  contents: read
  issues: write
```

---

### Do Not Run Fork Code With Secrets

`pull_request_target` and `workflow_run` run with the base repository's secrets, even when a stranger's pull request triggered them. Checking out and building that pull request hands over the secrets.

**Incorrect:**
```yaml
on: pull_request_target
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full-commit-sha>
        with:
          ref: ${{ github.event.pull_request.head.sha }}  # attacker's code
      - run: npm ci && npm test  # VULNERABLE: runs it with secrets available
```

**Correct (fork pull requests get no secrets and a read-only token):**
```yaml
on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full-commit-sha>
        with:
          persist-credentials: false
      - run: npm ci --ignore-scripts && npm test
```

If a later step needs write access, such as posting a comment, put it in a separate workflow that never checks out or runs the pull request's code. Treat any artifact from the first workflow as untrusted data.

---

### Contain AI Agents in Workflows

An agent that reads an issue, a pull request or a build log is reading text that an attacker may have written. Passing that text through an environment variable stops shell injection, but the model still reads it, so prompt injection still works.

- Give the agent's job `contents: read` and no deploy secrets.
- Restrict who can trigger it. Do not use a wildcard for allowed users or bots.
- Allow a short list of specific tools. Do not allow unrestricted shell access or turn the sandbox off.
- Never pass the agent's output to `eval` or straight into a `run:` step.
- Do writes in a separate job that validates the output first, and have a person review code changes.

---

## Key Prevention Rules

1. **Use environment variables for secrets/contexts** — Never interpolate `${{ }}` directly into shell scripts.
2. **Pin by SHA** — Use the immutable commit hash for all third-party actions.
3. **Minimize `GITHUB_TOKEN` scope** — Define a `permissions` block in every workflow.
4. **No secrets in logs** — Use masking `echo "::add-mask::$SECRET"` if necessary, but prefer GitHub's automatic secret masking.
5. **Keep fork code away from secrets** — Never check out pull request code under `pull_request_target` or `workflow_run`.
6. **Treat AI steps as exposed to attackers** — Read-only token, few tools, no secrets.
7. **Review third-party actions** — Regularly audit the actions you use for security updates or malicious changes.

**References:**
- [Security hardening for GitHub Actions](https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions)
- [Prismor](https://github.com/PrismorSec/prismor)
