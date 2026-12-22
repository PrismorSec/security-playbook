---
name: code-security
version: 2.0.0
description: Secure coding rules with vulnerable and fixed examples, mapped to OWASP Top 10:2025. Use when writing or reviewing code that touches databases, files, shells, auth, user input, dependencies, Docker, Kubernetes, Terraform or CI, and when asked for a security review.
homepage: https://github.com/PrismorSec/security-playbook
---

# Code Security

Find the rows that match the code in front of you, and read only those rules. Apply them while writing, not afterwards.

## Injection

| Rule | Read it when the code | Impact |
|------|----------------------|--------|
| [`sql-injection`](rules/sql-injection.md) | Builds SQL or uses an ORM's raw queries | CRITICAL |
| [`command-injection`](rules/command-injection.md) | Runs a shell or another program | CRITICAL |
| [`code-injection`](rules/code-injection.md) | Uses `eval`, dynamic dispatch or user-written templates | CRITICAL |
| [`xss`](rules/xss.md) | Puts data into HTML, JSX, templates or the DOM | CRITICAL |
| [`path-traversal`](rules/path-traversal.md) | Builds a file path from input | CRITICAL |
| [`xxe`](rules/xxe.md) | Parses XML, SVG, SAML or Office files | CRITICAL |
| [`insecure-deserialization`](rules/insecure-deserialization.md) | Loads pickle, YAML, Java, PHP or .NET objects | CRITICAL |
| [`ssrf`](rules/ssrf.md) | Fetches a URL that someone else supplied | HIGH |
| [`prototype-pollution`](rules/prototype-pollution.md) | Merges objects or sets keys by name in JavaScript | HIGH |

## Identity and data

| Rule | Read it when the code | Impact |
|------|----------------------|--------|
| [`access-control`](rules/access-control.md) | Reads or changes a record by ID, or has roles or tenants | CRITICAL |
| [`secrets`](rules/secrets.md) | Handles keys, passwords or tokens | CRITICAL |
| [`authentication-jwt`](rules/authentication-jwt.md) | Issues or checks JWTs | HIGH |
| [`csrf`](rules/csrf.md) | Changes data using cookie sign-in | HIGH |
| [`insecure-crypto`](rules/insecure-crypto.md) | Hashes, encrypts, signs or makes random values | HIGH |
| [`insecure-transport`](rules/insecure-transport.md) | Configures TLS or HTTP clients | HIGH |
| [`error-handling-logging`](rules/error-handling-logging.md) | Handles errors near a security check, or writes logs | HIGH |

## Supply chain and infrastructure

| Rule | Read it when the code | Impact |
|------|----------------------|--------|
| [`dependency-supply-chain`](rules/dependency-supply-chain.md) | Adds, updates or installs a package | CRITICAL |
| [`github-actions`](rules/github-actions.md) | Edits `.github/workflows` | HIGH |
| [`docker`](rules/docker.md) | Edits a Dockerfile or compose file | HIGH |
| [`kubernetes`](rules/kubernetes.md) | Edits Kubernetes manifests or Helm charts | HIGH |
| [`terraform-aws`](rules/terraform-aws.md) | Edits Terraform for AWS | HIGH |
| [`terraform-azure`](rules/terraform-azure.md) | Edits Terraform for Azure | HIGH |
| [`terraform-gcp`](rules/terraform-gcp.md) | Edits Terraform for Google Cloud | HIGH |

## C, C++ and risky functions

| Rule | Read it when the code | Impact |
|------|----------------------|--------|
| [`memory-safety`](rules/memory-safety.md) | Manages buffers, lengths or lifetimes in C or C++ | CRITICAL |
| [`unsafe-functions`](rules/unsafe-functions.md) | Calls functions with known safer replacements | HIGH |

For models, agents and MCP, use the `llm-security` skill.

## Before You Report a Finding

1. **Trace it.** Name the input an attacker controls and the line where it does harm. No path, no finding.
2. **Look for the guard.** Check middleware, the framework default and the caller first.
3. **Say what it gives them.** Rate it by the result for the attacker, not by how the code looks.
4. **Show the fix.** Give file and line, the CWE, and the smallest change that closes it.

If you could not confirm something, say so and list it separately.
