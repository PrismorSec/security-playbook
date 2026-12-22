---
title: Secure Kubernetes Configurations
impact: HIGH
impactDescription: A loose pod spec turns one compromised container into control of the node or the cluster
tags: security, kubernetes, containers, rbac, networkpolicy, infrastructure, cwe-250, cwe-732, owasp-a02
attribution: Written for Prismor
---

## Secure Kubernetes Configurations

Assume that an attacker gets code execution inside a container. The manifest then decides what they can reach: the node, the cluster API, other pods, or nothing much. The defaults are permissive, so most findings are missing lines rather than wrong ones.

**Look for:** a pod with no `securityContext`, host-level access, a mounted service account token that nothing uses, `*` in a Role, and namespaces with no NetworkPolicy.

---

### A Hardened Baseline

Start from this and remove a line only when the workload fails without it.

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: invoices
  namespace: billing
spec:
  replicas: 2
  selector:
    matchLabels: {app: invoices}
  template:
    metadata:
      labels: {app: invoices}
    spec:
      automountServiceAccountToken: false  # unless it calls the Kubernetes API
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: web
          image: registry.example.com/invoices@sha256:<digest>
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
          resources:
            requests: {cpu: 100m, memory: 128Mi}
            limits: {memory: 256Mi}
          volumeMounts:
            - {name: scratch, mountPath: /tmp}
      volumes:
        - name: scratch
          emptyDir: {sizeLimit: 64Mi}
```

---

### Settings That Hand Over the Node

Treat any of these in an application workload as a serious finding:

| Setting | What it gives away |
|---------|--------------------|
| `privileged: true` | Nearly all isolation from the host |
| A `hostPath` volume | Host files. A container runtime socket gives full control of the node |
| `hostPID: true` | A view of host processes, and with them their environment variables |
| `hostNetwork: true` | The node's network, including services bound to localhost, and a way past NetworkPolicy |
| `capabilities.add: [SYS_ADMIN]` | Close to `privileged` |

Node agents such as log collectors sometimes need one of them. Keep those in their own namespace, with few people able to deploy there.

---

### Enforce It for the Whole Namespace

Review catches some mistakes. Admission control catches them all. Pod Security Standards are built in:

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: billing
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/warn: restricted
```

---

### Close the Network by Default

Without a policy, every pod can reach every other pod.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: billing
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
```

Then allow the flows you need, including DNS. Policies have an effect only if the cluster's network plugin enforces them.

---

### Keep RBAC Narrow

**Vulnerable:**

```yaml
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
```

**Secure:**

```yaml
rules:
  - apiGroups: [""]
    resources: [configmaps]
    resourceNames: [invoices-config]
    verbs: [get]
```

Some permissions lead to more: creating pods, reading secrets, and the `bind`, `escalate` and `impersonate` verbs all let the holder gain extra rights.

---

### Handle Secrets Properly

A `Secret` object is base64 text, not encrypted text, so do not commit one to Git. Load values from a secret manager through an operator or CSI driver, turn on encryption at rest for etcd, and mount secrets as files. Environment variables leak more easily through crash reports and child processes.

---

## Key Prevention Rules

1. **Start from the hardened baseline** — and justify each exception
2. **Turn on the `restricted` standard** — for every application namespace
3. **Deny network traffic by default** — then open single flows
4. **Pin images by digest** — a tag can move after your review
5. **Give each workload its own service account** — and no token unless it needs one
6. **Set memory limits** — one pod should not starve the node
7. **Scan manifests in CI** — with a tool such as Trivy, Checkov or kube-linter

**References:**
- [Kubernetes: Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [Kubernetes: RBAC Good Practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)
- [Kubernetes: Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [NSA and CISA Kubernetes Hardening Guide](https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF)
