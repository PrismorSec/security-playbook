---
title: Secure GCP Terraform Configurations
impact: HIGH
impactDescription: Default service accounts, exported keys and public members give attackers access to a whole project
tags: security, terraform, gcp, gke, iam, cloud-sql, infrastructure, iac, owasp-a02
attribution: Written for Prismor
---

## Secure GCP Terraform Configurations

Google Cloud permissions flow down from organization to folder to project to resource, so a grant made high up reaches everything below it. Grant low, and give each workload an identity of its own.

**Look for:** `allUsers` or `allAuthenticatedUsers`, `roles/owner` or `roles/editor`, `google_service_account_key`, the default Compute Engine service account, and public IP addresses on databases.

---

### Grant Small Roles on Small Things

**Vulnerable:**

```hcl
resource "google_project_iam_member" "thumbnailer" {
  project = var.project_id
  role    = "roles/editor"
  member  = "serviceAccount:${google_service_account.thumbnailer.email}"
}
```

**Secure (one role, on one bucket):**

```hcl
resource "google_storage_bucket_iam_member" "thumbnailer_reads" {
  bucket = google_storage_bucket.originals.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.thumbnailer.email}"
}
```

`allAuthenticatedUsers` means anyone with a Google account, not anyone in your company.

Take care with the resource type as well. `google_project_iam_policy` replaces the project's whole policy and can lock you out, while `_member` adds a single grant.

---

### Stop Exporting Service Account Keys

**Vulnerable (a key that does not expire by default, stored in state):**

```hcl
resource "google_service_account_key" "ci" {
  service_account_id = google_service_account.ci.name
}
```

**Secure (CI signs in with its own OIDC identity):**

```hcl
resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.ci.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"

  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.repository" = "assertion.repository"
  }
  # Without a condition, any GitHub repository could use this provider
  attribute_condition = "assertion.repository == 'example/thumbnailer'"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}
```

---

### Buckets

```hcl
resource "google_storage_bucket" "originals" {
  name                        = "${var.project_id}-originals"
  location                    = "EU"
  uniform_bucket_level_access = true       # IAM only, no per-object ACLs
  public_access_prevention    = "enforced" # overrides a mistaken allUsers grant

  versioning {
    enabled = true
  }
}
```

---

### Virtual Machines and Firewalls

**Vulnerable:**

```hcl
resource "google_compute_firewall" "ssh" {
  name          = "allow-ssh"
  network       = google_compute_network.main.name
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
```

**Secure (SSH only through Identity-Aware Proxy):**

```hcl
resource "google_compute_firewall" "ssh_from_iap" {
  name                    = "allow-ssh-from-iap"
  network                 = google_compute_network.main.name
  source_ranges           = ["35.235.240.0/20"] # Google's IAP forwarding range
  target_service_accounts = [google_service_account.bastion.email]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
```

On instances, leave out `access_config` so that they get no public address, attach a dedicated service account, and set `enable-oslogin = "TRUE"` in the metadata.

---

### GKE and Cloud SQL

```hcl
resource "google_container_cluster" "media" {
  # name, location and network settings omitted
  remove_default_node_pool = true
  initial_node_count       = 1

  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }
  release_channel {
    channel = "REGULAR"
  }
}

resource "google_sql_database_instance" "media" {
  # name, region and version omitted
  deletion_protection = true

  settings {
    tier = "db-custom-2-7680"
    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.main.id
      ssl_mode        = "ENCRYPTED_ONLY"
    }
    backup_configuration {
      enabled = true
    }
  }
}
```

---

### Encryption and TLS

Google encrypts stored data by default. Use your own KMS keys when you need to control access or withdraw it, and rotate them.

```hcl
resource "google_kms_crypto_key" "media" {
  name            = "media"
  key_ring        = google_kms_key_ring.main.id
  rotation_period = "7776000s" # 90 days
}

resource "google_compute_ssl_policy" "modern" {
  name            = "modern-tls"
  profile         = "MODERN"
  min_tls_version = "TLS_1_2"
}
```

For Memorystore, turn on both `auth_enabled` and `transit_encryption_mode = "SERVER_AUTHENTICATION"`, since neither is on by default.

---

## Key Prevention Rules

1. **Avoid basic roles** — `owner`, `editor` and `viewer` are too broad for workloads
2. **Do not create service account keys** — use Workload Identity Federation, and block keys with an organization policy
3. **Give each workload its own service account** — never the Compute Engine default
4. **Block public access twice** — with IAM and with `public_access_prevention`
5. **Keep databases on private addresses** — and require TLS
6. **Close admin ports** — use Identity-Aware Proxy
7. **Protect state** — in a restricted, versioned bucket
8. **Turn on Data Access audit logs** — most are off by default, and you will need them after an incident

**References:**
- [Google Cloud: Use IAM securely](https://cloud.google.com/iam/docs/using-iam-securely)
- [Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation)
- [GKE: Harden your cluster](https://cloud.google.com/kubernetes-engine/docs/how-to/hardening-your-cluster)
- [`google` provider documentation](https://registry.terraform.io/providers/hashicorp/google/latest/docs)
