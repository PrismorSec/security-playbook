---
title: Secure Azure Terraform Configurations
impact: HIGH
impactDescription: Shared keys, public endpoints and broad role assignments expose data across a whole subscription
tags: security, terraform, azure, azurerm, aks, infrastructure, iac, owasp-a02
attribution: Written for Prismor
---

## Secure Azure Terraform Configurations

Two choices settle most of the risk in Azure: use Microsoft Entra identities instead of shared keys, and private endpoints instead of public ones. A shared key gives full access to whoever holds it, and logs cannot tell you who that was.

**Look for:** storage account keys and connection strings, `public_network_access_enabled = true`, `Owner` or `Contributor` at subscription scope, and client secrets in variables.

Argument names below are from `azurerm` version 4. Check the provider documentation for the version you use.

---

### Storage: No Shared Keys, No Anonymous Reads

**Vulnerable:**

```hcl
resource "azurerm_storage_account" "exports" {
  # name, location and tier omitted
  allow_nested_items_to_be_public = true
  shared_access_key_enabled       = true
}
```

**Secure:**

```hcl
resource "azurerm_storage_account" "exports" {
  # name, location and tier omitted
  allow_nested_items_to_be_public = false
  shared_access_key_enabled       = false
  default_to_oauth_authentication = true
  public_network_access_enabled   = false
  min_tls_version                 = "TLS1_2"
}
```

Set `storage_use_azuread = true` in the provider block so that Terraform itself works without the key.

---

### Give Workloads a Managed Identity

**Vulnerable (a connection string that also ends up in state):**

```hcl
app_settings = {
  STORAGE_CONNECTION = azurerm_storage_account.exports.primary_connection_string
}
```

**Secure:**

```hcl
resource "azurerm_linux_web_app" "portal" {
  # name, plan and location omitted
  https_only = true

  identity {
    type = "SystemAssigned"
  }

  site_config {
    minimum_tls_version = "1.2"
    ftps_state          = "Disabled"
  }
}

resource "azurerm_role_assignment" "portal_reads_exports" {
  scope                = azurerm_storage_account.exports.id
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = azurerm_linux_web_app.portal.identity[0].principal_id
}
```

---

### Assign Roles at the Smallest Scope

**Vulnerable:**

```hcl
resource "azurerm_role_assignment" "ci" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = var.ci_principal_id
}
```

**Secure:**

```hcl
resource "azurerm_role_assignment" "ci" {
  scope                = azurerm_resource_group.portal.id
  role_definition_name = "Website Contributor"
  principal_id         = var.ci_principal_id
}
```

`Owner` and `User Access Administrator` can grant roles, so whoever holds them can give themselves anything.

---

### Key Vault: Hard to Delete, Hard to Reach

```hcl
resource "azurerm_key_vault" "portal" {
  # name, location, tenant and SKU omitted
  purge_protection_enabled      = true
  soft_delete_retention_days    = 90
  public_network_access_enabled = false

  network_acls {
    bypass         = "AzureServices"
    default_action = "Deny"
  }
}
```

Use Azure RBAC for vault access rather than access policies. Purge protection cannot be turned off later, which is the purpose of it.

---

### SQL and AKS: Entra Sign-In, Private Access

```hcl
resource "azurerm_mssql_server" "orders" {
  # name, version and location omitted
  minimum_tls_version           = "1.2"
  public_network_access_enabled = false

  azuread_administrator {
    login_username              = "sql-admins"
    object_id                   = var.sql_admins_group_id
    azuread_authentication_only = true
  }
}

resource "azurerm_kubernetes_cluster" "portal" {
  # name, node pool, identity and network settings omitted
  private_cluster_enabled   = true
  local_account_disabled    = true
  oidc_issuer_enabled       = true
  workload_identity_enabled = true

  azure_active_directory_role_based_access_control {
    azure_rbac_enabled = true
  }
}
```

Avoid the SQL firewall rule from `0.0.0.0` to `0.0.0.0`. It means "allow all Azure services", which includes other customers' resources.

---

## Key Prevention Rules

1. **Turn shared keys off** — use managed identities and Entra roles
2. **Turn public network access off** — connect through private endpoints
3. **Scope roles to a resource group or resource** — rarely to a subscription
4. **Use workload identity federation in CI** — not client secrets
5. **Protect vaults and databases from deletion** — with purge protection and resource locks
6. **Encrypt and restrict state** — it holds connection strings and generated passwords
7. **Send diagnostic logs to a central workspace** — and turn on Defender for Cloud
8. **Enforce with Azure Policy** — so that changes made in the portal are covered too

**References:**
- [Microsoft Cloud Security Benchmark](https://learn.microsoft.com/en-us/security/benchmark/azure/overview)
- [Security recommendations for Blob storage](https://learn.microsoft.com/en-us/azure/storage/blobs/security-recommendations)
- [Azure RBAC best practices](https://learn.microsoft.com/en-us/azure/role-based-access-control/best-practices)
- [`azurerm` provider documentation](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs)
