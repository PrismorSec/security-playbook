---
title: Secure AWS Terraform Configurations
impact: HIGH
impactDescription: One wrong argument can publish a bucket, open a database or give a role the whole account
tags: security, terraform, aws, infrastructure, iac, s3, iam, ec2, owasp-a02
attribution: Written for Prismor
---

## Secure AWS Terraform Configurations

Review a plan with three questions: who can reach this, who can assume this, and what would we lose if it were deleted?

**Look for:** `"*"` in a policy or trust relationship, `0.0.0.0/0` on anything but a public load balancer, `publicly_accessible = true`, and access keys anywhere in the code or state.

---

### Limit Who Can Assume a Role

A narrow permission policy does not help if the trust policy is open.

**Vulnerable (any repository on GitHub can assume this deploy role):**

```hcl
data "aws_iam_policy_document" "deploy_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    # VULNERABLE: no condition on which repository is calling
  }
}
```

**Secure (one repository and branch):**

```hcl
data "aws_iam_policy_document" "deploy_trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:example/invoices:ref:refs/heads/main"]
    }
  }
}
```

This also removes the need for long-lived access keys in CI.

---

### Name Actions and Resources

**Vulnerable:**

```hcl
statement {
  actions   = ["s3:*", "iam:PassRole"]
  resources = ["*"]
}
```

**Secure:**

```hcl
statement {
  actions   = ["s3:GetObject", "s3:PutObject"]
  resources = ["${aws_s3_bucket.invoices.arn}/generated/*"]
}
```

`iam:PassRole` on `*` lets the holder attach a stronger role to something they control, so always limit it to named roles.

---

### Keep Buckets Private

```hcl
resource "aws_s3_bucket_public_access_block" "invoices" {
  bucket                  = aws_s3_bucket.invoices.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "invoices" {
  bucket = aws_s3_bucket.invoices.id
  versioning_configuration {
    status = "Enabled"
  }
}
```

S3 now encrypts new objects by default. Add a customer-managed KMS key when you need to control or audit who can decrypt. To serve public files, put CloudFront in front of the private bucket.

---

### Reference Security Groups, Not Address Ranges

**Vulnerable:**

```hcl
resource "aws_vpc_security_group_ingress_rule" "db" {
  security_group_id = aws_security_group.db.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 5432
  to_port           = 5432
  ip_protocol       = "tcp"
}
```

**Secure (only the application tier):**

```hcl
resource "aws_vpc_security_group_ingress_rule" "db" {
  security_group_id            = aws_security_group.db.id
  referenced_security_group_id = aws_security_group.app.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}
```

For admin access, use SSM Session Manager in place of an open SSH port.

---

### Protect Databases and Instances

```hcl
resource "aws_db_instance" "invoices" {
  # engine, size and subnet settings omitted
  storage_encrypted           = true
  publicly_accessible         = false
  manage_master_user_password = true # kept in Secrets Manager, not in state
  backup_retention_period     = 14
  deletion_protection         = true
}

resource "aws_instance" "worker" {
  # AMI, type and network settings omitted
  metadata_options {
    http_tokens = "required" # IMDSv2, which blocks most SSRF credential theft
  }
}

resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}
```

---

## Key Prevention Rules

1. **Restrict trust policies** — always add conditions for federated and cross-account access
2. **Avoid wildcards** — in actions, resources and principals
3. **Block public access at the account level too** — with `aws_s3_account_public_access_block`
4. **Allow traffic by security group** — not by broad address ranges
5. **Use short-lived credentials** — OIDC for CI, roles for workloads
6. **Treat state as a secret** — it can hold passwords, so encrypt it and limit who can read it
7. **Turn on an organization-wide CloudTrail** — in a separate account
8. **Rotate KMS keys** — set `enable_key_rotation = true`
9. **Scan the plan in CI** — with Checkov or Trivy, and have a person review IAM changes

**References:**
- [AWS IAM Best Practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [Amazon S3 Security Best Practices](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html)
- [GitHub: OpenID Connect in AWS](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws)
- [Terraform: Sensitive Data in State](https://developer.hashicorp.com/terraform/language/manage-sensitive-data)
