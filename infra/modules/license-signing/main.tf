# F-014 T-20 (F-014-AC-22, AC-23; design §3.9, §7 "S, E: a forged ...
# licence is accepted"; ADR-021, ADR-018 amendment): the licence key and
# the only principal that may sign with it. It is not the release key
# (infra/modules/release-signing): a licence-issuing role can never sign a
# release, nor the release workflow a licence.
#
#   - The key: ECC_NIST_P256, SIGN_VERIFY, in KMS (FIPS 140-validated HSMs),
#     alias alias/fair-license (FAIR_LICENSE_KMS_KEY). Licences are signed
#     with `releasegen sign -any -kms alias/fair-license` (internal/kmssign).
#   - The sign-only role (FAIR_LICENSE_ROLE_ARN): internal/kmssign takes
#     credentials only from a web identity token file, so the role is
#     assumed only with a GitHub OIDC token of the licence-issuing
#     workflow, run in the protected environment `licensing` (required
#     reviewers, infra/github) from the default branch. It may Sign, read
#     the public key and describe the key, on this key only.
#   - The key administrators (the infrastructure role and the licence
#     key-admin role): manage the key and its policy, never sign; no grants.
#
# The trust condition is on the token's sub claim, which the repository's
# OIDC subject template (infra/github) makes
#   repo:<owner>/<repo>:environment:licensing:job_workflow_ref:<owner>/<repo>/<workflow>@refs/heads/<branch>
# matched exactly (StringEquals, no wildcard).
locals {
  oidc_host       = "token.actions.githubusercontent.com"
  signer_role_arn = "arn:${var.partition}:iam::${var.account_id}:role/${var.signer_role_name}"
  admin_role_arn  = "arn:${var.partition}:iam::${var.account_id}:role/${var.admin_role_name}"

  subject = "repo:${var.repository}:environment:${var.environment}:job_workflow_ref:${var.repository}/${var.issuing_workflow}@refs/heads/${var.branch}"

  admin_actions = [
    "kms:CancelKeyDeletion",
    "kms:CreateAlias",
    "kms:DeleteAlias",
    "kms:DescribeKey",
    "kms:DisableKey",
    "kms:EnableKey",
    "kms:GetKeyPolicy",
    "kms:GetKeyRotationStatus",
    "kms:ListAliases",
    "kms:ListKeyPolicies",
    "kms:ListResourceTags",
    "kms:PutKeyPolicy",
    "kms:ScheduleKeyDeletion",
    "kms:TagResource",
    "kms:UntagResource",
    "kms:UpdateAlias",
    "kms:UpdateKeyDescription",
  ]

  key_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = [local.admin_role_arn, var.infrastructure_role_arn] }
        Action    = local.admin_actions
        Resource  = "*"
      },
      {
        Sid       = "LicenseSigning"
        Effect    = "Allow"
        Principal = { AWS = local.signer_role_arn }
        Action    = "kms:Sign"
        Resource  = "*"
        Condition = { StringEquals = { "kms:SigningAlgorithm" = "ECDSA_SHA_256" } }
      },
      {
        Sid       = "LicenseSignerReadsTheKey"
        Effect    = "Allow"
        Principal = { AWS = local.signer_role_arn }
        Action    = ["kms:DescribeKey", "kms:GetPublicKey"]
        Resource  = "*"
      },
      {
        # Whatever an identity policy or a future edit says: only the
        # licence signer signs (the release signer included).
        Sid       = "DenySigningByAnyoneElse"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = "kms:Sign"
        Resource  = "*"
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = local.signer_role_arn } }
      },
      {
        Sid       = "DenyGrants"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = ["kms:CreateGrant", "kms:RetireGrant", "kms:RevokeGrant"]
        Resource  = "*"
      },
    ]
  })

  trust_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "LicenseIssuingWorkflowInTheLicensingEnvironment"
      Effect    = "Allow"
      Principal = { Federated = var.oidc_provider_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc_host}:aud" = "sts.amazonaws.com"
          "${local.oidc_host}:sub" = local.subject
        }
      }
    }]
  })

  admin_trust_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "KeyAdministrators"
      Effect    = "Allow"
      Principal = { AWS = var.key_admin_trusted_arns }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_kms_key" "license" {
  #checkov:skip=CKV_AWS_7:KMS does not rotate asymmetric keys; the licence key is rotated by a new key shipped in a release before it signs (ADR-021).
  description                        = "FAIR licence signing key (ECDSA P-256; F-014 ADR-021, ADR-018 amendment)"
  customer_master_key_spec           = "ECC_NIST_P256"
  key_usage                          = "SIGN_VERIFY"
  enable_key_rotation                = false
  deletion_window_in_days            = 30
  multi_region                       = false
  bypass_policy_lockout_safety_check = false
  policy                             = local.key_policy
  tags                               = var.tags

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "license" {
  name          = "alias/${var.alias}"
  target_key_id = aws_kms_key.license.key_id
}

resource "aws_iam_role" "signer" {
  name                 = var.signer_role_name
  description          = "Signs FAIR licences with the licence key; only the licence-issuing workflow in the licensing environment (F-014 T-20)"
  assume_role_policy   = local.trust_policy
  max_session_duration = 3600
  tags                 = var.tags
}

resource "aws_iam_role_policy" "signer" {
  name = "license-key-sign-only"
  role = aws_iam_role.signer.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "SignWithTheLicenseKey"
      Effect   = "Allow"
      Action   = ["kms:DescribeKey", "kms:GetPublicKey", "kms:Sign"]
      Resource = aws_kms_key.license.arn
    }]
  })
}

resource "aws_iam_role" "admin" {
  name                 = var.admin_role_name
  description          = "Administers the FAIR licence key; never signs (F-014 T-20)"
  assume_role_policy   = local.admin_trust_policy
  max_session_duration = 3600
  tags                 = var.tags
}

resource "aws_iam_role_policy" "admin" {
  name = "license-key-administration"
  role = aws_iam_role.admin.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "AdministerTheLicenseKey"
      Effect   = "Allow"
      Action   = local.admin_actions
      Resource = aws_kms_key.license.arn
    }]
  })
}
