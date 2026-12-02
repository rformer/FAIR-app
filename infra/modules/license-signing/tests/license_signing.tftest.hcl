# F-014 T-20 (design §3.9, §7 "S, E: a forged ... licence is accepted";
# ADR-021, ADR-018 amendment): the licence key, its policy and the
# sign-only role's trust, with a mock provider.
mock_provider "aws" {}

variables {
  account_id              = "222222222222"
  oidc_provider_arn       = "arn:aws-us-gov:iam::222222222222:oidc-provider/token.actions.githubusercontent.com"
  infrastructure_role_arn = "arn:aws-us-gov:iam::222222222222:role/OrganizationAccountAccessRole"
  key_admin_trusted_arns  = ["arn:aws-us-gov:iam::222222222222:role/fair-operator"]
}

run "an_ecdsa_p256_signing_key" {
  command = plan

  assert {
    condition     = aws_kms_key.license.customer_master_key_spec == "ECC_NIST_P256" && aws_kms_key.license.key_usage == "SIGN_VERIFY"
    error_message = "the licence key is ECC_NIST_P256 for SIGN_VERIFY (internal/kmssign refuses anything else)"
  }
  assert {
    condition     = aws_kms_alias.license.name == "alias/fair-license" && output.kms_key == "alias/fair-license"
    error_message = "FAIR_LICENSE_KMS_KEY is alias/fair-license, not the release key's alias"
  }
  assert {
    condition     = !aws_kms_key.license.bypass_policy_lockout_safety_check && !aws_kms_key.license.multi_region && aws_kms_key.license.deletion_window_in_days == 30
    error_message = "no lockout bypass, single region, the longest deletion window"
  }
  assert {
    condition     = output.signer_role_arn == "arn:aws-us-gov:iam::222222222222:role/fair-license-signer"
    error_message = "FAIR_LICENSE_ROLE_ARN is the licence's own sign-only role"
  }
}

run "only_the_license_signer_signs" {
  command = plan

  assert {
    condition = alltrue([for s in jsondecode(aws_kms_key.license.policy).Statement :
      s.Principal.AWS == "arn:aws-us-gov:iam::222222222222:role/fair-license-signer"
    if s.Effect == "Allow" && contains(flatten([s.Action]), "kms:Sign")])
    error_message = "kms:Sign is allowed to the licence signer alone"
  }
  assert {
    condition = length([for s in jsondecode(aws_kms_key.license.policy).Statement : s
    if s.Effect == "Allow" && contains(flatten([s.Action]), "kms:Sign")]) == 1
    error_message = "exactly one statement allows signing"
  }
  assert {
    condition = alltrue([for s in jsondecode(aws_kms_key.license.policy).Statement :
      !contains(flatten([s.Principal.AWS]), "*") && alltrue([for a in flatten([s.Action]) : !strcontains(a, "*")])
    if s.Effect == "Allow"])
    error_message = "no Allow for '*' principals and no wildcard actions"
  }
  assert {
    condition = alltrue([for s in jsondecode(aws_kms_key.license.policy).Statement :
      length(setintersection(flatten([s.Action]), ["kms:Sign", "kms:Verify", "kms:CreateGrant", "kms:GetPublicKey"])) == 0
      && toset(s.Principal.AWS) == toset(["arn:aws-us-gov:iam::222222222222:role/fair-license-key-admin", var.infrastructure_role_arn])
    if s.Sid == "KeyAdministration"])
    error_message = "the administrators (licence key-admin role, infrastructure role) never sign"
  }
  assert {
    condition = anytrue([for s in jsondecode(aws_kms_key.license.policy).Statement :
      s.Effect == "Deny" && s.Action == "kms:Sign" && s.Principal.AWS == "*"
    && s.Condition.ArnNotEquals["aws:PrincipalArn"] == "arn:aws-us-gov:iam::222222222222:role/fair-license-signer"])
    error_message = "signing by any other principal (the release signer included) is denied explicitly"
  }
  assert {
    condition = anytrue([for s in jsondecode(aws_kms_key.license.policy).Statement :
    s.Effect == "Deny" && contains(s.Action, "kms:CreateGrant") && s.Principal.AWS == "*" && !can(s.Condition)])
    error_message = "no grants"
  }
  assert {
    condition = anytrue([for s in jsondecode(aws_kms_key.license.policy).Statement :
    s.Sid == "LicenseSigning" && s.Condition.StringEquals["kms:SigningAlgorithm"] == "ECDSA_SHA_256"])
    error_message = "the signer signs ECDSA_SHA_256 only (profilepkg's format)"
  }
}

run "the_signer_role_trusts_only_the_issuing_workflow_in_the_licensing_environment" {
  command = plan

  assert {
    condition     = length(jsondecode(aws_iam_role.signer.assume_role_policy).Statement) == 1
    error_message = "one trust statement"
  }
  assert {
    condition     = jsondecode(aws_iam_role.signer.assume_role_policy).Statement[0].Principal.Federated == var.oidc_provider_arn
    error_message = "trusted principal: GitHub's OIDC provider, nothing else (internal/kmssign uses web identity only)"
  }
  assert {
    condition     = jsondecode(aws_iam_role.signer.assume_role_policy).Statement[0].Action == "sts:AssumeRoleWithWebIdentity"
    error_message = "web identity only"
  }
  assert {
    condition     = jsondecode(aws_iam_role.signer.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:rformer/FAIR-app:environment:licensing:job_workflow_ref:rformer/FAIR-app/.github/workflows/license-issue.yml@refs/heads/main"
    error_message = "sub: this repository, the licensing environment, the licence-issuing workflow from main"
  }
  assert {
    condition     = jsondecode(aws_iam_role.signer.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com"
    error_message = "audience sts.amazonaws.com"
  }
  assert {
    condition     = keys(jsondecode(aws_iam_role.signer.assume_role_policy).Statement[0].Condition) == ["StringEquals"]
    error_message = "exact matches only: no StringLike or other weaker operator"
  }
  assert {
    condition     = aws_iam_role.signer.max_session_duration == 3600
    error_message = "short sessions"
  }
}

run "the_signer_role_may_only_sign_with_this_key" {
  command = plan

  assert {
    condition     = length(jsondecode(aws_iam_role_policy.signer.policy).Statement) == 1
    error_message = "one statement"
  }
  assert {
    condition     = toset(jsondecode(aws_iam_role_policy.signer.policy).Statement[0].Action) == toset(["kms:DescribeKey", "kms:GetPublicKey", "kms:Sign"])
    error_message = "Sign, GetPublicKey and DescribeKey only"
  }
  assert {
    condition     = jsondecode(aws_iam_role_policy.signer.policy).Statement[0].Resource == aws_kms_key.license.arn
    error_message = "on the licence key only"
  }
}

run "admin_role_policy_never_signs" {
  command = plan

  assert {
    condition     = length(setintersection(jsondecode(aws_iam_role_policy.admin.policy).Statement[0].Action, ["kms:Sign", "kms:Verify", "kms:CreateGrant"])) == 0
    error_message = "the licence key admin role cannot sign"
  }
  assert {
    condition     = jsondecode(aws_iam_role.admin.assume_role_policy).Statement[0].Principal.AWS == var.key_admin_trusted_arns
    error_message = "the licence key admin role is assumed by the named principals only"
  }
}

run "wildcard_branch_refused" {
  command = plan
  variables {
    branch = "*"
  }
  expect_failures = [var.branch]
}

run "wildcard_repository_refused" {
  command = plan
  variables {
    repository = "rformer/*"
  }
  expect_failures = [var.repository]
}

run "another_oidc_provider_refused" {
  command = plan
  variables {
    oidc_provider_arn = "arn:aws-us-gov:iam::222222222222:oidc-provider/example.com"
  }
  expect_failures = [var.oidc_provider_arn]
}
