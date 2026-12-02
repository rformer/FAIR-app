# F-012 T-14 (F-012-AC-16; design §3.5): the protected environment the
# instance pipeline's applies run in (.github/workflows/infra-instances.yml,
# job apply). Its required reviewers approve each apply after seeing the
# plan; the person who started the run cannot approve it; only main
# deploys; admins do not bypass. The management account's
# fair-instances-apply role trusts only OIDC tokens of this environment
# (subject repo:<repo>:environment:instances:job_workflow_ref:...).
resource "github_repository_environment" "instances" {
  repository          = var.repository
  environment         = "instances"
  prevent_self_review = true
  can_admins_bypass   = false

  reviewers {
    users = var.instance_reviewers.users
    teams = var.instance_reviewers.teams
  }

  deployment_branch_policy {
    protected_branches     = true
    custom_branch_policies = false
  }
}

# F-014 T-20 (design §3.9; ADR-021, ADR-018 amendment): the protected
# environment the licence-issuing workflow's signing job runs in. The
# licence key's sign-only role (infra/modules/license-signing) trusts only
# OIDC tokens of this environment from main (subject
# repo:<repo>:environment:licensing:job_workflow_ref:...); its required
# reviewers approve each licence before it is signed.
resource "github_repository_environment" "licensing" {
  repository          = var.repository
  environment         = "licensing"
  prevent_self_review = true
  can_admins_bypass   = false

  reviewers {
    users = var.license_reviewers.users
    teams = var.license_reviewers.teams
  }

  deployment_branch_policy {
    protected_branches     = true
    custom_branch_policies = false
  }
}
