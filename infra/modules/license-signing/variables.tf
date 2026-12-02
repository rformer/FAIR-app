variable "account_id" {
  description = "The shared-services account holding the key."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "A 12-digit account id."
  }
}

variable "partition" {
  description = "The AWS partition."
  type        = string
  default     = "aws-us-gov"
}

variable "oidc_provider_arn" {
  description = "The account's GitHub Actions OIDC provider (created by modules/release-signing)."
  type        = string
  validation {
    condition     = can(regex("^arn:aws-us-gov:iam::[0-9]{12}:oidc-provider/token\\.actions\\.githubusercontent\\.com$", var.oidc_provider_arn))
    error_message = "GitHub Actions' OIDC provider ARN in GovCloud."
  }
}

variable "repository" {
  description = "The GitHub repository (owner/name) whose licence-issuing workflow signs."
  type        = string
  default     = "rformer/FAIR-app"
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.repository))
    error_message = "owner/name, without wildcards."
  }
}

variable "issuing_workflow" {
  description = "The workflow that issues licences (the token's job_workflow_ref)."
  type        = string
  default     = ".github/workflows/license-issue.yml"
  validation {
    condition     = can(regex("^\\.github/workflows/[A-Za-z0-9_.-]+\\.ya?ml$", var.issuing_workflow))
    error_message = "A workflow file path, without wildcards."
  }
}

variable "environment" {
  description = "The protected GitHub environment the issuing job runs in (required reviewers, infra/github)."
  type        = string
  default     = "licensing"
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+$", var.environment))
    error_message = "An environment name, without wildcards."
  }
}

variable "branch" {
  description = "The branch the issuing workflow runs from."
  type        = string
  default     = "main"
  validation {
    condition     = can(regex("^[A-Za-z0-9_./-]+$", var.branch)) && !strcontains(var.branch, "*")
    error_message = "A branch name, without wildcards."
  }
}

variable "alias" {
  description = "The key's alias (FAIR_LICENSE_KMS_KEY is alias/<alias>)."
  type        = string
  default     = "fair-license"
}

variable "signer_role_name" {
  description = "The sign-only role (FAIR_LICENSE_ROLE_ARN)."
  type        = string
  default     = "fair-license-signer"
}

variable "admin_role_name" {
  description = "The licence key administrators' role."
  type        = string
  default     = "fair-license-key-admin"
}

variable "infrastructure_role_arn" {
  description = "The role applying this code: it creates and administers the key (never signs)."
  type        = string
  validation {
    condition     = can(regex("^arn:aws-us-gov:iam::[0-9]{12}:role/", var.infrastructure_role_arn))
    error_message = "A role ARN in GovCloud, not a pattern."
  }
}

variable "key_admin_trusted_arns" {
  description = "Principals (roles, never wildcards) that may assume the licence key-admin role."
  type        = list(string)
  validation {
    condition     = length(var.key_admin_trusted_arns) > 0 && alltrue([for a in var.key_admin_trusted_arns : can(regex("^arn:aws-us-gov:iam::[0-9]{12}:", a)) && !strcontains(a, "*")])
    error_message = "At least one GovCloud principal ARN, no wildcards."
  }
}

variable "tags" {
  description = "Tags."
  type        = map(string)
  default     = {}
}
