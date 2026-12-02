output "kms_key" {
  description = "FAIR_LICENSE_KMS_KEY: the key's alias."
  value       = aws_kms_alias.license.name
}

output "key_arn" {
  description = "The licence key's ARN."
  value       = aws_kms_key.license.arn
}

output "signer_role_arn" {
  description = "FAIR_LICENSE_ROLE_ARN: the sign-only role."
  value       = local.signer_role_arn
}

output "key_policy" {
  description = "The licence key's policy (JSON)."
  value       = aws_kms_key.license.policy
}

output "oidc_subject" {
  description = "The sub claim the signer's trust policy accepts (StringEquals)."
  value       = local.subject
}
