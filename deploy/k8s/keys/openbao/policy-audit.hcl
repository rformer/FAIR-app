# Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): role fair-audit
# reads its service's keys and the platform credentials its pods mount, and
# nothing else.
path "secret/data/fair/audit/jwt" {
  capabilities = ["read"]
}
path "secret/data/fair/audit/checkpoint" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/audit-db-app" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/audit-store" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/audit-tls" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/db-ca" {
  capabilities = ["read"]
}
