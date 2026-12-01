# Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): role fair-risk
# reads its service's keys and the platform credentials its pods mount, and
# nothing else.
path "secret/data/fair/risk/jwt" {
  capabilities = ["read"]
}
path "secret/data/fair/risk/engine-client" {
  capabilities = ["read"]
}
path "secret/data/fair/risk/secrets" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/db-ca" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/report-store" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/risk-db-app" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/risk-tls" {
  capabilities = ["read"]
}
