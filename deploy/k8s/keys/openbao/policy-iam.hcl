# Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): role fair-iam
# reads its service's keys and the platform credentials its pods mount, and
# nothing else.
path "secret/data/fair/iam/jwt" {
  capabilities = ["read"]
}
path "secret/data/fair/iam/login-ticket" {
  capabilities = ["read"]
}
path "secret/data/fair/iam/secrets" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/db-ca" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/iam-db-app" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/iam-db-migrator" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/iam-tls" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/iam-worker-nats" {
  capabilities = ["read"]
}
