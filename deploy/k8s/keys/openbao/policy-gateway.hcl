# Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): role fair-gateway
# reads its service's keys and the platform credentials its pods mount, and
# nothing else.
path "secret/data/fair/gateway/jwt" {
  capabilities = ["read"]
}
path "secret/data/fair/gateway/login-ticket" {
  capabilities = ["read"]
}
path "secret/data/fair/gateway/secrets" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/db-ca" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/gateway-db-app" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/gateway-tls" {
  capabilities = ["read"]
}
