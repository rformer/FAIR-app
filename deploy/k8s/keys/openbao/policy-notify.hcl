# Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): role fair-notify
# reads its service's keys and the platform credentials its pods mount, and
# nothing else.
path "secret/data/fair/notify/jwt" {
  capabilities = ["read"]
}
path "secret/data/fair/notify/webhook-secrets" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/db-ca" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/notify-db-app" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/notify-tls" {
  capabilities = ["read"]
}
