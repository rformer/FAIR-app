# Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): role fair-posture
# reads its service's keys and the platform credentials its pods mount, and
# nothing else.
path "secret/data/fair/posture/jwt" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/db-ca" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/posture-db-app" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/posture-export-key" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/posture-nats" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/posture-tls" {
  capabilities = ["read"]
}
