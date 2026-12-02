# Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): role fair-iam-migrate
# reads its service's keys and the platform credentials its pods mount, and
# nothing else.
path "secret/data/fair/platform/db-ca" {
  capabilities = ["read"]
}
path "secret/data/fair/platform/iam-db-migrator" {
  capabilities = ["read"]
}
