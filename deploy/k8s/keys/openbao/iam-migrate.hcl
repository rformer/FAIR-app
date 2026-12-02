# Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): the OpenBao Agent of
# Job/iam-migrate (self-hosted). It logs in at auth/kubernetes (a JWT auth method
# fairctl configures to validate the projected ServiceAccount token, audience
# openbao, offline) as role fair-iam-migrate, renders the entries into the pod's
# memory and refreshes them every minute.
vault {
  address = "https://openbao.openbao.svc:8200"
  ca_cert = "/etc/openbao/ca/ca.crt"
}
auto_auth {
  method "kubernetes" {
    mount_path = "auth/kubernetes"
    config = {
      role       = "fair-iam-migrate"
      token_path = "/var/run/secrets/openbao/token"
    }
  }
}
template_config {
  static_secret_render_interval = "1m"
  exit_on_retry_failure         = true
}
template {
  source      = "/etc/openbao/iam-migrate.ctmpl"
  destination = "/keys/.rendered"
  perms       = "0640"
}
