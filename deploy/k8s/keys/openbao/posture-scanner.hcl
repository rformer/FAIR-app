# Generated from internal/credentials.Agents (F-001 T-41, F-014 T-18b): the OpenBao Agent of
# Deployment/posture-scanner (self-hosted). It logs in at auth/kubernetes (a JWT auth method
# fairctl configures to validate the projected ServiceAccount token, audience
# openbao, offline) as role fair-posture-scanner, renders the entries into the pod's
# memory and refreshes them every minute.
vault {
  address = "https://openbao.openbao.svc:8200"
  ca_cert = "/etc/openbao/ca/ca.crt"
}
auto_auth {
  method "kubernetes" {
    mount_path = "auth/kubernetes"
    config = {
      role       = "fair-posture-scanner"
      token_path = "/var/run/secrets/openbao/token"
    }
  }
}
template_config {
  static_secret_render_interval = "1m"
  exit_on_retry_failure         = true
}
template {
  source      = "/etc/openbao/posture-scanner.ctmpl"
  destination = "/keys/.rendered"
  perms       = "0640"
}
