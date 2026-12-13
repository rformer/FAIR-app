# OpenTelemetry Collector

The services can send traces and metrics over OpenTelemetry. Telemetry is off unless an endpoint is configured, and only allow-listed attributes leave a service: no request bodies, no personal data, no risk data.

## Bundled

```yaml
dependencies:
  collector:
    bundled: true
```

The chart runs one OpenTelemetry Collector in `fair-platform` with the self-hosted configuration: it receives the services' telemetry and keeps it inside the installation. It exposes metrics for your Prometheus to scrape (`https://<collector>:8889/metrics`; see [telemetry](../../operations/telemetry.md)) and sends nothing outside the installation.

## Brought

```yaml
dependencies:
  collector:
    endpoint: https://otel.example.com:4317
```

Name your collector's OTLP endpoint, reached over TLS 1.2 or later. Without an endpoint, the services send nothing. In air-gapped installations the endpoint must be inside the boundary.

The audit trail is not telemetry: it is forwarded to a SIEM by the audit service's own syslog or OTLP forwarding, configured by the posture settings `audit.syslog_destination` and `audit.otlp_destination`.
