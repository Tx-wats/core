# Running TxWatch on Kubernetes

The Helm chart in [`deploy/helm/txwatch`](../deploy/helm/txwatch) deploys TxWatch with:

| Concern | How the chart handles it |
|---|---|
| Config | `values.config` is rendered into a ConfigMap and mounted read-only at `/config/txwatch.toml` (`TXWATCH_CONFIG`). Changing it rolls the pod (config checksum annotation). |
| Secrets | `secret.values` (or `secret.existingSecret`) is exposed to the container via `envFrom`; reference keys as `${VAR}` in the config, e.g. `webhook_secret = "${WEBHOOK_SECRET:-}"`. `${VAR:-}` expands to an empty string when the variable is unset, so the default values start cleanly even without a Secret. |
| Cursors | A PersistentVolumeClaim is mounted at `/data`; set `cursor_file = "/data/cursors.json"` so restarts resume where they left off. |
| Readiness | With `metrics.enabled`, `/healthz` is the liveness probe and `/readyz` (200 once a poll has recently succeeded) is the readiness probe. |
| Single replica | Cursors are per process, so a second replica would send every alert twice. The Deployment is fixed at `replicas: 1` with the `Recreate` strategy, so the old pod is gone before the new one starts. |
| Shutdown | TxWatch handles SIGTERM gracefully: on SIGTERM it stops polling, finishes in-flight webhook deliveries (including retries) and saves cursors before exiting. `terminationGracePeriodSeconds` defaults to a value derived from the worst-case delivery time (all retries with backoff), so the kubelet does not kill the pod mid-delivery. Override it with `--set terminationGracePeriodSeconds=<seconds>` if you have raised retry counts or timeouts. |

## Install

The probes, ServiceMonitor and alert rules need an image built with the `metrics` feature
(`cargo build --release -p txwatch --features metrics`); the default image does not serve
`/metrics`. Point `image.repository`/`image.tag` at such an image, or set `metrics.enabled=false`.

```bash
helm install txwatch deploy/helm/txwatch \
  --namespace txwatch --create-namespace \
  --set-file config=./txwatch.toml \
  --set secret.values.WEBHOOK_SECRET=change-me
```

Use `secret.create=false` with `secret.existingSecret=<name>` to manage the Secret yourself
(e.g. with External Secrets or Sealed Secrets). Likewise, `existingConfigMap=<name>` mounts a
ConfigMap you manage yourself at `/config/txwatch.toml` instead of rendering `values.config`.

## Mounting certificates and template files

The Deployment only mounts the config and data volumes by default. Features that read files
(`client_cert`, `client_key`, `ca_cert`, `template_file`, `include`) need extra mounts, which the
chart exposes through `extraVolumes` and `extraVolumeMounts` (standard Kubernetes volume and
volumeMount specs).

### mTLS client certificates

```yaml
# values.yaml
extraVolumes:
  - name: mtls
    secret:
      secretName: txwatch-mtls
      defaultMode: 0400
extraVolumeMounts:
  - name: mtls
    mountPath: /etc/txwatch/mtls
    readOnly: true
config: |
  [webhook]
  url = "https://hooks.internal.example/notify"
  client_cert = "/etc/txwatch/mtls/client.crt"
  client_key = "/etc/txwatch/mtls/client.key"
  ca_cert = "/etc/txwatch/mtls/ca.crt"
```

The Secret `txwatch-mtls` must contain the `client.crt`, `client.key` and `ca.crt` keys.

### Template files and includes

```yaml
# values.yaml
extraVolumes:
  - name: templates
    configMap:
      name: txwatch-templates
extraVolumeMounts:
  - name: templates
    mountPath: /etc/txwatch/templates
    readOnly: true
config: |
  [webhook]
  url = "https://hooks.internal.example/notify"
  template_file = "/etc/txwatch/templates/alert.tmpl"
  include = ["/etc/txwatch/templates/common.tmpl"]
```

## Verifying release artifacts

Each release publishes SHA-256 checksums, a signed checksum file, a CycloneDX SBOM and build
provenance attestations for the binaries and container images. See
[`docs/release-verification.md`](release-verification.md) for the full verification commands
(`sha256sum -c`, `cosign verify-blob`, `cosign verify-attestation` and `gh attestation verify`).

The default values ship `webhook_secret = "${WEBHOOK_SECRET:-}"` with no Secret, so a bare
`helm install txwatch deploy/helm/txwatch` starts without crash-looping: an unset
`WEBHOOK_SECRET` resolves to an empty string rather than a hard error. Set
`secret.values.WEBHOOK_SECRET` (as above) to actually deliver webhooks.

## Prometheus Operator

```bash
helm upgrade txwatch deploy/helm/txwatch --reuse-values \
  --set metrics.serviceMonitor.enabled=true \
  --set metrics.prometheusRule.enabled=true \
  --set metrics.serviceMonitor.labels.release=kube-prometheus-stack
```

The ServiceMonitor scrapes `/metrics` with `job="txwatch"`, which the bundled alert rules
([`deploy/prometheus/txwatch-alerts.yml`](../deploy/prometheus/txwatch-alerts.yml)) expect. Import
[`deploy/grafana/txwatch.json`](../deploy/grafana/txwatch.json) into Grafana for a dashboard.

## Values

See [`values.yaml`](../deploy/helm/txwatch/values.yaml) for every option: `image`, `config`,
`existingConfigMap`, `secret`, `existingSecret`, `env`, `extraVolumes`, `extraVolumeMounts`,
`persistence`, `metrics`, `resources`, `terminationGracePeriodSeconds`, security contexts and
scheduling.
