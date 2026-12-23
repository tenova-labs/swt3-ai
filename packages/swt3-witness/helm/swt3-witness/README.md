# SWT3 Witness Agent

Cross-silicon hardware attestation for Kubernetes AI infrastructure.

Runs as a **DaemonSet** -- one pod per node. Discovers accelerator hardware
(NVIDIA GPU, Google TPU, AMD MI, AWS Trainium/Inferentia, Intel Gaudi) and
mints AI-HW.1 Witness Anchors on a configurable interval.

## What's New in v8.7.0

**Image tag follows the chart.** Chart versions 8.5.0 and 8.6.0 deployed the 8.4.0 container image by default, because the image tag was hardcoded in `values.yaml`. From 8.7.0, `image.tag` is empty and the DaemonSet uses the chart's `appVersion`, so the chart and image versions cannot drift apart. An explicit `image.tag` still overrides.

**Agent starts again.** Images 8.3.0 through 8.6.0 were built with an SDK release that cannot be loaded in Node.js, so the agent failed at startup. The 8.7.0 image is built with the fixed SDK and is smoke-tested before it is pushed.

**Accurate version reporting.** `/health` and the startup log report the installed agent version; they previously reported 0.7.9.

If you installed chart 8.5.0 or 8.6.0 without setting `image.tag`, check which image is running, then upgrade:

```bash
kubectl get daemonset -A -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.template.spec.containers[*].image}{"\n"}{end}' | grep swt3-witness
helm upgrade swt3 oci://ghcr.io/tenova-labs/charts/swt3-witness --version 8.7.0 -f your-values.yaml
```

## Quick Start

```bash
# Local mode -- anchors emit as structured JSON to stdout
helm install swt3 oci://ghcr.io/tenova-labs/charts/swt3-witness --version 8.7.0

# Cloud mode -- anchors flush to the SWT3 cloud endpoint
helm install swt3 oci://ghcr.io/tenova-labs/charts/swt3-witness --version 8.7.0 \
  --set config.mode=cloud \
  --set cloud.apiKey=axm_YOUR_KEY \
  --set cloud.tenantId=YOUR_TENANT
```

## How It Works

```
Node boot --> DaemonSet pod starts --> queryHardware() discovers accelerators
--> mintFingerprint() creates AI-HW.1 anchor --> emit to stdout or cloud endpoint
--> repeat every interval (default: 1 hour)
```

**Local mode** (default): Anchors print as structured JSON to stdout. Scrape
with Fluentd, Promtail, or any log pipeline. Filter: `jq 'select(.swt3_witness == true)'`

**Cloud mode**: Anchors flush directly to the SWT3 cloud endpoint via the
`Witness` class from `@tenova/swt3-ai`. Requires an API key and tenant ID.

## Silicon Coverage

| Vendor | Discovery Method | Accelerators |
|--------|-----------------|--------------|
| NVIDIA | `nvidia-smi` | A100, H100, H200, B200, etc. |
| Google | TPU metadata API | v2, v3, v4, v5e, v5p, Trillium |
| AMD | ROCm `rocm-smi` | MI250, MI300X, MI325X |
| AWS | Neuron `neuron-ls` | Trainium, Inferentia |
| Intel | Gaudi `hl-smi` | Gaudi 2, Gaudi 3 |
| Any | PCI bus scan | Fallback for unrecognized devices |

## Configuration

| Parameter | Default | Description |
|-----------|---------|-------------|
| `config.mode` | `local` | `local` (stdout) or `cloud` (cloud endpoint) |
| `config.interval` | `3600` | Seconds between attestation cycles |
| `config.clearingLevel` | `1` | 0=analytics, 1=standard, 2=sensitive, 3=classified |
| `config.agentId` | auto | Agent identity tag (auto-generates from pod hostname) |
| `config.healthPort` | `9090` | Health endpoint port |
| `cloud.apiKey` | `""` | API key for cloud endpoint (required in cloud mode) |
| `cloud.tenantId` | `""` | Tenant ID (required in cloud mode) |
| `cloud.signingKey` | `""` | HMAC-SHA256 signing key (optional) |
| `cloud.endpoint` | `https://sovereign.tenova.io` | Clearing house URL |
| `runtimeClassName` | `""` | Set to `nvidia` for full GPU discovery |
| `sysMount.enabled` | `true` | Mount /sys read-only for PCI fallback |

## Health Endpoint

```bash
kubectl port-forward ds/swt3-swt3-witness 9090:9090
curl http://localhost:9090/health
```

Returns:
```json
{
  "status": "ok",
  "version": "8.7.0",
  "mode": "local",
  "silicon_vendor": "nvidia",
  "topology": "single",
  "accelerator_count": 4,
  "gpu_count": 4
}
```

## Security

- Runs as non-root (UID 10001)
- Read-only root filesystem
- All capabilities dropped
- No privilege escalation
- `/sys` mounted read-only (for PCI discovery only)

## Container Image

```bash
docker pull ghcr.io/tenova-labs/swt3-witness:8.7.0
```

## License

Apache-2.0. Copyright 2026 Tenable Nova LLC.

Part of the [SWT3 AI Witness Protocol](https://github.com/tenova-labs/swt3-ai).
