# SWT3™ Witness Agent

Cross-silicon hardware attestation for Kubernetes AI infrastructure.

Runs as a **DaemonSet** -- one pod per node. Discovers accelerator hardware
(NVIDIA GPU, Google TPU, AMD MI, AWS Trainium/Inferentia, Intel Gaudi) and
mints AI-HW.1 Witness Anchors on a configurable interval.

> **Protocol Spec:** [swt3.ai/spec](https://swt3.ai/spec) | **Registry:** [swt3.ai/registry](https://swt3.ai/registry) | **Verify:** [swt3.ai/verify](https://swt3.ai/verify)

## v8.7.0 -- Helm Chart Image Tag Fix + Registry Sync

A witness agent's evidence is only as trustworthy as your knowledge of which agent is running. Chart versions 8.5.0 and 8.6.0 deployed the 8.4.0 container image by default, because the image tag was hardcoded in `values.yaml` and `build.sh`. An install of the 8.6.0 chart without an explicit `image.tag` ran the 8.4.0 agent, and nothing in the install output said so.

v8.7.0 removes the hardcoded tag. The daemonset image tag now defaults to the chart's `appVersion`, `values.yaml` leaves `image.tag` empty, and `build.sh` reads its default tag from `package.json`. The chart version and the image version can no longer drift apart. An explicit `image.tag` still overrides.

**Why this matters for operators:** if you installed chart 8.5.0 or 8.6.0 without setting `image.tag`, your cluster is running the 8.4.0 image. Check which image is deployed, upgrade with your usual values file, then check again:

```bash
kubectl get daemonset -A -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.template.spec.containers[*].image}{"\n"}{end}' | grep swt3-witness
helm upgrade swt3 oci://ghcr.io/tenova-labs/charts/swt3-witness --version 8.7.0 -f your-values.yaml
```

If you pin `image.tag` deliberately, nothing changes for you; the pinned tag is still used.

**Also in this release:** the Python and TypeScript SDKs add a model transition helper that records a model replacement as linked AI-DECOM.1 and AI-RECOMM.1 anchors, AI-TASK.1 and NHI-EXPIRE.1 are registered in the UCT Registry, the AI-TOOL.1 registry definition now matches what the SDKs record, and AIUC-1 is added to the public crosswalk registry.

- Helm daemonset image tag defaults to the chart `appVersion`; explicit `image.tag` still overrides
- `build.sh` default tag read from `package.json`
- The agent's `/health` endpoint and startup log now report the installed package version; they previously reported a hardcoded 0.7.9
- 304 procedures and 194 frameworks in the public registry, 11 SDK languages

---

## v8.6.0 -- FIN Vertical Activation + 4 New Adapters

Financial services AI is in production without a compliance evidence chain. v8.6.0 activates the FIN namespace with two seed primitives: FIN-ADV.1 (adverse action/suitability witness) and FIN-EXEC.1 (autonomous execution gate). Both are crosswalked to SR 11-7, SR 26-2, CFPB-2026-03, MAS AI Guidelines, FSB Sound Practices, BSA-AML-AI, SEC-AI-DISC, and AGENTIC-PAYMENT.

The K8s Witness DaemonSet's hardware attestation anchors now map to 193 regulatory frameworks via the bundled crosswalk data. For multi-tenant clusters serving financial services customers alongside existing workloads, one DaemonSet deployment covers all of them.

- FIN namespace activated with 2 seed primitives (FIN-ADV.1, FIN-EXEC.1)
- 8 new FIN fingerprint test vectors with cross-language parity (94 total, 111 conformance vectors)
- 302 procedures, 193 frameworks, 11 SDK languages

---

## v8.5.0 -- Healthcare Accountability, Independent Evaluation + Incident Response

Five new procedures spanning healthcare, safety evaluation, incident response, and orbital compute.

Healthcare AI is in production at scale with no accountability chain. HCF-DX.1 (Diagnostic Accountability) binds an AI diagnostic output to its clinical accountability chain -- confidence threshold, model confidence, ground truth match, and clinician credential in a single anchor. HCF-RX.1 (Prescription Safety) records drug interaction checks, contraindication status, and clinician override documentation per JCAHO NPSG.03.05.01. These are the first activated healthcare namespace procedures -- HCF-PRIV.1 was retired to a crosswalk (AI-ACC.1 + AI-CONSENT.1) because its factor schema was not distinct.

AI-REDTEAM.2 (Independent Safety Evaluation) distinguishes internal red teams from accredited third-party evaluations as a first-class factor. Four independence levels: internal, external contracted, accredited third party, and regulatory body. When the EU AI Office reviews GPAI Code of Practice compliance, the evaluator's independence is the question -- this procedure answers it.

AI-INCIDENT.2 (Incident Response Clock) records each stage of an incident response timeline -- detection through closure -- with hours-elapsed against jurisdiction-specific deadlines. Built-in clock targets: CRA 24h, RAISE/CIRCIA/GDPR 72h, Vietnam 5/15 days. One incident across three jurisdictions produces eighteen independently verifiable anchors.

AI-ORBIT.1 (Orbital Compute Attestation) records orbital regime (LEO/MEO/GEO/cislunar/deep space), communication state, and flag state jurisdiction for AI inference on orbital infrastructure. Outer Space Treaty Art. VIII, EU AI Act Art. 2, FCC DA 26-1273. Flag state 0 (undeclared) will FAIL.

The same `mint_fingerprint` and `verify_fingerprint` primitives verify all five new procedure anchors. No new API -- the existing verification surface covers every SWT3 anchor regardless of procedure type.

| Procedure | What it records | Regulatory driver |
|-----------|----------------|-------------------|
| HCF-DX.1 | Diagnostic accountability | 21 CFR Part 11, FDA CDS, EU AI Act Annex III |
| HCF-RX.1 | Prescription safety | JCAHO NPSG.03.05.01, 45 CFR 164.312 |
| AI-REDTEAM.2 | Independent safety evaluation | EU AI Act Art. 9/15, GPAI Code of Practice |
| AI-INCIDENT.2 | Incident response clock | EU CRA Art. 14, GDPR Art. 33, NY RAISE Act |
| AI-ORBIT.1 | Orbital compute attestation | Outer Space Treaty Art. VIII, FCC DA 26-1273 |

Also in this release: HCF namespace activated (2 of 3 procedures), 86 fingerprint test vectors, 7 new type code tables. 300 procedures, 189 frameworks, 423 compliance guides, 37 adapters, 11 SDK languages.

---

## v8.4.0 -- Confidential Compute, Routing Governance + Agent Payments

### Why This Matters for K8s

Confidential containers are moving from preview to production. Azure AKS Confidential Containers, GKE Confidential GKE Nodes, and bare-metal SEV-SNP deployments all generate TEE attestation reports -- but that attestation stops at the node boundary. The K8s witness DaemonSet already records GPU topology and silicon attestation per node. AI-TEE.1 extends that chain: when a Pod runs inside a confidential VM or enclave, the DaemonSet can now record TEE type (SEV-SNP, TDX, CCA, H100 CC, Nitro), attestation verification status, and enclave policy version alongside the existing hardware telemetry. This creates end-to-end evidence from silicon attestation through inference provenance -- the kind of chain that FedRAMP High and EU AI Act Art. 15 auditors will ask for.

The infra-witness sidecar is now published to GHCR as multi-arch images (amd64+arm64) at `ghcr.io/tenova-labs/swt3-infra-witness:8.4.0`, version-aligned with the full SDK suite. Kustomize and Helm sidecar examples updated.

| Procedure | What it records | Infrastructure relevance |
|-----------|----------------|------------------------|
| AI-TEE.1 | TEE attestation verification | Confidential containers, enclave workloads |
| AI-ROUTE.2 | Model routing decisions | Service mesh model selection, Istio/Envoy routing |
| AI-FIN.2 | Agent payment authorization | FinOps agent spend governance |
| AI-DATA.5 | Synthetic data provenance | Training pipeline data lineage |

Also in this release: 196 frameworks in crosswalks, 2 new adapters (OpenRouter + xAI Grok).

---

## v8.3.0 -- 189-Framework Crosswalk Engine + Task Outcome Attestation

Two changes in this release matter for Kubernetes platform teams.

**The crosswalk engine grew from 58 frameworks to 189.** Every hardware attestation anchor minted by the DaemonSet now maps to 189 regulatory frameworks via the bundled crosswalk data. When an auditor asks "does your GPU attestation satisfy DORA Article 11?" or "which NERC CIP controls does your infrastructure evidence cover?" the answer is a local JSON lookup in the Helm chart's config. No external API. No manual mapping. For multi-tenant clusters serving customers across jurisdictions, one DaemonSet deployment covers all of them.

**AI-TASK.1 (Task Outcome Attestation)** witnesses composite tasks -- the multi-step ML pipelines that Kubernetes orchestrates. A training job that downloads a dataset, fine-tunes a model, evaluates it, and pushes to a registry is one task. AI-TASK.1 binds the outcome to every step via a Merkle rollup. Combined with the DaemonSet's AI-HW.1 hardware attestation, the evidence chain now covers both what the pipeline did and what hardware it ran on.

**Also in this release:** Vendor model crosswalks for 5 major providers. 423 compliance guides. 300 procedures, 189 frameworks, 37 adapters, 11 SDK languages.

### Container Governance

The DaemonSet already witnesses hardware on every node. Container governance extends that to the runtime isolation layer. SWT3 now witnesses sandbox policy enforcement (gVisor, Kata, Firecracker, OpenShell, WASM), MCP Gateway allow/deny decisions, and container image provenance. Each produces an anchor in the same Merkle tree as the DaemonSet's hardware attestation and the application SDK's inference witnesses.

For Kubernetes platform teams, this means the evidence chain covers every layer of the stack. The DaemonSet witnesses the hardware. The sidecar witnesses application logs. Container governance witnesses the sandbox and gateway policies. The application SDK witnesses the model decisions. When a compliance team exports evidence, they get one unified chain from silicon to inference -- not four separate audit trails from four separate tools. EU AI Act Article 15 (cybersecurity), the revised Product Liability Directive (software as product), and SOC 2 CC6.1 (processing infrastructure controls) all require evidence at the container layer. Full code examples in the [Python SDK](https://pypi.org/project/swt3-ai/) and [TypeScript SDK](https://www.npmjs.com/package/@tenova/swt3-ai) READMEs. Crosswalk: [Docker AI Governance Crosswalk](https://sovereign.tenova.io/guides/docker-ai-governance-crosswalk.html)

---

## v8.2.0 -- Terraform Enterprise Deployment

v8.2.0 is the enterprise deployment release. The DaemonSet already covers hardware attestation on every node. This release adds the missing deployment patterns for teams that need governance across their entire Kubernetes and cloud footprint.

**Passive tail sidecar.** A sidecar container that reads structured JSON logs via shared volume mount and witnesses them without any SDK integration. One `kubectl apply` adds governance to every pod in a namespace. Solves the 50-microservice problem: you cannot add SDK calls to every service, but you can mount a sidecar that reads stdout logs.

**Kustomize overlay.** For teams that do not use Helm, a Kustomize overlay injects the witness sidecar into existing deployments. `kustomize build` with the overlay patches adds the sidecar container and shared volume to any Deployment or StatefulSet.

**Terraform modules.** 5 modules for AWS (Lambda/ECS/EKS), Azure (Function), and GCP (Cloud Function). `terraform apply` deploys infrastructure witnesses that read cloud audit logs and anchor them via the SWT3 protocol. Raw audit data never leaves your cloud account.

**Alarms and observability.** PrometheusRule for witness anchor drift, plus CloudWatch alarms for Lambda error rate, SQS dead-letter depth, and invocation throttling. SRE runbook included.

---

## v8.1.0 -- Hierarchical Milestone Merkle Trees

v8.0.0 put AI, infrastructure, and construction evidence into the same Merkle tree. v8.1.0 gives that tree hierarchical structure. The new three-tier architecture -- **Structure > Phase > Milestone** -- lets each tier carry its own domain-separated Merkle root. A single inclusion proof can verify that a specific witness anchor exists within a specific milestone, within a specific phase, within the overall structure.

**Why this matters for Kubernetes:** GPU clusters run phased ML pipelines: data preparation, training, evaluation, deployment. Each phase has completion criteria -- training loss converged, evaluation metrics exceeded the champion, canary deployment passed health checks. The DaemonSet already collects AI-HW.1 hardware attestation anchors from every node. With hierarchical milestone trees, those hardware anchors now land inside phase-aware structures. A model retraining pipeline becomes a Structure with phases (Prep > Train > Eval > Deploy), each phase has milestones (data hash verified, checkpoint saved, A/B test passed), and each milestone contains witness anchor leaves from both the SDK (inference evidence) and the DaemonSet (hardware evidence). The phase gate enforces that training cannot begin until data preparation milestones complete -- cryptographically, not just through pipeline orchestration. When an auditor asks "prove that the model was evaluated on validated data before it was deployed to production nodes with attested GPUs," the answer is a single Merkle path through three tiers of commitment.

**New in this release:**
- Three-tier Merkle hashing with domain-separated prefixes
- Phase-gate enforcement with emergency override and scope amendment support
- Multi-tier inclusion proofs (milestone > phase > structure)
- 300 procedures, 189 frameworks, 37 adapters, 11 SDK languages

---

## What's New in v0.7.9

v0.7.9 is the ecosystem adapter release. 37 adapters, 300 procedures, 189 frameworks.

## What's New in v0.7.8

Six new adapters unify evidence collection across IBM watsonx, AWS Bedrock, AWS Strands, and Mistral AI. Organizations running models across multiple cloud providers no longer need to reconcile separate audit trails -- every inference and policy decision produces a witness anchor in the same format regardless of provider.

New adapters: IBM Granite (`wrap_granite`), AWS Bedrock Guardrails (`wrap_bedrock_guardrails`), AWS Strands (`wrap_strands`), Mistral AI (`wrap_mistral`), NVIDIA NemoClaw, and NVIDIA ROSClaw.

| Provider | Adapter | What it witnesses | Why it matters |
|----------|---------|-------------------|----------------|
| IBM watsonx.ai | `wrap_granite` | `generate()`, `generate_text()`, streaming | Enterprise AI on IBM's regulated cloud -- banks and insurers run Granite for document processing |
| AWS Bedrock Guardrails | `wrap_bedrock_guardrails` | `apply_guardrail()` policy decisions (AI-GRD.1) | Content filtering audit trail -- proves guardrails were active, not just configured |
| AWS Strands | `wrap_strands` | Agent callable invocations (AI-INF.1) | AWS agent orchestration framework -- 120+ enterprise customers with zero built-in audit |
| Mistral AI | `wrap_mistral` | `chat.complete()`, `chat.stream()`, async | European sovereign AI -- Mistral runs on EU infrastructure, GPAI compliance required since Aug 2 |
| NVIDIA NemoClaw | `NemoClawWitness` | Policy engine decisions (AI-GRD.1) | Hardware-level AI governance -- NeMo Guardrails policy decisions witnessed independently |
| NVIDIA ROSClaw | `ROSClawWitness` | ROS 2 robotics audit log events | Robotics compliance -- EU Machinery Regulation (Jan 2027) requires AI decision evidence in safety-critical robots |

Guides: [IBM Granite Adapter](https://sovereign.tenova.io/guides/ibm-granite-watsonx-crosswalk.html) | [AWS Bedrock Guardrails](https://sovereign.tenova.io/guides/aws-bedrock-guardrails-crosswalk.html) | [Mistral AI Adapter](https://sovereign.tenova.io/guides/mistral-ai-governance-crosswalk.html) | [NVIDIA NemoClaw](https://sovereign.tenova.io/guides/nvidia-nemoclaw-governance-crosswalk.html)

**Why this matters for the Witness Agent:** The Kubernetes witness agent collects anchors from workloads across the cluster. With 6 new adapters covering IBM watsonx, AWS Bedrock, AWS Strands, and Mistral, pods running any major cloud AI SDK now produce witness anchors that the agent can collect, batch, and forward without provider-specific configuration. v0.7.8 brings all SDKs back to version lockstep.

## What's New in v0.7.6

Five standards bodies converged on agent governance requirements in Q3-Q4 2026. v0.7.6 adds three procedures (delegation chain integrity, scope boundary attestation, agent interrupt witnessing) and aligns crosswalks to G7 AI-SBOM, DORA, Singapore Agentic MGF, and the upcoming NIST Agent Profile.

**Why this matters for Kubernetes:** Hardware attestation anchors (AI-HW.1) now combine with the new agent interrupt procedure (AI-SAFE.2) to provide infrastructure-to-agent evidence chains that include operational governance events. When a K8s operator kills an AI agent pod, AI-SAFE.2 records the interrupt with trigger source and state preservation status. G7 AI-SBOM crosswalk (50 elements, 7 clusters) maps supply chain transparency requirements relevant to containerized AI infrastructure. DORA crosswalk (20 mappings) brings EU operational resilience evidence to K8s-orchestrated fintech deployments.

### Updated Coverage

- 300 procedures across 10 namespaces
- 189 regulatory frameworks, 423 compliance guides
- [G7 AI-SBOM Crosswalk](https://sovereign.tenova.io/guides/g7-ai-sbom-minimum-elements-crosswalk.html) | [DORA + ECB Crosswalk](https://sovereign.tenova.io/guides/dora-ecb-ai-cyber-crosswalk.html)

## What's New in v0.7.4

- Aligned agent, container image, and Helm chart with SDK v0.7.4 release.
- Underlying `@tenova/swt3-ai` SDK now at 0.7.4 with 278 procedures across 10 namespaces.
- 3 new procedures: runtime containment attestation (AI-SHELL.1), distillation provenance (AI-DIST.1), elicitation detection (AI-MCP.6). Incident lifecycle chains for forensic sequences.
- AI-SHELL.1 produces cryptographic evidence from any OCSF-compatible sandbox (OpenShell, gVisor, Kata, Firecracker, WASM). Kubernetes operators managing sandboxed agent workloads gain containment attestation alongside existing model integrity and inference witnessing.
- 82 MCP tools, 277 compliance guides. [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html).

**Why this matters for Kubernetes:** AI-SHELL.1 turns sandbox enforcement into auditable evidence. A DaemonSet already sees every node -- now it can attest that gVisor, Kata, Firecracker, or OpenShell containment policies were enforced during a specific observation window, not just that they were configured. Distillation provenance (AI-DIST.1) records teacher-to-student lineage for on-cluster model compression jobs. Elicitation detection (AI-MCP.6) captures prompt boundary violations in MCP sidecar deployments. All three procedures mint with the same fingerprint formula as every other SDK language -- zero image rebuild required.

## What's New in v0.7.3

- Aligned agent, container image, and Helm chart with SDK v0.7.3 "Agent Protocol" release.
- Underlying `@tenova/swt3-ai` SDK now at 0.7.3 with 284 procedures across 10 namespaces.
- 4 new procedures: task delegation lifecycle (AI-A2A.1), agent card discovery (AI-A2A.2), context chain linking (AI-A2A.3), OAuth token binding (AI-MCP.5). A2A namespace added (10th namespace).
- Kubernetes operators managing multi-agent deployments gain visibility into A2A task delegation across pod boundaries. The four new procedures complement the existing agent lifecycle and chain witnessing.
- 72 MCP tools, 269 compliance guides, `swt3 crosswalk <procedure>` CLI command for offline framework mapping lookup.

## What's New in v0.7.2

- Aligned agent, container image, and Helm chart with SDK v0.7.2 "Harness Governance" release.
- Underlying `@tenova/swt3-ai` SDK now at 0.7.2 with 280 procedures across 77 namespaces.
- 5 new harness governance procedures: orchestration topology (AI-ORCH.1), agent handoff (AI-ORCH.2), context window management (AI-CTX.1), sandbox enforcement (AI-SAND.1), eval gate (AI-GATE.1). The witness agent can now attest orchestration decisions for multi-agent Kubernetes workloads -- which agent ran on which node, whether context was truncated, and whether the eval gate passed before deployment.
- Witness Middleware (`withSWT3(transport)`) available in the companion MCP package. Any MCP server running as a sidecar or service in your cluster gains cryptographic attestation by wrapping its transport -- no tool handler changes.
- 68 MCP tools, 423 compliance guides, ~3,000 tests passing across 10 languages.

## What's New in v0.7.1

- Aligned agent, container image, and Helm chart with SDK v0.7.1 "MCP Security" release.
- Underlying `@tenova/swt3-ai` SDK now at 0.7.1 with 300 procedures across 77 namespaces.
- 3 new MCP security procedures: tool integrity attestation (AI-MCP.2), server auth attestation (AI-MCP.3), server discovery attestation (AI-MCP.4). Full OWASP MCP Top 10 coverage with cryptographic evidence.
- 68 MCP tools, ~3,000 tests passing across 10 languages.

## What's New in v0.7.0

- Aligned agent, container image, and Helm chart with SDK v0.7.0 "Infrastructure" release.
- Underlying `@tenova/swt3-ai` SDK now at 0.7.0 with 266 procedures across 75 namespaces.
- New procedure families: NHI (credential governance), HBOM/DPP (hardware + battery passport), ADR (demand response). The witness agent can now attest hardware inventory (HBOM-INV.1) and thermal profiles (HBOM-THERM.1) alongside existing GPU attestation (AI-HW.1).
- ~2,950 tests passing across all 10 SDK languages.

## What's New in v0.6.6

- Aligned agent, container image, and Helm chart with SDK v0.6.6 "Supply Chain" release.
- Underlying `@tenova/swt3-ai` SDK now at 0.6.6 with 118 procedures across 64 namespaces.
- 2,825 tests passing across all 10 SDK languages.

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

Part of the [SWT3 AI Witness Protocol](https://swt3.ai/spec).

---
SWT3, swt3-ai, TeNova, Axiom Sovereign Engine, UCT, and Sovereign Score are trademarks of Tenable Nova LLC.
