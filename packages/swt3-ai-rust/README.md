Witness your AI. Prove it followed the rules. Cryptographic accountability for every inference, tool call, and resource access.

[![Crates.io](https://img.shields.io/crates/v/swt3-ai)](https://crates.io/crates/swt3-ai)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/tenova-labs/swt3-ai/blob/main/LICENSE)

# swt3-ai

**SWT3™ AI Witness SDK for Rust**: mint, verify, and sign SWT3 witness anchors with cross-language parity. Zero external runtime dependencies beyond `sha2`, `hmac`, and `hex`.

EU AI Act GPAI transparency obligations enforce **August 2, 2026**. High-risk enforcement follows **December 2, 2027**. This SDK gives you the cryptographic primitives for both.

> **Protocol Spec:** [swt3.ai/spec](https://swt3.ai/spec) | **Registry:** [swt3.ai/registry](https://swt3.ai/registry) | **Verify:** [swt3.ai/verify](https://swt3.ai/verify)

---

## v8.7.0 -- Model Continuity + Registry Sync

Hosted AI models have finite lifetimes. Providers publish deprecation schedules and retire model versions on fixed dates, and several widely used hosted models are being retired in early 2027. Every affected workload has to move to a replacement. Months later, a reviewer will ask which model produced a given decision, when the model changed, and whether the replacement was validated before it went live. Deployment logs answer part of that, but they are written and stored by the party being reviewed.

v8.7.0 adds a model transition helper to the Python and TypeScript SDKs. It records a model replacement as two linked anchors that share one cycle ID: AI-DECOM.1 for the model taken out of service and AI-RECOMM.1 for its replacement. It is a record-only call. It does not route, intercept, or block traffic, and an incomplete migration or validation is recorded as it happened. The helper is not part of this crate; this crate verifies the anchors it produces.

| Anchor | factor_a | factor_b | factor_c |
|--------|----------|----------|----------|
| AI-DECOM.1 (model taken out of service) | Dependencies mapped (call sites, workflows) | Dependencies resolved | Disposal method: 0 archived, 1 destroyed, 2 isolated, 3 transferred |
| AI-RECOMM.1 (replacement) | Validation checks required | Checks passed | Validation type: 0 full validation, 1 shadow mode, 2 limited scope |

**Why this matters for Rust:** Model changes usually happen in Python training pipelines or TypeScript services, while verification often runs somewhere else: an API gateway, an evidence store, or audit tooling. A transition recorded upstream verifies in Rust by recomputing the fingerprint from the anchor's fields with `mint_fingerprint`. No crate API changes. The four new model-transition test vectors (IDs 95 to 98) reproduce byte-for-byte with this crate, along with the other 94 fingerprint vectors.

```rust
use swt3_ai::mint_fingerprint;

// Test vector 97: AI-RECOMM.1, replacement validated in shadow mode (8 of 8 checks)
let fp = mint_fingerprint("ENCLAVE_PROD", "AI-RECOMM.1", 8.0, 8.0, 1.0, 1774800025000);
assert_eq!(fp, "10b37035d4ce");
```

**Registry sync: the public definitions now match what the SDKs record.** AI-TASK.1 (Task Outcome Attestation) and NHI-EXPIRE.1 (Credential Expiration Attestation) are now registered in the UCT Registry. The AI-TOOL.1 factor definitions in the registry were corrected to match what the Python SDK, TypeScript SDK, and MCP middleware actually record: the call was witnessed, its latency in milliseconds, and its outcome. An auditor who looks up a procedure in the registry now reads the same factors the evidence was recorded against. No fingerprint changes; existing anchors are unaffected.

**AIUC-1 crosswalk.** AIUC-1, a certification standard for AI agent security, safety, and reliability, is now in the public crosswalk registry. Its change accountability control (E004) maps to both transition anchors, and its pre-deployment testing control (C002) maps to AI-RECOMM.1. See the [AIUC-1 crosswalk](https://sovereign.tenova.io/guides/aiuc-1-crosswalk.html).

Also in this release: 4 new cross-language fingerprint vectors for model transitions (98 total), 304 procedures and 194 frameworks in the public registry, 11 SDK languages. Guide: [Model Retirement Continuity](https://sovereign.tenova.io/guides/model-retirement-continuity.html).

---

## v8.6.0 -- FIN Vertical Activation + 4 New Adapters

Financial services AI is in production without a compliance evidence chain. v8.6.0 activates the FIN namespace with two seed primitives: FIN-ADV.1 (adverse action/suitability witness) and FIN-EXEC.1 (autonomous execution gate). Both are crosswalked to SR 11-7, SR 26-2, CFPB-2026-03, MAS AI Guidelines, FSB Sound Practices, BSA-AML-AI, SEC-AI-DISC, and AGENTIC-PAYMENT.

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

Three new evidence gaps closed: TEE attestation for confidential computing (OpenAI Private Inference), model routing governance for multi-model gateways, and agent payment authorization chains. Plus synthetic data provenance for the 60% of training data that is now machine-generated.

The same `mint_fingerprint` and `verify_fingerprint` primitives verify all four new procedure anchors. No new API -- the existing verification surface covers every SWT3 anchor regardless of procedure type.

| Procedure | What it records | Regulatory driver |
|-----------|----------------|-------------------|
| AI-TEE.1 | TEE attestation verification | EU AI Act Art. 15, NIST AI 600-1 |
| AI-ROUTE.2 | Model routing decisions | EU AI Act Art. 14, NIST AI RMF GOVERN 1.1 |
| AI-FIN.2 | Agent payment authorization | EU DFA Art. 26, PSD2, SR-11-7 |
| AI-DATA.5 | Synthetic data provenance | EU AI Act Art. 10, CA SB 1119 |

Also in this release: 196 frameworks in bundled crosswalks, 2 new adapters (OpenRouter + xAI Grok), infra-witness GHCR first publish.

---

## v8.4.0 -- Confidential Compute, Routing Governance + Agent Payments

### Why This Matters

An AI model running inside a sealed TEE can now prove it was sealed -- but that proof dies at the hardware boundary unless something binds it to the actual inference. A model router picks GPT-4o over Claude for a safety-critical query and nobody records why. An agent spends $4,500 against a $10,000 ceiling through two levels of delegation and no authorization chain exists. A training pipeline is 60% synthetic data and the contamination check was never run. These are four evidence gaps that auditors are starting to ask about and nobody can answer today.

The Rust SDK does not mint these anchors directly (the Python and TypeScript SDKs do), but it verifies them. The same `mint_fingerprint` and `verify_fingerprint` primitives cover all four new procedure IDs with zero API changes. If your Rust service receives an AI-TEE.1 or AI-FIN.2 anchor from an upstream Python agent, verification works identically to any other SWT3 anchor.

| Procedure | What it records | Regulatory driver |
|-----------|----------------|-------------------|
| AI-TEE.1 | TEE attestation verification | EU AI Act Art. 15, NIST AI 600-1 |
| AI-ROUTE.2 | Model routing decisions | EU AI Act Art. 14, NIST AI RMF GOVERN 1.1 |
| AI-FIN.2 | Agent payment authorization | EU DFA Art. 26, PSD2, SR-11-7 |
| AI-DATA.5 | Synthetic data provenance | EU AI Act Art. 10, CA SB 1119 |

Also in this release: 196 frameworks in bundled crosswalks (7 new vendor crosswalks), 2 new adapters (OpenRouter + xAI Grok), infra-witness GHCR first publish.

---

## v8.3.0 -- 189-Framework Crosswalk Engine + Task Outcome Attestation

Two changes in this release matter for Rust verification services.

**The crosswalk engine grew from 58 frameworks to 189.** The bundled `crosswalks.json` now maps 300 procedures across EU AI Act, NIST AI RMF, DORA, FSB Sound Practices, CFTC Know-Your-Agent, NERC CIP, 3GPP Release 19, and 150 more regulatory frameworks. For Rust services that validate anchors at the trust boundary, this means the framework context for any procedure is available as a local lookup -- no network call, no external dependency. A verification service can answer "which regulations does this anchor satisfy?" in the same call that verifies the fingerprint.

**AI-TASK.1 (Task Outcome Attestation)** introduces composite task witnessing. A task wraps multiple inferences and tool calls into a single bounded unit with a Merkle rollup binding outcome to evidence. The `task_id` follows the same deterministic formula as other SWT3 identifiers, verifiable through `mint_fingerprint`. Rust services verifying task receipts reconstruct the step-level Merkle tree and confirm the rollup root matches -- same verification pattern, one more anchor type.

**Also in this release:** Vendor model crosswalks for 5 major providers. 423 compliance guides. 300 procedures, 189 frameworks, 37 adapters, 11 SDK languages.

### Container Governance

Models run inside containers. Those containers have sandbox policies, hardware allocations, and signed images -- governance decisions that shape what a model can access before inference begins. SWT3 now witnesses these decisions. A `witness_runtime_containment()` call records which sandbox policy (gVisor, Kata, Firecracker, OpenShell, WASM) was enforced and whether any violations occurred. A `witness_hardware()` call records the GPU topology the model actually ran on. Both produce anchors that land in the same Merkle tree as inference witnesses.

For Rust verification services, this means anchor types from the container layer verify through the same `mint_fingerprint` function. A sandbox attestation anchor and an inference anchor use identical cryptographic structures. No new verification logic required -- the trust boundary expands without changing the verification surface. EU AI Act Article 15 (cybersecurity), the revised Product Liability Directive (software as product), and SOC 2 CC6.1 (processing infrastructure controls) all require evidence at this layer. Full procedure mappings and code examples in the [Python SDK](https://pypi.org/project/swt3-ai/) and [TypeScript SDK](https://www.npmjs.com/package/@tenova/swt3-ai) READMEs. Crosswalk: [Docker AI Governance Crosswalk](https://sovereign.tenova.io/guides/docker-ai-governance-crosswalk.html)

---

## v8.2.0 -- Terraform Enterprise Deployment

v8.2.0 is the enterprise deployment release. 5 Terraform modules (AWS Lambda/ECS/EKS, Azure Function, GCP Cloud Function) deploy infrastructure witnesses natively into cloud environments. A passive tail sidecar enables log-based witnessing without SDK changes. Kustomize overlays inject the sidecar into existing Kubernetes deployments. CloudWatch and Prometheus alarms provide production observability.

**Why this matters for Rust:** Rust verification services validate anchors from every evidence domain -- Python SDK inferences, TypeScript MCP tool calls, Go infrastructure binaries, and now Terraform-deployed cloud witnesses. The new Terraform modules mint anchors using the same fingerprint formula verified by `mint_fingerprint`. A CloudTrail event witnessed by an AWS Lambda module and an AI inference witnessed by the Python SDK both produce anchors that verify byte-for-byte through the same Rust function. The verification surface expanded from "SDK-instrumented code" to "every cloud API call in your AWS/Azure/GCP account" -- without changing a single line of Rust verification logic.

---

## v8.1.0 -- Hierarchical Milestone Merkle Trees

v8.0.0 put AI, infrastructure, and construction evidence into the same Merkle tree. v8.1.0 gives that tree hierarchical structure. The new three-tier architecture -- **Structure > Phase > Milestone** -- lets each tier carry its own domain-separated Merkle root. A single inclusion proof can verify that a specific witness anchor exists within a specific milestone, within a specific phase, within the overall structure.

**Why this matters for Rust:** Rust verification services sit at the trust boundary. When a Python SDK mints a milestone leaf and a TypeScript MCP server computes the phase root, the Rust verifier needs to reconstruct the full three-tier proof and confirm it in constant time. `mint_fingerprint` already verifies anchors from three evidence domains with byte-identical output. v8.1.0 adds hierarchical Merkle hashing with domain-separated prefixes (`SWT3:MILESTONE:`, `SWT3:PHASE:`, `SWT3:STRUCTURE:`), phase-gate enforcement, and multi-tier inclusion proofs. A milestone proof computed in Python, the phase root computed in TypeScript, and the structure root computed in Go all verify byte-for-byte through the same Rust function. No allocations in the hot path. No runtime dependencies. The same zero-copy verification that makes Rust the right choice for high-throughput anchor verification now extends to hierarchical proofs.

**New in this release:**
- Three-tier Merkle hashing with domain-separated prefixes
- Phase-gate enforcement with emergency override and scope amendment support
- Multi-tier inclusion proofs (milestone > phase > structure)
- 300 procedures, 189 frameworks, 37 adapters, 11 SDK languages

---

## v8.0.0 -- Full Stack Governance

v8.0.0 grows SWT3 beyond AI inference into full stack governance. Your daily Merkle root now covers AI decisions, infrastructure changes (CloudTrail, Azure Activity Log, GCP Audit Logs via [`swt3-infra-witness`](https://github.com/tenova-labs/swt3-infra-witness)), and construction process accountability (CON [Construction] namespace, 5 new procedures). 300 procedures, 189 frameworks. Full details in the [Go SDK README](https://github.com/tenova-labs/swt3-ai-go#v080----full-stack-governance).

---

## What's New in v0.7.9

v0.7.9 is the ecosystem adapter release. Four new provider adapters (Groq, Together AI, DeepSeek, Azure OpenAI) and six witnessing guides bring the total adapter count to 47. Every major commercial inference provider now produces witness anchors in the same format -- one evidence stream regardless of which cloud your team chose.

| Adapter | Provider Tag | Notes |
|---------|-------------|-------|
| `wrap_groq` / `wrapGroq` | `groq` | LPU inference with latency capture |
| `wrap_together` / `wrapTogether` | `together` | Open-weight model serving |
| `wrap_deepseek` / `wrapDeepSeek` | `deepseek` | R1 reasoning chain witnessing |
| `wrap_azure_openai` / `wrapAzureOpenAI` | `azure-openai` | Deployment name preservation, content filter detection |

New guides: [OpenAI GPT](https://sovereign.tenova.io/guides/openai-gpt-compliance-witnessing.html) | [Anthropic Claude](https://sovereign.tenova.io/guides/anthropic-claude-compliance-witnessing.html) | [Google Vertex/Gemini](https://sovereign.tenova.io/guides/google-vertex-gemini-compliance-witnessing.html) | [LangChain/LangGraph](https://sovereign.tenova.io/guides/langchain-langgraph-compliance-witnessing.html) | [DeepSeek](https://sovereign.tenova.io/guides/deepseek-gpai-compliance-witnessing.html) | [Groq](https://sovereign.tenova.io/guides/groq-compliance-witnessing.html)

**Why this matters for Rust:** All 47 adapter-produced anchors verify with the existing `mint_fingerprint` function -- zero crate changes. Rust API gateways and Kubernetes operators verifying anchors from mixed-provider environments (Groq for speed, Azure OpenAI for enterprise, DeepSeek for cost) get byte-identical fingerprints. If you're building an MCP server in Rust, the `@tenova/swt3-mcp` MCP server (75 tools, 189 frameworks) aggregates anchors from all 37 adapters -- and every anchor it collects verifies against this crate.

v0.7.9 also aligns all MCP discovery metadata (`mcp.json`, `agent-card.json`, `llms.txt`, `server.json`) to report identical version numbers and counts. Agent discovery bots and MCP crawlers see consistent metadata everywhere.

### Updated Coverage

- 300 procedures across 10 namespaces
- 189 regulatory frameworks, 423 compliance guides, 37 adapters, 11 SDK languages

## What's New in v0.7.8

Six new adapters unify evidence collection across IBM watsonx, AWS Bedrock, AWS Strands, and Mistral AI. Organizations running models across multiple cloud providers no longer need to reconcile separate audit trails -- every inference and policy decision produces a witness anchor in the same format regardless of provider.

| Provider | Adapter | What it witnesses | Why it matters |
|----------|---------|-------------------|----------------|
| IBM watsonx.ai | `wrap_granite` | `generate()`, `generate_text()`, streaming | Enterprise AI on IBM's regulated cloud -- banks and insurers run Granite for document processing |
| AWS Bedrock Guardrails | `wrap_bedrock_guardrails` | `apply_guardrail()` policy decisions (AI-GRD.1) | Content filtering audit trail -- proves guardrails were active, not just configured |
| AWS Strands | `wrap_strands` | Agent callable invocations (AI-INF.1) | AWS agent orchestration framework -- 120+ enterprise customers with zero built-in audit |
| Mistral AI | `wrap_mistral` | `chat.complete()`, `chat.stream()`, async | European sovereign AI -- Mistral runs on EU infrastructure, GPAI compliance required since Aug 2 |
| NVIDIA NemoClaw | `NemoClawWitness` | Policy engine decisions (AI-GRD.1) | Hardware-level AI governance -- NeMo Guardrails policy decisions witnessed independently |
| NVIDIA ROSClaw | `ROSClawWitness` | ROS 2 robotics audit log events | Robotics compliance -- EU Machinery Regulation (Jan 2027) requires AI decision evidence in safety-critical robots |

Guides: [IBM Granite Adapter](https://sovereign.tenova.io/guides/ibm-granite-watsonx-crosswalk.html) | [AWS Bedrock Guardrails](https://sovereign.tenova.io/guides/aws-bedrock-guardrails-crosswalk.html) | [Mistral AI Adapter](https://sovereign.tenova.io/guides/mistral-ai-governance-crosswalk.html) | [NVIDIA NemoClaw](https://sovereign.tenova.io/guides/nvidia-nemoclaw-governance-crosswalk.html)

**Why this matters for Rust:** The core fingerprint and signing primitives in the Rust SDK produce the same anchors consumed by these new Python and TypeScript adapters. Rust services that verify or aggregate witness anchors from mixed-provider environments (IBM + AWS + Mistral) can trust cross-language parity -- the same input produces the same fingerprint in Rust, Python, TypeScript, and all other SDK languages. v0.7.8 brings all SDKs back to version lockstep.

## What's New in v0.7.6

Five standards bodies converged on agent governance requirements in Q3-Q4 2026: NIST, FIDO Alliance, G7, Singapore IMDA, and the EU (DORA). v0.7.6 adds three procedures -- delegation chain integrity, scope boundary attestation, and agent interrupt witnessing -- and aligns crosswalks to G7 AI-SBOM, DORA, Singapore Agentic MGF, and the upcoming NIST Agent Profile.

**Why this matters for Rust:** All three new procedures verify with the existing `mint_fingerprint` function -- zero crate changes. Rust-based robotics controllers and SCADA systems gain delegation chain and interrupt evidence with byte-identical output across all 11 SDK languages. The new ROSClaw adapter (Python) consumes ROS 2 audit logs, which means Rust runtimes producing structured audit entries feed into the same evidence chain. DORA crosswalk coverage (20 mappings) brings EU operational resilience evidence to Rust fintech infrastructure. G7 AI-SBOM crosswalk (50 elements, 7 clusters) maps supply chain transparency requirements to existing procedures -- relevant for any Rust service in a regulated AI pipeline.

### 3 New Procedures

- **AI-DEL.3** (Delegation Chain Integrity): Records delegation chain completeness -- hops, orphaned references, chain status. FIDO Trusted Delegation requires verifiable authorization chains.
- **AI-SAND.2** (Scope Boundary Attestation): Records the operator's boundary enforcement report -- actions attempted, out-of-scope flagged, response taken. Singapore IMDA Agentic Framework requires bounding risk by controlling scope.
- **AI-SAFE.2** (Agent Interrupt Witnessing): Records interrupt events -- trigger source, actions suspended, state preservation. EU AI Act Art. 14(4)(e) requires interruptibility evidence.

### Updated Coverage

- 300 procedures across 10 namespaces
- 189 regulatory frameworks, 423 compliance guides
- [G7 AI-SBOM Crosswalk](https://sovereign.tenova.io/guides/g7-ai-sbom-minimum-elements-crosswalk.html) | [DORA + ECB Crosswalk](https://sovereign.tenova.io/guides/dora-ecb-ai-cyber-crosswalk.html)

## What's New in v0.7.4

NVIDIA shipped OpenShell to 120+ partners. Agent containment is now infrastructure. But containment without evidence is a black box -- an auditor cannot verify that a sandbox policy was enforced last Tuesday at 14:00 UTC by looking at enforcement logs alone. v0.7.4 adds runtime containment attestation (AI-SHELL.1), model distillation provenance (AI-DIST.1), MCP elicitation detection (AI-MCP.6), and incident lifecycle chains. Four governance gaps closed in one release.

**Why this matters for Rust:** All three new procedure IDs (AI-SHELL.1, AI-DIST.1, AI-MCP.6) verify with the existing `mint_fingerprint` function. AI-SHELL.1 runtime containment attestation works with zero dependency changes -- Rust inference runtimes running inside OpenShell, gVisor, Kata, or Firecracker can attest containment policy enforcement with byte-identical output across all 11 SDK languages.

### 3 New Procedures

- **AI-SHELL.1** (Runtime Containment Attestation): Records that a sandboxed runtime enforced its containment policy during a specific observation window. Duck-typed: works with OpenShell, gVisor, Kata, Firecracker, WASM. [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html)
- **AI-DIST.1** (Distillation Provenance): Records teacher-to-student model lineage, compression ratio, and knowledge transfer method.
- **AI-MCP.6** (Elicitation Detection): Records prompt injection attempts via MCP tool responses. OWASP MCP-06.

### Updated Coverage

- 278 procedures across 10 namespaces (was 284)
- 82 MCP tools (was 72)
- 277 compliance guides
- [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html) -- runtime containment evidence for OpenShell, gVisor, Kata, Firecracker
- All new anchor types verify with `mint_fingerprint()` -- no library update required for verification

## What's New in v0.7.3

A2A (Google's Agent-to-Agent protocol) has 150+ supporting organizations, all three hyperscalers, and a v1.0 stable specification under Linux Foundation governance. It has zero built-in audit trail. MCP OAuth adoption sits at 8.5% with 30+ CVEs filed in 60 days. v0.7.3 makes SWT3 the evidence layer for both agent communication protocols with dedicated procedures, lifecycle-aware adapters, and a new crosswalk CLI command.

**Why this matters for Rust:** Rust inference runtimes and edge agent frameworks process A2A task delegation at the transport layer. The four new witness methods give Rust-native agents the same attestation surface as the Python and TypeScript SDKs with zero-copy fingerprint computation.

### 4 New Procedures

- **AI-A2A.1** (Task Delegation Lifecycle): Records task state transitions (submitted/working/input_required/completed/failed/canceled/rejected) with delegation depth and latency.
- **AI-A2A.2** (Agent Card Discovery): Records agent discovery via well-known URLs, registries, or referrals, with verified credential count.
- **AI-A2A.3** (Context Chain Linking): Records contextId linkage across multi-agent delegation chains for forensic reconstruction.
- **AI-MCP.5** (OAuth Token Binding): Records 8 OAuth lifecycle events (discovery through revocation) with binding strength and scope governance.

### Updated Coverage

- 284 procedures across 10 namespaces (was 280/9)
- 72 MCP tools (was 68)
- A2A namespace added (10th namespace)
- `swt3 crosswalk <procedure>` CLI command for offline framework mapping lookup
- 269 compliance guides

## What's New in v0.7.2

Two gaps closed in one release: harness-layer governance and zero-code MCP compliance. v0.7.2 adds five new procedures for orchestration, context management, sandboxing, and eval gating -- the decisions AI harnesses make before inference that have no audit trail today. It also ships a Witness Middleware (`withSWT3(transport)`) in the companion MCP package that auto-mints AI-TOOL.1 anchors for every tool call flowing through any MCP server, with zero code changes to tool handlers.

**Why this matters for Rust:** Rust inference engines (vLLM, llama.cpp, Candle) are increasingly called through MCP tool interfaces. The middleware wraps the MCP transport layer, so every tool call hitting your Rust model server gets a cryptographic anchor without touching your inference code. The five harness governance anchors (AI-ORCH.1/2, AI-CTX.1, AI-SAND.1, AI-GATE.1) verify with the same `mint_fingerprint` call as inference anchors -- zero crate changes. When a Python or TypeScript harness orchestrates your Rust inference engine and records which agents it delegated to, how much context was truncated, and whether the eval gate passed, your Rust verifier processes those anchors identically to the inference anchors it already validates.

### 5 New Procedures

- **AI-ORCH.1** (Orchestration Topology): Records routing pattern (parallel/sequential/hierarchical), agent count, dependency depth.
- **AI-ORCH.2** (Agent Handoff): Records delegator-to-delegate identity link with permission delta direction.
- **AI-CTX.1** (Context Window Management): Records token count before/after eviction and the method used.
- **AI-SAND.1** (Sandbox Enforcement): Records tools declared vs. invoked and violation count.
- **AI-GATE.1** (Eval Gate Decision): Records eval pass/fail counts with auto-computed gate score.

### Updated Coverage

- 280 procedures across 77 namespaces (was 275/77)
- 68 MCP tools (was 63)
- 11 SDK languages with byte-identical output
- 189 framework crosswalks, 423 compliance guides
- ~3,000 tests passing across 10 languages

## What's New in v0.7.1

MCP security is under fire. OWASP published the MCP Top 10 in 2026 -- 30-82% of MCP servers are vulnerable to tool poisoning, insufficient authentication, and shadow server proliferation. v0.7.1 adds three new procedures (AI-MCP.2, AI-MCP.3, AI-MCP.4) that close the remaining OWASP gaps. SWT3 is now the first protocol to cover all 10 OWASP MCP risks with cryptographic evidence. Every new anchor type verifies with the existing `mint_fingerprint` function -- no crate update required.

**Why this matters for Rust:** Rust inference engines are increasingly called through MCP tool interfaces. When an MCP client invokes your Rust model server, the tool schema integrity anchor (AI-MCP.2) proves the schema was not tampered with between connection and invocation. The server auth anchor (AI-MCP.3) proves the caller authenticated. Zero crate changes.

### 3 New Procedures

- **AI-MCP.2** (Tool Integrity Attestation): Detects tool schema drift between connect and invoke. OWASP MCP-03.
- **AI-MCP.3** (Server Auth Attestation): Records auth method and verification. No auth = FAIL = IA-9 finding. OWASP MCP-07.
- **AI-MCP.4** (Server Discovery Attestation): Shadow server detection via allowlist check. OWASP MCP-09.

## What's New in v0.7.0

AI does not run in a vacuum. It authenticates with service accounts, runs on hardware with supply chains, and consumes enough electricity to reshape power grids. v0.7.0 extends SWT3 down the full AI infrastructure stack with 22 new procedures across three families: credential governance (NHI), hardware supply chains (HBOM/DPP), and energy management (ADR). Every new anchor type verifies with the existing `mint_fingerprint` function -- no crate update required.

**Why this matters for Rust:** Rust is the inference engine layer. vLLM, llama.cpp, and custom CUDA kernels are increasingly written in Rust. These new procedure families mean your Rust inference engine can verify credential rotation anchors for the service accounts calling it, validate that the GPU hardware it runs on has a witnessed supply chain, and confirm that the power it consumed during a training run has an independent attestation. Same `mint_fingerprint` call. Same verification logic. New evidence categories.

### 22 New Procedures

**NHI (6):** Credential scope, lifecycle, privilege changes, rotation, delegation, revocation. **HBOM/DPP (10):** Hardware inventory, component lifecycle, thermal monitoring, water, PUE, supply chain provenance, battery health, charge cycles, degradation, end-of-life. **ADR (6):** Demand response events, baseline, curtailment, settlement, carbon credits, grid signals.

- 266 procedures across 75 namespaces (was 118/64)
- 59 MCP tools (was 37)
- 11 SDK languages with byte-identical output
- 36 framework crosswalks, 237 compliance guides
- ~2,950 tests passing across 5 languages

## What's New in v0.6.6

Supply chain accountability. Four new procedures, a CI/CD gate action, and OTel GenAI conventions across the ecosystem. Every improvement flows through to Rust because fingerprints are identical across all 10 languages.

## What's New in v0.6.5

Scale governance. The protocol grew features that matter at GPAI scale, and every improvement flows through to Rust because fingerprints are identical across all 10 languages.

### Probabilistic Witnessing (Python + TypeScript)

**What it does:** A new sampling rate parameter lets the full-pipeline SDKs witness a statistical sample of inferences instead of every single one. Non-witnessed inferences are counted and summarized in periodic AI-SAMPLE.1 anchors on flush.

**Why it matters for Rust:** When your Rust inference engine processes millions of requests per second, the Python or TypeScript witness layer can sample at 0.1% for volume procedures and 100% for safety checks. The AI-SAMPLE.1 summary anchors use the same fingerprint formula this crate provides -- your Rust code can independently verify any sampled anchor or summary anchor with `mint_fingerprint`. Deterministic hash-based sampling means any verifier can reproduce the sampling decision for any given inference.

### Governance Effectiveness Metadata (Python + TypeScript)

**What it does:** Governance witness methods now accept metadata recording review duration and participant count. Assessors use this to distinguish substantive governance from governance theater.

**Why it matters for Rust:** If your Rust service verifies governance anchors, the metadata lives in the `ai_context` field at clearing levels 0-1. The data structure is forward-compatible -- unknown keys pass through. No crate changes needed to process anchors containing governance metadata.

### Go SDK (v0.1.0)

The 10th language in the SWT3 ecosystem. Zero dependencies. All 65 test vectors pass. Go covers the infrastructure layer -- Kubernetes operators, API gateways, data pipelines. Between Go for orchestration and Rust for performance-critical inference, the two lowest-level languages in the stack now have native SWT3 primitives.

### MCP Witness Middleware

`withSWT3(transport)` wraps any MCP transport to auto-witness every tool call. If your Rust service embeds or calls MCP-enabled agents, every tool call now has a cryptographic anchor verifiable with this crate.

### Updated Coverage

- 114 procedures across 62 namespaces (AI-SAMPLE.1 added)
- 11 SDK languages with byte-identical output
- 36 framework crosswalks, 215 compliance guides
- 2,515 tests passing across 5 languages

### v0.6.4

Pre-inference gate, chain reconstruction, 10 new MCP tools (33 total), Kotlin SDK (v0.1.1), 185 guides, 27 frameworks.

### v0.6.3

- **v0.6.3 across the ecosystem**: Python, TypeScript, and MCP SDKs add consent witnessing (AI-CONSENT.1), output safety classification (AI-GRD.2), incident reporting (AI-INCIDENT.1), and training data provenance (AI-DATA.1). Swift and Kotlin add typed attestation structs. Core primitives in this package remain stable: the fingerprint formula and signing functions are unchanged. 32 MCP tools, 34+ frameworks, 113 procedures.

### v0.5.9

- **Compliance Intelligence** available in Python, TypeScript, and MCP SDKs -- offline crosswalk resolution across 34+ frameworks. Core primitives in this package remain stable and unchanged.

## What You Get

- **`mint_fingerprint`** -- canonical SWT3 fingerprint from tenant, procedure, factors, and timestamp
- **`sign_payload`** -- HMAC-SHA256 signing with optional agent identity binding
- **`sha256_truncated`** -- truncated SHA-256 hashing for prompts, responses, and model weights
- **`timestamp_ms`** -- millisecond-precision timestamps matching the protocol clock
- **Types** -- `WitnessPayload`, `WitnessReceipt`, `WitnessConfig`, `RevocationReason` structs ready for serialization

All output is byte-identical to the Python, TypeScript, Swift, C#, Ruby, Go, Kotlin, and MCP SDKs. 10 languages, one audit trail. Verified by shared test vectors at build time.

## Quick Start

Add to your `Cargo.toml`:

```toml
[dependencies]
swt3-ai = "0.3.6"
```

Mint a fingerprint:

```rust
use swt3_ai::{mint_fingerprint, sign_payload, sha256_truncated};

// Hash prompt and response locally (raw text never leaves your machine)
let prompt_hash = sha256_truncated("Summarize this contract...", 16);
let response_hash = sha256_truncated("The contract states...", 16);

// Mint a fingerprint from the canonical formula
let fp = mint_fingerprint("MY_TENANT", "AI-INF.1", 1.0, 1.0, 0.0, 1774800000000);

// Sign for non-repudiation (optional)
let sig = sign_payload("swt3_sk_my_key", &fp, Some("fraud-detector-prod"));
```

## Verify Any Anchor From Your Terminal

```bash
echo -n "WITNESS:DEMO_TENANT:AI-INF.1:1:1:0:1774800000000" | sha256sum | cut -c1-12
# Produces a 12-character fingerprint. Compare it to the anchor. If it matches, the anchor is real.
```

No SDK needed. Works on any machine, any language.

## Cross-Language Parity

All SWT3 SDKs produce identical fingerprints from the same inputs. A unified audit trail across your entire stack, verified by shared test vectors at build time.

| Language | Package | Registry |
|----------|---------|----------|
| Python | [swt3-ai](https://pypi.org/project/swt3-ai/) | PyPI |
| TypeScript | [@tenova/swt3-ai](https://www.npmjs.com/package/@tenova/swt3-ai) | npm |
| Swift | [swt3-ai](https://github.com/tenova-labs/swt3-ai-swift) | Swift Package Index |
| Rust | swt3-ai (this package) | crates.io |
| C# / .NET | [swt3-ai](https://www.nuget.org/packages/swt3-ai) | NuGet |
| Ruby | [swt3-ai](https://rubygems.org/gems/swt3-ai) | RubyGems |
| Go | [swt3-ai](https://github.com/tenova-labs/swt3-ai-go) | Go modules |
| MCP Server | [@tenova/swt3-mcp](https://www.npmjs.com/package/@tenova/swt3-mcp) | npm + MCP Registry |
| K8s Witness Agent | [swt3-witness](https://github.com/tenova-labs/swt3-ai/tree/main/packages/swt3-witness) | GHCR + Helm |

The Python and TypeScript SDKs include the full witness pipeline: transparent client wrapping, buffer management, clearing engine, adapter support (OpenAI, Anthropic, Bedrock, vLLM, Ollama, LangChain, LangGraph, Microsoft AGT, Google ADK, CrewAI), trust mesh, policy-as-code, and Merkle accumulator. Use them for production AI witnessing. Use this Rust crate for embedding fingerprint verification into systems-level code, CLI tools, or performance-critical paths.

## Regulatory Coverage

The SWT3 AI Witnessing Profile maps to:

- **EU AI Act**: Articles 9, 10, 12, 13, 14, 53, 72
- **NIST AI RMF**: GOVERN, MAP, MEASURE, MANAGE functions
- **ISO 42001**: Annex A AI management controls
- **NIST 800-53**: SI-7 (integrity), AU-2/AU-3 (audit), AC controls
- **SR 11-7**: Model risk management (financial services)

## Privacy

Your prompts and responses **never leave your infrastructure**. The SDK computes SHA-256 hashes locally and transmits only irreversible hashes and numeric factors. At Clearing Level 3, even the model name is hashed. The witness endpoint is a blind registrar: it stores cryptographic proofs, not your data.

## Links

- **Website**: [tenova.io](https://tenova.io)
- **Protocol Spec**: [SWT3 Protocol Specification](https://swt3.ai/spec)
- **Live Demo**: [sovereign.tenova.io/audit/axm_audit_demo_eu_ai_act_public](https://sovereign.tenova.io/audit/axm_audit_demo_eu_ai_act_public)

---

*SWT3: Sovereign Witness Traceability. We don't run your models. We witness them.*

SWT3, swt3-ai, TeNova, Axiom Sovereign Engine, UCT, and Sovereign Score are trademarks of Tenable Nova LLC. Patent pending. Apache 2.0 licensed.

This project is not affiliated with, endorsed by, or sponsored by any third-party AI provider. All third-party trademarks are the property of their respective owners. Use of these names is for identification and interoperability purposes only.
