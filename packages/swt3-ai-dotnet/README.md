Witness your AI. Prove it followed the rules. Cryptographic accountability for every inference, tool call, and resource access.

[![NuGet](https://img.shields.io/nuget/v/swt3-ai)](https://www.nuget.org/packages/swt3-ai)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/tenova-labs/swt3-ai/blob/main/LICENSE)

# swt3-ai

**SWT3™ AI Witness SDK for .NET**: mint, verify, and sign SWT3 witness anchors with cross-language parity. Zero external dependencies -- uses only `System.Security.Cryptography`.

EU AI Act GPAI transparency obligations enforce **August 2, 2026**. High-risk enforcement follows **December 2, 2027**. This SDK gives you the cryptographic primitives for both.

> **Protocol Spec:** [swt3.ai/spec](https://swt3.ai/spec) | **Registry:** [swt3.ai/registry](https://swt3.ai/registry) | **Verify:** [swt3.ai/verify](https://swt3.ai/verify)

---

## v8.7.0 -- Model Continuity + Registry Sync

Hosted AI models have finite lifetimes. Providers publish deprecation schedules and retire model versions on fixed dates, and several widely used hosted models are being retired in early 2027. Every affected workload has to move to a replacement. Months later, a reviewer will ask which model produced a given decision, when the model changed, and whether the replacement was validated before it went live. Deployment logs answer part of that, but they are written and stored by the party being reviewed.

v8.7.0 adds a model transition helper to the Python and TypeScript SDKs. It records a model replacement as two linked anchors that share one cycle ID: AI-DECOM.1 for the model taken out of service and AI-RECOMM.1 for its replacement. It is a record-only call. It does not route, intercept, or block traffic, and an incomplete migration or validation is recorded as it happened. The helper is not part of this package; this package verifies the anchors it produces.

| Anchor | factor_a | factor_b | factor_c |
|--------|----------|----------|----------|
| AI-DECOM.1 (model taken out of service) | Dependencies mapped (call sites, workflows) | Dependencies resolved | Disposal method: 0 archived, 1 destroyed, 2 isolated, 3 transferred |
| AI-RECOMM.1 (replacement) | Validation checks required | Checks passed | Validation type: 0 full validation, 1 shadow mode, 2 limited scope |

**Why this matters for C#:** Enterprise .NET backends often hold the evidence store, the vendor review portal, or the audit tooling, while model changes are made in Python pipelines or TypeScript services. A transition recorded upstream verifies in C# by recomputing the fingerprint from the anchor's fields with `Fingerprint.MintFingerprint`. No package API changes. The four new model-transition test vectors (IDs 95 to 98) reproduce byte-for-byte with this package, along with the other 94 fingerprint vectors.

```csharp
using Swt3Ai;

// Test vector 97: AI-RECOMM.1, replacement validated in shadow mode (8 of 8 checks)
var fp = Fingerprint.MintFingerprint("ENCLAVE_PROD", "AI-RECOMM.1", 8, 8, 1, 1774800025000);
// fp == "10b37035d4ce"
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

Three new evidence gaps closed: TEE attestation for confidential computing, model routing governance for multi-model gateways, and agent payment authorization chains. Plus synthetic data provenance for the 60% of training data that is now machine-generated.

The same `MintFingerprint` and `VerifyFingerprint` primitives verify all four new procedure anchors. No new API surface -- the existing verification functions cover every SWT3 anchor regardless of procedure type.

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

Enterprise .NET backends are increasingly the trust boundary between AI agents and financial systems. When a C# microservice validates an AI agent's payment request, it needs to verify that the agent had a legitimate authorization chain, that the routing decision was governed, and that the TEE attestation was real. Without this evidence, your compliance team is operating on trust instead of proof.

The .NET SDK's `MintFingerprint` and `VerifyFingerprint` primitives verify all four new procedure anchors with zero API changes. An AI-FIN.2 anchor from a Python payment agent verifies identically to any other SWT3 anchor in your .NET pipeline. The crosswalk engine now covers 196 frameworks, so the same verification call maps to PSD2, SR-11-7, and CFTC requirements simultaneously.

| Procedure | What it records | Regulatory driver |
|-----------|----------------|-------------------|
| AI-TEE.1 | TEE attestation verification | EU AI Act Art. 15, NIST AI 600-1 |
| AI-ROUTE.2 | Model routing decisions | EU AI Act Art. 14, NIST AI RMF GOVERN 1.1 |
| AI-FIN.2 | Agent payment authorization | EU DFA Art. 26, PSD2, SR-11-7 |
| AI-DATA.5 | Synthetic data provenance | EU AI Act Art. 10, CA SB 1119 |

Also in this release: 2 new adapters (OpenRouter + xAI Grok), infra-witness GHCR first publish at v8.4.0.

---

## v8.3.0 -- 189-Framework Crosswalk Engine + Task Outcome Attestation

Two changes in this release matter for enterprise .NET teams.

**The crosswalk engine grew from 58 frameworks to 189.** The bundled `crosswalks.json` now maps 300 procedures across EU AI Act, NIST AI RMF, DORA, FSB Sound Practices, OCC Bulletin 2026-54, NERC CIP, and 150 more. For .NET backends serving multi-tenant SaaS platforms, this is the difference between building per-customer framework mapping and shipping a single governance layer that handles all of them. A fintech tenant needs SR 11-7. An energy utility needs NERC CIP. A European bank needs DORA plus EU AI Act. One `crosswalks.json`, one `MintFingerprint` call, 189 frameworks resolved locally.

**AI-TASK.1 (Task Outcome Attestation)** witnesses composite tasks -- bounded units of work containing multiple inferences, tool calls, and agent steps. The declared outcome is cryptographically bound to every constituent step via a Merkle rollup. 9 task types, 5 outcome codes, 4 cost source trust levels. When AI pricing shifts from per-token to per-task, the evidence chain shows exactly what happened inside each billing unit.

**Also in this release:** Vendor model crosswalks for 5 major providers. 423 compliance guides. 300 procedures, 189 frameworks, 37 adapters, 11 SDK languages.

### Container Governance

Models run inside containers. Those containers have sandbox policies, hardware allocations, and signed images -- governance decisions that shape what a model can access before inference begins. SWT3 now witnesses these decisions. The Python and TypeScript SDKs provide `witness_runtime_containment()` to record which sandbox policy was enforced during an observation window, and `witness_hardware()` to record the GPU topology the model ran on. Both produce anchors that land in the same Merkle tree as inference witnesses and verify through the same `MintFingerprint` call in your .NET service.

For enterprise .NET backends, this closes the gap between application-level governance and infrastructure-level governance. Your ASP.NET service witnesses the AI decision. The sandbox attestation witnesses the runtime isolation that decision executed inside. The hardware attestation witnesses the accelerators it ran on. One evidence chain from container to inference, verifiable with the same C# primitives. EU AI Act Article 15 (cybersecurity), the revised Product Liability Directive (software as product), and SOC 2 CC6.1 (processing infrastructure controls) all require evidence at this layer. Full code examples in the [Python SDK](https://pypi.org/project/swt3-ai/) and [TypeScript SDK](https://www.npmjs.com/package/@tenova/swt3-ai) READMEs. Crosswalk: [Docker AI Governance Crosswalk](https://sovereign.tenova.io/guides/docker-ai-governance-crosswalk.html)

---

## v8.2.0 -- Terraform Enterprise Deployment

v8.2.0 is the enterprise deployment release. 5 Terraform modules (AWS Lambda/ECS/EKS, Azure Function, GCP Cloud Function) deploy infrastructure witnesses natively into cloud environments. A passive tail sidecar enables log-based witnessing without SDK changes. Kustomize overlays inject the sidecar into existing Kubernetes deployments.

**Why this matters for C#:** Enterprise .NET backends often run on Azure behind managed infrastructure. Your ASP.NET service calls `MintFingerprint` to witness AI inferences, but the Azure Activity Log events that show your App Service scaling, your Key Vault access, and your Function App invocations were invisible. Now a platform engineer adds the `azure-function` Terraform module and every Azure Activity Log event gets witnessed into the same Merkle tree as your C# SDK anchors. For teams running on ECS or EKS, the sidecar container reads structured JSON logs from your .NET containers via shared volume mount -- zero code changes. When an auditor asks for infrastructure evidence alongside your AI governance evidence, both come from the same protocol with the same verification method.

---

## v8.1.0 -- Hierarchical Milestone Merkle Trees

v8.0.0 put AI, infrastructure, and construction evidence into the same Merkle tree. v8.1.0 gives that tree hierarchical structure. The new three-tier architecture -- **Structure > Phase > Milestone** -- lets each tier carry its own domain-separated Merkle root. A single inclusion proof can verify that a specific witness anchor exists within a specific milestone, within a specific phase, within the overall structure.

**Why this matters for C#:** Enterprise .NET backends orchestrate the phased workflows that regulators actually audit. A loan origination system built on ASP.NET has stages: application intake, credit verification, underwriting review, closing. An Azure-hosted manufacturing execution system gates batch production: raw material QC, mixing, curing, final inspection. These are not hypothetical -- they are the systems where `MintFingerprint` runs today. v8.1.0 adds hierarchical Merkle hashing with domain-separated prefixes, phase-gate enforcement, and multi-tier inclusion proofs. Your existing .NET verification service that validates anchors from Python SDK inferences, Go infrastructure binaries, and TypeScript MCP tools now verifies three-tier proofs with zero code changes. When an OCC examiner asks a bank "prove that credit verification completed before the underwriting model ran," the answer is a Merkle path from the credit-pull milestone leaf through the verification phase root to the loan structure root -- verified by the same `System.Security.Cryptography` primitives already in production.

**New in this release:**
- Three-tier Merkle hashing with domain-separated prefixes
- Phase-gate enforcement with emergency override and scope amendment support
- Multi-tier inclusion proofs (milestone > phase > structure)
- 300 procedures, 189 frameworks, 37 adapters, 11 SDK languages

---

## v8.0.0 -- Full Stack Governance

v8.0.0 grows SWT3 beyond AI inference into full stack governance. Your daily Merkle root now covers AI decisions, infrastructure changes, and construction process accountability. 300 procedures, 189 frameworks. Full details in the [Go SDK README](https://github.com/tenova-labs/swt3-ai-go#v080----full-stack-governance).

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

**Why this matters for .NET:** The Azure OpenAI adapter is particularly relevant for .NET shops. It preserves deployment names as `model_id` in the evidence chain, so enterprise environments running multiple Azure AI deployments (GPT-4o for customer-facing, GPT-4 for internal, GPT-3.5 for batch) get per-deployment attestation. All 47 adapter-produced anchors verify with the existing `MintFingerprint` function -- zero package changes. The `@tenova/swt3-mcp` MCP server (75 tools, 189 frameworks) aggregates anchors from all providers and every anchor it collects verifies against this NuGet package.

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

**Why this matters for .NET:** Enterprise environments running Azure AI alongside IBM watsonx or AWS Bedrock now have adapter coverage across all three clouds. The C# SDK's fingerprint and signing functions produce identical outputs to the new Python and TypeScript adapters, enabling .NET services to verify anchors from any provider without SDK-specific parsing. v0.7.8 brings all SDKs back to version lockstep.

## What's New in v0.7.6

Five standards bodies converged on agent governance requirements in Q3-Q4 2026. v0.7.6 adds three procedures -- delegation chain integrity, scope boundary attestation, and agent interrupt witnessing -- and aligns crosswalks to G7 AI-SBOM, DORA, Singapore Agentic MGF, and the upcoming NIST Agent Profile.

**Why this matters for .NET:** All three new procedures verify with the existing `MintFingerprint` function -- zero package changes. Azure AI Foundry and Semantic Kernel orchestrators delegating tasks across agent boundaries now have cryptographic evidence of chain completeness, scope enforcement, and interrupt events. DORA crosswalk coverage (20 mappings) is directly relevant to .NET enterprise deployments at EU financial institutions. G7 AI-SBOM crosswalk maps supply chain transparency requirements relevant to any .NET service in a regulated AI pipeline.

### 3 New Procedures

- **AI-DEL.3** (Delegation Chain Integrity): Records delegation chain completeness -- hops, orphaned references, chain status.
- **AI-SAND.2** (Scope Boundary Attestation): Records the operator's boundary enforcement report -- actions attempted, out-of-scope flagged, response taken.
- **AI-SAFE.2** (Agent Interrupt Witnessing): Records interrupt events -- trigger source, actions suspended, state preservation.

### Updated Coverage

- 300 procedures across 10 namespaces
- 189 regulatory frameworks, 423 compliance guides
- [G7 AI-SBOM Crosswalk](https://sovereign.tenova.io/guides/g7-ai-sbom-minimum-elements-crosswalk.html) | [DORA + ECB Crosswalk](https://sovereign.tenova.io/guides/dora-ecb-ai-cyber-crosswalk.html)

## What's New in v0.7.4

NVIDIA shipped OpenShell to 120+ partners. Agent containment is now infrastructure. But containment without evidence is a black box -- an auditor cannot verify that a sandbox policy was enforced last Tuesday at 14:00 UTC by looking at enforcement logs alone. v0.7.4 adds runtime containment attestation (AI-SHELL.1), model distillation provenance (AI-DIST.1), MCP elicitation detection (AI-MCP.6), and incident lifecycle chains. Four governance gaps closed in one release.

**Why this matters for .NET:** All three new procedure IDs (AI-SHELL.1, AI-DIST.1, AI-MCP.6) verify with the existing `MintFingerprint` function. AI-SHELL.1 runtime containment attestation works with zero dependency changes -- .NET ML pipelines performing knowledge distillation (ML.NET, ONNX Runtime) can attest containment policy enforcement and teacher-to-student lineage with byte-identical output across all 11 SDK languages.

### 3 New Procedures

- **AI-SHELL.1** (Runtime Containment Attestation): Records that a sandboxed runtime enforced its containment policy during a specific observation window. Duck-typed: works with OpenShell, gVisor, Kata, Firecracker, WASM. [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html)
- **AI-DIST.1** (Distillation Provenance): Records teacher-to-student model lineage, compression ratio, and knowledge transfer method.
- **AI-MCP.6** (Elicitation Detection): Records prompt injection attempts via MCP tool responses. OWASP MCP-06.

### Updated Coverage

- 278 procedures across 10 namespaces (was 284)
- 82 MCP tools (was 72)
- 277 compliance guides
- [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html) -- runtime containment evidence for OpenShell, gVisor, Kata, Firecracker
- All new anchor types verify with `Swt3.MintFingerprint()` -- no library update required for verification

## What's New in v0.7.3

A2A (Google's Agent-to-Agent protocol) has 150+ supporting organizations, all three hyperscalers, and a v1.0 stable specification under Linux Foundation governance. It has zero built-in audit trail. MCP OAuth adoption sits at 8.5% with 30+ CVEs filed in 60 days. v0.7.3 makes SWT3 the evidence layer for both agent communication protocols with dedicated procedures, lifecycle-aware adapters, and a new crosswalk CLI command.

**Why this matters for .NET:** .NET enterprise agent platforms (Azure AI Foundry, Semantic Kernel) use A2A for cross-organization agent delegation. The four new witness methods provide the evidence chain that .NET audit frameworks expect.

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

**Why this matters for .NET:** Azure AI Agent Service and Semantic Kernel are increasingly using MCP for tool integration. The five harness governance anchors (AI-ORCH.1/2, AI-CTX.1, AI-SAND.1, AI-GATE.1) are structurally identical to inference anchors -- same `MintFingerprint` verification, same `WitnessPayload` deserialization. When a TypeScript harness orchestrates agents that call your Azure Functions, records which agents it delegated to, and whether the eval gate passed, your C# verifier processes those anchors without any code changes. The Witness Middleware means any MCP server in your Azure environment gains cryptographic attestation by wrapping its transport -- no tool handler changes required.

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

MCP security is under fire. OWASP published the MCP Top 10 in 2026 -- 30-82% of MCP servers are vulnerable to tool poisoning, insufficient authentication, and shadow server proliferation. v0.7.1 adds three new procedures (AI-MCP.2, AI-MCP.3, AI-MCP.4) that close the remaining OWASP gaps. SWT3 is now the first protocol to cover all 10 OWASP MCP risks with cryptographic evidence. Every new anchor type verifies with the existing `Fingerprint.MintFingerprint` method -- no package update required.

**Why this matters for .NET:** When your ASP.NET middleware processes anchors from an MCP-connected agent pipeline, the new MCP security anchors (tool integrity, server auth, server discovery) are structurally identical to inference anchors -- same `MintFingerprint` verification, same `WitnessPayload` deserialization.

### 3 New Procedures

- **AI-MCP.2** (Tool Integrity Attestation): Detects tool schema drift between connect and invoke. OWASP MCP-03.
- **AI-MCP.3** (Server Auth Attestation): Records auth method and verification. No auth = FAIL = IA-9 finding. OWASP MCP-07.
- **AI-MCP.4** (Server Discovery Attestation): Shadow server detection via allowlist check. OWASP MCP-09.

## What's New in v0.7.0

AI does not run in a vacuum. It authenticates with service accounts, runs on hardware with supply chains, and consumes enough electricity to reshape power grids. v0.7.0 extends SWT3 down the full AI infrastructure stack with 22 new procedures across three families: credential governance (NHI), hardware supply chains (HBOM/DPP), and energy management (ADR). Every new anchor type verifies with the existing `Fingerprint.MintFingerprint` method -- no package update required.

**Why this matters for .NET:** ASP.NET middleware and Azure Functions are the integration layer for enterprise AI. These new procedure families mean your C# service can verify credential rotation anchors for the service principals calling Azure OpenAI, validate that GPU hardware has a witnessed supply chain, and process demand response settlement anchors -- all with the same `MintFingerprint` call. Azure Functions consuming witness data from the Python pipeline will see the new anchor types without any deserialization changes.

### 22 New Procedures

**NHI (6):** Credential scope, lifecycle, privilege changes, rotation, delegation, revocation. **HBOM/DPP (10):** Hardware inventory, component lifecycle, thermal monitoring, water, PUE, supply chain provenance, battery health, charge cycles, degradation, end-of-life. **ADR (6):** Demand response events, baseline, curtailment, settlement, carbon credits, grid signals.

- 266 procedures across 75 namespaces (was 118/64)
- 59 MCP tools (was 37)
- 11 SDK languages with byte-identical output
- 36 framework crosswalks, 237 compliance guides
- ~2,950 tests passing across 5 languages

## What's New in v0.6.6

Supply chain accountability. Four new procedures, a CI/CD gate action, and OTel GenAI conventions across the ecosystem. Every improvement flows through to .NET because fingerprints are identical across all 10 languages.

## What's New in v0.6.5

Scale governance. The protocol grew features that matter at GPAI scale, and every improvement flows through to .NET because fingerprints are identical across all 10 languages.

### Probabilistic Witnessing (Python + TypeScript)

**What it does:** A new sampling rate parameter lets the full-pipeline SDKs witness a statistical sample of inferences instead of every single one. Non-witnessed inferences are counted and summarized in periodic AI-SAMPLE.1 anchors on flush.

**Why it matters for .NET:** When your ASP.NET service proxies inference requests or processes AI outputs, the upstream Python or TypeScript witness layer can sample at configurable rates. The AI-SAMPLE.1 summary anchors use the same fingerprint formula this package provides -- your C# code can independently verify any sampled anchor with `Fingerprint.MintFingerprint`. Deterministic hash-based sampling means any verifier can reproduce the sampling decision for any given inference. Azure Functions processing AI batch results can verify anchors without calling any external service.

### Governance Effectiveness Metadata (Python + TypeScript)

**What it does:** Governance witness methods now accept metadata recording review duration and participant count. Assessors use this to distinguish substantive governance from governance theater.

**Why it matters for .NET:** If your C# service consumes governance anchors from the Python pipeline, the metadata lives in the `ai_context` field at clearing levels 0-1. The data structure is forward-compatible. No package changes needed to deserialize anchors containing governance metadata -- the `WitnessPayload` type handles it.

### Go SDK (v0.1.0)

The 10th language in the SWT3 ecosystem. Zero dependencies. All 65 test vectors pass. Go covers Kubernetes operators and API gateways -- the infrastructure layer that often sits between your .NET application services and the model endpoints. Same fingerprints, same signing, same audit trail.

### MCP Witness Middleware

`withSWT3(transport)` wraps any MCP transport to auto-witness every tool call. If your .NET service interacts with MCP-enabled agents, every tool call now has a cryptographic anchor verifiable with this package.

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

- **`Fingerprint.MintFingerprint`** -- canonical SWT3 fingerprint from tenant, procedure, factors, and timestamp
- **`Signing.SignPayload`** -- HMAC-SHA256 signing with optional agent identity binding
- **`Fingerprint.Sha256Truncated`** -- truncated SHA-256 hashing for prompts, responses, and model weights
- **Types** -- `WitnessPayload`, `WitnessReceipt`, `WitnessConfig`, `RevocationReasons` classes ready for serialization

All output is byte-identical to the Python, TypeScript, Swift, Rust, Ruby, Go, Kotlin, and MCP SDKs. 10 languages, one audit trail. Verified by shared test vectors.

## Quick Start

```bash
dotnet add package swt3-ai
```

Mint a fingerprint:

```csharp
using Swt3Ai;

// Hash prompt and response locally (raw text never leaves your machine)
var promptHash = Fingerprint.Sha256Truncated("Summarize this contract...", 16);
var responseHash = Fingerprint.Sha256Truncated("The contract states...", 16);

// Mint a fingerprint from the canonical formula
var fp = Fingerprint.MintFingerprint("MY_TENANT", "AI-INF.1", 1.0, 1.0, 0.0, 1774800000000);

// Sign for non-repudiation (optional)
var sig = Signing.SignPayload("swt3_sk_my_key", fp, "fraud-detector-prod");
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
| Rust | [swt3-ai](https://crates.io/crates/swt3-ai) | crates.io |
| C# / .NET | swt3-ai (this package) | NuGet |
| Ruby | [swt3-ai](https://rubygems.org/gems/swt3-ai) | RubyGems |
| Go | [swt3-ai](https://github.com/tenova-labs/swt3-ai-go) | Go modules |
| MCP Server | [@tenova/swt3-mcp](https://www.npmjs.com/package/@tenova/swt3-mcp) | npm + MCP Registry |
| K8s Witness Agent | [swt3-witness](https://github.com/tenova-labs/swt3-ai/tree/main/packages/swt3-witness) | GHCR + Helm |

The Python and TypeScript SDKs include the full witness pipeline: transparent client wrapping, buffer management, clearing engine, adapter support (OpenAI, Anthropic, Bedrock, vLLM, Ollama, LangChain, LangGraph, Microsoft AGT, Google ADK, CrewAI), trust mesh, policy-as-code, and Merkle accumulator. Use them for production AI witnessing. Use this .NET package for embedding fingerprint verification into C# services, ASP.NET middleware, or Azure Functions.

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
