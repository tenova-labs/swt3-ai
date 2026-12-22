Add cryptographic compliance evidence to existing Ruby applications. Three lines of code. Zero external dependencies.

[![Gem Version](https://img.shields.io/gem/v/swt3-ai)](https://rubygems.org/gems/swt3-ai)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/tenova-labs/swt3-ai/blob/main/LICENSE)

# swt3-ai

**SWT3™ AI Witness SDK for Ruby**: mint, verify, and sign SWT3 witness anchors with cross-language parity. Uses only `openssl` from the standard library. No native extensions, no C bindings, no dependency risk.

Built for platform engineers who need to bolt compliance witnessing onto production Rails apps, Sidekiq workers, Grape APIs, or any Ruby service that touches AI. Your Python team trains the model; your Ruby infrastructure serves it, monitors it, and proves it followed the rules. When a model drifts at 2am, the anchor chain tells you which model version, which pipeline deployed it, and which policy approved it.

EU AI Act GPAI transparency obligations enforced since **August 2, 2026**. High-risk enforcement follows **December 2, 2027**. This SDK gives you the cryptographic primitives for both.

> **Protocol Spec:** [swt3.ai/spec](https://swt3.ai/spec) | **Registry:** [swt3.ai/registry](https://swt3.ai/registry) | **Verify:** [swt3.ai/verify](https://swt3.ai/verify)

---

## v8.7.0 -- Model Continuity + Registry Sync

Hosted AI models have finite lifetimes. Providers publish deprecation schedules and retire model versions on fixed dates, and several widely used hosted models are being retired in early 2027. Every affected workload has to move to a replacement. Months later, a reviewer will ask which model produced a given decision, when the model changed, and whether the replacement was validated before it went live. Deployment logs answer part of that, but they are written and stored by the party being reviewed.

v8.7.0 adds a model transition helper to the Python and TypeScript SDKs. It records a model replacement as two linked anchors that share one cycle ID: AI-DECOM.1 for the model taken out of service and AI-RECOMM.1 for its replacement. It is a record-only call. It does not route, intercept, or block traffic, and an incomplete migration or validation is recorded as it happened. The helper is not part of this gem; this gem verifies the anchors it produces.

| Anchor | factor_a | factor_b | factor_c |
|--------|----------|----------|----------|
| AI-DECOM.1 (model taken out of service) | Dependencies mapped (call sites, workflows) | Dependencies resolved | Disposal method: 0 archived, 1 destroyed, 2 isolated, 3 transferred |
| AI-RECOMM.1 (replacement) | Validation checks required | Checks passed | Validation type: 0 full validation, 1 shadow mode, 2 limited scope |

**Why this matters for Ruby:** Rails backends often answer the vendor questionnaires and serve the compliance views where model change questions land, while the models themselves are swapped in Python or TypeScript services. A transition recorded upstream verifies in Ruby by recomputing the fingerprint from the anchor's fields with `Swt3Ai::Fingerprint.mint_fingerprint`. No gem API changes. The four new model-transition test vectors (IDs 95 to 98) reproduce byte-for-byte with this gem, along with the other 94 fingerprint vectors.

```ruby
require "swt3_ai"

# Test vector 97: AI-RECOMM.1, replacement validated in shadow mode (8 of 8 checks)
fp = Swt3Ai::Fingerprint.mint_fingerprint("ENCLAVE_PROD", "AI-RECOMM.1", 8, 8, 1, 1774800025000)
# => "10b37035d4ce"
```

**Registry sync: the public definitions now match what the SDKs record.** AI-TASK.1 (Task Outcome Attestation) and NHI-EXPIRE.1 (Credential Expiration Attestation) are now registered in the UCT Registry. The AI-TOOL.1 factor definitions in the registry were corrected to match what the Python SDK, TypeScript SDK, and MCP middleware actually record: the call was witnessed, its latency in milliseconds, and its outcome. An auditor who looks up a procedure in the registry now reads the same factors the evidence was recorded against. No fingerprint changes; existing anchors are unaffected.

**AIUC-1 crosswalk.** AIUC-1, a certification standard for AI agent security, safety, and reliability, is now in the public crosswalk registry. Its change accountability control (E004) maps to both transition anchors, and its pre-deployment testing control (C002) maps to AI-RECOMM.1. See the [AIUC-1 crosswalk](https://sovereign.tenova.io/guides/aiuc-1-crosswalk.html).

Also in this release: 4 new cross-language fingerprint vectors for model transitions (98 total), 304 procedures and 194 frameworks in the public registry, 11 SDK languages. Guide: [Model Retirement Continuity](https://sovereign.tenova.io/guides/model-retirement-continuity.html).

---

## v8.6.0 -- FIN Vertical Activation + 4 New Adapters

Financial services AI is in production without a compliance evidence chain. v8.6.0 activates the FIN namespace with two seed primitives: FIN-ADV.1 (adverse action/suitability witness) and FIN-EXEC.1 (autonomous execution gate). Both are crosswalked to SR 11-7, SR 26-2, CFPB-2026-03, MAS AI Guidelines, FSB Sound Practices, BSA-AML-AI, SEC-AI-DISC, and AGENTIC-PAYMENT.

The Ruby SDK's `mint_fingerprint` and `verify_fingerprint` primitives verify both new FIN procedure anchors with zero changes. The bundled `crosswalks.json` resolves FIN-ADV.1 and FIN-EXEC.1 to all 8 financial frameworks locally.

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

The same `mint_fingerprint` and `verify_fingerprint` primitives verify all four new procedure anchors in Rails, Sidekiq, or any Ruby backend. No new API -- the existing verification surface covers every SWT3 anchor regardless of procedure type.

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

Ruby backends in fintech and e-commerce are the first place agent payment authorization hits production. When a Sidekiq worker processes an AI agent's purchase decision, the question is not whether the agent can pay -- it is whether anyone can prove the authorization chain from human budget approval through agent sub-delegation to the specific transaction. AI-FIN.2 creates that evidence. AI-ROUTE.2 records which model was selected and why. AI-TEE.1 proves the inference ran in a sealed enclave. AI-DATA.5 documents the synthetic composition of training data.

The Ruby SDK's `mint_fingerprint` and `verify_fingerprint` primitives verify all four new procedure anchors with zero changes. 196 frameworks in bundled crosswalks cover SR-11-7, PSD2, EU AI Act, and CFTC from a single verification call.

| Procedure | What it records | Regulatory driver |
|-----------|----------------|-------------------|
| AI-TEE.1 | TEE attestation verification | EU AI Act Art. 15, NIST AI 600-1 |
| AI-ROUTE.2 | Model routing decisions | EU AI Act Art. 14, NIST AI RMF GOVERN 1.1 |
| AI-FIN.2 | Agent payment authorization | EU DFA Art. 26, PSD2, SR-11-7 |
| AI-DATA.5 | Synthetic data provenance | EU AI Act Art. 10, CA SB 1119 |

Also in this release: 2 new adapters (OpenRouter + xAI Grok), infra-witness GHCR first publish at v8.4.0.

---

## v8.3.0 -- 189-Framework Crosswalk Engine + Task Outcome Attestation

Two changes in this release matter for Ruby platform teams.

**The crosswalk engine grew from 58 frameworks to 189.** The bundled `crosswalks.json` now maps 300 procedures across EU AI Act, NIST AI RMF, DORA, FSB Sound Practices, MAS AI Risk Management, NERC CIP, and 150 more. For Rails backends serving multi-tenant platforms, this is the difference between maintaining per-customer compliance spreadsheets and shipping a single `SWT3.mint_fingerprint` call that maps to whatever framework the auditor walks in with. Insurance tenant? NAIC Model Bulletin. Singapore bank? MAS SAFR. Healthcare platform? HIPAA AI Security Rule. One gem, 189 frameworks, zero per-tenant configuration.

**AI-TASK.1 (Task Outcome Attestation)** witnesses composite tasks -- the multi-step Sidekiq jobs and background workflows that Ruby backends actually run. A fraud detection pipeline that pulls transaction history, runs three models, and renders a decision is one task with five steps. AI-TASK.1 binds the declared outcome to every step via a Merkle rollup, with cost tracking and completion status. When AI pricing shifts to per-task billing, the evidence chain shows exactly what happened inside each billing unit.

**Also in this release:** Vendor model crosswalks for 5 major providers. 423 compliance guides. 300 procedures, 189 frameworks, 37 adapters, 11 SDK languages.

### Container Governance

Models run inside containers. Those containers have sandbox policies, hardware allocations, and signed images -- governance decisions that shape what a model can access before inference begins. SWT3 now witnesses these decisions. The Python and TypeScript SDKs provide `witness_runtime_containment()` to record which sandbox policy (gVisor, Kata, Firecracker, OpenShell, WASM) was enforced, and `witness_hardware()` to record the GPU topology the model ran on. Both produce anchors that land in the same Merkle tree as your Ruby `SWT3.mint_fingerprint` calls.

For Rails backends, this means the evidence chain no longer stops at the application layer. Your Sidekiq worker witnesses the AI decision. The sandbox attestation witnesses the Docker runtime isolation. The hardware attestation witnesses the accelerators. When a compliance team exports a posture report, they see container governance alongside model governance -- one protocol, not scattered config file screenshots. EU AI Act Article 15 (cybersecurity), the revised Product Liability Directive (software as product), and SOC 2 CC6.1 (processing infrastructure controls) all require evidence at this layer. Full code examples in the [Python SDK](https://pypi.org/project/swt3-ai/) and [TypeScript SDK](https://www.npmjs.com/package/@tenova/swt3-ai) READMEs. Crosswalk: [Docker AI Governance Crosswalk](https://sovereign.tenova.io/guides/docker-ai-governance-crosswalk.html)

---

## v8.2.0 -- Terraform Enterprise Deployment

v8.2.0 is the enterprise deployment release. 5 Terraform modules (AWS Lambda/ECS/EKS, Azure Function, GCP Cloud Function) deploy infrastructure witnesses natively into cloud environments. A passive tail sidecar enables log-based witnessing without SDK changes.

**Why this matters for Ruby:** Your Rails app calls `SWT3.mint_fingerprint` to witness AI decisions. But the infrastructure running it -- the ECS task, the ALB health checks, the CloudTrail events from your Capistrano deployments -- was invisible. Now a platform engineer adds a Terraform module and every AWS API call gets witnessed into the same Merkle tree as your Ruby SDK anchors. For Sidekiq workers and background jobs, the passive tail sidecar reads structured JSON logs without any gem changes. Infrastructure evidence and application evidence in one protocol, verified with the same `openssl` primitives.

---

## v8.1.0 -- Hierarchical Milestone Merkle Trees

v8.0.0 put AI, infrastructure, and construction evidence into the same Merkle tree. v8.1.0 gives that tree hierarchical structure. A $12M commercial build has phases. A loan underwriting pipeline has stages. A battery manufacturing line has checkpoints. Flat daily Merkle roots cannot express "Phase 2 cannot begin until every milestone in Phase 1 has a passing attestation." Hierarchical milestone trees can.

The new three-tier architecture: **Structure > Phase > Milestone**. Each tier has its own domain-separated Merkle root. A single inclusion proof can verify that a specific witness anchor exists within a specific milestone, within a specific phase, within the overall structure -- three levels of cryptographic commitment in one proof.

**Why this matters for Ruby:** Rails backends that orchestrate multi-step regulated workflows -- insurance claims processing, KYC onboarding pipelines, pharmaceutical batch records -- now get cryptographic phase gates for free. Your Sidekiq worker completes a step, calls `SWT3.mint_fingerprint` with the milestone's procedure, and the hierarchical tree records exactly which step passed and when. When the compliance team asks "prove that identity verification completed before the credit pull," the answer is a Merkle inclusion proof from the milestone leaf to the structure root. No log correlation across services. No timestamp-matching across queues. One proof, mathematically verified through Ruby's `openssl` standard library.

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

**Why this matters for Ruby:** Rails API backends and Sidekiq workers that aggregate compliance data from multiple providers can now verify anchors from 37 adapters with cross-language fingerprint parity -- zero gem changes. The `@tenova/swt3-mcp` MCP server (75 tools, 189 frameworks) collects anchors from all providers, and every anchor it produces verifies against `SWT3.mint_fingerprint` in this gem. Ruby is the natural choice for compliance dashboards and webhook receivers that consume the MCP server's evidence stream.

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

**Why this matters for Ruby:** Ruby applications that aggregate compliance data from multiple AI providers -- common in fintech and regulated SaaS -- can now verify witness anchors from IBM Granite, AWS Bedrock, and Mistral inferences alongside existing OpenAI and Anthropic anchors. Cross-language fingerprint parity means a Ruby verification service trusts anchors from any SDK language. v0.7.8 brings all SDKs back to version lockstep.

## What's New in v0.7.6

Five standards bodies converged on agent governance requirements in Q3-Q4 2026. v0.7.6 adds three procedures -- delegation chain integrity, scope boundary attestation, and agent interrupt witnessing -- and aligns crosswalks to G7 AI-SBOM, DORA, Singapore Agentic MGF, and the upcoming NIST Agent Profile.

**Why this matters for Ruby:** All three new procedures verify with the existing `mint_fingerprint` function -- zero gem changes. Ruby API backends and Rails agent orchestrators gain delegation chain and interrupt evidence with the same fingerprint output as every other SDK language. DORA crosswalk coverage (20 mappings) is relevant to Ruby fintech backends at EU-regulated institutions. G7 AI-SBOM crosswalk maps supply chain transparency requirements to existing procedures.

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

**Why this matters for Ruby:** All three new procedure IDs (AI-SHELL.1, AI-DIST.1, AI-MCP.6) verify with the existing `mint_fingerprint` function. AI-SHELL.1 runtime containment attestation works with zero dependency changes -- Ruby API backends orchestrating containerized inference pipelines can attest containment policy enforcement with the same fingerprint output as every other SDK language.

### 3 New Procedures

- **AI-SHELL.1** (Runtime Containment Attestation): Records that a sandboxed runtime enforced its containment policy during a specific observation window. Duck-typed: works with OpenShell, gVisor, Kata, Firecracker, WASM. [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html)
- **AI-DIST.1** (Distillation Provenance): Records teacher-to-student model lineage, compression ratio, and knowledge transfer method.
- **AI-MCP.6** (Elicitation Detection): Records prompt injection attempts via MCP tool responses. OWASP MCP-06.

### Updated Coverage

- 278 procedures across 10 namespaces (was 284)
- 82 MCP tools (was 72)
- 277 compliance guides
- [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html) -- runtime containment evidence for OpenShell, gVisor, Kata, Firecracker
- All new anchor types verify with `Swt3.mint_fingerprint()` -- no library update required for verification

## What's New in v0.7.3

A2A (Google's Agent-to-Agent protocol) has 150+ supporting organizations, all three hyperscalers, and a v1.0 stable specification under Linux Foundation governance. It has zero built-in audit trail. MCP OAuth adoption sits at 8.5% with 30+ CVEs filed in 60 days. v0.7.3 makes SWT3 the evidence layer for both agent communication protocols with dedicated procedures, lifecycle-aware adapters, and a new crosswalk CLI command.

**Why this matters for Ruby:** Ruby API backends and Rails agent orchestrators gain A2A lifecycle attestation with the same factor semantics and fingerprint parity as every other SDK language.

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

**Why this matters for Ruby:** Rails dashboards and Sidekiq workers are where AI compliance data surfaces for human review. The five harness governance anchors (AI-ORCH.1/2, AI-CTX.1, AI-SAND.1, AI-GATE.1) are structurally identical to inference anchors -- same `mint_fingerprint` verification, same `WitnessPayload` structure. When your Python or TypeScript harness records which agents it delegated to, how much context was truncated, and whether the eval gate passed, your Ruby reporting layer processes those anchors without any gem changes. The Witness Middleware means every MCP server in your stack gains cryptographic attestation by wrapping its transport -- your Ruby dashboard displays the evidence automatically.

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

MCP security is under fire. OWASP published the MCP Top 10 in 2026 -- 30-82% of MCP servers are vulnerable to tool poisoning, insufficient authentication, and shadow server proliferation. v0.7.1 adds three new procedures (AI-MCP.2, AI-MCP.3, AI-MCP.4) that close the remaining OWASP gaps. SWT3 is now the first protocol to cover all 10 OWASP MCP risks with cryptographic evidence. Every new anchor type verifies with the existing `Swt3Ai::Fingerprint.mint_fingerprint` method -- no gem update required.

**Why this matters for Ruby:** Rails dashboards displaying compliance posture and Sidekiq workers processing witness data will encounter the new MCP security anchors (tool integrity, server auth, server discovery) as your Python and TypeScript pipelines adopt them. Same `mint_fingerprint` verification, same `WitnessPayload` structure -- no gem changes.

### 3 New Procedures

- **AI-MCP.2** (Tool Integrity Attestation): Detects tool schema drift between connect and invoke. OWASP MCP-03.
- **AI-MCP.3** (Server Auth Attestation): Records auth method and verification. No auth = FAIL = IA-9 finding. OWASP MCP-07.
- **AI-MCP.4** (Server Discovery Attestation): Shadow server detection via allowlist check. OWASP MCP-09.

## What's New in v0.7.0

AI does not run in a vacuum. It authenticates with service accounts, runs on hardware with supply chains, and consumes enough electricity to reshape power grids. v0.7.0 extends SWT3 down the full AI infrastructure stack with 22 new procedures across three families: credential governance (NHI), hardware supply chains (HBOM/DPP), and energy management (ADR). Every new anchor type verifies with the existing `Swt3Ai::Fingerprint.mint_fingerprint` method -- no gem update required.

**Why this matters for Ruby:** Rails dashboards and Sidekiq workers are where AI data flows through enterprise systems. These new procedure families mean your Ruby monitoring layer can process credential rotation anchors, hardware inventory attestations, and demand response settlements alongside inference anchors -- same verifiable fingerprint structure, same verification call, new evidence categories. When your Python team witnesses service account rotation and your Ruby dashboard displays it, the fingerprint math is identical.

### 22 New Procedures

**NHI (6):** Credential scope, lifecycle, privilege changes, rotation, delegation, revocation. **HBOM/DPP (10):** Hardware inventory, component lifecycle, thermal monitoring, water, PUE, supply chain provenance, battery health, charge cycles, degradation, end-of-life. **ADR (6):** Demand response events, baseline, curtailment, settlement, carbon credits, grid signals.

- 266 procedures across 75 namespaces (was 118/64)
- 59 MCP tools (was 37)
- 11 SDK languages with byte-identical output
- 36 framework crosswalks, 237 compliance guides
- ~2,950 tests passing across 5 languages

## What's New in v0.6.6

Supply chain accountability. Four new procedures, a CI/CD gate action, and OTel GenAI conventions across the ecosystem. Every improvement flows through to Ruby because fingerprints are identical across all 10 languages.

## What's New in v0.6.5

Scale governance. The protocol grew features that matter at GPAI scale, and every improvement flows through to Ruby because fingerprints are identical across all 10 languages.

### Probabilistic Witnessing (Python + TypeScript)

**What it does:** A new `sampling_rate` parameter (0.0-1.0) lets the full-pipeline SDKs witness a statistical sample of inferences instead of every single one. Non-witnessed inferences are counted and summarized in periodic AI-SAMPLE.1 anchors on flush. Per-procedure overrides keep safety-critical procedures at 100% while sampling high-volume inference calls.

**Why it matters for Ruby:** A GPAI provider processing a billion inferences per day cannot witness every single one. When your Python inference pipeline samples at 1% and your Ruby Sidekiq workers process the results, both sides produce anchors with the same fingerprint formula. The AI-SAMPLE.1 summary anchors are verifiable with this gem's `mint_fingerprint` -- same formula, same output. Your Ruby service can independently verify that the sampling was deterministic and reproducible.

### Governance Effectiveness Metadata (Python + TypeScript)

**What it does:** Governance witness methods now accept a `governance_metadata` dictionary recording review duration and participant count. Assessors use this to distinguish substantive governance from governance theater.

**Why it matters for Ruby:** If your Ruby service ingests governance anchors from the Python pipeline, the metadata is in the `ai_context` JSONB field at clearing levels 0-1. Your Rails dashboards and Sidekiq processors can read and display these fields without any gem changes. A 3-minute review by one person produces different metadata than a 90-minute review by five -- and your Ruby reporting layer can surface that difference.

### Go SDK (v0.1.0)

The 10th language in the SWT3 ecosystem. Core primitives: fingerprint minting, HMAC-SHA256 signing, lifecycle chain IDs. Zero dependencies. All 65 test vectors pass. Go is the dominant language for Kubernetes operators, API gateways, and inference orchestrators -- the infrastructure layer that sits between your Ruby application and the model. Same fingerprints, same signing, same audit trail.

### MCP Witness Middleware

`withSWT3(transport)` wraps any MCP transport to auto-witness every tool call. Zero code changes to tool handlers. If your Ruby service talks to MCP-enabled agents, every tool call they make now has a cryptographic anchor that your gem can independently verify.

### Updated Coverage

- 114 procedures across 62 namespaces (AI-SAMPLE.1 added)
- 36 framework crosswalks
- 215 compliance guides at [sovereign.tenova.io/guides](https://sovereign.tenova.io/guides/index.html)
- 2,515 tests passing across 5 languages

### v0.6.4

Version alignment across 11 SDKs. Pre-inference gate and chain reconstruction added in Python and TypeScript. 423 compliance guides.

## What You Get

| Method | What It Does | Use Case |
|--------|-------------|----------|
| `Swt3Ai::Fingerprint.mint_fingerprint` | Canonical SWT3 fingerprint from tenant, procedure, factors, and timestamp | Every inference, tool call, or decision point |
| `Swt3Ai::Signing.sign_payload` | HMAC-SHA256 signing with optional agent identity binding | Non-repudiation for regulated systems |
| `Swt3Ai::Fingerprint.sha256_truncated` | Truncated SHA-256 hash for prompts, responses, and model weights | Hash locally, transmit only the proof |
| `WitnessPayload` / `WitnessReceipt` | Typed structs for witness data | Serialize to JSON for API calls or database storage |
| `REVOCATION_REASONS` | 7 standard reason codes for anchor revocation | Model recall, policy violation, consent withdrawal |

All output is byte-identical to the Python, TypeScript, Swift, Rust, C#, Go, Kotlin, and MCP SDKs. 10 languages, one audit trail. Verified by shared test vectors.

## Quick Start

```bash
gem install swt3-ai
```

Or add to your Gemfile:

```ruby
gem "swt3-ai", "~> 0.6"
```

### Add witnessing to a Rails controller

```ruby
require "swt3_ai"

class InferencesController < ApplicationController
  def create
    result = AiService.call(params[:prompt])

    # Witness the inference (3 lines)
    fp = Swt3Ai::Fingerprint.mint_fingerprint(
      "MY_TENANT", "AI-INF.1",
      1.0, 1.0, 0.0,
      (Time.now.to_f * 1000).to_i
    )
    sig = Swt3Ai::Signing.sign_payload(ENV["SWT3_SIGNING_KEY"], fp, "rails-api")

    render json: { result: result, fingerprint: fp, signature: sig }
  end
end
```

### Add witnessing to a Sidekiq worker

```ruby
class FraudScoringWorker
  include Sidekiq::Job

  def perform(transaction_id)
    score = FraudModel.score(transaction_id)

    fp = Swt3Ai::Fingerprint.mint_fingerprint(
      "MY_TENANT", "AI-FAIR.1",
      score, 0.85, 0.0,
      (Time.now.to_f * 1000).to_i
    )
    WitnessLog.create!(transaction_id: transaction_id, fingerprint: fp)
  end
end
```

### Zero-code Rack middleware

Witness every request that hits an AI endpoint without changing application code. Drop this into `config.ru` or your Rails initializer.

```ruby
# config/initializers/swt3_middleware.rb
class Swt3WitnessMiddleware
  def initialize(app)
    @app = app
  end

  def call(env)
    status, headers, response = @app.call(env)

    if env["PATH_INFO"].start_with?("/api/v1/ai/")
      fp = Swt3Ai::Fingerprint.mint_fingerprint(
        ENV["SWT3_TENANT"], "AI-TOOL.1",
        1.0, status == 200 ? 1.0 : 0.0, 0.0,
        (Time.now.to_f * 1000).to_i
      )
      Rails.logger.info("[SWT3] #{env['PATH_INFO']} -> #{fp}")
    end

    [status, headers, response]
  end
end

Rails.application.config.middleware.use Swt3WitnessMiddleware
```

Every request matching `/api/v1/ai/*` gets a witness anchor logged. No controller changes. Works with any Rack-compatible framework (Rails, Sinatra, Grape, Hanami, Roda).

### Core primitives

```ruby
require "swt3_ai"

# Hash prompt and response locally (raw text never leaves your machine)
prompt_hash = Swt3Ai::Fingerprint.sha256_truncated("Summarize this contract...", 16)
response_hash = Swt3Ai::Fingerprint.sha256_truncated("The contract states...", 16)

# Mint a fingerprint from the canonical formula
fp = Swt3Ai::Fingerprint.mint_fingerprint("MY_TENANT", "AI-INF.1", 1.0, 1.0, 0.0, 1774800000000)

# Sign for non-repudiation (optional)
sig = Swt3Ai::Signing.sign_payload("swt3_sk_my_key", fp, "fraud-detector-prod")
```

## Verify Any Anchor From Your Terminal

```bash
echo -n "WITNESS:DEMO_TENANT:AI-INF.1:1:1:0:1774800000000" | sha256sum | cut -c1-12
# Produces a 12-character fingerprint. Compare it to the anchor. If it matches, the anchor is real.
```

No SDK needed. Works on any machine, any language.

### What an anchor looks like

A witness anchor is a single deterministic string. Grep it, index it, parse it, write OPA rules against it.

```
SWT3-E-AWS-AI-TOOL1-PASS-1723891200-a4f8c92d0e17
|    |  |   |       |    |          |
|    |  |   |       |    |          +-- SHA-256 fingerprint (12 hex)
|    |  |   |       |    +------------ epoch timestamp
|    |  |   |       +----------------- verdict (PASS / FAIL)
|    |  |   +------------------------- procedure (AI-TOOL.1)
|    |  +----------------------------- cloud provider
|    +-------------------------------- deployment tier (E = Enclave)
+------------------------------------ protocol prefix
```

## CI/CD Integration

SWT3 fits into your existing pipeline as a verification stage. Gate deployments on witness coverage the same way you gate on test coverage.

```yaml
# .github/workflows/deploy.yml
- name: Verify Witness Anchor
  run: |
    # $SWT3_ANCHOR is set by your app's witness output or a CI artifact
    FINGERPRINT=$(echo -n "$SWT3_ANCHOR" | cut -d'-' -f8)
    curl -sf "https://sovereign.tenova.io/api/v1/verify?fingerprint=$FINGERPRINT" \
      | jq -e '.verified == true' || exit 1
    # No API key. Public endpoint. Just math.
```

If you already sign containers with cosign and generate SBOMs with Syft or Trivy, SWT3 covers the gap those tools don't reach: what your AI decided after you deployed it. Your attestation chain extends from source commit to container image to runtime decision.

## Cross-Language Parity

All SWT3 SDKs produce identical fingerprints from the same inputs. A unified audit trail across your entire stack, verified by shared test vectors at build time.

| Language | Package | Registry |
|----------|---------|----------|
| Python | [swt3-ai](https://pypi.org/project/swt3-ai/) | PyPI |
| TypeScript | [@tenova/swt3-ai](https://www.npmjs.com/package/@tenova/swt3-ai) | npm |
| Swift | [swt3-ai](https://github.com/tenova-labs/swt3-ai-swift) | Swift Package Index |
| Rust | [swt3-ai](https://crates.io/crates/swt3-ai) | crates.io |
| C# / .NET | [swt3-ai](https://www.nuget.org/packages/swt3-ai) | NuGet |
| Ruby | swt3-ai (this package) | RubyGems |
| Go | [swt3-ai](https://github.com/tenova-labs/swt3-ai-go) | Go modules |
| MCP Server | [@tenova/swt3-mcp](https://www.npmjs.com/package/@tenova/swt3-mcp) | npm + MCP Registry |
| K8s Witness Agent | [swt3-witness](https://github.com/tenova-labs/swt3-ai/tree/main/packages/swt3-witness) | GHCR + Helm |

### When to use which SDK

| Your Stack | SDK | What You Get |
|-----------|-----|-------------|
| Python ML pipeline | [swt3-ai (PyPI)](https://pypi.org/project/swt3-ai/) | Full witness pipeline: `wrap(client)`, buffer management, clearing engine, 37 adapters (OpenAI, Anthropic, Bedrock, vLLM, Ollama, LiteLLM, LangChain, CrewAI, Groq, DeepSeek, etc.) |
| TypeScript/Node API | [@tenova/swt3-ai (npm)](https://www.npmjs.com/package/@tenova/swt3-ai) | ES6 Proxy wrapping, streaming support, Vercel AI SDK adapter, OTel export |
| Rails, Sidekiq, Grape, Hanami | **swt3-ai (this gem)** | Fingerprint, signing, and verification primitives. Embed witnessing into controllers, workers, middleware, or rake tasks |
| MCP-enabled agents | [@tenova/swt3-mcp](https://www.npmjs.com/package/@tenova/swt3-mcp) | 82 MCP tools, transport middleware for zero-code witnessing |

Your Python team trains the model and wraps inference with the full pipeline. Your Ruby infrastructure witnesses every downstream decision, API call, and background job that touches the model's output. Same fingerprints, same anchors, same audit trail.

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
