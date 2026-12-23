Witness your AI. Prove it followed the rules. Cryptographic accountability for every inference, tool call, and resource access.

[![Maven Central](https://img.shields.io/maven-central/v/io.tenova/swt3-ai)](https://central.sonatype.com/artifact/io.tenova/swt3-ai)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/tenova-labs/swt3-ai/blob/main/LICENSE)

# swt3-ai

**SWT3™ AI Witness SDK for Kotlin/Android**: mint, verify, and sign SWT3 witness anchors with cross-language parity. One dependency. Zero data retention. Your prompts and responses never leave your infrastructure.

EU AI Act GPAI transparency obligations enforce **August 2, 2026**. High-risk enforcement follows **December 2, 2027**. This SDK gives you the cryptographic primitives for both.

> **Protocol Spec:** [swt3.ai/spec](https://swt3.ai/spec) | **Registry:** [swt3.ai/registry](https://swt3.ai/registry) | **Verify:** [swt3.ai/verify](https://swt3.ai/verify)

---

## v8.7.0 -- Model Continuity + Registry Sync

Hosted AI models have finite lifetimes. Providers publish deprecation schedules and retire model versions on fixed dates, and several widely used hosted models are being retired in early 2027. Every affected workload has to move to a replacement. Months later, a reviewer will ask which model produced a given decision, when the model changed, and whether the replacement was validated before it went live. Deployment logs answer part of that, but they are written and stored by the party being reviewed.

v8.7.0 adds a model transition helper to the Python and TypeScript SDKs. It records a model replacement as two linked anchors that share one cycle ID: AI-DECOM.1 for the model taken out of service and AI-RECOMM.1 for its replacement. It is a record-only call. It does not route, intercept, or block traffic, and an incomplete migration or validation is recorded as it happened. The helper is not part of this library; this library verifies the anchors it produces.

| Anchor | factor_a | factor_b | factor_c |
|--------|----------|----------|----------|
| AI-DECOM.1 (model taken out of service) | Dependencies mapped (call sites, workflows) | Dependencies resolved | Disposal method: 0 archived, 1 destroyed, 2 isolated, 3 transferred |
| AI-RECOMM.1 (replacement) | Validation checks required | Checks passed | Validation type: 0 full validation, 1 shadow mode, 2 limited scope |

**Why this matters for Kotlin:** JVM backends run many of the model risk and vendor management systems where model inventories live, while model changes are made in Python pipelines or TypeScript services. A transition recorded upstream verifies on the JVM by recomputing the fingerprint from the anchor's fields with `Fingerprint.mintFingerprint`. No library API changes. The fingerprint formula is unchanged, so these anchors verify the same way as every other SWT3 anchor.

```kotlin
import io.tenova.swt3.Fingerprint

// Test vector 97: AI-RECOMM.1, replacement validated in shadow mode (8 of 8 checks)
val fp = Fingerprint.mintFingerprint("ENCLAVE_PROD", "AI-RECOMM.1", 8.0, 8.0, 1.0, 1774800025000L)
// fp == "10b37035d4ce"
```

**Registry sync: the public definitions now match what the SDKs record.** AI-TASK.1 (Task Outcome Attestation) and NHI-EXPIRE.1 (Credential Expiration Attestation) are now registered in the UCT Registry. The AI-TOOL.1 factor definitions in the registry were corrected to match what the Python SDK, TypeScript SDK, and MCP middleware actually record: the call was witnessed, its latency in milliseconds, and its outcome. An auditor who looks up a procedure in the registry now reads the same factors the evidence was recorded against. No fingerprint changes; existing anchors are unaffected.

**AIUC-1 crosswalk.** AIUC-1, a certification standard for AI agent security, safety, and reliability, is now in the public crosswalk registry. Its change accountability control (E004) maps to both transition anchors, and its pre-deployment testing control (C002) maps to AI-RECOMM.1. See the [AIUC-1 crosswalk](https://sovereign.tenova.io/guides/aiuc-1-crosswalk.html).

**Fixed in this release.**

- **Install instructions:** the Quick Start pinned `io.tenova:swt3-ai:0.1.0`. It now pins 8.7.0.
- **Version constant:** `Swt3.VERSION` reported 0.1.1 in every release up to 8.4.0. It now reports the published version, and a test fails the build if the two differ.
- **Maven Central:** 8.5.0 and 8.6.0 were not published to Maven Central for this library; 8.7.0 follows 8.4.0 there. No library API changes since 8.4.0.
- **Test vectors:** the bundled test data covers all 98 cross-language vectors (previously 70).

Also in this release: 4 new cross-language fingerprint vectors for model transitions (98 total), 304 procedures and 194 frameworks in the public registry, 11 SDK languages. Guide: [Model Retirement Continuity](https://sovereign.tenova.io/guides/model-retirement-continuity.html).

---

## v8.6.0 -- FIN Vertical Activation + 4 New Adapters

Financial services AI is in production without a compliance evidence chain. v8.6.0 activates the FIN namespace with two seed primitives: FIN-ADV.1 (adverse action/suitability witness) and FIN-EXEC.1 (autonomous execution gate). Both are crosswalked to SR 11-7, SR 26-2, CFPB-2026-03, MAS AI Guidelines, FSB Sound Practices, BSA-AML-AI, SEC-AI-DISC, and AGENTIC-PAYMENT.

The Kotlin SDK's `mintFingerprint` and `verifyFingerprint` primitives verify both new FIN procedure anchors with zero changes. For Spring Boot backends serving multi-tenant platforms, the bundled crosswalk data resolves FIN procedures locally.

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

### Why This Matters for JVM/Android

Android agents are starting to spend money. When a Kotlin-based AI assistant initiates a purchase through Google Pay or an in-app transaction, AI-FIN.2 records the authorization chain from human budget approval through agent sub-delegation. AI-ROUTE.2 captures model selection decisions when your Android app routes between on-device and cloud models. AI-TEE.1 records TEE attestation for server-side enclaves (and eventually Android's own TEE via StrongBox). AI-DATA.5 documents synthetic data composition for on-device fine-tuning.

The same `mintFingerprint` and `verifyFingerprint` primitives verify all four new procedure anchors. 196 frameworks in bundled crosswalks.

| Procedure | What it records | Regulatory driver |
|-----------|----------------|-------------------|
| AI-TEE.1 | TEE attestation verification | EU AI Act Art. 15, NIST AI 600-1 |
| AI-ROUTE.2 | Model routing decisions | EU AI Act Art. 14, NIST AI RMF GOVERN 1.1 |
| AI-FIN.2 | Agent payment authorization | EU DFA Art. 26, PSD2, SR-11-7 |
| AI-DATA.5 | Synthetic data provenance | EU AI Act Art. 10, CA SB 1119 |

Also in this release: 2 new adapters (OpenRouter + xAI Grok), infra-witness GHCR first publish at v8.4.0.

---

## v8.3.0 -- 189-Framework Crosswalk Engine + Task Outcome Attestation

Two changes in this release matter for JVM and Android teams.

**The crosswalk engine grew from 58 frameworks to 189.** The bundled `crosswalks.json` now maps 300 procedures across EU AI Act, NIST AI RMF, DORA, FSB Sound Practices, MAS AI Risk Management, NERC CIP, 3GPP Release 19, and 150 more. For Spring Boot backends serving multi-tenant platforms, this means one `mintFingerprint` call satisfies whatever framework the customer's auditor requires -- SR 11-7 for US banks, DORA for European financial institutions, MAS SAFR for Singapore, CMMC for defense contractors. For Android apps calling cloud-hosted models, the crosswalk data is available offline, so framework resolution works even when the device has no connectivity.

**AI-TASK.1 (Task Outcome Attestation)** witnesses composite tasks -- the multi-step workflows that JVM backends orchestrate daily. A loan underwriting service that pulls credit, runs a scoring model, checks compliance rules, and renders a decision is one task with four steps. AI-TASK.1 binds the declared outcome to every step via a Merkle rollup, with cost reconciliation built in. 9 task types, 5 outcome codes, 4 cost source trust levels.

**Also in this release:** Docker AI Governance crosswalk. Vendor model crosswalks for 5 major providers. 423 compliance guides. 300 procedures, 189 frameworks, 37 adapters, 11 SDK languages.

---

## v8.2.0 -- Terraform Enterprise Deployment

v8.2.0 is the enterprise deployment release. 5 Terraform modules (AWS Lambda/ECS/EKS, Azure Function, GCP Cloud Function) deploy infrastructure witnesses natively into cloud environments. A passive tail sidecar enables log-based witnessing without SDK changes.

**Why this matters for Kotlin:** JVM backends on ECS, EKS, and GCP Cloud Run get infrastructure witnessing via `terraform apply`. Your Spring Boot service calls `mintFingerprint` to witness AI decisions. The Terraform modules witness the infrastructure events. The passive sidecar witnesses any container that emits structured JSON logs. For Android apps that call cloud-hosted models, the backend infrastructure evidence now joins the same Merkle tree as the mobile-side attestation. One protocol from `build.gradle` to `terraform apply`.

---

## v8.1.0 -- Hierarchical Milestone Merkle Trees

v8.0.0 put AI, infrastructure, and construction evidence into the same Merkle tree. v8.1.0 gives that tree hierarchical structure. The new three-tier architecture -- **Structure > Phase > Milestone** -- lets each tier carry its own domain-separated Merkle root. A single inclusion proof can verify that a specific witness anchor exists within a specific milestone, within a specific phase, within the overall structure.

**Why this matters for Kotlin:** JVM backends power the enterprise systems where phased workflows are the norm. A Spring Boot loan origination service has stages: application, credit check, underwriting, closing. An Android banking app that orchestrates KYC has phases: document capture, identity verification, risk assessment. `mintFingerprint` produces milestone leaves that land inside phase-aware structures. With hierarchical Merkle trees, a Kotlin verification service can now prove that every prerequisite step completed before a downstream decision was made -- not because the orchestrator says so, but because the cryptographic structure enforces it. When an OCC examiner asks "prove the credit check completed before the underwriting model scored the application," the answer is a Merkle path through three tiers of commitment, verified with `java.security.MessageDigest` -- zero external dependencies.

**New in this release:**
- Three-tier Merkle hashing with domain-separated prefixes
- Phase-gate enforcement with emergency override and scope amendment support
- Multi-tier inclusion proofs (milestone > phase > structure)
- 300 procedures, 189 frameworks, 37 adapters, 11 SDK languages

---

## v8.0.0 -- Full Stack Governance

v8.0.0 grows SWT3 beyond AI inference into full stack governance. Three evidence domains in one Merkle tree. 300 procedures, 189 frameworks. Full details in the [Go SDK README](https://github.com/tenova-labs/swt3-ai-go#v080----full-stack-governance).

---

## Ecosystem: v0.7.9

v0.7.9 is the ecosystem adapter release. Four new provider adapters (Groq, Together AI, DeepSeek, Azure OpenAI) and six witnessing guides bring the total adapter count to 47. Every major commercial inference provider now produces witness anchors in the same format -- one evidence stream regardless of which cloud your team chose.

| Adapter | Provider Tag | Notes |
|---------|-------------|-------|
| `wrap_groq` / `wrapGroq` | `groq` | LPU inference with latency capture |
| `wrap_together` / `wrapTogether` | `together` | Open-weight model serving |
| `wrap_deepseek` / `wrapDeepSeek` | `deepseek` | R1 reasoning chain witnessing |
| `wrap_azure_openai` / `wrapAzureOpenAI` | `azure-openai` | Deployment name preservation, content filter detection |

New guides: [OpenAI GPT](https://sovereign.tenova.io/guides/openai-gpt-compliance-witnessing.html) | [Anthropic Claude](https://sovereign.tenova.io/guides/anthropic-claude-compliance-witnessing.html) | [Google Vertex/Gemini](https://sovereign.tenova.io/guides/google-vertex-gemini-compliance-witnessing.html) | [LangChain/LangGraph](https://sovereign.tenova.io/guides/langchain-langgraph-compliance-witnessing.html) | [DeepSeek](https://sovereign.tenova.io/guides/deepseek-gpai-compliance-witnessing.html) | [Groq](https://sovereign.tenova.io/guides/groq-compliance-witnessing.html)

**Why this matters for Kotlin:** Android and JVM applications orchestrating inference across Groq, Together AI, DeepSeek, and Azure OpenAI can verify witness anchors with byte-identical output across all 11 SDK languages -- zero dependency changes via `Fingerprint.mint()`. Kotlin/JVM backends acting as MCP middleware can verify anchors collected by the `@tenova/swt3-mcp` MCP server (75 tools, 189 frameworks) from any of the 37 adapters. Android apps combining on-device ML Kit inference with cloud calls get a unified attestation chain.

v0.7.9 also aligns all MCP discovery metadata (`mcp.json`, `agent-card.json`, `llms.txt`, `server.json`) to report identical version numbers and counts. Agent discovery bots and MCP crawlers see consistent metadata everywhere.

### Updated Coverage

- 300 procedures across 10 namespaces
- 189 regulatory frameworks, 423 compliance guides, 37 adapters, 11 SDK languages

## Ecosystem: v0.7.8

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

**Why this matters for Kotlin:** Android and JVM applications orchestrating inference across multiple cloud providers can verify witness anchors from the new IBM, AWS, and Mistral adapters using the Kotlin SDK's fingerprint functions. Cross-language parity ensures Kotlin services produce and verify identical anchors. v0.7.8 brings all SDKs back to version lockstep.

## Ecosystem: v0.7.6

Five standards bodies converged on agent governance requirements in Q3-Q4 2026. v0.7.6 adds three procedures -- delegation chain integrity, scope boundary attestation, and agent interrupt witnessing -- and aligns crosswalks to G7 AI-SBOM, DORA, Singapore Agentic MGF, and the upcoming NIST Agent Profile.

**Why this matters for Kotlin:** All three new procedures verify with the existing `Fingerprint.mint()` function -- zero dependency changes. Kotlin/Android ML pipelines and JVM agent frameworks gain delegation chain and interrupt evidence with byte-identical output across all 11 SDK languages. DORA crosswalk coverage (20 mappings) is directly relevant to JVM-based fintech platforms at EU institutions. Singapore IMDA crosswalk (24 mappings) expands APAC governance evidence for Kotlin deployments.

### 3 New Procedures

- **AI-DEL.3** (Delegation Chain Integrity): Records delegation chain completeness -- hops, orphaned references, chain status.
- **AI-SAND.2** (Scope Boundary Attestation): Records the operator's boundary enforcement report -- actions attempted, out-of-scope flagged, response taken.
- **AI-SAFE.2** (Agent Interrupt Witnessing): Records interrupt events -- trigger source, actions suspended, state preservation.

### Updated Coverage

- 300 procedures across 10 namespaces
- 189 regulatory frameworks, 423 compliance guides
- [G7 AI-SBOM Crosswalk](https://sovereign.tenova.io/guides/g7-ai-sbom-minimum-elements-crosswalk.html) | [DORA + ECB Crosswalk](https://sovereign.tenova.io/guides/dora-ecb-ai-cyber-crosswalk.html)

## Ecosystem: v0.7.4

NVIDIA shipped OpenShell to 120+ partners. Agent containment is now infrastructure. But containment without evidence is a black box -- an auditor cannot verify that a sandbox policy was enforced last Tuesday at 14:00 UTC by looking at enforcement logs alone. v0.7.4 adds runtime containment attestation (AI-SHELL.1), model distillation provenance (AI-DIST.1), MCP elicitation detection (AI-MCP.6), and incident lifecycle chains. Four governance gaps closed in one release.

**Why this matters for Kotlin:** All three new procedure IDs (AI-SHELL.1, AI-DIST.1, AI-MCP.6) verify with the existing `Fingerprint.mint()` function. Kotlin/Android ML pipelines and JVM agent frameworks running in sandboxed environments gain containment attestation, distillation lineage, and elicitation detection with byte-identical output across all 11 SDK languages. Zero dependency changes required.

### 3 New Procedures

- **AI-SHELL.1** (Runtime Containment Attestation): Records that a sandboxed runtime enforced its containment policy during a specific observation window. Duck-typed: works with OpenShell, gVisor, Kata, Firecracker, WASM. [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html)
- **AI-DIST.1** (Distillation Provenance): Records teacher-to-student model lineage, distillation type (logit/feature/attention/data/hybrid), and ToS compliance status.
- **AI-MCP.6** (Elicitation Detection): Records prompt boundary violations via tool responses, consent status, scope violation type, and detection method.

### Updated Coverage

- 278 procedures across 10 namespaces (was 277). 82 MCP tools (was 74). 277 compliance guides. [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html). All new anchor types verify with `Fingerprint.mint()` -- no library update required.

## Ecosystem: v0.7.3

A2A (Google's Agent-to-Agent protocol) has 150+ supporting organizations, all three hyperscalers, and a v1.0 stable specification under Linux Foundation governance. It has zero built-in audit trail. MCP OAuth adoption sits at 8.5% with 30+ CVEs filed in 60 days. v0.7.3 makes SWT3 the evidence layer for both agent communication protocols with dedicated procedures, lifecycle-aware adapters, and a new crosswalk CLI command.

**Why this matters for Kotlin:** Kotlin/JVM agent frameworks gain A2A lifecycle attestation. The four new procedure IDs verify with the existing `mintFingerprint` function.

### 4 New Procedures

- **AI-A2A.1** (Task Delegation Lifecycle): Records task state transitions (submitted/working/input_required/completed/failed/canceled/rejected) with delegation depth and latency.
- **AI-A2A.2** (Agent Card Discovery): Records agent discovery via well-known URLs, registries, or referrals, with verified credential count.
- **AI-A2A.3** (Context Chain Linking): Records contextId linkage across multi-agent delegation chains for forensic reconstruction.
- **AI-MCP.5** (OAuth Token Binding): Records 8 OAuth lifecycle events (discovery through revocation) with binding strength and scope governance.

### Updated Coverage

- 284 procedures across 10 namespaces (was 280/9). 72 MCP tools (was 68). A2A namespace added (10th namespace). 269 compliance guides. All new anchor types verify with `Fingerprint.mint()` -- no library update required.

## Ecosystem: v0.7.2

Two gaps closed in one release: harness-layer governance and zero-code MCP compliance. The SWT3 ecosystem now includes five new procedures for orchestration topology (AI-ORCH.1), agent handoff (AI-ORCH.2), context window management (AI-CTX.1), sandbox enforcement (AI-SAND.1), and eval gating (AI-GATE.1) -- the decisions AI harnesses make before inference that have no audit trail today. The companion MCP package also ships a Witness Middleware (`withSWT3(transport)`) that auto-mints AI-TOOL.1 anchors for every tool call flowing through any MCP server with zero code changes. 280 procedures across 77 namespaces, 68 MCP tools, 423 compliance guides. All new anchor types verify with the existing `Fingerprint.mint()` method -- no library update required. Kotlin code stays at v0.1.1.

## Ecosystem: v0.7.1

OWASP published the MCP Top 10 in 2026 -- 30-82% of MCP servers are vulnerable. The SWT3 ecosystem now covers all 10 OWASP MCP risks with three new procedures: AI-MCP.2 (tool integrity attestation), AI-MCP.3 (server auth attestation), AI-MCP.4 (server discovery attestation). All new anchor types verify with `Fingerprint.mint()` -- no library update required.

## Ecosystem: v0.7.0

The SWT3 ecosystem now covers 266 procedures across 75 namespaces, including three new infrastructure families: NHI (credential governance), HBOM/DPP (hardware + battery passport), and ADR (demand response). All new anchor types verify with the existing `Fingerprint.mint()` method -- no library update required for verification. Kotlin code stays at v0.1.1. Full new procedure support available via the Python, TypeScript, and Go SDKs.

## What's New in v0.6.3

Four new attestation types and code objects for the procedures regulators ask about first. Each maps to regulations enforcing now or within months.

- **Output Filter Result** (`OutputFilterResult` + `FilterAction`, AI-GRD.2) -- Guardrails run, but proving the output classification result is a separate evidence requirement. When Tencent's Doubao was shut down overnight for output violations, the gap was not whether guardrails existed but whether there was proof each output passed classification. This data class records whether model output passed content safety filters, what type of filter ran, and what action was taken. Distinct from input-side guardrail activation (AI-GRD.1) -- this is the output-side classification result. EU AI Act Art. 15(3), NIST AI RMF GOVERN 1.5.

- **Data Provenance Attestation** (`DataProvenanceAttestation`, AI-DATA.1) -- Training data is the most guarded secret in AI. This type solves the tension: it attests that data governance review was performed WITHOUT disclosing what the training data was. No dataset names, no license strings, no content hashes of the data itself. Instead: governance reviewed (bool), documentation hash (SHA-256 of the data card, not the data), license compliance verified, demographic features confirmed absent. Satisfies EU AI Act Art. 10, SR 11-7 III.A, and CA-AB-2013 through diligence attestation, not disclosure.

- **Consent Attestation** (`ConsentAttestation` + `ConsentBasis`, AI-CONSENT.1) -- GDPR lawful basis encoding for mobile apps that collect consent before on-device inference. Basis code, subject count, withdrawal availability, jurisdiction. When an Android app runs Gemini Nano locally, the consent evidence must exist before inference starts.

- **Incident Report** (`IncidentReport` + `IncidentSeverity` / `IncidentType`, AI-INCIDENT.1) -- NIS-2 gives you 24 hours to report. EU AI Act Art. 62 gives you 72. The question regulators ask is "when did you know?" This type records severity, incident type, authority notification status, detection method, and reporting deadline -- structured evidence that the clock started when you say it did.

### v0.1.1

Four new attestation types: `ConsentAttestation`, `OutputFilterResult`, `IncidentReport`, `DataProvenanceAttestation` with supporting code objects.

### v0.1.0

First release. Kotlin is the 8th language in the SWT3 protocol family.

Android runs 72% of the world's mobile AI. On-device inference -- Gemini Nano, MediaPipe, Samsung Galaxy AI -- produces decisions with no server-side audit trail. When a financial app approves a loan on-device, or a health app triages symptoms locally, the compliance gap is invisible until an auditor asks for evidence that doesn't exist.

This SDK closes that gap. Every on-device inference gets the same cryptographic witness anchor as server-side models. Same fingerprint formula. Same clearing levels. Same ledger. One protocol from data center to pocket.

## Quick Start

Add to your `build.gradle.kts`:

```kotlin
dependencies {
    implementation("io.tenova:swt3-ai:8.7.0")
}
```

Or Maven:

```xml
<dependency>
    <groupId>io.tenova</groupId>
    <artifactId>swt3-ai</artifactId>
    <version>8.7.0</version>
</dependency>
```

### Witness an Inference (3 lines)

```kotlin
import io.tenova.swt3.*

val witness = WitnessClient(WitnessConfig(tenantId = "YOUR_TENANT_ID"))

val result = witness.wrap(
    prompt = "Evaluate this loan application...",
    response = "Based on the applicant's credit history...",
    modelId = "gpt-4o",
    provider = "openai",
)

witness.flush()
```

That's it. The SDK hashes your prompt and response locally (raw text never leaves your machine), mints a tamper-evident fingerprint, and writes it to a local write-ahead log. No API key required for local witnessing. When you connect to the cloud ledger, the same anchors sync automatically.

### What Your Auditor Receives

Your auditor never sees your prompts, responses, or model outputs. They see:

- A 12-character fingerprint proving the inference happened
- The procedure it satisfies (e.g., AI-INF.1 for inference provenance)
- Numeric factors (latency within threshold, guardrails active, model hash matches)
- A clearing level controlling how much metadata survives

They can verify any anchor independently -- in their browser, from their terminal, or with any of the 11 SDKs. No vendor dependency. No trust required.

## Privacy Architecture

The SDK computes SHA-256 hashes on your device. Only irreversible hashes and numeric factors reach the witness ledger. At Clearing Level 2, even prompt/response hashes are stripped. At Level 3, the model name is hashed.

If the witness endpoint is unreachable, payloads queue in a local write-ahead log and drain automatically when connectivity is restored. No inference is ever blocked. No data is ever lost.

## Production Configuration

```kotlin
val witness = WitnessClient(
    WitnessConfig(
        tenantId = "YOUR_TENANT_ID",       // from sovereign.tenova.io/settings
        clearingLevel = 1,                  // 0-3, controls data minimization
        agentId = "fraud-detector-prod",    // identifies this witness instance
        signingKey = "swt3_sk_your_key",    // HMAC-SHA256 non-repudiation
        jurisdiction = "DE",                // ISO 3166-1 (EU AI Act Art. 12)
        legalBasis = "GDPR-6-1-f",         // survives all clearing levels
        purposeClass = "fraud_detection",
    )
)

val result = witness.wrap(
    prompt = "Evaluate this loan application...",
    response = "Based on the applicant's credit history...",
    modelId = "gpt-4o",
    provider = "openai",
    latencyMs = 842,
    inputTokens = 156,
    outputTokens = 89,
)

println(result.fingerprint)  // 12-char hex, matches all 11 SDKs
val receipts = witness.flush()
```

## What You Get

- **`WitnessClient`** -- high-level client with `wrap()`, `witnessInference()`, `flush()`, local WAL persistence
- **`Fingerprint.mintFingerprint`** -- canonical SWT3 fingerprint from tenant, procedure, factors, and timestamp
- **`Signing.signPayload`** -- HMAC-SHA256 signing with optional agent identity binding
- **`Fingerprint.sha256Truncated`** -- truncated SHA-256 hashing for prompts, responses, and model weights
- **Types** -- `WitnessPayload`, `WitnessReceipt`, `WitnessConfig`, `WrapResult`, `RevocationReason` data classes

All output is byte-identical to the Python, TypeScript, Rust, Swift, C#, Ruby, and MCP SDKs. 10 languages, one audit trail. Verified by shared test vectors at build time.

## Android Integration

The SDK uses only `java.security.MessageDigest` and `javax.crypto.Mac` -- both available on Android API 1+. No native libraries, no platform-specific code, no network permissions required for local witnessing.

```kotlin
// In your Android ViewModel or Repository
val witness = WitnessClient(
    WitnessConfig(
        tenantId = "YOUR_TENANT_ID",
        clearingLevel = 2,  // Strip prompt/response hashes for mobile
        agentId = "android-assistant",
    )
)

// Witness on-device inference (Gemini Nano, MediaPipe, etc.)
val result = witness.wrap(
    prompt = userQuery,
    response = modelOutput,
    modelId = "gemini-nano",
    provider = "on-device",
)
```

## Clearing Levels

| Level | What Reaches the Ledger | Use Case |
|-------|------------------------|----------|
| 0 | Everything including raw text | Analytics, internal |
| 1 | Hashed prompts/responses, model ID, factors | Standard compliance |
| 2 | Factors and metadata only, no content hashes | Sensitive workloads |
| 3 | Factors only, model ID hashed | Classified environments |

## Verify Any Anchor

No SDK needed. No vendor dependency. Works on any machine:

```bash
echo -n "WITNESS:DEMO_TENANT:AI-INF.1:1:1:0:1774800000000" | sha256sum | cut -c1-12
# Produces a 12-character fingerprint. Compare it to the anchor. If it matches, the anchor is real.
```

Or verify in your browser at [swt3.ai/verify](https://swt3.ai/verify).

## What is an SWT3 Witness Anchor?

```
SWT3-E-CLOUD-AI-AIINF1-PASS-1773316622-96b7d56c0245
     |    |    |    |     |       |          |
     |    |    |    |     |       |          +-- SHA-256 fingerprint (12 hex)
     |    |    |    |     |       +------------- Unix epoch (seconds)
     |    |    |    |     +--------------------- Verdict
     |    |    |    +--------------------------- Procedure ID
     |    |    +-------------------------------- Domain (AI)
     |    +------------------------------------- Cloud provider
     +----------------------------------------- Deployment tier
```

The fingerprint is computed from `SHA256("WITNESS:{tenant}:{procedure}:{fa}:{fb}:{fc}:{ts_ms}")`. This formula is locked and identical across all 11 SDK languages.

## Run the Demo

```bash
./gradlew run
```

## Run Tests

```bash
./gradlew test
```

10 tests validate fingerprint parity, HMAC signing, and SHA-256 hashing against the canonical test vectors shared across all SDK languages.

## Regulatory Coverage

300 procedures across 10 namespaces. 189 regulatory frameworks including EU AI Act, NIST AI RMF, CMMC, SR 11-7, ISO 42001, GDPR, and OWASP.

## Resources

- [SDK Documentation](https://sovereign.tenova.io/docs/) -- quickstart, provider matrix, API reference
- [UCT™ Registry](https://swt3.ai/registry) -- 300 procedures, searchable
- [Public Verifier](https://swt3.ai/verify) -- verify any anchor in your browser
- [Assessor Hot Sheet](https://sovereign.tenova.io/guides/assessor-hot-sheet.html) -- 2-page printable to hand your auditor during assessment meetings
- [All 330 Guides](https://sovereign.tenova.io/guides/) -- regulatory crosswalks, assessor walkthroughs, integration guides

## License

Apache 2.0. Verification is free, forever.

Copyright (c) 2026 Tenable Nova LLC. Patent pending.

---
SWT3, swt3-ai, TeNova, Axiom Sovereign Engine, UCT, and Sovereign Score are trademarks of Tenable Nova LLC.
