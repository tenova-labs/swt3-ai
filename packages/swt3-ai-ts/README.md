Witness your AI. Prove it followed the rules. Cryptographic accountability for every inference, tool call, and resource access.

[![npm](https://img.shields.io/npm/v/@tenova/swt3-ai)](https://www.npmjs.com/package/@tenova/swt3-ai)
[![Downloads](https://img.shields.io/npm/dm/@tenova/swt3-ai)](https://www.npmjs.com/package/@tenova/swt3-ai)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/tenova-labs/swt3-ai/blob/main/LICENSE)
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.tenova%2Fswt3--witness-blue)](https://www.npmjs.com/package/@tenova/swt3-mcp)

# @tenova/swt3-ai

**SWT3™ AI Witness SDK for TypeScript**: tamper-proof evidence that your AI is doing what you say it does. Every inference hashed. Every tool call recorded. Every resource access checked against scope. No prompts or responses ever leave your infrastructure.

Works with OpenAI, Anthropic, AWS Bedrock, Vercel AI SDK, xAI (Grok), Fireworks AI, HuggingFace TGI, LangChain.js, LiteLLM Proxy, and any OpenAI-compatible endpoint (vLLM, Ollama, Azure, Llama.cpp).

EU AI Act GPAI transparency obligations enforce **August 2, 2026**. High-risk enforcement follows **December 2, 2027**. This SDK gives you the evidence chain for both.

> **Protocol Spec:** [swt3.ai/spec](https://swt3.ai/spec) | **Registry:** [swt3.ai/registry](https://swt3.ai/registry) | **Verify:** [swt3.ai/verify](https://swt3.ai/verify)

---

## v8.7.0 -- Model Continuity + Registry Sync

Hosted AI models have finite lifetimes. Providers publish deprecation schedules and retire model versions on fixed dates, and several widely used hosted models are being retired in early 2027. Every affected workload has to move to a replacement. Months later, a reviewer will ask which model produced a given decision, when the model changed, and whether the replacement was validated before it went live. Deployment logs answer part of that, but they are written and stored by the party being reviewed, and they rarely record how many workflows depended on the old model or what validation preceded the cutover.

v8.7.0 adds a model transition helper that records a model replacement as two linked anchors: AI-DECOM.1 for the model taken out of service and AI-RECOMM.1 for the replacement, sharing one cycle ID. It uses existing procedures and the locked fingerprint formula, so the anchors verify with every SDK.

It is a record-only call. You switch models in your own code and report what happened; the SDK does not route, intercept, or block any traffic. An incomplete migration or validation is recorded as-is, so the evidence reflects what actually happened.

### Why This Matters

**For engineering teams migrating models:** one call at cutover records the retired model, the replacement, how many call sites or workflows were migrated, and the validation performed, linked as one event. Inside a chain block, several transitions in the same programme of work share the chain's cycle ID. Both anchors are always recorded together, even when probabilistic sampling is enabled.

**For model risk and vendor review teams:** bank and enterprise vendor questionnaires ask which underlying models a service uses and how model changes are managed. The transition anchors give a dated, independently verifiable record of each change and the validation behind it, which can be compared with the organization's own release records.

**For AI insurance and certification reviews:** change accountability and pre-deployment testing appear in AI agent standards such as AIUC-1 (controls E004 and C002). The [AIUC-1 crosswalk](https://sovereign.tenova.io/guides/aiuc-1-crosswalk.html) maps these and other controls to SWT3 procedures. It is published in the UCT Registry and will be included in the SDK-bundled crosswalk data in a later release.

### New SDK Method

| Method | What it records | Procedures |
|--------|-----------------|------------|
| `witnessModelTransition()` | A model replacement as linked decommission and re-commission anchors | AI-DECOM.1, AI-RECOMM.1 |

```typescript
import { Witness } from "@tenova/swt3-ai";

const witness = new Witness({
  endpoint: "https://your-instance.example.com/api/v1/witness",
  apiKey: "axm_your_key",
  tenantId: "PROD",
});

const receipt = witness.witnessModelTransition({
  fromModel: "model-a-2025",         // model taken out of service
  toModel: "model-b-2026",           // replacement
  dependenciesMapped: 12,            // call sites or workflows that used the old model
  dependenciesResolved: 12,          // of those, how many were migrated
  checksRequired: 8,                 // validation checks required before cutover
  checksPassed: 8,                   // checks that passed
  validationMode: "shadow_mode",     // full_validation | shadow_mode | limited_scope
  reason: "provider_retirement",     // provider_retirement | upgrade | cost | performance | other
});
console.log(receipt.cycleId);        // shared by receipt.decommission and receipt.recommission
// -> AI-DECOM.1 + AI-RECOMM.1 anchors
```

### Also in This Release

- Model transition helper: `witness_model_transition()` (Python) and `witnessModelTransition()` (TypeScript), with a `ModelTransitionReceipt` and `MODEL_TRANSITION_REASONS`
- 4 new cross-language fingerprint vectors for model transitions (98 total)
- UCT Registry sync: AI-TASK.1 and NHI-EXPIRE.1 registered; SDK procedure catalogs aligned with the registry (189 SDK procedures), with parity tests that fail if they drift
- AI-TOOL.1 registry factor definitions corrected to match what the SDKs record (no fingerprint or SDK behavior change)
- AIUC-1 added to the public crosswalk registry
- 304 procedures and 194 frameworks in the public registry, 11 SDK languages
- Guide: [Model Retirement Continuity](https://sovereign.tenova.io/guides/model-retirement-continuity.html)

### Fixed in This Release

- **Loading in Node.js:** versions 8.3.0 to 8.6.0 could not be imported in Node.js (`ERR_MODULE_NOT_FOUND`) because of extensionless relative imports. Fixed, with a test that compiles the package and loads it in a separate plain Node.js process, outside the test runner.
- **Local mode and other calls in plain Node.js:** `new Witness({})` (local mode, no API key) and several other calls threw `ReferenceError: require is not defined` outside a test runner: `beginTask()`, `Witness.hashModelFile()`, sampling below 1.0, `loadGateConfig()`, the OpenTelemetry exporter, `witnessOrchestrationTopology()`, `witnessContextWindow()`, and `exportEvidence()`. This also affected 8.2.0. Fixed.
- **Reported versions:** evidence bundles recorded `sdkVersion` 0.6.1, and the `swt3` CLI and `swt3 doctor` showed 0.5.2 or 0.6.1. All now report the installed package version.
- If you are on 8.2.0 to 8.6.0, upgrade: `npm install @tenova/swt3-ai@8.7.0`.

---

## v8.6.0 -- FIN Vertical Activation + 4 New Adapters

Financial services AI is in production without a compliance evidence chain. Banks are deploying credit decisioning models under SR 11-7. Insurance companies are running suitability algorithms under state-level NAIC model bulletins. Payment agents are executing autonomous transactions through x402 and Stripe. In every case, when the model output triggers an adverse action notice or breaches a risk limit, there is no cryptographic record of what the model's score was, what threshold it was measured against, or which limit type was checked. The regulator asks "was the applicant's score above your adverse action threshold?" and the team scrambles to reconstruct the answer from application logs.

v8.6.0 activates the FIN namespace with two seed primitives that capture what no existing AI procedure can express: the adverse action threshold comparison and the autonomous execution limit gate.

FIN-ADV.1 witnesses the adverse action decision point -- the moment an AI model's output is compared against the institution's threshold for a credit, insurance, suitability, lending, or underwriting decision. When the CFPB examiner or MAS inspector asks "did your model's output meet the adverse action threshold for this applicant?" the anchor has the answer, cryptographically bound to the timestamp.

FIN-EXEC.1 witnesses the pre-execution limit check -- whether an autonomous agent's proposed trade, payment, or action was evaluated against defined risk limits before execution. When the SEC asks "was your trading algorithm's concentration checked before that block trade?" the anchor proves the check happened and what the outcome was.

Both procedures are crosswalked to SR 11-7, SR 26-2, CFPB-2026-03, MAS AI Guidelines, FSB Sound Practices, BSA-AML-AI, SEC-AI-DISC, and AGENTIC-PAYMENT.

### Why This Matters

**For model risk management teams:** `witnessAdverseAction()` is the first evidence primitive that binds an AI credit/lending/insurance decision to its regulatory threshold in a single anchor. SR 11-7 requires effective challenge of model outputs. CFPB enforcement actions cite inadequate adverse action notice documentation. The witness anchor captures the decision context as an independently verifiable record. When the OCC examiner reviews your model risk inventory and asks "show me evidence that Model X's adverse action threshold was enforced on this date," the anchor chain answers the question without requiring access to your production systems.

**For algorithmic trading and payment platform teams:** `witnessExecutionGate()` captures the pre-execution limit check as a verifiable record. The witness anchor records that the check happened, what the outcome was, and which regulatory dimension was evaluated. When a payment agent executes an autonomous transaction, the anchor records whether the risk gate was enforced -- before the transaction posted, not after.

**For compliance officers mapping frameworks:** Both procedures arrive pre-crosswalked to 8 regulatory frameworks. SR 11-7 and SR 26-2 for banking. CFPB-2026-03 for fair lending. MAS AI Guidelines and FSB Sound Practices for APAC and global. BSA-AML-AI for anti-money laundering. SEC-AI-DISC for securities. AGENTIC-PAYMENT for the emerging agent payment rail ecosystem. The crosswalk means your existing framework assessment automatically picks up FIN coverage without manual mapping.

**For TypeScript teams:** This release adds four new adapters, closing the parity gap with Python. LangChain.js callback handler (`createLangChainHandler()`) witnesses every LLM call in your LangChain.js pipeline -- same duck-typed approach as the Python adapter, no `@langchain/core` dependency required. LiteLLM Proxy adapter (`wrapLiteLLMProxy()`) tags records from your LiteLLM gateway. Fireworks AI and HuggingFace TGI round out the inference provider coverage. TypeScript now has 33 adapters.

### New Procedures

| Procedure | What it records | Method |
|-----------|----------------|--------|
| FIN-ADV.1 | Adverse action / suitability decision | `witnessAdverseAction()` |
| FIN-EXEC.1 | Autonomous execution gate check | `witnessExecutionGate()` |

```typescript
import { Witness } from "@tenova/swt3-ai";

const witness = new Witness({ endpoint: "https://your-instance.example.com/api/v1/witness", apiKey: "axm_your_key", tenantId: "PROD" });

// Adverse action: prove the model met the threshold
witness.witnessAdverseAction({
  decisionScore: 0.75,
  decisionCategory: "credit",
  adverseActionThreshold: 0.70,
  modelId: "credit-score-v3.2",
  applicantHash: "sha256:9f4a...",
  regulationRef: "ECOA",
  explanationMethod: "SHAP",
});
// -> FIN-ADV.1 anchor

// Execution gate: prove the trade was within limits
witness.witnessExecutionGate({
  observedValue: 500000,
  limitType: "volume",
  executionLimit: 1000000,
  modelId: "algo-trade-v2.1",
  instrumentHash: "sha256:3b7c...",
  venue: "NYSE",
  algoId: "VWAP-LARGE-CAP",
});
// -> FIN-EXEC.1 anchor
```

### New Adapters

| Provider | Function | Detection |
|----------|----------|-----------|
| Fireworks AI | `witness.wrap(client)` | Auto-detected (`fireworks.ai` in baseURL) |
| HuggingFace TGI | `witness.wrapTgi(client)` | Explicit (port 8080 too generic) |
| LangChain.js | `witness.createLangChainHandler()` | Callback handler (parity port from Python) |
| LiteLLM Proxy | `witness.wrapLiteLLMProxy(client)` | Explicit (port 4000 too generic) |

```typescript
import OpenAI from "openai";
import { Witness } from "@tenova/swt3-ai";

const witness = new Witness({ endpoint: "https://your-instance.example.com/api/v1/witness", apiKey: "axm_your_key", tenantId: "PROD" });

// Fireworks AI: auto-detected via witness.wrap()
const fw = witness.wrap(new OpenAI({
  baseURL: "https://api.fireworks.ai/inference/v1",
  apiKey: "fw_...",
})) as OpenAI;

// TGI: explicit wrap (self-hosted)
const tgi = witness.wrapTgi(new OpenAI({
  baseURL: "http://localhost:8080/v1",
  apiKey: "na",
})) as OpenAI;

// LangChain.js: callback handler
const handler = witness.createLangChainHandler();
// Pass to any LangChain.js Runnable: { callbacks: [handler] }

// LiteLLM Proxy: explicit wrap
const litellm = witness.wrapLiteLLMProxy(new OpenAI({
  baseURL: "http://localhost:4000/v1",
  apiKey: "sk-...",
})) as OpenAI;
```

### Also in This Release

- FIN namespace activated with 2 seed primitives (FIN-ADV.1, FIN-EXEC.1)
- 8 new FIN fingerprint test vectors with cross-language parity (94 total, 111 conformance vectors)
- 4 new TypeScript adapters: Fireworks AI, HuggingFace TGI, LangChain.js, LiteLLM Proxy
- Convenience methods on Witness class: `wrapVllm()`, `wrapTgi()`, `wrapLiteLLMProxy()`, `createLangChainHandler()`
- 302 procedures, 193 frameworks, 33 TypeScript adapters, 11 SDK languages

---

## v8.5.0 -- Healthcare Accountability, Independent Evaluation + Incident Response

Five evidence gaps closed in one release, spanning clinical AI, safety evaluation, incident response, and orbital compute.

Healthcare AI is in production at scale with no accountability chain. 92% of US hospitals use AI-assisted diagnostics. The Joint Commission's RUAIH standard launched in January 2026. National health services are spending billions on clinical AI. When a diagnostic model's confidence drops below the clinical threshold, or a drug interaction check fails, there is no cryptographic record binding the AI output to the clinician who accepted responsibility for it. v8.5.0 activates the healthcare namespace (HCF) with two procedures that capture what no existing AI- procedure can express: the clinical confidence threshold comparison and the prescription safety checkpoint.

The EU AI Act's December 2027 high-risk deadline is driving demand for independent safety evaluations -- but AI-REDTEAM.1 (internal campaigns) cannot distinguish between a team testing its own model and an accredited conformity assessment body performing an independent evaluation. AI-REDTEAM.2 makes evaluator independence a first-class factor.

Incident notification clocks are fragmenting across jurisdictions. CRA requires 24 hours. GDPR and the NY RAISE Act require 72 hours. Vietnam's AI Law requires 5 and 15 days. When one incident spans multiple jurisdictions, providing verifiable evidence that you met every deadline requires per-stage, per-jurisdiction records. AI-INCIDENT.2 records each stage of the response timeline with hours-elapsed against the regulatory clock.

And AI inference is moving off-planet. Low-earth orbit constellations now number 7,000+ active satellites. The FCC approved AI processing on orbital infrastructure in 2026 (DA 26-1273). When a model runs inference in LEO, the Outer Space Treaty Art. VIII says the flag state has jurisdiction -- but no evidence system records which orbital regime, which communication state, and which flag state applied at the time of inference. AI-ORBIT.1 does.

### Why This Matters

**For healthcare platform teams:** `witnessDiagnosticAccountability()` is the first evidence primitive that binds an AI diagnostic output to its clinical accountability chain in a single anchor. It records the confidence threshold required by clinical protocol, the model's actual confidence, and whether the recommendation matched ground truth -- all linked to a hashed clinician credential. When the Joint Commission surveyor asks "was the AI confidence above your protocol threshold for this patient?" the anchor has the answer. `witnessPrescriptionSafety()` does the same for medication workflows: drug interaction checks executed, contraindications detected, clinician overrides documented. These are not generic "audit" records. They are healthcare-specific evidence types with factor schemas designed around 21 CFR Part 11, JCAHO NPSG.03.05.01, and FDA CDS Guidance.

**For assessment bodies:** `witnessIndependentEval()` distinguishes internal red teams from accredited third-party evaluations as a first-class factor. When regulators review GPAI Code of Practice compliance, the independence level of the evaluator is the question -- not whether testing happened, but who did it. The factor schema encodes four levels: internal, external contracted, accredited third party, and regulatory body. The test probe count and critical findings are recorded alongside the independence level, creating a single anchor that answers "who tested it, how thoroughly, and what did they find."

**For incident response teams:** `witnessIncidentClock()` turns incident notification deadlines into verifiable evidence. Each stage of the response timeline -- detection, containment, notification, root cause, remediation, closure -- gets its own anchor with hours-elapsed against the jurisdiction-specific deadline. One incident, six stages, three jurisdictions, eighteen anchors. All independently verifiable. Built-in regulatory clock targets: CRA 24h, RAISE/CIRCIA/GDPR 72h, Vietnam 5-day and 15-day. When the CISO reports "we notified the supervisory authority within 18 hours of detection against a 24-hour CRA deadline," the anchor chain provides verifiable evidence of compliance.

**For space and satellite operators:** `witnessOrbitalCompute()` records the orbital regime (LEO sub-600km, LEO 600km+, MEO, GEO, cislunar, deep space), communication state (ground contact, autonomous ops, inter-satellite link, relay, store-and-forward), and flag state jurisdiction as an ISO 3166-1 numeric code. When inference runs during an autonomous operations window with no ground contact, the anchor records that the model operated without real-time human oversight -- and which nation-state bears regulatory responsibility under the Outer Space Treaty. A flag state code of 0 (undeclared) will FAIL, because ungoverned orbital AI is exactly the gap this procedure exists to close.

**HCF-PRIV.1 retired to crosswalk.** PHI access authorization maps cleanly to AI-ACC.1 + AI-CONSENT.1 and does not require a dedicated procedure. The HIPAA-CFR crosswalk covers the mapping. This demonstrates that namespace activation is earned by factor schema distinctiveness, not demand alone.

### New Procedures

| Procedure | What it records | Method |
|-----------|----------------|--------|
| HCF-DX.1 | Diagnostic accountability | `witnessDiagnosticAccountability()` |
| HCF-RX.1 | Prescription safety | `witnessPrescriptionSafety()` |
| AI-REDTEAM.2 | Independent safety evaluation | `witnessIndependentEval()` |
| AI-INCIDENT.2 | Incident response clock | `witnessIncidentClock()` |
| AI-ORBIT.1 | Orbital compute attestation | `witnessOrbitalCompute()` |

```typescript
import { Witness } from "@tenova/swt3-ai";

const witness = new Witness({ endpoint: "https://your-instance.example.com/api/v1/witness", apiKey: "axm_your_key", tenantId: "PROD" });

// Diagnostic accountability: bind AI output to clinician
witness.witnessDiagnosticAccountability({
  confidenceThreshold: 920,     // protocol requires 0.920
  modelConfidence: 945,         // model output 0.945
  groundTruthMatch: "matched",  // clinician confirmed
  clinicianHash: "sha256:7f3a...",
  diagnosisCode: "J18.9",       // ICD-10
  modelVersion: "clinical-dx-v2.1",
});
// -> HCF-DX.1 anchor

// Prescription safety: document the drug interaction checkpoint
witness.witnessPrescriptionSafety({
  interactionChecksRequired: 5,
  interactionChecksPassed: 5,
  contraindicationFlag: "none",
  clinicianHash: "sha256:9b2c...",
  formularyId: "FORMULARY-2026-Q4",
});
// -> HCF-RX.1 anchor

// Independent evaluation: record who did the safety assessment
witness.witnessIndependentEval({
  independenceLevel: "accredited_third_party",
  totalTestProbes: 500,
  criticalFindings: 3,
  evaluatorId: "NB-EVAL-2026-001",
  evaluationFramework: "GPAI Code of Practice",
  reportHash: "sha256:a1b2c3...",
});
// -> AI-REDTEAM.2 anchor

// Incident clock: prove you met the CRA 24-hour deadline
witness.witnessIncidentClock({
  clockEvent: "notification",
  hoursSinceDetection: 18,
  regulatoryClockHours: 24,
  incidentId: "INC-2026-0847",
  regulation: "EU CRA Art. 14",
  authority: "ENISA",
});
// -> AI-INCIDENT.2 anchor

// Orbital compute: record jurisdiction for off-planet inference
witness.witnessOrbitalCompute({
  orbitalRegime: "LEO_sub600",
  communicationState: "autonomous_ops",
  flagStateNumeric: 840,         // US (ISO 3166-1)
  noradId: "58472",
  constellationId: "LEO-CONSTELLATION-6",
  operator: "OPERATOR-US-LEO",
});
// -> AI-ORBIT.1 anchor
```

### Also in This Release

- HCF namespace activated (2 of 3 procedures; HCF-PRIV.1 retired to crosswalk)
- 2 new HCF type code tables (GROUND_TRUTH_MATCH_CODES, CONTRAINDICATION_CODES)
- 5 new code tables for orbital, independence, and incident clock factors
- 86 fingerprint test vectors (cross-language parity), 103 total conformance vectors
- 300 procedures, 189 frameworks, 423 compliance guides, 37 adapters, 11 SDK languages

---

## v8.4.0 -- Confidential Compute, Routing Governance + Agent Payments

Three AI infrastructure shifts landed in production simultaneously, and none of them had an audit trail.

Confidential computing went live. OpenAI shipped Private Inference alpha on November 25 -- the TEE attestation proves the hardware environment was sealed, but nothing binds that proof to what the model actually did inside. `witnessTeeAttestation()` closes that gap. It records the TEE type (SEV-SNP, TDX, CCA, H100 Confidential Computing, Nitro Enclaves, SGX), whether the attestation report was cryptographically verified, and the enclave policy version.

Model routing is an ungoverned decision layer. IBM reports 1,600 agents per enterprise and 70% cannot govern them. `witnessRoutingDecision()` captures the candidate pool size, selection criteria, and cost ratio. Agents are spending money ($50M via x402 in nine months). `witnessPaymentAuthorization()` records the delegation depth, budget compliance, and cumulative spend ratio. And 60% of training data is now synthetic. `witnessSyntheticData()` records the synthetic fraction, generation depth, and contamination checks.

### New Procedures

| Procedure | What it records | Method |
|-----------|----------------|--------|
| AI-TEE.1 | TEE attestation verification | `witnessTeeAttestation()` |
| AI-ROUTE.2 | Model routing decisions | `witnessRoutingDecision()` |
| AI-FIN.2 | Agent payment authorization | `witnessPaymentAuthorization()` |
| AI-DATA.5 | Synthetic data provenance | `witnessSyntheticData()` |

```typescript
import { Witness } from "@tenova/swt3-ai";

const witness = new Witness({ endpoint: "https://your-instance.example.com/api/v1/witness", apiKey: "axm_your_key", tenantId: "PROD" });

// Confidential computing: prove the enclave was sealed
witness.witnessTeeAttestation({
  teeType: "sev_snp",
  attestationVerified: true,
  policyVersion: 3,
  modelId: "gpt-4o-private",
  attestationHash: "a1b2c3...",
  enclaveMeasurement: "MRTD:0x...",
});

// Routing governance: record why this model was selected
witness.witnessRoutingDecision({
  candidateCount: 5,
  routingCriteria: "compliance",
  costRatio: 1400,
  modelId: "claude-sonnet-4-6",
  queryClassification: "safety-critical",
  candidates: ["gpt-4o", "claude-sonnet-4-6", "gemini-2.0", "llama-4", "mistral-large"],
});

// Agent payments: trace the authorization chain
witness.witnessPaymentAuthorization({
  authorizationDepth: 2,
  withinBudget: true,
  spendRatio: 450,
  modelId: "payment-agent-v3",
  budgetCeiling: 10000.0,
  cumulativeSpend: 4500.0,
  authorizationChain: ["cfo@acme.com", "procurement-agent-v2"],
  currency: "USD",
  paymentMethod: "x402",
});

// Synthetic data: document the training mix
witness.witnessSyntheticData({
  syntheticFraction: 600,
  maxGenerationDepth: 2,
  contaminationCheck: "clean",
  modelId: "training-pipeline-v7",
  datasetId: "ds-2026-q4",
  generatorModel: "gpt-4o",
  totalSamples: 100000,
  syntheticSamples: 60000,
});
```

### New Adapters

Two new adapters join the 35 existing ones. Both are thin wrappers over the OpenAI proxy -- zero new dependencies.

**OpenRouter** -- auto-detected when `baseURL` contains `api.openrouter.ai`:

```typescript
import OpenAI from "openai";
import { Witness } from "@tenova/swt3-ai";

const witness = new Witness({ endpoint: "https://your-instance.example.com/api/v1/witness", apiKey: "axm_your_key", tenantId: "PROD" });
const client = new OpenAI({ baseURL: "https://api.openrouter.ai/v1", apiKey: "sk-or-..." });
const witnessed = witness.wrap(client); // auto-detects OpenRouter, provider="openrouter"
```

**xAI Grok** -- auto-detected when `baseURL` hostname is `api.x.ai`:

```typescript
const client = new OpenAI({ baseURL: "https://api.x.ai/v1", apiKey: "xai-..." });
const witnessed = witness.wrap(client); // auto-detects xAI, provider="xai"
```

### Also in This Release

- 196 frameworks in crosswalks (7 new vendor crosswalks)
- infra-witness GHCR first publish at v8.4.0 (multi-arch amd64+arm64)
- 4 new fingerprint test vectors (81 total)

---

## v8.3.0 -- Task Outcome Attestation + 189-Framework Crosswalk Engine

Two things happened this release that change how platform teams think about AI governance.

**First: the crosswalk engine grew from 58 frameworks to 189.** Every major regulatory framework that touches AI -- from EU AI Act and NIST AI RMF to DORA, FSB Sound Practices, CFTC Know-Your-Agent, NERC CIP, and 3GPP Release 19 -- now has machine-readable procedure mappings in the SDK's bundled `crosswalks.json`. When your platform team asks "which of our witness procedures satisfy DORA Article 11?" the answer is a local JSON lookup. No network call. No manual spreadsheet.

This matters because platform engineers building multi-tenant AI systems need to map one set of witness procedures to whatever framework their customer's auditor cares about. A fintech customer needs SR 11-7 coverage. A defense contractor needs CMMC. A European insurer needs EU AI Act plus DORA. With 189 frameworks in one crosswalk file, your governance layer handles all of them without per-customer configuration.

**Second: AI-TASK.1 (Task Outcome Attestation).** The AI billing model is shifting from token-based to task-based pricing. When providers charge per "task," sub-inferences become invisible, retries disappear from billing records, and cost reconciliation becomes guesswork. AI-TASK.1 witnesses composite tasks and cryptographically binds the declared outcome to the evidence chain of every constituent step via a Merkle rollup.

```typescript
import { Witness } from "@tenova/swt3-ai";
import OpenAI from "openai";

const witness = new Witness({ endpoint: "https://sovereign.tenova.io", apiKey: "axm_live_..." });
const client = witness.wrap(new OpenAI()) as OpenAI;

// Callback pattern (recommended)
const receipt = await witness.task("loan-underwriting", { taskType: "workflow" }, async (task) => {
  // Every inference inside the callback is automatically captured as a step
  const r1 = await client.chat.completions.create({ model: "gpt-4o", messages: [...] });
  const r2 = await client.chat.completions.create({ model: "gpt-4o", messages: [...] });

  task.declareCost({ declared: 0.0042, source: "sdk_estimated" });
  task.markStepsComplete(); // AI work done; exceptions after this = "partial" not "abandoned"
  task.declareOutcome("approved: DTI 32%, LTV 78%");
});

// receipt.merkleRoot cryptographically binds all step fingerprints
// receipt.taskId is deterministic: SHA-256("TASK:{tenant}:{chain}:{ts}")[:16]

// Manual pattern (for cross-system flows)
const task = witness.beginTask("fraud-detection", { taskType: "agent_loop" });
task.addStep({ fingerprint: "a1b2c3d4e5f6" }); // from external system
task.addStep({ fingerprint: "f6e5d4c3b2a1" });
task.declareCost({ declared: 0.015, source: "provider_api" });
const manualReceipt = await task.complete();
```

9 task types, 5 outcome codes, 4 cost source trust levels. Clearing levels strip progressively: level 2 keeps only factors + merkle_root; level 3 keeps factors only. 65 tests across Python and TypeScript ensure cross-language parity.

**Also in this release:** Vendor model crosswalks for Google Gemma, Meta Llama, Apple Intelligence, Tencent Hunyuan, and Huawei Pangu. 423 compliance guides.

### Container Governance

Your model does not run in the air. It runs inside a container, behind a sandbox policy, on specific hardware, with an image somebody built from a base layer somebody else published. Every one of those layers is a governance decision that happened before inference. SWT3 now witnesses them.

Two calls cover the most common container governance scenarios:

```typescript
import { Witness } from "@tenova/swt3-ai";

const witness = new Witness({ endpoint: "https://sovereign.tenova.io", apiKey: "axm_live_..." });

// 1. Witness that the sandbox policy was enforced during this observation window.
//    Works with gVisor, Kata, Firecracker, OpenShell, WASM -- any OCSF-compatible runtime.
witness.witnessRuntimeContainment({
  runtimeType: "gvisor",                     // which sandbox
  policyHash: "sha256:e5f6a7b8...",          // hash of the active policy file
  violationCount: 0,                         // violations observed in this window
  observationWindowMs: 3_600_000,            // 1 hour
  ocsfEventCount: 14_208,                    // total events the sandbox processed
});
// -> SWT3 anchor for AI-SHELL.1 (Runtime Containment Attestation)

// 2. Witness what hardware the model is actually running on.
//    Call once at service startup, not per-inference. Auto-detects GPUs.
witness.witnessHardware();
// -> SWT3 anchor for AI-HW.1 (Declared Hardware Interface)
//    Records accelerator count, topology, silicon vendor.
//    If you declared "8x H100 NVL" in your deployment spec, this proves it.
```

Each call produces an SWT3 anchor that lands in the same ledger and Merkle tree as your inference witnesses. Your Vercel AI SDK integration wraps the model call. These calls wrap the container. When your compliance team exports a posture report, the sandbox enforcement and hardware attestation appear alongside the model decisions -- one evidence chain from container to inference.

**Why this exists:** Regulators are starting to ask about the runtime, not just the model. EU AI Act Article 15 requires cybersecurity measures proportionate to risk, which includes container isolation. The revised Product Liability Directive treats the software that shipped your model as part of the product. SOC 2 CC6.1 expects logical access controls around processing infrastructure. These are not hypothetical requirements -- they are live or enforceable within 12 months.

| Procedure | What it records | Method |
|-----------|----------------|--------|
| `AI-SHELL.1` | Sandbox policy enforcement over an observation window | `witnessRuntimeContainment()` |
| `AI-HW.1` | GPU/accelerator topology and health at startup | `witnessHardware()` |
| `AI-GRD.1` | MCP Gateway allow/deny decisions | `witnessGuardrail()` |
| `HBOM-SBOM.1` | Container image SBOM and signing status | `witnessHardwareInventory()` |

For container orchestration events that happen outside your application code -- ECS task launches, Kubernetes pod scheduling, image pulls -- the [`swt3-infra-witness`](https://github.com/tenova-labs/swt3-infra-witness) Go binary witnesses them from CloudTrail and audit logs without any SDK integration.

Full crosswalk: [Docker AI Governance Crosswalk](https://sovereign.tenova.io/guides/docker-ai-governance-crosswalk.html)

---

## v8.2.0 -- Terraform Enterprise Deployment

Enterprise AI governance has a last-mile problem. The SDK covers application code, but regulated infrastructure -- CloudTrail events, container orchestration, serverless functions -- requires a different deployment model. Teams running 50+ microservices cannot add `witness.wrap()` calls to every service. Platform engineers need Terraform modules, not code changes.

v8.2.0 closes this gap with 5 Terraform modules (AWS Lambda/ECS/EKS, Azure Function, GCP Cloud Function), a passive tail sidecar for log-based witnessing without SDK changes, Kustomize overlay for non-Helm injection, CloudWatch/Prometheus alarms, and 5 new CLI commands.

**Why this matters for TypeScript:** Your Vercel AI SDK integration wraps the model call. But your Next.js app runs on ECS behind an ALB, and those infrastructure events have no witness trail. Now a platform engineer runs `terraform apply` and every CloudTrail API call gets witnessed into the same Merkle tree as your TypeScript SDK anchors. The passive tail sidecar reads structured JSON logs from any container via shared volume mount -- no SDK import required. For teams building with the Vercel AI SDK, this means the inference is witnessed by `@tenova/swt3-ai`, the infrastructure is witnessed by Terraform modules, and the sidecar catches everything in between. One protocol, from `npm install` to `terraform apply`.

---

## v8.1.0 -- Hierarchical Milestone Merkle Trees

v8.0.0 put AI, infrastructure, and construction evidence into the same Merkle tree. v8.1.0 gives that tree hierarchical structure. A $12M commercial build has phases. A loan underwriting pipeline has stages. A battery manufacturing line has checkpoints. Flat daily Merkle roots cannot express "Phase 2 cannot begin until every milestone in Phase 1 has a passing attestation." Hierarchical milestone trees can.

The new three-tier architecture: **Structure > Phase > Milestone**. Each tier has its own domain-separated Merkle root. A single inclusion proof can verify that a specific witness anchor exists within a specific milestone, within a specific phase, within the overall structure -- three levels of cryptographic commitment in one proof.

**Why this matters for TypeScript:** Your AI agents don't make one decision -- they execute workflows. A Vercel AI SDK agent that processes an insurance claim has stages: intake, investigation, adjustment, settlement. A LangChain pipeline that onboards a customer has phases: identity verification, risk scoring, account provisioning. Flat daily Merkle roots treat every anchor as equal -- they cannot express "the risk model cannot score until identity verification passes." The new `MilestoneAccumulator` class models these phased processes natively. Each stage becomes a phase, each check becomes a milestone, and the phase gate enforces completion requirements cryptographically. When a regulator asks "prove that identity verification completed before the credit decision," the answer is a Merkle inclusion proof -- not a log query across three microservices.

```typescript
import { MilestoneAccumulator } from "@tenova/swt3-ai";

const acc = new MilestoneAccumulator("ST-building-7th-ave");

// Define phases
acc.addPhase("PH-foundation", { name: "Foundation", sequence: 1 });
acc.addPhase("PH-framing", { name: "Framing", sequence: 2 });

// Define milestones with required procedures
acc.addMilestone("MS-soil", "PH-foundation", {
  name: "Soil compaction test",
  requiredProcedures: ["CON-STR.1", "CON-ENV.1"],
});

// Add attestation leaves as evidence arrives
acc.addLeaf("MS-soil", { fingerprint: "a1b2c3d4e5f6", procedureId: "CON-STR.1", verdict: "PASS" });
acc.addLeaf("MS-soil", { fingerprint: "f6e5d4c3b2a1", procedureId: "CON-ENV.1", verdict: "PASS" });

// Phase gate check: can we move to framing?
const gate = acc.checkGate("PH-foundation");
// gate.passed = false -- MS-rebar still has missing procedures

// Structure root updates progressively as milestones complete
const root = acc.structureRoot; // SHA-256 of the full three-tier tree
```

**New in this release:**
- `MilestoneAccumulator` class (TypeScript + Python SDK parity)
- Three-tier Merkle hashing with domain-separated prefixes
- Phase-gate enforcement with emergency override and scope amendment support
- Multi-tier inclusion proofs (milestone > phase > structure)
- `swt3 exposure` CLI -- zero-network regulatory exposure calculator

---

## v8.0.0 -- Full Stack Governance

v8.0.0 is the release where SWT3 grows beyond AI inference into full stack governance. Your daily Merkle root now covers three evidence domains:

1. **AI inference** -- model decisions, guardrails, drift, robotics behavior (this SDK, AI namespace)
2. **Infrastructure** -- CloudTrail API calls witnessed by [`swt3-infra-witness`](https://github.com/tenova-labs/swt3-infra-witness), a zero-dependency Go binary (INF namespace)
3. **Construction** -- site safety, structural verification, inspections (CON [Construction] namespace, 5 new procedures)

300 procedures, 189 frameworks, 37 adapters, 11 SDK languages. Full details in the [Go SDK README](https://github.com/tenova-labs/swt3-ai-go#v080----full-stack-governance).

---

## What's New in v0.7.9

v0.7.8 brought six cloud-infrastructure adapters. v0.7.9 completes the developer ecosystem: the four platforms that teams deploy on every day -- Groq for speed, Together AI for open-weight hosting, DeepSeek for cost-effective reasoning, and Azure OpenAI for enterprise cloud -- now have native witness adapters with full auto-detection. Every adapter produces the same InferenceRecord format. An assessor reviewing your AI governance posture sees one unified evidence stream regardless of which providers your team chose.

**Why this matters for TypeScript:** The new adapters use the same ES6 Proxy wrapping pattern as the existing OpenAI and Anthropic adapters -- zero overhead, transparent pass-through, and the response object is always the exact same reference your code expects. `wrapGroq()` and `wrapTogether()` work with their native SDKs. `wrapDeepSeek()` and `wrapAzureOpenAI()` wrap the standard OpenAI client with provider-specific tagging. `witness.wrap()` auto-detects all four via constructor name or base URL -- your existing `witness.wrap(client)` call just works, even if you switch providers.

```typescript
// Groq -- native SDK or OpenAI-compatible
import Groq from "groq-sdk";
const client = witness.wrap(new Groq()) as Groq;  // auto-detected

// Together AI -- OpenAI SDK + together.xyz URL
import OpenAI from "openai";
const client = witness.wrap(new OpenAI({
  baseURL: "https://api.together.xyz/v1",
  apiKey: process.env.TOGETHER_API_KEY,
})) as OpenAI;  // auto-detected as "together" by URL

// DeepSeek -- R1 reasoning chains included in response hash
const client = witness.wrap(new OpenAI({
  baseURL: "https://api.deepseek.com",
  apiKey: process.env.DEEPSEEK_API_KEY,
})) as OpenAI;  // auto-detected as "deepseek"

// Azure OpenAI -- deployment names preserved as modelId
import { AzureOpenAI } from "openai";
const client = witness.wrap(new AzureOpenAI({ ... })) as AzureOpenAI;
```

| Adapter | Function | Provider Tag | Notes |
|---------|----------|-------------|-------|
| Groq | `wrapGroq` | `groq` | LPU inference with latency capture |
| Together AI | `wrapTogether` | `together` | Open-weight model serving |
| DeepSeek | `wrapDeepSeek` | `deepseek` | R1 reasoning chain witnessing |
| Azure OpenAI | `wrapAzureOpenAI` | `azure-openai` | Deployment name preservation, content filter detection |

New witnessing guides: [Anthropic Claude](https://sovereign.tenova.io/guides/anthropic-claude-compliance-witnessing.html) | [OpenAI GPT](https://sovereign.tenova.io/guides/openai-gpt-compliance-witnessing.html) | [Google Vertex/Gemini](https://sovereign.tenova.io/guides/google-vertex-gemini-compliance-witnessing.html) | [LangChain/LangGraph](https://sovereign.tenova.io/guides/langchain-langgraph-compliance-witnessing.html) | [DeepSeek](https://sovereign.tenova.io/guides/deepseek-gpai-compliance-witnessing.html) | [Groq](https://sovereign.tenova.io/guides/groq-compliance-witnessing.html)

**MCP integration:** The `@tenova/swt3-mcp` MCP server (75 tools, 189 frameworks) aggregates anchors from all 47 TypeScript and Python adapters. MCP-connected AI assistants (Claude Desktop, ChatGPT, Cursor) can query, verify, and export compliance evidence from any provider without leaving the conversation. v0.7.9 also syncs all MCP discovery files (`mcp.json`, `agent-card.json`, `llms.txt`, `server.json`) to report identical version numbers and counts -- agent crawlers and MCP registries see consistent metadata everywhere.

**Coverage:** 300 procedures | 189 frameworks | 423 compliance guides | 37 adapters | 18 CLI profiles

## What's New in v0.7.8

The three largest cloud AI platforms -- IBM watsonx, AWS Bedrock, and Mistral -- each added governance controls in 2026 but left a gap: their policy decisions produce logs that only live inside their own consoles. If you run Granite on watsonx AND Mistral on-prem AND Bedrock Guardrails for content filtering, you have three separate audit trails with no common evidence format. An assessor reviewing your AI governance posture has to log into three dashboards, export three report formats, and manually correlate timestamps. v0.7.8 closes that gap with four new inference adapters and two new governance decision adapters.

**Why this matters for TypeScript:** AWS Strands, Bedrock, and Mistral all have first-class TypeScript/JavaScript SDKs. The new adapters use ES6 Proxy wrapping -- the same zero-overhead pattern used by the existing OpenAI and Anthropic adapters. `wrapGranite()` wraps IBM's watsonx client, `wrapBedrockGuardrails()` wraps a boto3-style Bedrock client, `wrapStrands()` wraps a Strands Agent callable, and `wrapMistral()` wraps Mistral's chat interface. Every inference and policy decision gets a witness anchor in the same format as your existing adapters. When an auditor asks for a complete evidence trail across providers, you export one dataset instead of reconciling three vendor consoles.

```typescript
// IBM Granite via watsonx.ai
import { wrapGranite } from "@tenova/swt3-ai/adapters/granite";
const witnessed = wrapGranite(model, witness);
const response = await witnessed.generate({ input: "Summarize this document." });

// AWS Bedrock Guardrails -- witness policy decisions (AI-GRD.1)
import { wrapBedrockGuardrails } from "@tenova/swt3-ai/adapters/bedrock_guardrails";
const witnessed = wrapBedrockGuardrails(bedrockClient, witness);
const result = await witnessed.applyGuardrail({ guardrailIdentifier: "my-guardrail", ... });

// AWS Strands Agent -- witness agent invocations
import { wrapStrands } from "@tenova/swt3-ai/adapters/strands";
const witnessed = wrapStrands(agent, witness);
const result = await witnessed("What is the current account balance?");

// Mistral -- chat and streaming
import { wrapMistral } from "@tenova/swt3-ai/adapters/mistral";
const witnessed = wrapMistral(client, witness);
const response = await witnessed.chat.complete({ model: "mistral-large-latest", messages: [...] });
```

New adapters in v0.7.8:

| Provider | Adapter | What it witnesses |
|----------|---------|-------------------|
| IBM watsonx.ai | `wrapGranite(model, witness)` | `generate()`, `generateText()`, streaming |
| AWS Bedrock | `wrapBedrockGuardrails(client, witness)` | `applyGuardrail()` policy decisions (AI-GRD.1) |
| AWS Strands | `wrapStrands(agent, witness)` | Agent callable invocations (AI-INF.1) |
| Mistral AI | `wrapMistral(client, witness)` | `chat.complete()`, `chat.stream()`, async |
| NVIDIA NemoClaw | `NemoClawWitness` class | Policy engine decisions (AI-GRD.1) |
| NVIDIA ROSClaw | `ROSClawWitness` class | ROS 2 robotics audit log events |

**New procedures in v0.7.8:**

v0.7.8 also adds 4 procedures that address governance gaps no existing standard covers:

| Procedure | What it solves | Why it matters now |
|-----------|---------------|-------------------|
| `AI-DIST.2` Distillation Lineage Attestation | Records authorization status, generation depth, and adversarial extraction flags for model distillation chains | The White House NSTM-4 memo (April 2026) treats unauthorized distillation of American AI models as a national security concern. EU AI Act Art. 53 requires GPAI providers to document model derivation. No standard exists for proving that a model's weights were not derived from an adversarially extracted source. This procedure creates that proof. |
| `AI-FL.1` Federated Round Provenance | Records aggregation method, round number, and participating client count for each federated learning round | Cross-silo federated learning is deployed in production (healthcare drug discovery, cross-bank fraud detection) but has zero audit standards. No participant in an FL session can see what the other participants contributed. This procedure witnesses the governance envelope around each round without inspecting the gradients, preserving the privacy guarantee while closing the audit gap. |
| `AI-FL.2` Federated Session Admission | Records consent status, organization count, and data isolation verification for cross-org FL sessions | Under GDPR Art. 26, all participants in a cross-silo FL session are joint controllers who must have documented arrangements. But FL architecturally prevents any single party from seeing the others' data. This procedure records who was admitted, whether consent was verified, and whether data isolation was confirmed -- the evidence joint controllers need but FL alone cannot provide. |
| `AI-DATA.5` Synthetic Data Provenance | Records synthetic fraction, generation depth, and contamination check results for training datasets | When an AI model trains on the outputs of another AI model, the resulting weights contain recursive assumptions no human validated. This is "model collapse" and it is already happening at scale. EU AI Act Art. 10 requires documenting training data quality including synthetic components. This procedure answers the question every auditor will eventually ask: "How many generations of AI output are baked into your training set?" |

Guides: [Distillation Lineage Governance](https://sovereign.tenova.io/guides/distillation-lineage-governance-crosswalk.html) | [Federated Learning Governance](https://sovereign.tenova.io/guides/federated-learning-governance-crosswalk.html) | [Synthetic Data Provenance](https://sovereign.tenova.io/guides/synthetic-data-provenance-governance-crosswalk.html)

## What's New in v0.7.6

Five standards bodies published agent governance requirements in Q3-Q4 2026: NIST announced the AI Agent Interoperability Profile, FIDO Alliance launched the Agentic Authentication Working Group, the G7 published 50 minimum elements for AI SBOMs, Singapore updated its Agentic AI Governance Framework, and DORA entered its enforcement year for EU financial entities. Every one of these requires evidence that delegation chains are traceable, scope boundaries are monitored, and agents can be interrupted with a record of what happened.

v0.7.6 adds three procedures that close the last evidence gaps before these standards bodies publish their first normative outputs. Two new adapters bring robotics and NVIDIA NemoClaw into the witness ecosystem.

**Why this matters for TypeScript:** Vercel AI SDK agents, LangChain.js orchestrators, and MCP clients now have three new witness methods for the governance events regulators are converging on. `witnessDelegationChain()` records chain completeness across multi-agent handoffs. `witnessScopeBoundary()` records boundary enforcement reports. `witnessAgentInterrupt()` records kill switch events with full operational context. The NemoClaw adapter (`NemoClawWitness`) consumes NVIDIA policy engine decisions with the same passive pattern as `OpenShellWitness`.

```typescript
// Delegation chain: 5 hops, all linked, complete
witness.witnessDelegationChain({ chainLength: 5, orphanedHops: 0, chainStatus: "complete" });

// Scope boundary: 100 actions, 3 flagged out-of-scope, all blocked
witness.witnessScopeBoundary({ actionsAttempted: 100, outOfScopeActions: 3, boundaryResponse: "blocked" });

// Agent interrupt: human operator, 2 actions suspended, state preserved
witness.witnessAgentInterrupt({ triggerSource: "human_operator", actionsSuspended: 2 });

// NemoClaw adapter
import { NemoClawWitness } from "@tenova/swt3-ai/adapters/nemoclaw";
const ncw = new NemoClawWitness(witness);
ncw.processEvent({ request_type: "tool_request", decision: "deny", resource: "rm_rf" });
```

### 3 New Procedures

- **AI-DEL.3** (Delegation Chain Integrity): Records the operator's report of a delegation chain's completeness -- how many hops, how many orphaned references, and whether the chain is complete, partial, or broken. FIDO Trusted Delegation and NIST AI Agent Standards both require verifiable authorization chains.
- **AI-SAND.2** (Scope Boundary Attestation): Records what the operator's system reported about actions attempted versus actions flagged as out-of-scope. Singapore IMDA Agentic Framework requires bounding risk by controlling the scope of agent actions. The operator defines scope; SWT3 records whether it was respected.
- **AI-SAFE.2** (Agent Interrupt Witnessing): Records that an interrupt event occurred, who triggered it, how many actions were suspended, and whether agent state was preserved. AI-SAFE.1 proves the mechanism exists; AI-SAFE.2 proves it was used.

### 2 New Adapters

- **NemoClaw** (`@tenova/swt3-ai/adapters/nemoclaw`): Consumes NVIDIA NemoClaw policy engine decisions. Witnesses what NemoClaw allowed, denied, and which rule governed each decision. Same passive consumer pattern as OpenShell.
- **ROSClaw** (Python only): Consumes ROSClaw structured audit log entries from ROS 2 robotics environments. Zero ROS dependencies.

### New Crosswalks and Frameworks

- **G7 AI-SBOM** -- 50 minimum elements across 7 clusters mapped to 18 SWT3 procedures
- **DORA** -- 20 procedure mappings for EU financial entities, ECB AI-Cyber letter integrated
- **Singapore IMDA Agentic MGF** -- 24 procedure mappings across all 4 governance dimensions
- **NIST Agent Profile** -- framework template pre-mapped, ready for same-day population

### Updated Coverage

- 300 procedures across 10 namespaces
- 82 MCP tools, 423 compliance guides, 189 regulatory frameworks, 37 adapters
- [G7 AI-SBOM Crosswalk](https://sovereign.tenova.io/guides/g7-ai-sbom-minimum-elements-crosswalk.html) | [DORA + ECB Crosswalk](https://sovereign.tenova.io/guides/dora-ecb-ai-cyber-crosswalk.html)

## What's New in v0.7.4

NVIDIA shipped OpenShell to 120+ partners. Agent containment is now infrastructure. But containment without evidence is a black box -- an auditor cannot verify that a sandbox policy was enforced last Tuesday at 14:00 UTC by looking at enforcement logs alone. v0.7.4 adds runtime containment attestation (AI-SHELL.1), model distillation provenance (AI-DIST.1), MCP elicitation detection (AI-MCP.6), and incident lifecycle chains. Four governance gaps closed in one release.

**Why this matters for TypeScript:** `witnessRuntimeContainment()` produces cryptographic evidence from any OCSF-compatible sandbox -- OpenShell, gVisor, Kata, Firecracker, or WASM -- with zero SDK imports and zero vendor lock-in. The `OpenShellWitness` adapter consumes raw OCSF event streams in real time. `witnessDistillation()` records teacher-to-student lineage with ToS compliance. `witnessElicitation()` captures prompt boundary violations. `incidentChain()` returns an `IncidentChainBuilder` that links detection, containment, and resolution anchors into a single forensic sequence.

### 3 New Procedures

- **AI-SHELL.1** (Runtime Containment Attestation): Records that a sandboxed runtime enforced its containment policy during a specific observation window. Duck-typed: works with OpenShell, gVisor, Kata, Firecracker, WASM. [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html)
- **AI-DIST.1** (Distillation Provenance): Records teacher-to-student model lineage, distillation type (logit/feature/attention/data/hybrid), and ToS compliance status.
- **AI-MCP.6** (Elicitation Detection): Records prompt boundary violations via tool responses, consent status, scope violation type, and detection method.

### New SDK Methods

- `witnessRuntimeContainment()` -- runtime containment attestation with policy hash, violation count, observation window, OCSF event count
- `witnessDistillation()` -- distillation provenance with teacher/student identity and ToS tracking
- `witnessElicitation()` -- elicitation detection with consent and scope violation codes
- `incidentChain()` -- builder for multi-anchor incident lifecycle sequences
- `IncidentChainBuilder` class -- programmatic incident lifecycle with `detect()`, `contain()`, `mitigate()`, `resolve()`, `close()`
- `wrapJev()` adapter -- TypeSafe AI (Jev) Choice/Score/Noul witnessing
- `OpenShellWitness` adapter -- real-time OCSF event stream processing with automatic procedure mapping

### Updated Coverage

- 278 procedures across 10 namespaces (was 277)
- 82 MCP tools (was 74)
- 277 compliance guides
- [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html) -- runtime containment evidence for OpenShell, gVisor, Kata, Firecracker
- AI Insurance Evidence guide for underwriting conversations

## What's New in v0.7.3

A2A (Google's Agent-to-Agent protocol) has 150+ supporting organizations, all three hyperscalers, and a v1.0 stable specification under Linux Foundation governance. It has zero built-in audit trail. MCP OAuth adoption sits at 8.5% with 30+ CVEs filed in 60 days. v0.7.3 makes SWT3 the evidence layer for both agent communication protocols with dedicated procedures, lifecycle-aware adapters, and a new crosswalk CLI command.

**Why this matters for TypeScript:** TypeScript powers the MCP ecosystem, Vercel AI SDK, and most agent orchestrators. The upgraded `wrapA2A()` adapter auto-detects `createTask`/`getTask`/`cancelTask` methods and mints AI-A2A.1 anchors on every state transition. `witnessOauthTokenBinding()` provides confused deputy prevention evidence for MCP servers running behind OAuth proxies.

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

Two categories of AI infrastructure have no compliance evidence today: harness-layer governance and MCP server operations. The harness decides which agent runs, what context it sees, and whether the output ships -- but those decisions are invisible to auditors. MCP servers process thousands of tool calls with zero attestation. v0.7.2 closes both gaps: five new procedures for harness governance, and a Witness Middleware that adds cryptographic attestation to any MCP server with one function call.

### Witness Middleware for MCP Servers

The companion MCP package (`@tenova/swt3-mcp`) now exports `withSWT3(transport)` -- a transport-layer wrapper that auto-mints AI-TOOL.1 anchors for every tool call flowing through any MCP server. No code changes to tool handlers. The response is already on the wire before the witness fires, so it cannot block, fail, or slow down your tools.

**Why this matters for TypeScript:** TypeScript is the dominant language for MCP server implementations. Most MCP servers in production are TypeScript. The middleware means every existing TypeScript MCP server gains cryptographic attestation by adding two lines -- one import, one wrap. Anchors minted by the middleware use the same fingerprint formula as this SDK's `Witness` class, so they verify identically in the ledger. For teams running multiple MCP servers, the multi-tenant callback resolves which tenant each tool call belongs to from a single middleware instance.

```typescript
import { withSWT3 } from "@tenova/swt3-mcp/middleware";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

const transport = withSWT3(new StdioServerTransport(), {
  apiKey: process.env.SWT3_API_KEY,
  batchSize: 10,
  flushIntervalMs: 5000,
});
await server.connect(transport);
```

### Harness-Layer Governance (5 New Procedures)

The AI harness layer -- orchestration, delegation, context management, sandboxing, eval gates -- is the hottest infrastructure category in AI. 40% of enterprise apps will include AI agents by end of 2026, yet nobody does cryptographic attestation at the harness layer. These five procedures make harness-level governance decisions auditable for the first time.

```typescript
// Orchestration topology: which routing pattern, how many agents, how deep
witness.witnessOrchestrationTopology({ topology: "parallel", agentCount: 3, dependencyDepth: 2 });

// Agent handoff: who delegated to whom, did permissions escalate or restrict
witness.witnessAgentHandoff({ delegatorId: "planner", delegateId: "executor", permissionDelta: 1 });

// Context window: what was lost when the harness truncated context
witness.witnessContextWindow({ tokensBefore: 128000, tokensAfter: 32000, evictionMethod: "summarization" });

// Sandbox enforcement: cross-reference with AI-TOOL.1 for independent verification
witness.witnessSandboxEnforcement({ toolsDeclared: 10, toolsInvoked: 5, violations: 0 });

// Eval gate: proof the model was evaluated before it shipped
witness.witnessEvalGate({ totalEvals: 100, evalsPassed: 85 }); // gateScore auto-computed
```

### By the Numbers

- 280 procedures (was 275), 68 MCP tools (was 63)
- 9 namespaces, 189 frameworks, 423 compliance guides
- ~3,000 tests passing across 10 languages

## What's New in v0.7.1

MCP is the fastest-growing integration layer in AI. It is also the least governed. OWASP published the MCP Top 10 in 2026, and the findings are brutal: 30-82% of MCP servers are vulnerable to tool poisoning, insufficient authentication, and shadow server proliferation. Meanwhile, IETF is drafting agent audit trail standards that describe exactly what SWT3 already does -- but those drafts expire in weeks and have no deployed reference implementation. v0.7.1 closes both gaps with three new procedures that make SWT3 the first SDK to cover all 10 OWASP MCP risks with cryptographic evidence.

### MCP Tool Integrity Attestation (AI-MCP.2)

**The problem:** OWASP MCP-03 (Tool Poisoning) describes attacks where tool schemas silently change between calls -- a parameter gains a new allowed value, a description subtly shifts to manipulate the agent, or a tool version changes without notice. The MCP protocol has no built-in mechanism to detect schema drift.

**What v0.7.1 adds:** `witnessMcpToolIntegrity()` hashes the tool schema at connection time and again at invocation time. If the schema changed between those two moments, the anchor records a FAIL verdict with the drift detected. No raw schemas are transmitted -- only SHA-256 hashes.

```typescript
witness.witnessMcpToolIntegrity({
  serverName: 'data-retrieval-mcp',
  toolName: 'query_database',
  schemaHashAtConnect: 'a8f3c7d91e02',
  schemaHashAtInvoke: 'a8f3c7d91e02',  // match = PASS, mismatch = FAIL
});
```

**Why this matters:** Tool poisoning is the supply chain attack vector for agents. An attacker who compromises an MCP server does not need to breach your model -- they just need to change what a tool does. Without schema integrity checking, the agent trusts whatever the server declares. With it, every tool invocation has a cryptographic record of whether the schema was stable. When OWASP MCP-03 appears in your assessment scope, this is the evidence.

### MCP Server Authentication Attestation (AI-MCP.3)

**The problem:** OWASP MCP-07 (Insufficient Authentication) flags that most MCP servers accept connections without any authentication. No mTLS. No API keys. No OAuth. The server just trusts whoever connects. When an auditor asks "how do you verify the identity of your MCP servers?", most teams have no answer.

**What v0.7.1 adds:** `witnessMcpServerAuth()` records whether authentication was present at connection time, what method was used, and whether it was verified. A connection with no authentication produces a FAIL verdict -- which maps directly to an IA-9 finding under NIST 800-53.

```typescript
witness.witnessMcpServerAuth({
  serverName: 'data-retrieval-mcp',
  authMethod: 'mtls',
  authVerified: true,
});
```

**Why this matters:** NIST 800-53 IA-9 requires identification and authentication of services. EU NIS-2 Art. 21(2)(d) requires supply chain security. An MCP server is a service your agent depends on. If that service accepts anonymous connections, your agent's entire output is built on an unverified foundation. This procedure makes that gap visible and auditable.

### MCP Server Discovery Attestation (AI-MCP.4)

**The problem:** OWASP MCP-09 (Shadow MCP Servers) describes the risk of unauthorized MCP servers appearing in an agent's configuration. A developer adds a community server for testing and forgets to remove it. A compromised config file injects a malicious server. The agent connects to both the legitimate and shadow servers without distinction.

**What v0.7.1 adds:** `witnessMcpServerDiscovery()` records the discovery method (manual config, DNS, registry lookup) and whether the server was on the approved allowlist. Servers discovered through uncontrolled channels or missing from the allowlist produce a FAIL verdict.

```typescript
witness.witnessMcpServerDiscovery({
  serverName: 'unknown-community-server',
  discoveryMethod: 'config_file',
  onAllowlist: false,  // FAIL -- shadow server detected
});
```

**Why this matters:** Shadow IT is the oldest problem in enterprise security. Shadow MCP servers are the same problem at the agent layer. Without discovery attestation, you cannot prove that your agent only connected to approved servers. With it, every connection attempt is recorded -- including the ones that should not have happened.

### OWASP MCP Top 10: Full Coverage

With AI-MCP.1 (v0.6.6) plus AI-MCP.2/3/4 (v0.7.1), SWT3 now maps to all 10 OWASP MCP risks:

| OWASP MCP Risk | SWT3 Procedure(s) |
|----------------|-------------------|
| MCP-01 Token Mismanagement | NHI-ROTATE.1, NHI-EXPIRE.1 |
| MCP-02 Privilege Escalation | NHI-SCOPE.1, NHI-PRIV.1, AI-ACC.1 |
| MCP-03 Tool Poisoning | **AI-MCP.2** (NEW) |
| MCP-04 Supply Chain Tampering | AI-SBOM.1, AI-SUPPLY.1 |
| MCP-05 Command Injection | AI-GRD.1/2/3 |
| MCP-06 Intent Flow Subversion | AI-CHAIN.1/2 |
| MCP-07 Insufficient Auth | **AI-MCP.3** (NEW) |
| MCP-08 Lack of Audit/Telemetry | SWT3 protocol (entire SDK) |
| MCP-09 Shadow MCP Servers | **AI-MCP.4** (NEW) |
| MCP-10 Context Injection | AI-GRD.3, clearing levels |

### By the Numbers

- 300 procedures across 77 namespaces (was 266/75)
- 63 MCP tools (was 59)
- ~2,950 tests passing across Python, TypeScript, Go, and MCP
- 250 compliance guides (was 237)
- 4 new guides: CISA SBOM crosswalk, IETF Agent Audit Trail alignment, Anthropic RSP crosswalk, OpenAI Preparedness Framework crosswalk

## What's New in v0.7.0

AI does not run in a vacuum. It authenticates with service accounts, runs on hardware with supply chains, and consumes enough electricity to reshape power grids. Until now, the witness layer stopped at the model. v0.7.0 extends it down the full AI infrastructure stack -- from the credentials your agents use, to the hardware they run on, to the energy they consume. One SDK. One fingerprint formula. One verification endpoint.

This is a major release because it crosses a boundary: SWT3 now witnesses the infrastructure that AI depends on, not just the AI itself. Three new procedure families. 22 new witness methods. Full parity with Python across all three new verticals.

### Credential Governance for AI Agents (NHI)

AI agents authenticate to APIs, databases, and other agents using machine credentials -- API keys, service accounts, OAuth tokens. These non-human identities outnumber human users 45-to-1 in a typical enterprise, and most organizations cannot answer the question auditors ask first: "How many service accounts does your AI system use, and what can each one access?"

Six new methods create an independent audit trail for every credential your AI agents use, without replacing your identity provider.

```typescript
// Record what a service account is authorized to access
witness.witnessNhiScope({ credentialId: 'svc-inference-prod', scope: 'read:models,invoke:gpt4o', ttlSeconds: 86400 });

// Record credential rotation
witness.witnessNhiRotation({ oldCredentialId: 'old-key-abc', newCredentialId: 'new-key-def', reason: 'scheduled' });

// Record delegation chain (Agent A delegates to Agent B)
witness.witnessNhiDelegation({ delegatorCredentialId: 'orchestrator-cred', delegateeCredentialId: 'worker-cred', delegationDepth: 2 });
```

**Why this matters:** NIST 800-207 (Zero Trust) requires continuous authentication verification. EU NIS-2 Art. 21 requires access control management including machine identities. CISA's 2026 agentic AI guidance calls out credential sprawl as a top-5 risk. Without independent witnessing, your only evidence is the identity provider's own logs -- the bank auditing itself.

### Hardware and Battery Passport (HBOM / DPP)

The EU Battery Regulation (February 2027) requires digital passports for every battery above 2 kWh -- including thousands of UPS batteries in AI data centers. The Cyber Resilience Act requires hardware bills of materials. The Energy Efficiency Directive requires PUE reporting. Three regulations, one SDK.

Ten new methods across two namespaces cover hardware inventory, component lifecycle, thermal monitoring, water consumption, PUE reporting, supply chain provenance, battery health, charge cycles, degradation, and end-of-life disposition.

```typescript
// PUE reporting
witness.witnessPowerUsage({ totalFacilityKw: 2400, itLoadKw: 1800, pueX1000: 1333 });

// Battery passport -- state of health for UPS systems
witness.witnessBatterySoh({ sohPercent: 94.2, cycleCount: 847, capacityKwh: 100.0 });

// Hardware supply chain provenance
witness.witnessSupplyChainProvenance({ supplierId: 'dell-batch-q3', provenanceVerified: true, countryOfOrigin: 'US' });
```

### Energy and Demand Response (ADR)

AI training runs consume as much power as small cities. When the grid operator sends a curtailment signal, settlement disputes run six figures because there is no independent attestation of what actually happened. Six new methods cover the full demand response lifecycle: grid signals, baseline measurement, curtailment verification, settlement, carbon credits, and grid signal correlation.

```typescript
// Record baseline before curtailment
witness.witnessBaselineConsumption({ baselineKw: 2400, measurementMethod: '10_of_10' });

// Record actual curtailment performance
witness.witnessCurtailment({ actualReductionKw: 800, committedKw: 1000, complianceRatioX1000: 800 });
```

### By the Numbers

- 266 procedures across 75 namespaces (was 118/64)
- 59 MCP tools (was 37)
- ~2,950 tests passing across Python, TypeScript, Go, and MCP
- 237 compliance guides (was 222)

## What's New in v0.6.6

Supply chain accountability: model provenance, delegation boundaries, anchor density monitoring, MCP security posture, and full TypeScript governance parity. The theme: proving your AI's supply chain is known, bounded, and monitored -- not just that individual inferences behaved.

### TypeScript Governance Parity

**What it does:** 10 new governance witness methods bring TypeScript to full parity with the Python SDK. Every governance method Python has, TypeScript now has: `witnessGovernanceReview()`, `witnessGovernanceConfig()`, `witnessGovernanceException()`, `witnessPolicyEnforcement()`, `witnessModelLifecycle()`, plus 5 additional methods with `governanceMetadata` support. All 17 Python governance methods now have TypeScript equivalents.

**Why it matters:** TypeScript teams were second-class citizens for governance witnessing. A Python team could prove their governance review happened with `witness_governance_review()`; a TypeScript team had to use raw factor calls or call the Python SDK. That asymmetry broke polyglot organizations where the frontend orchestration layer (TypeScript/Node.js) is the one making governance decisions. Full parity means the same governance evidence chain regardless of which language your team chose.

```typescript
witness.witnessGovernanceReview({
  reviewsScheduled: 4,
  reviewsCompleted: 4,
  governanceMetadata: {
    review_duration_minutes: 90,
    participant_count: 5,
    quorum_met: true,
  },
});
```

### Model Provenance Chain (AI-PROV.1)

**What it does:** `witnessModelProvenance()` records the lineage of a model: who trained it, what base model it descends from, which training pipeline produced it, and whether the weights were modified post-training. A new `parentModelFingerprint` parameter on `witnessModelWeights()`, `witnessAdapterStack()`, and `witnessQuantization()` links derivative models back to their parent's witness anchor.

**Why it matters:** The G7 Hiroshima AI SBOM framework (May 2026) requires model provenance documentation. EU AI Act Art. 53 requires GPAI providers to document training processes. When a fine-tuned model misbehaves, the first question is "what was it fine-tuned from?" Without provenance chains, you can prove the current model was witnessed but not where it came from. The parent fingerprint creates an unbroken lineage from base model to production deployment -- every fork, every fine-tune, every quantization step has a cryptographic link to its ancestor.

```typescript
witness.witnessModelProvenance({
  modelId: 'credit-scorer-v3',
  provenance: {
    base_model: 'llama-3.1-70b',
    training_pipeline: 'sagemaker-ft-2026-08',
    fine_tuned_by: 'ml-team-alpha',
    parent_model_fingerprint: 'a8f3c7d91e02',
  },
});
```

### Delegation Boundary (AI-DEL.2)

**What it does:** `witnessDelegationBoundary()` records what an AI agent is NOT permitted to do. Where AI-DEL.1 (delegation tree) records the permissions an agent has, AI-DEL.2 records the explicit boundaries: which tools are blocked, which data scopes are excluded, which actions require escalation.

**Why it matters:** EU AI Act Art. 14 requires "appropriate human-machine interface tools" that let humans "understand the capacities and limitations" of the AI system. NIST AI RMF GOVERN 1.1 calls for documented constraints on AI system behavior. Regulators ask two questions: "what can it do?" and "what can't it do?" Most systems can only answer the first. Delegation boundaries answer the second -- with cryptographic proof that the boundary was declared before the agent acted, not documented after an incident.

```typescript
witness.witnessDelegationBoundary({
  agentId: 'loan-processor',
  boundary: {
    blocked_tools: ['shell_exec', 'database_drop'],
    max_delegation_depth: 2,
    restricted_scopes: ['PII', 'financial_records'],
    escalation_required: ['approval_over_10k'],
  },
});
```

### Anchor Density Monitoring (AI-DENSITY.1)

**What it does:** `witnessAnchorDensity()` records the ratio of witnessed events to total events over a time window. The `DensityEnforcer` class monitors density in real-time and auto-fires AI-DENSITY.1 anchors when coverage drops below a threshold. Rate-limited to prevent anchor storms.

**Why it matters:** Witnessing 100% of inferences on day one and 2% by month three is a compliance drift that nobody catches until the audit. Density monitoring makes coverage gaps visible and provable. When an assessor asks "were you consistently monitoring?", a density anchor chain shows the monitoring ratio over time -- not just a snapshot, but a trend. The DensityEnforcer runs in-process and catches gaps before the assessor does.

```typescript
import { Witness, DensityEnforcer } from '@tenova/swt3-ai';

const witness = new Witness({...});
const enforcer = new DensityEnforcer({
  witness,
  threshold: 0.95,          // Alert below 95% coverage
  windowSeconds: 3600,      // 1-hour windows
});
// enforcer auto-fires AI-DENSITY.1 anchors when coverage drops
```

### MCP Security Posture (AI-MCP.1)

**What it does:** `witnessMcpSecurity()` evaluates 8 observable security properties of an MCP server connection and records the posture as a single anchor. Checks include transport encryption, authentication presence, tool allowlisting, input validation, rate limiting, logging, error handling, and scope restriction. The anchor records the count of checks passed and failed -- never which specific checks failed.

**Why it matters:** NSA and CISA flagged MCP as a security risk in 2026, with 200,000+ vulnerable MCP deployments identified. But the problem is not MCP itself -- it is MCP servers deployed without security controls. This procedure creates a cryptographic record that security controls were evaluated at connection time. The deliberate opacity (count only, not which checks failed) prevents the anchor from becoming an attack map. An assessor sees "7 of 8 checks passed" -- enough to verify due diligence without revealing the two gaps to an attacker.

```typescript
witness.witnessMcpSecurity({
  serverName: 'data-retrieval-mcp',
  checksPassed: 7,
  checksTotal: 8,
  transportType: 'stdio',
});
```

### OTel GenAI Semantic Conventions

The OpenTelemetry exporter now emits `gen_ai.system`, `gen_ai.request.model`, `gen_ai.usage.input_tokens`, and `gen_ai.usage.output_tokens` attributes following the OpenTelemetry GenAI semantic conventions. The `gen_ai.system` attribute maps 17 provider prefixes (openai, anthropic, bedrock, vertex, etc.) to their canonical OTel values. Token usage attributes are emitted at clearing levels 0-1 and cleared at levels 2-3, consistent with the clearing engine's data minimization rules.

### GitHub Action

`tenova-labs/swt3-gate-action@v1` evaluates `.swt3-gate.yml` policies in CI/CD pipelines. 7 inputs, 3 outputs. Fails the build when compliance coverage drops below the declared threshold. The assessor reads the same gate file your pipeline enforces -- one source of truth from commit to production.

```yaml
- uses: tenova-labs/swt3-gate-action@v1
  with:
    api-key: ${{ secrets.SWT3_API_KEY }}
    tenant-id: MY_TENANT
    framework: EU-AI-ACT
```

## What's New in v0.6.5

Scale governance: probabilistic witnessing for billion-inference providers, governance effectiveness metadata for assessors, and the Go SDK. The theme: making compliance witnessing work at GPAI scale without losing audit fidelity.

### Probabilistic Witnessing

**What it does:** A new `samplingRate` option (0.0-1.0) that lets you witness a statistical sample of inferences instead of every single one. Non-witnessed inferences are counted and summarized in periodic AI-SAMPLE.1 anchors on flush. Per-procedure overrides via `samplingRates` let you keep safety-critical procedures at 100% while sampling high-volume inference calls.

**Why it matters:** A GPAI provider processing a billion inferences per day cannot witness every single one. But regulators still need evidence the system was monitored. Probabilistic witnessing solves both: you set `samplingRate: 0.01` for volume procedures and `1.0` for guardrails and safety checks. The sampling is deterministic (hash-based, not random) so any verifier can reproduce the sampling decision for any given inference. The summary anchors record exactly how many inferences were skipped, preserving audit completeness.

```typescript
const witness = new Witness({
  endpoint: 'https://sovereign.tenova.io/api/v1/witness',
  apiKey: 'axm_live_...',
  tenantId: 'GPAI_PROD',
  samplingRate: 0.01,            // 1% of inferences witnessed
  samplingRates: {
    'AI-GRD.1': 1.0,            // 100% guardrail witnessing
    'AI-SEC.1': 1.0,            // 100% security events
    'AI-INF.1': 0.001,          // 0.1% inference volume
  },
});
```

### Governance Effectiveness Metadata

**What it does:** Three governance witness methods now accept an optional `governanceMetadata` object. Pass `review_duration_minutes` and `participant_count` to record how long governance reviews took and how many people participated. Unknown keys pass through for forward compatibility.

**Why it matters:** Assessors need to distinguish substantive governance from governance theater. A 3-minute review by one person is not the same as a 90-minute review by five. This metadata goes into the existing `ai_context` JSONB field at clearing levels 0-1 (stripped at levels 2-3). The SDK validates known keys and warns when `participant_count < 2`, which may not satisfy effective challenge requirements under SR 11-7 or EU AI Act Art. 14.

```typescript
witness.witnessGovernanceConfig({
  rules: myRules,
  governanceVersion: 3,
  governanceMetadata: {
    review_duration_minutes: 90,
    participant_count: 5,
    quorum_met: true,
  },
});
```

### Go SDK (v0.1.0)

Core SWT3 primitives for Go: fingerprint minting, HMAC-SHA256 signing, lifecycle chain IDs, and type definitions. Zero external dependencies (standard library only). All 65 test vectors pass with byte-identical output to the other 9 SDKs in the ecosystem. Go is the dominant language for backend infrastructure at scale -- Kubernetes operators, API gateways, data pipelines, and inference orchestrators are overwhelmingly written in Go. Install: `go get github.com/tenova-labs/swt3-ai-go`

## What's New in v0.6.4

Pre-inference authorization, chain reconstruction, 10 new MCP compliance tools, and the Kotlin SDK. The theme: proving you checked BEFORE the AI acted, not just after.

### Pre-Inference Gate (`gate.ts`)

**What it does:** Authorization checkpoint that runs before inference begins. Evaluates whether the requesting agent, user, or system has permission to invoke a specific model under the current policy. Returns an authorization_id that links the gate decision to the subsequent inference anchor.

**Why it matters:** EU AI Act Art. 9 requires risk management "prior to placing on the market or putting into service." Regulators increasingly ask not just "did the AI behave?" but "who authorized it to run?" Without a pre-inference gate, you can prove the output was safe but not that someone approved the input. The gate closes that gap: every inference anchor can point back to the authorization decision that allowed it.

```typescript
import { gate } from '@tenova/swt3-ai';

const auth = await gate.authorize({
  agent_id: 'credit-scorer',
  model_id: 'gpt-4o',
  policy: 'prod-lending-v3',
  clearing_level: 2
});
// auth.authorization_id links to the inference anchor
```

### Chain Reconstruction (`reconstruct.ts`)

**What it does:** Rebuilds a complete forensic timeline from witness anchors. Given a cycle_id, agent_id, or time window, it queries the ledger and produces a chronological narrative of every action the AI system took, with verifiable fingerprints at each step. Exports to terminal, JSON, or self-contained HTML.

**Why it matters:** When an incident happens, regulators and legal teams need a provable sequence of events, not a log dump. Chain reconstruction turns scattered witness anchors into a coherent audit trail that any assessor can independently verify. The HTML export is designed to be handed directly to legal counsel or a Notified Body without granting system access.

```typescript
import { reconstruct } from '@tenova/swt3-ai';

const chain = await reconstruct({
  cycle_id: 'credit-decision-2026-08-10',
  format: 'html'
});
// chain.html is a self-contained forensic report
```

### MCP Server: 10 New Compliance Tools (33 total)

The `@tenova/swt3-mcp` server now exposes 33 tools. The 10 new tools bring compliance operations directly into agent workflows: `swt3_gate` (pre-inference authorization), `swt3_guardrail` (safety filter activation), `swt3_hitl` (human review), `swt3_consent` (consent collection), `swt3_data_provenance` (data lineage), `swt3_rag` (RAG provenance), `swt3_output_filter` (output classification), `swt3_incident` (incident reporting), `swt3_reconstruct` (chain reconstruction), `swt3_trajectory` (autonomous decision attestation).

These tools matter because MCP is becoming the standard integration layer for AI agents. When an agent calls `swt3_gate` before invoking a model, the attestation happens inside the agent's own workflow, not as an afterthought. Compliance becomes a tool call, not a separate system.

### Kotlin SDK (v0.1.1)

Core SWT3 primitives for the JVM ecosystem: fingerprint generation, HMAC-SHA256 signing, anchor verification, and type definitions. Full test vector parity with all 7 other SDKs. Enables witnessing on 3+ billion Android devices without network round-trips. Published to Maven Central.

### Crosswalk Data + Guides

36 frameworks, 118 procedures, 370+ mappings, 16 compliance profiles, 222 guides.

### v0.6.3

Six new witness methods. The four newest close the autonomous vehicle compliance vacuum -- the EU AI Act classifies AV systems as high-risk (Annex III, 3a), NVIDIA just open-sourced a 34B VLA model for robotaxis, and every startup fine-tuning it needs accountability infrastructure that doesn't exist yet. Until now.

- **Trajectory Decision Attestation** (`witnessTrajectory`, AI-MOB.6) -- Every autonomous driving decision produces a planned trajectory and a causal reasoning trace. This method records that a VLA or path planning model produced a trajectory, whether it passed safety validation, and its classification level (nominal, cautionary, degraded, emergency, abort). Context stores ONLY hashes and counts -- never raw coordinates, waypoints, or proprietary CoC traces. Works with any VLA model. ISO/PAS 8800, EU AI Act Annex III(3a), UNECE WP.29 R157.

- **VLA Inference Wrapper** (`wrapVLA`, AI-MOB.7) -- Wrap any VLA inference function with three lines. Captures timing, input/output hashes, and success/failure. Frame data is NEVER hashed by default (<0.1ms overhead vs. 50-200ms for raw frame hashing). Pass pre-computed frame hashes if your camera pipeline already produces them. Supports sync and async via promise detection.

- **Output Safety Witnessing** (`witnessOutputFilter`, AI-GRD.2) -- Proves each model output passed content safety classification. Distinct from `witnessGuardrail` (AI-GRD.1, guardrail activation) -- this records the classification RESULT on the output side: what filter type ran, whether the output was clean or triggered, and what action was taken. EU AI Act Art. 15(3). The difference between "we have content filters" and "here is the anchor proving output #7c91 passed toxicity classification at 99.2% confidence."

- **Data Provenance Witnessing** (`witnessDataProvenance`, AI-DATA.1) -- Attests that training data governance review was performed WITHOUT disclosing training data contents. No dataset names. No license strings. No content hashes. Instead: governance reviewed (bool), documentation hash (SHA-256 of the data card, not the data), license verified, demographic features confirmed absent. EU AI Act Art. 10, SR 11-7 III.A, CA-AB-2013. Designed for the tension between compliance requirements and trade secret protection.

- **Jurisdiction Resolver** (`frameworksForJurisdiction`) -- Pass an ISO 3166-1 country code or ISO 3166-2 subdivision and get back every applicable regulatory framework with enforcement dates and binding status (mandatory, advisory, voluntary). `frameworksForJurisdiction("US-CA")` returns California state laws + US federal frameworks + universal standards. Accepts arrays for multi-jurisdiction deployments. 34 frameworks mapped across 50+ jurisdiction codes. Derived from the bundled crosswalks.json -- single source of truth, offline, zero API calls.

### v0.6.2

### Governance Gate (.swt3-gate.yml)

A `.swt3-gate.yml` file in your repo declares which procedures your system must witness, how fresh the evidence must be, and which gaps are critical. Generate one from any supported framework with `--init`, then enforce it in CI. The assessor reads the same file you do.

```yaml
# .swt3-gate.yml
version: "1.0"
name: "credit-decision-service"
strict: true
frameworks:
  EU-AI-ACT:
    risk_class: high
    gates:
      - group: "Article 9 -- Risk Management"
        procedures:
          - procedure: AI-INF.1
            required: true
            max_age: 24h
            description: "Every inference must be witnessed"
          - procedure: AI-GRD.1
            required: true
            critical: true
            hint: "Guardrails must be active at inference time"
```

```bash
swt3 gate --init EU-AI-ACT          # Generate from crosswalk
swt3 gate --validate                 # Check YAML syntax and structure
swt3 gate                            # Evaluate against live ledger (exit 0/1)
swt3 gate --json                     # Machine-readable for CI/CD
```

`swt3 gate` is your pre-merge compliance check. Add it to any CI pipeline that supports exit code checks -- GitHub Actions, GitLab CI, Jenkins, or a local pre-commit hook. Exit 1 means a gap exists -- fix it before it becomes an audit finding. The gate config is version-controlled policy: developers see what's required, CI enforces it, and assessors run `swt3 gate --json` independently against your ledger to confirm compliance without relying on self-reported results. When `strict: true` is set and a `critical` procedure fails, the gate blocks. Non-critical failures warn but pass.

### Auto-Chaining Context Manager

A single AI decision -- retrieve context, run inference, check guardrails -- produces multiple anchors. Without a shared identifier, those anchors are isolated events. The context manager injects a shared `cycle_id` into every witness call inside the callback so the full decision is queryable as one chain.

```typescript
await witness.chain("credit-decision", async (ctx) => {
  await wrapped.chat.completions.create({ model: "gpt-4o", messages: [...] });
  witness.witnessRagContext({ source: "policy-db", chunks: 12 });
  witness.witnessResourceConsumption({ tokensIn: 8000, tokensOut: 2400, apiCalls: 3 });
});
```

Nesting is supported -- inner chains save and restore the outer cycle_id. Exception-safe. No manual ID management. Use `swt3 reconstruct --cycle CYCLE_ID` to replay the full chain later.

### Forensic Reconstruction (HTML Export)

`swt3 reconstruct` queries the witness ledger and rebuilds a chronological narrative of what an AI system did and when. Every line in the output is backed by a verifiable fingerprint. The `--html` flag produces a self-contained report you can hand to legal, compliance, or a regulator without giving them dashboard access.

```bash
swt3 reconstruct --cycle CYCLE_ID               # Terminal output
swt3 reconstruct --agent orchestrator --last 1h  # By agent
swt3 reconstruct --cycle CYCLE_ID --html         # Self-contained HTML report
swt3 reconstruct --last 30m --json               # Machine-readable
```

The report is independently verifiable. Assessors do not need to trust it -- they can recompute any fingerprint and confirm the evidence is intact.

### Status Findings

`swt3 status` now includes gate evaluation results. If a `.swt3-gate.yml` exists in your project, the output shows which gates pass, which fail, and which procedures need attention -- compliance posture at a glance without leaving the terminal.

### v0.6.1

- **Delegation Trees** (AI-DEL.1) -- witness hierarchical permission delegation with scope binding, cascade revocation, and depth tracking.
- **Resource Consumption Witnessing** (AI-COST.1) -- witness cumulative token usage, API calls, and estimated cost as cryptographic evidence.
- **Deployment Context Detection** -- auto-detect cloud provider, region, runtime, and accelerator from environment variables. Clearing-level aware.

### Compliance Status CLI (`npx swt3 status`)

Every compliance framework your AI system faces -- EU AI Act, NIST AI RMF, SR 11-7, CMMC -- maps to dozens of requirements across multiple articles. Developers integrate the SDK, mint anchors, and know their code is witnessed. But no one could answer the question that matters most before an assessment: "How much of my framework is actually covered right now?"

The answer used to require logging into a dashboard, cross-referencing a crosswalk spreadsheet, and hoping your ledger had recent entries. `npx swt3 status` puts that answer in the terminal where developers already live. One command, zero network calls, instant result.

```bash
$ npx swt3 status

  EU Artificial Intelligence Act ██████░░░░░░░░░░░░░░  30% (15/50)

  Covered:
    ✓ Art.9(2)(a)    AI-GRD.1   5m ago
    ✓ Art.13(1)      AI-EXPL.1  8m ago
    ✓ Art.27         AI-DPIA.1  2w ago

  Next steps:
    AI-COST.1    witness.witnessResourceConsumption()
    AI-CONSENT.1 witness.witnessConsent()
    AI-DATA.2    witness.witnessDataQuality()
```

The bar goes up every time you implement another procedure. Gaps show the exact SDK method to close them -- not documentation links, not vague guidance, but the function call. Use `--json` in CI to fail builds when coverage drops. Use `--compact` for Slack notifications. Use `--full` the week before an assessment to see every article, covered or not. Hand the output to your CISO. Hand the [assessor hot sheet](https://sovereign.tenova.io/guides/assessor-hot-sheet.html) to the auditor.

### v0.6.0

Everything until now has been single-anchor-per-event. v0.6.0 introduced **lifecycle chains** -- sequences of linked anchors that capture an entire governance process from start to finish, reconstructable from a single identifier.

### Lifecycle Chains

When an operator overrides your AI, when a model drifts and triggers a circuit breaker, when you run a challenger model against production -- these are not point events. They are processes with a beginning, middle, and end. A single anchor cannot capture them. A lifecycle chain can.

Regulators and auditors do not accept point-in-time snapshots as evidence for ongoing governance decisions. When your model drifts and you escalate to an emergency override, an auditor needs to see the complete decision sequence: what triggered the escalation, who authorized the override, what fallback was activated, and when normal operation resumed. Without a chain, you reconstruct that narrative from scattered log entries during the audit. With a chain, the evidence trail is cryptographically linked and queryable from a single identifier before the auditor asks.

```typescript
// Promote a challenger model, monitor it, handle problems
const assessChain = witness.beginLifecycle("AI-ASSESS.1", 10000, 23.0, 0);  // 10K inputs, divergence 0.023, threshold not breached
assessChain.resolve(10000, 23.0, 0);  // challenger promoted

// Monitor the promoted model for drift
const driftChain = witness.beginLifecycle("AI-DRIFT.2", 0.05, 3.0, 1.0);  // low drift, operational category, monitoring
driftChain.checkpoint(0.12, 3.0, 1.0);  // drift increasing
driftChain.checkpoint(0.35, 0.0, 3.0);  // safety threshold -- circuit breaker

// Drift triggered emergency override
const emrgChain = driftChain.escalate("AI-EMRG.1", 1.0, 1.0, 0.0);  // operator command, supervisor auth, safe state
emrgChain.checkpoint(1.0, 1.0, 0.0);  // system stable under fallback
emrgChain.resolve(1.0, 1.0, 0.0);  // AI control restored

// Every anchor shares the same chain ID, each links to its parent
console.log(emrgChain.chainId);  // LC-7a38936db8ecec94
```

That is the full governance loop: assessment to promotion to monitoring to escalation to override to restoration. Every transition is a cryptographic anchor. Every chain is reconstructable from a single ID. Auditors query one endpoint and get the complete evidence trail:

```
GET /api/v1/witness/chain?lifecycle_chain_id=LC-7a38936db8ecec94
```

Crash recovery is built in. If your process restarts mid-chain, reconstruct the handle from known state:

```typescript
const chain = witness.resumeLifecycle("AI-EMRG.1", "LC-7a38936db8ecec94", "2e16e2fe92dd");
chain.checkpoint(1.0, 0.9, 0.0);  // continues from where it left off
```

### Model Transitions

When a model provider retires a model, or you replace one for cost, performance, or an upgrade, reviewers ask three questions: which model produced a given decision, when it changed, and whether the replacement was validated before it went live. `witnessModelTransition()` records the answer as two linked anchors: AI-DECOM.1 for the model taken out of service and AI-RECOMM.1 for the replacement, sharing one cycle ID.

This is a record-only call. You switch models in your own code, then report what happened. The SDK does not route, intercept, or block any traffic.

```typescript
const receipt = witness.witnessModelTransition({
  fromModel: "model-a-2025",         // model taken out of service
  toModel: "model-b-2026",           // replacement
  dependenciesMapped: 12,            // call sites or workflows that used the old model
  dependenciesResolved: 12,          // of those, how many were migrated
  checksRequired: 8,                 // validation checks required before cutover
  checksPassed: 8,                   // checks that passed
  validationMode: "shadow_mode",     // full_validation | shadow_mode | limited_scope
  reason: "provider_retirement",     // provider_retirement | upgrade | cost | performance | other
});
console.log(receipt.cycleId);        // shared by receipt.decommission and receipt.recommission
```

- An incomplete migration or validation is recorded as-is, so the evidence reflects what actually happened.
- Inside a `witness.chain(...)` callback, the transition joins that chain's cycle ID.
- Both anchors are always recorded together, even when probabilistic sampling is enabled.
- Model names and the reason are included at clearing levels 0 and 1 only; levels 2 and 3 carry counts only.

### Emergency Override Witnessing (AI-EMRG.1)

When a human overrides an AI system -- kills a valve controller, disables a fraud model, intervenes in a decision pipeline -- there is no standard way to produce cryptographic evidence of who authorized it, what fallback state was activated, and when control was restored. Now there is.

```typescript
witness.witnessOperationalOverride({
  triggerType: "operator_command",       // emergency_stop, operator_command, escalation_protocol, external_responder
  authorizationLevel: "supervisor",      // operator, supervisor, site_manager, emergency_responder
  fallbackState: "safe_state",           // safe_state, legacy_controller, manual_mode, degraded_operation, full_shutdown
  systemId: "reactor-ai-v3",
  operatorId: "eng-042",
  overrideReason: "valve pressure anomaly",
});
```

Maps to: EU AI Act Art. 14 (human override for high-risk AI), NIST 800-53 IR-4 (incident handling), IEC 61511 (safety instrumented systems).

### Consequence-Mapped Drift (AI-DRIFT.2)

Most drift detection tells you a number changed. It does not tell you what that number means for your operation. AI-DRIFT.2 maps statistical drift to real-world consequence categories with graduated response witnessing.

```typescript
witness.witnessDriftConsequence({
  driftMagnitude: 0.15,                  // PSI, KL divergence, or any statistical metric
  consequenceCategory: "safety",         // safety, environmental, financial, operational, reputational
  responseAction: "circuit_breaker",     // notification_only, increased_monitoring, throttle, circuit_breaker, forced_failover, emergency_shutdown
  driftMetric: "psi",
  modelId: "fraud-model-v7",
  mappingVersion: "2026-Q2",
});
```

Maps to: EU AI Act Art. 9(2)(b) (continuous risk estimation), OCC 2026-13 / SR 26-2 (model risk management with materiality mapping).

### Champion-Challenger Assessment (AI-ASSESS.1)

Running a shadow model alongside production? The comparison dashboard in your ML platform is a mutable database entry. AI-ASSESS.1 makes it a cryptographic evidence chain: session configuration, periodic divergence snapshots, and the promotion or rejection decision -- all linked by a shared assessment ID.

```typescript
witness.witnessChampionChallenger({
  inputsProcessed: 10000,
  maxDivergence: 0.023,                  // highest divergence observed (raw value, x1000 internally)
  thresholdBreached: false,              // true = FAIL, false = PASS
  championId: "gpt-4o-2026-05",
  challengerId: "gpt-4o-2026-07",
  divergenceMetric: "kl_divergence",
});
```

Maps to: EU AI Act Art. 15 (post-market monitoring), OCC 2026-13 / SR 26-2 (challenger runs with versioned sign-off).

### v0.5.9

- **Local Witness Mode** -- `new Witness()` with no args. No account, no API key, no network. Anchors saved locally, framework coverage shown in console. Try witnessing in 10 seconds.
- **Compliance Intelligence** -- `resolve("AI-FAIR.1")` returns every regulation that procedure satisfies across 189 frameworks, offline, zero dependencies. `coverage("EU-AI-ACT")` shows your session's covered/remaining controls with a score.
- **Bundled Crosswalks** -- 189 frameworks and 300 procedures ship inside the package. Offline regulatory mapping with no API calls.
- **Framework Coverage on Flush** -- after sending anchors, the SDK shows which regulations your evidence covers. Appears on first few flushes, then goes silent.
- **[Crosswalk Explorer](https://sovereign.tenova.io/crosswalks/)** -- public interactive UI to search any procedure or framework control. Browse all controls for a framework, copy results, deep-link with `?procedure=AI-FAIR.1`. No login required.

### v0.5.8

- K8s DaemonSet, Cross-Silicon Hardware Attestation, AGT + LangGraph adapters
- 21 adapters, 118 procedures, 64 namespaces, 36 frameworks, 18 profiles

### K8s Hardware Attestation -- One Command

Every node in your cluster runs AI workloads on hardware you have never attested. If a GPU fails silently, a model gets rescheduled to CPU, or your cloud provider live-migrates you to different silicon, your compliance posture changed and nobody recorded it. Your cluster has NVIDIA nodes for training and Trainium nodes for inference -- the DaemonSet attests both, and the anchor chain shows when workloads move between them.

```bash
helm install swt3 oci://ghcr.io/tenova-labs/charts/swt3-witness --version 0.5.9
```

That is the entire setup. One command. Every node gets a witness pod. Every accelerator gets discovered. Every hour, an AI-HW.1 anchor is minted with the hardware fingerprint.

```json
{
  "swt3_witness": true,
  "procedure": "AI-HW.1",
  "anchor_fingerprint": "d8491581c715",
  "silicon_vendor": "nvidia",
  "topology": "multi",
  "accelerator_count": 4,
  "gpu_count": 4,
  "total_memory_mb": 327680,
  "clearing_level": 1,
  "agent_id": "witness-node-gpu-pool-3a"
}
```

That JSON goes to stdout. Scrape it with Fluentd, Promtail, or any log pipeline. Filter: `jq 'select(.swt3_witness == true)'`.

When a node's hardware changes, consecutive anchors tell the story:

```json
// 09:00 -- 4x NVIDIA H100, training workload
{"anchor_fingerprint":"d8491581c715","silicon_vendor":"nvidia","accelerator_count":4,"total_memory_mb":327680}

// 10:00 -- cloud provider live-migrated to Trainium, same node
{"anchor_fingerprint":"a3f7c2910eb4","silicon_vendor":"aws","accelerator_count":2,"total_memory_mb":65536}
```

The fingerprints are different because the hardware changed. An auditor or drift alert can compare consecutive anchors and see exactly when the silicon shifted, on which node, and whether the compliance posture held.

When you are ready to persist anchors to the cloud, upgrade to cloud mode:

```bash
helm upgrade swt3 oci://ghcr.io/tenova-labs/charts/swt3-witness --version 0.5.9 \
  --set config.mode=cloud \
  --set cloud.apiKey=axm_YOUR_KEY \
  --set cloud.tenantId=YOUR_TENANT
```

Both modes produce the same cryptographic anchors. The only difference is where they land.

**Security posture:** Non-root (UID 10001). Read-only root filesystem. All capabilities dropped. No privilege escalation. `/sys` mounted read-only for PCI discovery. Health endpoint on `:9090`. 46 MB image.

Open source (Apache-2.0). Source, Dockerfile, and Helm chart: [github.com/tenova-labs/swt3-ai](https://github.com/tenova-labs/swt3-ai).

## MCP Server -- Official Registry

`@tenova/swt3-mcp` is listed on the official Model Context Protocol Registry as `io.tenova/swt3-witness`. Zero-config compliance governance for Claude Code, Cursor, Windsurf, and any MCP-compatible host.

```json
{
  "mcpServers": {
    "swt3-witness": {
      "command": "npx",
      "args": ["@tenova/swt3-mcp"]
    }
  }
}
```

Every tool call your agent makes is witnessed, Merkle-accumulated, and trust-evaluated. No code changes required. [Quick Start](https://www.npmjs.com/package/@tenova/swt3-mcp)

### Witness Middleware

Already have an MCP server? Wrap its transport for zero-code witnessing without installing the full 63-tool server:

```typescript
import { withSWT3 } from "@tenova/swt3-mcp/middleware";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

const transport = withSWT3(new StdioServerTransport(), {
  apiKey: process.env.SWT3_API_KEY,
});
await server.connect(transport);
// Every tool call now auto-witnesses AI-TOOL.1 anchors
```

The middleware observes tool call request/response pairs at the transport layer. The response is already sent before the witness fires. Your tool handlers are never modified, blocked, or delayed.

## Secure Agent-to-Agent Communication

The SWT3 Trust Mesh enables mutual cryptographic verification between AI agents before they exchange data, invoke tools, or share context. When you adopt SWT3, every partner, vendor, and downstream agent that wants to interact with yours must adopt it too. Compliance becomes the connection protocol. Every agent in the mesh strengthens the network.

**You run Agent A. Your partner runs Agent B. Both install @tenova/swt3-ai:**

```typescript
// === Your side (Agent A) ===
const witnessA = new Witness({
  endpoint: "...", apiKey: "axm_...", tenantId: "YOUR_TENANT",
  agentId: "agent-alpha", signingKey: "swt3_sk_your_key",
});
witnessA.trustRegistry.trustTenant("PARTNER_B_TENANT");
witnessA.trustRegistry.registerSigningKey("agent-beta", process.env.PARTNER_B_KEY!);

// === Partner's side (Agent B) ===
const witnessB = new Witness({
  endpoint: "...", apiKey: "axm_...", tenantId: "PARTNER_B_TENANT",
  agentId: "agent-beta", signingKey: "swt3_sk_partner_key",
});
witnessB.trustRegistry.trustTenant("YOUR_TENANT");
witnessB.trustRegistry.registerSigningKey("agent-alpha", process.env.YOUR_KEY!);

// === Handshake (both directions) ===
const credA = witnessA.presentCredential();
const resultB = witnessB.verifyTrust(credA);       // B verifies A
if (resultB.granted) {
  const credB = witnessB.presentCredential();
  const resultA = witnessA.verifyTrust(credB);      // A verifies B
  if (resultA.granted) {
    // Bidirectional trust established. Exchange data.
  }
}
```

Configure trust boundaries declaratively in `.swt3.yaml`:

```yaml
trust_mesh:
  mode: strict
  min_trust_level: 2
  require_signature: true
  freshness_window: 3600
  trusted_tenants: ["PARTNER_B_TENANT"]
  deny_agents: ["revoked-agent-id"]
```

All verification is local. Zero cloud overhead. No data exchanged until both agents clear the trust gate. Unsigned agents are capped at TRUST_BASIC (level 1). Add signing keys for verified trust. Add hardware attestation for sovereign trust.

## Offline Verification

Verify any witness anchor without network calls. The fingerprint formula is deterministic and identical across all 11 SDK languages -- recompute it anywhere in microseconds.

```typescript
import { verifyAnchor } from "@tenova/swt3-ai";

const result = verifyAnchor(anchor, {
  tenantId: "<YOUR_TENANT_ID>",
  procedureId: "AI-INF.1",
  factorA: 1, factorB: 1, factorC: 0,
  timestampMs: 1773316622000,
});
// result.status: "CERTIFIED TRUTH" | "TAMPERED"
```

Zero vendor dependency. Zero network calls. Works air-gapped. The same formula runs in Python, TypeScript, Swift, Rust, C#, Ruby, Go, Kotlin, and MCP with identical output for identical inputs.

## See It Work (No Account Needed)

```bash
npm install @tenova/swt3-ai
npx swt3-demo
```

The demo runs the full pipeline locally: hash, extract, clear, anchor, verify. It shows a Regulatory Coverage Summary mapping each check to EU AI Act articles, with gaps highlighted. No API keys, no network calls.

## Three Lines to Start Witnessing

### OpenAI

```typescript
import { Witness } from "@tenova/swt3-ai";
import OpenAI from "openai";

const witness = new Witness({
  endpoint: "https://your-witness-endpoint.example.com",
  apiKey: "axm_live_...",
  tenantId: "YOUR_TENANT",
});

const client = witness.wrap(new OpenAI()) as OpenAI;

// Non-streaming
const response = await client.chat.completions.create({
  model: "gpt-4o",
  messages: [{ role: "user", content: "Summarize this contract..." }],
});
console.log(response.choices[0].message.content);

// Streaming works too. Chunks arrive in real-time, witnessing happens after.
const stream = await client.chat.completions.create({
  model: "gpt-4o",
  messages: [{ role: "user", content: "Explain quantum computing" }],
  stream: true,
});
for await (const chunk of stream) {
  process.stdout.write(chunk.choices[0]?.delta?.content ?? "");
}
```

### Anthropic

```typescript
import { Witness } from "@tenova/swt3-ai";
import Anthropic from "@anthropic-ai/sdk";

const witness = new Witness({
  endpoint: "https://your-witness-endpoint.example.com",
  apiKey: "axm_live_...",
  tenantId: "YOUR_TENANT",
});

const client = witness.wrap(new Anthropic()) as Anthropic;

const message = await client.messages.create({
  model: "claude-sonnet-4-20250514",
  max_tokens: 1024,
  messages: [{ role: "user", content: "Draft a compliance memo" }],
});
```

### Vercel AI SDK (Next.js / React)

```typescript
import { Witness } from "@tenova/swt3-ai";
import { streamText } from "ai";
import { openai } from "@ai-sdk/openai";

const witness = new Witness({
  endpoint: "https://your-witness-endpoint.example.com",
  apiKey: "axm_live_...",
  tenantId: "YOUR_TENANT",
});

const prompt = "Summarize this contract for the board";

const result = await streamText({
  model: openai("gpt-4o"),
  prompt,
  onFinish: witness.vercelOnFinish({ promptText: prompt }),
});
```

The `onFinish` hook is framework-native. No wrapping, no proxying. It fires after the stream completes and works with any Vercel AI SDK provider.

## What the SDK Does

When your AI makes a call, the SDK:

1. **Hashes** the prompt and response locally using SHA-256 (raw text never leaves your machine)
2. **Extracts** numeric factors: model version, latency, token count, guardrail status
3. **Clears** sensitive metadata based on your clearing level (you control what goes on the wire)
4. **Anchors** the factors into a cryptographic fingerprint anyone can independently verify
5. **Buffers** and flushes anchors in the background (median overhead: under 1ms)
6. **Returns** your original response completely untouched

For streaming: chunks arrive to the developer in real-time. The SDK accumulates content in the background and witnesses after the stream completes.

### Signed Witness Receipts

Every receipt returned by the witness API is Ed25519-signed by TeNova. This means you hold cryptographic proof that an independent party received and validated your evidence -- without having to call us back to confirm it. The signature is verifiable against the public key published in our DID document at `did:web:sovereign.tenova.io`.

Each receipt also includes a `proof_chain` showing how your anchor will be rolled into a daily Merkle tree and independently timestamped by an RFC 3161 Timestamp Authority. Three layers of evidence: who witnessed it (Ed25519 signature), that it belongs to a tamper-evident set (Merkle inclusion), and when that set was sealed (RFC 3161 timestamp).

See the [Witness Receipt Verification Guide](https://sovereign.tenova.io/guides/witness-receipt-verification.html) for step-by-step verification instructions with Python and TypeScript code examples.

## Witness Agent Tool Calls

If your AI agent calls tools or functions, wrap them to create a record of every invocation:

```typescript
const search = witness.wrapTool(
  (query: string) => db.execute(query),
  "search_database"
);

const results = await search("SELECT * FROM transactions WHERE amount > 10000");
// An AI-TOOL.1 anchor is minted recording: tool name, latency, success/failure
```

Each anchor records the tool name, input/output hashes, latency, and success or failure.

## Witness Agent Resource Access

New in v0.2.10. Wrap any function your agent uses to access external resources. The SDK records what was accessed and whether it was within the agent's declared scope:

```typescript
const queryCustomers = witness.wrapAccess(
  (sql: string) => db.execute(sql),
  "customer-database",      // resource name
  "read-only analytics"     // declared authorization scope
);

const results = await queryCustomers("SELECT name FROM customers");
// An AI-ACC.1 anchor is minted recording:
//   - Was it accessed? (yes)
//   - Was it within scope? (yes)
//   - Was access granted? (yes)
```

If the agent tries to access something outside its declared scope, the anchor records a FAIL verdict with a full evidence trail.

## Detect Instruction Drift

New in v0.2.10. The SDK separately hashes the system prompt (base instructions) for each inference. If your agent's instructions change between audit periods, the hash changes and the platform flags it as instruction drift.

This happens automatically. No configuration needed. The system prompt hash is extracted from:
- OpenAI: messages where `role === "system"`
- Anthropic: the `system` parameter

The hash is included at clearing levels 0 and 1, stripped at levels 2 and 3.

## RAG Context Witnessing

New in v0.4.3. Witness what context chunks your RAG pipeline retrieves, from which corpus, and how relevant they are. Chunk text is never transmitted -- only SHA-256 hashes.

```typescript
// Zero-friction: pass raw strings, SDK handles hashing
witness.witnessRagContext({
  chunks: ["chunk text 1", "chunk text 2", "chunk text 3"],
  corpusId: "legal-docs-v3",
});
```

This mints an AI-RAG.1 (Context Retrieval Provenance) anchor. Add similarity scores to also get AI-RAG.2 (Context Relevance):

```typescript
import type { RagChunk } from "@tenova/swt3-ai";

witness.witnessRagContext({
  chunks: [
    { contentHash: "abc123...", sourceId: "doc-7/p3", similarityScore: 0.92 },
    { contentHash: "def456...", sourceId: "doc-2/p1", similarityScore: 0.78 },
    { contentHash: "789abc...", sourceId: "doc-4/p2", similarityScore: 0.61 },
  ],
  corpusId: "legal-docs-v3",
  embeddingModel: "text-embedding-3-small",
  similarityThreshold: 0.75,  // triggers AI-RAG.2
});
```

One call. Two procedures. Complete retrieval attestation.

Maps to: EU AI Act Art. 12(2)(a) (reference database logging), Art. 10(2) (data quality), NIST AI RMF MAP 3.5 (data provenance).

## Model Weight Integrity

Witness the actual model weights, not just the model name string:

```typescript
// File path: SDK hashes automatically
witness.witnessModelWeights("/models/llama-3.1-70b.safetensors");

// Pre-computed hash with verification
witness.witnessModelWeights(
  { fileHash: "abc123...", format: "safetensors" },
  { expectedHash: "abc123..." },  // PASS if match, FAIL if mismatch
);

// Adapter stack + quantization
witness.witnessAdapterStack(
  [{ name: "lora-legal", adapterHash: "aaa111" }],
  "llama-3.1-70b",
);
witness.witnessQuantization("gptq", { bits: 4, groupSize: 128 });
```

Maps to: EU AI Act Art. 15(4) (resilience against modification), Art. 12(2)(b) (version logging).

## TPM Platform Attestation (AI-HW.3)

Prove host firmware integrity via TPM 2.0. Reads PCR registers 0-7 and mints a hardware root-of-trust anchor. All raw values are SHA-256 hashed before leaving the module:

```typescript
// Auto-detect: reads /dev/tpm0 via tpm2-tools
witness.witnessTPMAttestation();

// Or provide a pre-computed snapshot
import { queryTPM } from "@tenova/swt3-ai";
const snapshot = queryTPM();
witness.witnessTPMAttestation({ snapshot });
```

If no TPM is available (cloud VM, dev machine), returns a valid anchor with factor_a=0. No crash, no error. Graceful degradation by design.

Use case: sovereign/air-gapped deployments where you must prove the host was not tampered with. Combined with AI-HW.1 (GPU inventory), gives full hardware root-of-trust from silicon to model.

Maps to: NIST 800-53 SC-12 (cryptographic key establishment). Patent pending.

## Environmental Attestation (Residential and Edge AI)

Witness the physical compute environment for distributed, edge-deployed, or residential AI nodes. Proves the hardware operated within safe thermal and power bounds during inference:

```typescript
// Zero-config: auto-detects Linux thermal sensors
witness.witnessEnvironment();

// Manual readings from smart panel APIs or IPMI
witness.witnessEnvironment({
  temperatureCelsius: 42,
  thresholdCelsius: 75,
  nodeType: "residential",
});

// Power integrity: draw vs capacity
witness.witnessEnergyDraw({
  powerWatts: 1200,
  capacityWatts: 2400,
  nodeType: "edge",
});
```

If no sensors are available (dev machine, cloud VM), returns a valid anchor with zero readings. No crash, no error.

Use case: enterprises renting compute on distributed residential nodes need cryptographic proof that the node was operating within safe bounds, was not throttled, and was not physically tampered with during their inference window.

Maps to: NIST 800-53 PE-14 (environmental controls), EU AI Act Annex I (product safety for home-integrated AI).

## Skill Manifest Attestation

Witness which skills, tools, and plugins are loaded in your agent:

```typescript
// Zero-friction: just names
witness.witnessSkillManifest(["code_exec", "web_search", "file_read"]);

// Memory context
witness.witnessMemoryContext([
  { sourceType: "vector_store", sourceId: "pinecone-prod" },
  { sourceType: "conversation", sourceId: "session-123" },
]);

// Reward model binding
witness.witnessRewardModel("rm-v3-legal", { method: "dpo" });
```

Maps to: EU AI Act Art. 12(2)(b) (capability tracking), NIST AI RMF GOVERN 1.7 (capability documentation).

## Multi-Agent Chains, Violations, and Safety (v0.5.0)

New in v0.5.0. Convenience methods for 8 additional procedures covering multi-agent orchestration, policy enforcement, human oversight, and training data governance:

```typescript
// Multi-agent chain handoff (AI-CHAIN.1)
witness.witnessChainHandoff(3, "step-2-reviewer");

// Policy violation reporting (AI-VIO.1)
witness.witnessViolation(3, "PII in output", { autoDetected: true, policyCategory: "data" });

// Agent charter attestation (AI-CHR.1)
witness.witnessCharter({ charterText: "You are a fraud detection assistant..." });

// Model registry check (AI-MDL.8)
witness.witnessModelRegistry("gpt-4o-2025-04-16", "eu-approved-models-v3");

// Reviewer identity binding for four-eyes rule (AI-HITL.3)
witness.witnessReviewerIdentity(2, 2, { method: "cryptographic" });

// Safe state attestation (AI-SAFE.1)
witness.witnessSafeState({ mechanismExists: true, safeStateConfirmed: true });

// Training data statistics (AI-DATA.3)
witness.witnessTrainingStats(50000, 128, { classBalanceRatio: 0.85 });

// Training data PII lifecycle (AI-DATA.4)
witness.witnessTrainingPiiLifecycle(10000, { eventType: "pseudonymization", datasetId: "training-v3" });
```

Maps to: EU AI Act Art. 10(3), Art. 10(5), Art. 12(2)(a), Art. 12(3)(d), Art. 13, Art. 14(4)(e), Art. 14(5), Art. 51. NIST AI RMF MANAGE 3.2, MANAGE 4.1, GOVERN 1.2.

## Agent Identity

Bind a unique identity to every anchor your agent produces:

```typescript
const witness = new Witness({
  endpoint: "...",
  apiKey: "axm_...",
  tenantId: "...",
  agentId: "fraud-detector-prod",
  signingKey: "swt3_sk_...",  // HMAC-SHA256 signing for non-repudiation
});
```

The `agentId` survives all clearing levels. The `signingKey` produces an HMAC-SHA256 signature on every anchor, proving which agent instance created it. When a signing key is registered server-side, the server validates the signature on ingestion and rejects tampered payloads. This enables:
- **Payload authenticity** -- server verifies the SDK that minted the anchor held the registered secret
- **Tamper detection** -- any modification after signing causes rejection (422)
- Per-agent compliance passports
- Fleet-wide governance dashboards
- Agent-scoped evidence packages for auditors

Receipts include `signature_verified: true` when the server confirms the signature.

## Trust Mesh (Mutual Agent Verification)

Before two agents exchange data or invoke each other's tools, each verifies the other's compliance posture. No anchor, no handshake.

```typescript
// Agent A: present a signed credential
const credentialA = witnessA.presentCredential();
// Send credentialA to Agent B over your transport layer

// Agent B: verify Agent A's credential
witnessB.trustRegistry.trustTenant("TENANT_A");
witnessB.trustRegistry.registerSigningKey("agent-alpha", "shared-secret-a");
const result = witnessB.verifyTrust(credentialA);

if (result.granted) {
  // Trust level: 1=basic, 2=verified, 3=attested, 4=sovereign
  console.log(`Trusted at level ${result.trustLevel}`);
} else {
  console.log(`Denied: ${result.denialReason}`);
}
```

**Trust levels:**

| Level | Name | Requires |
|-------|------|----------|
| 1 | Basic | Valid credential, unsigned or unverifiable |
| 2 | Verified | Valid credential + verified HMAC signature |
| 3 | Attested | Verified + hardware attestation + guardrails |
| 4 | Sovereign | Attested + clearing level >= 2 |

Unsigned credentials are automatically capped at TRUST_BASIC. You cannot claim a higher trust level without a verified signature.

**Key exchange:** Exchange signing keys out-of-band (environment variables, secrets manager, KMS). Never send keys over the wire alongside credentials. Each agent registers the counterpart's key:

```typescript
// Agent A registers B's key, B registers A's key
witnessA.trustRegistry.registerSigningKey("agent-beta", process.env.AGENT_B_KEY!);
witnessB.trustRegistry.registerSigningKey("agent-alpha", process.env.AGENT_A_KEY!);
```

**Zero-friction path:** Trust mesh works without signing keys. Agents without keys get TRUST_BASIC (level 1), which is sufficient for non-sensitive coordination. Add keys when you need verified or attested trust.

**Credential auto-population:** `presentCredential()` automatically includes which procedures the agent has witnessed and whether hardware attestation (AI-HW.1 or AI-HW.3) has been performed. No manual tracking needed.

Every verification (pass or fail) mints AI-TRUST.1 + AI-TRUST.2 anchors. Denials produce evidence too.

Maps to: EU AI Act Art. 14 (human oversight and mutual accountability between AI systems).

## Policy-as-Code (swt3.yaml)

New in v0.5.2. Define your entire witnessing policy in a YAML file instead of passing 25+ constructor parameters:

```bash
npx swt3 init          # interactive profile picker
npx swt3 init --profile eu-ai-act-high-risk --tenant ACME
```

This generates a `swt3.yaml` file. Then load it:

```typescript
const witness = Witness.fromConfig();              // auto-finds swt3.yaml
const witness = Witness.fromConfig("prod.yaml");   // explicit path
```

### File Composition (extends)

Layer configs for environment-specific overrides:

```yaml
# prod.yaml
extends: base.yaml
clearing_level: 2
signing_key_env: SWT3_SIGNING_KEY
```

Supports single files or chains (`extends: [base.yaml, team.yaml]`). Merge order: extends < profile < explicit config. Cycle detection and depth limit (10) built in.

### Built-in Profiles

14 profiles ship with the SDK -- 7 framework profiles and 7 industry verticals:

| Profile | Use Case |
|---------|----------|
| `eu-ai-act-high-risk` | EU AI Act high-risk: clearing 2, signing required, jurisdiction required |
| `nist-ai-rmf` | NIST AI RMF: full procedure coverage, moderate policy |
| `cost-conscious` | Token budget governance: 25K/session ceiling, cost attribution |
| `owasp-agentic-top10` | OWASP Agentic Top 10: fail-closed, 100K tokens, depth 8 |
| `mythos-defense` | Exploit chain containment: clearing 3, strict trust, depth 5 |
| `granite-sovereign` | IBM Granite on-prem: air-gap ready, hardware attestation |
| `minimal` | Development: clearing 0, no policy enforcement |
| `fintech-model-risk` | SR 11-7 model risk: drift monitoring, clearing 2, signing required |
| `healthcare-clinical` | HIPAA clinical AI: consent witnessing, clearing 3, PII protection |
| `insurance-underwriting` | Underwriting AI: fairness, explainability, DPIA, clearing 2 |
| `telecom-compliance` | Telecom fraud/network AI: performance monitoring, incident response |
| `defense-govcon` | CMMC/RMF: clearing 3, strict chain enforcement, SBOM required |
| `content-platform` | Content moderation: watermark verification, transparency, consent |
| `autonomous-systems` | Autonomous/robotics: safety, robustness, dual-use, human oversight |

### Diagnostics

```bash
npx swt3 doctor        # 8 checks: YAML, env vars, profile, extends, sections
npx swt3 doctor --json  # machine-readable for CI/CD
```

### Compliance Status

See your framework coverage at a glance:

```bash
npx swt3 status                       # brief: progress bar + next steps
npx swt3 status --full                # all articles, covered + gaps
npx swt3 status --framework EU-AI-ACT # override target framework
npx swt3 status --json                # machine-readable for CI/CD
npx swt3 status --compact             # one-line summary for scripts
```

Shows which framework articles are covered, which are missing, and the exact SDK method to close each gap. Zero network calls. Works offline.

### Schema Validation

Validate config files programmatically:

```typescript
import { validateSchema } from "@tenova/swt3-ai";

const result = validateSchema(parsedYaml);
if (!result.valid) {
  console.error(result.errors);
}
```

## Merkle Accumulator (Session-Level Integrity)

New in v0.5.2. Compute Merkle roots over batches of anchors for tamper-evident session integrity:

```typescript
import { MerkleAccumulator, verifyMerkleProof } from "@tenova/swt3-ai";

const acc = new MerkleAccumulator({ tenantId: "ACME" });

// Accumulate fingerprints as anchors are minted
acc.add("abc123def456");
acc.add("789012345678");

// Compute session root (persisted to JSONL automatically)
const session = acc.flush();
console.log(session.root);  // 64-char hex Merkle root

// Generate an inclusion proof for any fingerprint
const proof = acc.prove("abc123def456");
console.log(verifyMerkleProof("abc123def456", proof));  // true
```

Enable via config:

```yaml
merkle:
  enabled: true
  accumulator_interval: 0  # 0 = compute on every flush
```

Cross-language parity with Python SDK. Domain-separated (SWT3:LEAF: / SWT3:NODE:) to prevent second-preimage attacks.

## Gatekeeper Mode (Pre-Call Attestation)

New in v0.3.4. Require guardrails to be active *before* the model is called, not just observed after:

```typescript
import { Witness, GatekeeperError } from "@tenova/swt3-ai";

const witness = new Witness({
  endpoint: "...",
  apiKey: "axm_...",
  tenantId: "...",
  strict: true,
  guardrailsRequired: 2,
  guardrailNames: ["content-filter", "pii-scanner"],
});

const client = witness.wrap(new OpenAI()) as OpenAI;

// If fewer than 2 guardrails are active, this throws GatekeeperError
// BEFORE the model call happens. No inference runs without safeguards.
try {
  const response = await client.chat.completions.create({
    model: "gpt-4o",
    messages: [{ role: "user", content: "..." }],
  });
} catch (e) {
  if (e instanceof GatekeeperError) {
    console.log(`Blocked: ${e.message}`);
    // An AI-GRD.3 FAIL anchor is minted recording the gate failure
  }
}
```

Gatekeeper mode mints an **AI-GRD.3** anchor with:
- **factor_a** = required guardrail count
- **factor_b** = actual guardrail count
- **factor_c** = 1 if gate passed, 0 if blocked

## Agent Cost Governance

Every inference witnessed by the SDK captures prompt and completion token counts from the API response. Combined with `max_tokens_per_session`, this gives you a per-agent, per-session cost ceiling with a complete audit trail.

```yaml
# .swt3.yaml
profile: cost-conscious        # Built-in budget profile (25K tokens)

mcp_policy:
  max_tokens_per_session: 25000  # Hard cutoff per session
  fail_secure: true              # Halt and record on budget exceeded
```

```typescript
import { Witness } from "@tenova/swt3-ai";

const witness = new Witness({ /* ... */ });
const client = witness.wrap(new OpenAI()) as OpenAI;

// Every call through the wrapped client automatically tracks tokens.
// When the session budget is exhausted, the chain enforcer halts
// further calls and mints a token_budget violation anchor.

// Manual token recording (for custom pipelines):
witness.recordSessionTokens(1500);
```

Token usage flows into the witness ledger alongside every other anchor. Your auditor sees what the agent did, whether it complied, and what it cost -- in one export.

## Multi-Agent Chain Linking

New in v0.3.4. Link anchors across agents in a multi-step pipeline using `cycleId`:

```typescript
const witness = new Witness({
  endpoint: "...",
  apiKey: "axm_...",
  tenantId: "...",
  agentId: "step-1-classifier",
  cycleId: "txn-review-abc123",  // shared across all agents in the chain
});
```

The `cycleId` survives all clearing levels and appears in every anchor. An auditor can reconstruct the full decision chain by filtering on a single cycle ID.

## Policy Version Binding

New in v0.3.4. Tie every anchor to the specific policy configuration that was in effect:

```typescript
const witness = new Witness({
  endpoint: "...",
  apiKey: "axm_...",
  tenantId: "...",
  policyVersion: "v2.1.0-prod-2026-04-20",
});
```

The SDK hashes the policy version string (SHA-256, first 12 characters) and includes it in every payload. When policies change between audit periods, the hash changes -proving which rules were in effect for each inference.

## What Gets Witnessed

Each inference produces anchors for these checks. Every check maps to a regulation.

| Check | What It Proves | Plain English | Regulation |
|-------|---------------|---------------|------------|
| AI-INF.1 | Prompt and response were captured | "Was the inference logged?" | EU AI Act Art. 12 |
| AI-INF.2 | Latency was within threshold | "Was response time acceptable?" | NIST AI RMF MEASURE 2.6 |
| AI-MDL.1 | Deployed model matches approved hash | "Is this the right model?" | EU AI Act Art. 9 |
| AI-MDL.2 | Model version was recorded | "Is the model version tracked?" | EU AI Act Art. 72 |
| AI-GRD.1 | Required safety guardrails were active | "Are enough guardrails running?" | NIST AI RMF MANAGE 4.1 |
| AI-GRD.2 | No refusal or content filter triggered | "Did a safety filter trigger?" | EU AI Act Art. 9 |
| AI-TOOL.1 | Tool/function call was recorded | "Did the tool call succeed?" | NIST AI RMF MANAGE 4.1 |
| AI-ACC.1 | Resource access was within scope | "Was the access authorized?" | EU AI Act Art. 14 |
| AI-ID.1 | Agent identity was attested | "Is the agent identified?" | EU AI Act Art. 13 |

### EU AI Act Article Mapping

SWT3 AI witnessing procedures map to specific EU AI Act obligations. Sample mapping (300 procedures total):

| Procedure | EU AI Act Article | Obligation | Demo | Production |
|-----------|-------------------|------------|------|------------|
| AI-INF.1 | Art. 12(1) | Automatic Logging of Use Periods | ✓ | ✓ |
| AI-INF.2 | Art. 15(3) | Performance Consistency Monitoring | -| ✓ |
| AI-INF.3 | Art. 12(1) | Volume & Usage Logging | -| ✓ |
| AI-MDL.1 | Art. 9(4a) | Model Risk Identification | ✓ | ✓ |
| AI-MDL.2 | Art. 12(2b) | Version & Lineage Tracking | -| ✓ |
| AI-MDL.3 | Art. 72(1) | Post-Market Drift Monitoring | -| ✓ |
| AI-MDL.4 | Art. 15(4) | Feedback Loop Isolation | -| ✓ |
| AI-GRD.1 | Art. 9(2a) | Risk Mitigation Measures | ✓ | ✓ |
| AI-GRD.2 | Art. 9(4b) | Content Safety Filtering | -| ✓ |
| AI-GRD.3 | Art. 10(2f) | PII & Data Protection | -| ✓ |
| AI-EXPL.1 | Art. 13(1) | Transparency & Explainability | -| ✓ |
| AI-EXPL.2 | Art. 13(3b) | Confidence Calibration | -| ✓ |

The demo demonstrates 5 procedures using simulated data. All 275 are available in production with real inference data. ~2,950 cross-language tests ensure fingerprint parity across Python, TypeScript, Swift, Rust, C#, Ruby, Go, and MCP. [See live conformity →](https://sovereign.tenova.io/audit/axm_audit_demo_eu_ai_act_public)

## How Verdicts Work

Every anchor carries three numbers:

- **factor_a** = the threshold (what should happen)
- **factor_b** = the observation (what actually happened)
- **factor_c** = context (extra detail)

The verdict is a simple comparison. No AI, no probability. Just math.

### Reading an Anchor

```
Check: AI-GRD.1    factor_a: 2    factor_b: 3    factor_c: 1    Verdict: PASS

Translation: "We required 2 guardrails. 3 were active. All passed."
```

```
Check: AI-ACC.1    factor_a: 1    factor_b: 0    factor_c: 0    Verdict: FAIL

Translation: "Access attempt occurred. Target was outside declared scope. Access denied."
```

### Factor Reference

| Check | factor_a | factor_b | factor_c | Verdict Rule |
|-------|----------|----------|----------|-------------|
| AI-INF.1 | 1 (required) | 1 if hashes present | 0 | PASS if b >= a |
| AI-INF.2 | Latency limit (ms) | Actual latency (ms) | 1 if over limit | PASS if b <= a |
| AI-MDL.1 | 1 (required) | 1 if hash present | 0 | PASS if b >= a |
| AI-MDL.2 | 1 (required) | 1 if version recorded | 0 | PASS if b >= a |
| AI-GRD.1 | Required count | Active count | 1 if all passed | PASS if b >= a |
| AI-GRD.2 | 1 (clean expected) | 0 if refusal | 0 | PASS if b >= a |
| AI-GRD.3 | Required count | Active count | 1=passed, 0=blocked | PASS if b >= a AND c == 1 |
| AI-TOOL.1 | 1 (called) | Latency (ms) | 1=success, 0=error | PASS if b >= a |
| AI-ACC.1 | 1 (accessed) | 1=in scope, 0=out | 1=granted, 0=denied | PASS if b >= a |
| AI-ID.1 | 1 (required) | 1 if identity present | 0 | PASS if b >= a |

### Verify Any Anchor From Your Terminal

```bash
echo -n "WITNESS:DEMO_TENANT:AI-INF.1:1:1:0:1774800000000" | sha256sum | cut -c1-12
# Produces a 12-character fingerprint. Compare it to the anchor. If it matches, the anchor is real.
```

No SDK needed. Works on any machine, any language.

## Self-Hosted Deployment

Run the full stack inside your own infrastructure. No data leaves your network boundary.

### SWT3 Gateway (LLM Proxy)

A zero-latency Go reverse proxy that witnesses every inference transparently. Deploy inside your VPC, point your app at the gateway instead of the LLM provider. One line change:

```bash
docker run -d \
  -e SWT3_API_KEY=axm_live_your_key \
  -e SWT3_TENANT_ID=YOUR_ENCLAVE \
  -e SWT3_UPSTREAM=https://api.openai.com \
  -p 8443:8443 \
  tenova/swt3-gateway:latest
```

```typescript
// One line change. Everything else stays the same.
const client = new OpenAI({ baseURL: "http://gateway:8443/v1" });
```

Multi-provider routing, model allowlist (advisory or strict), streaming support, HMAC payload signing. Helm chart included for Kubernetes.

[Gateway Documentation](https://github.com/tenova-labs/swt3-ai/tree/main/packages/swt3-gateway)

### Axiom Sovereign Engine™ (Full Platform)

The complete compliance platform as a container: dashboard, witness engine, evidence chain.

```bash
# Three-service deployment (dashboard + witness engine + postgres)
docker compose up -d

# Air-gap export for disconnected environments
docker save axiom-sovereign-engine:latest | gzip > axiom-sovereign.tar.gz
```

- UBI 9 Minimal base (Iron Bank compatible, DoD IL2-IL5)
- Non-root runtime, FIPS-validated OpenSSL 3.x
- Works air-gapped: `docker load` on the target, no internet required
- Helm chart for Kubernetes orchestration

### Deployment Options

| Mode | What You Run | Data Residency |
|------|-------------|----------------|
| **SDK only** | `npm install @tenova/swt3-ai` | Hashes leave, data stays |
| **Gateway** | Docker container in your VPC | Raw traffic never leaves your network |
| **Self-hosted platform** | Docker Compose or Helm | Everything on your infrastructure |
| **Air-gapped** | `docker load` from tarball | Zero internet connectivity required |

## Sovereign Cloud Support

The SDK works with any OpenAI-compatible endpoint. Run models on your own infrastructure and witness every inference identically:

```typescript
// vLLM with Llama 3 on your hardware
const client = witness.wrap(
  new OpenAI({ baseURL: "http://gpu-cluster.internal:8000/v1" }),
) as OpenAI;

// Ollama for local development
const localClient = witness.wrap(
  new OpenAI({ baseURL: "http://localhost:11434/v1" }),
) as OpenAI;

// xAI Grok
const grokClient = witness.wrap(
  new OpenAI({
    apiKey: process.env.XAI_API_KEY,
    baseURL: "https://api.x.ai/v1",
  }),
) as OpenAI;

// Thinking Machines Inkling (vLLM)
const client = witness.wrapOpenAI(
  new OpenAI({ apiKey: "not-needed", baseURL: "http://gpu-cluster:8000/v1" })
);

// Azure OpenAI
const azureClient = witness.wrap(
  new OpenAI({
    apiKey: process.env.AZURE_OPENAI_KEY,
    baseURL: "https://your-resource.openai.azure.com/openai/deployments/gpt-4o",
  }),
) as OpenAI;
```

Same anchors, same ledger, same audit trail. Regardless of where the model runs.

## Clearing Levels (Privacy Control)

You control what leaves your infrastructure. The SDK always returns the full response to your code. Clearing only affects the witness payload.

| Level | Name | What Goes on the Wire | Use Case |
|-------|------|-----------------------|----------|
| 0 | Analytics | Everything: hashes, factors, model, provider, guardrails, prompt hash | Internal analytics |
| 1 | Standard | Hashes, factors, model, provider (no raw text ever) | **Default.** Production apps |
| 2 | Sensitive | Hashes, factors, model only. No provider, no guardrail names | Healthcare, legal, PII |
| 3 | Classified | Numeric factors only. Model name hashed. Zero metadata | Defense, air-gapped |

```typescript
const witness = new Witness({
  endpoint: "...",
  apiKey: "axm_...",
  tenantId: "...",
  clearingLevel: 2, // Sensitive: strips provider and guardrail names
});
```

At every level, raw prompts and responses **never leave your infrastructure**. Only SHA-256 hashes and numeric factors travel on the wire.

## Local Mode (No Account Needed)

Witness your first inference with zero configuration:

```typescript
import { Witness } from "@tenova/swt3-ai";
import OpenAI from "openai";

const witness = new Witness(); // No args. Local mode.
const client = witness.wrap(new OpenAI());

const response = await client.chat.completions.create({
  model: "gpt-4o",
  messages: [{ role: "user", content: "What is the EU AI Act?" }],
});

// Console output:
//   [SWT3] Local mode -- anchors saved to ./swt3-local/
//   [SWT3] 5 procedures witnessed across 7 frameworks (EU-AI-ACT, ISO-42001, ...)
//   [SWT3] Run witness.coverage("EU-AI-ACT") to see your coverage score

const report = witness.coverage("EU-AI-ACT");
console.log(`Score: ${report.score} (${report.covered_count}/${report.total_controls})`);
```

Anchors are saved as JSON in `./swt3-local/`. Add `swt3-local/` to your `.gitignore`. When you are ready to persist evidence to the cloud, add your endpoint and API key:

```typescript
const witness = new Witness({
  endpoint: "https://sovereign.tenova.io/api/v1",
  apiKey: "axm_live_...",
  tenantId: "YOUR_TENANT",
});
```

## Compliance Intelligence

Resolve any procedure to every regulation it satisfies. Offline, zero network calls:

```typescript
import { resolve } from "@tenova/swt3-ai";

resolve("AI-FAIR.1");
// { "EU-AI-ACT": "Art.10(2)(f)", "NIST-AI-RMF": "MEASURE 2.5", "ISO-42001": "A.8.4", ... }

resolve("AI-INF.1");
// { "EU-AI-ACT": "Art.12(1)", "FIVE-EYES-AGENTIC": "FE-2,FE-4", ... }
```

189 frameworks bundled. 300 procedures mapped. Updated with each SDK release.

## Local SDK vs Connected

| Capability | Local SDK | Connected (free tier) |
|---|---|---|
| Mint anchors | Yes | Yes |
| Verify one anchor | Yes | Yes |
| Evidence retention | Files on disk | 7 days (free) / 90 days (Pro) |
| Compliance dashboard | No | Yes |
| Agent Passport | No | Yes (Pro) |
| Fleet dashboard | No | Yes (Pro) |
| EU AI Act conformity | No | Yes (Pro) |
| Auditor evidence packages | No | Yes (Pro) |
| Access violation tracking | No | Yes (Pro) |
| Audit-ready evidence chain | No | Yes |

> Local mode is for development and testing. Connected mode is for production evidence.

## Resilience (Flight Recorder)

The SDK never blocks your inference. If the witness endpoint is unreachable, payloads move to a dead-letter queue. When connectivity returns, the backlog drains automatically. Your production system is never affected.

```typescript
const witness = new Witness({
  endpoint: "...",
  apiKey: "axm_...",
  tenantId: "...",
  bufferSize: 50,       // flush every 50 anchors
  flushInterval: 10,    // or every 10 seconds
  maxRetries: 5,        // retry before dead-lettering
});
```

## API Reference

### `new Witness(options)`

| Option | Default | Description |
|--------|---------|-------------|
| `endpoint` | required | Witness endpoint URL |
| `apiKey` | required | API key (axm_ prefix) |
| `tenantId` | required | Your tenant identifier |
| `clearingLevel` | 1 | Privacy level (0-3) |
| `bufferSize` | 10 | Flush after N anchors |
| `flushInterval` | 5 | Flush after N seconds |
| `timeout` | 10000 | HTTP timeout (ms) |
| `maxRetries` | 3 | Retries before dead-letter |
| `guardrailNames` | [] | Active guardrail names |
| `agentId` | - | Agent identity (survives all clearing levels) |
| `signingKey` | - | Signing key for payload non-repudiation (HMAC-SHA256 secret or ML-DSA-65 hex seed) |
| `signingAlgorithm` | - | `"hmac-sha256"` (default) or `"ml-dsa-65"` (FIPS 204 post-quantum) |
| `cycleId` | - | Multi-agent chain link (survives all clearing levels) |
| `policyVersion` | - | Policy config identifier (hashed in payloads) |
| `strict` | false | Gatekeeper mode: block inference if guardrails insufficient |
| `latencyThresholdMs` | 30000 | AI-INF.2 latency limit (ms) |
| `guardrailsRequired` | 0 | AI-GRD.1 minimum guardrail count |
| `onFlush` | - | Callback `(payloads, receipts) => void` after each flush |
| `factorHandoff` | - | "file" for local factor export |
| `factorHandoffPath` | - | Directory for handoff files |

### Methods

| Method | Description |
|--------|-------------|
| `witness.wrap(client)` | Returns a Proxy that behaves identically to the original client. Supports OpenAI, Anthropic, and AWS Bedrock. |
| `witness.wrapTool(fn, name?)` | Wraps a function for tool call witnessing (AI-TOOL.1). |
| `witness.wrapAccess(fn, resource?, scope?)` | Wraps a function for resource access witnessing (AI-ACC.1). |
| `witness.vercelOnFinish(opts?)` | Returns an onFinish callback for Vercel AI SDK streamText/generateText. |
| `witness.flush()` | Force-flush all buffered payloads. Returns receipts. |
| `witness.stop()` | Stop the witness and flush remaining payloads. |

### Adapter Compatibility

| Provider | Adapter | Status |
|----------|---------|--------|
| OpenAI | `witness.wrap(new OpenAI())` | Supported (chat, streaming, functions) |
| Anthropic | `witness.wrap(new Anthropic())` | Supported (messages, streaming) |
| AWS Bedrock | `witness.wrap(bedrockClient)` | Supported (invoke, streaming) |
| Vercel AI SDK | `witness.vercelOnFinish()` | Supported (streamText, generateText) |
| xAI (Grok) | `witness.wrap(new OpenAI({ baseURL }))` | Supported (OpenAI-compatible) |
| vLLM / Ollama | `witness.wrap(new OpenAI({ baseURL }))` | Supported (OpenAI-compatible) |
| Azure OpenAI | `witness.wrap(azureClient)` | Supported (OpenAI-compatible) |
| Google ADK | `wrapA2A(client)` | Supported (A2A task lifecycle) |
| CrewAI | `wrapCrewAI(crew)` | Supported (multi-agent orchestration) |
| LangGraph | `wrapLangGraph(graph)` | Supported (state graph orchestration) |
| Microsoft AGT | `wrapAGT(engine)` | Supported (Agent Governance Toolkit) |
| TypeSafe AI (Jev) | `wrapJev(client)` | Supported (Choice/Score/Noul) |
| NVIDIA OpenShell | `OpenShellWitness` class | Supported (OCSF event streams) |
| IBM watsonx.ai | `wrapGranite(model, witness)` | Supported (generate, generateText, streaming) |
| AWS Bedrock Guardrails | `wrapBedrockGuardrails(client, witness)` | Supported (guardrail policy decisions) |
| AWS Strands | `wrapStrands(agent, witness)` | Supported (agent orchestration) |
| Mistral AI | `wrapMistral(client, witness)` | Supported (chat, streaming, async) |
| NVIDIA NemoClaw | `NemoClawWitness` class | Supported (policy engine decisions) |
| NVIDIA ROSClaw | `ROSClawWitness` class | Supported (ROS 2 robotics audit logs) |

## OpenTelemetry Export

New in v0.3.6. Send SWT3 anchors to your existing observability stack as OTel spans:

```typescript
import { Witness } from "@tenova/swt3-ai";
import { OTelExporter } from "@tenova/swt3-ai/exporters/otel";

const exporter = new OTelExporter({ tracerName: "swt3-witness" });
const witness = new Witness({
  endpoint: "...",
  apiKey: "axm_...",
  tenantId: "...",
  onFlush: exporter.export.bind(exporter),
});

// Anchors now appear as spans in Datadog, Grafana, Jaeger, Honeycomb, etc.
// Span attributes: swt3.procedure_id, swt3.verdict, swt3.fingerprint, swt3.model_id, ...
```

Install: `npm install @opentelemetry/api`

The `onFlush` callback fires after each successful batch transmission. You can use it for any custom export destination, not just OTel.

## Installation

```bash
npm install @tenova/swt3-ai

# Peer dependencies (install whichever you use)
npm install openai              # for OpenAI adapter
npm install @anthropic-ai/sdk   # for Anthropic adapter
npm install @opentelemetry/api  # for OTel exporter
```

## Regulatory Coverage

The SWT3 AI Witnessing Profile maps to:

- **EU AI Act**: Articles 9, 10, 12, 13, 14, 53, 72
- **NIST AI RMF**: GOVERN, MAP, MEASURE, MANAGE functions
- **ISO 42001**: Annex A AI management controls
- **NIST 800-53**: SI-7 (integrity), AU-2/AU-3 (audit), AC controls
- **SR 11-7**: Model risk management (financial services)

## Zero Lock-in

Remove the `witness.wrap()` call. Your code works exactly as before. Anchors already minted stay in the ledger. There is nothing to undo.

## Cross-Language Parity

This SDK produces identical fingerprints to the Python, Swift, Rust, C#, Ruby, Go, Kotlin, and MCP SDKs. 10 languages, one audit trail. ~2,950 cross-language tests verified at build time.

| Layer | Language | Package |
|-------|----------|---------|
| Backend services | Python | swt3-ai |
| API routes / Edge | TypeScript | @tenova/swt3-ai |
| Frontend (Next.js) | TypeScript | @tenova/swt3-ai + Vercel AI SDK |
| Apple platforms | Swift | swt3-ai (Swift Package) |
| Systems / embedded | Rust | swt3-ai (crates.io) |
| Enterprise / .NET | C# | swt3-ai (NuGet) |
| Scripting / Rails | Ruby | swt3-ai (RubyGems) |
| Infrastructure / K8s | Go | swt3-ai (Go modules) |
| Agent hosts | MCP | @tenova/swt3-mcp |

## Privacy

Your prompts and responses **never leave your infrastructure**. The SDK computes SHA-256 hashes locally and transmits only irreversible hashes and numeric factors. At Clearing Level 3, even the model name is hashed. The witness endpoint is a blind registrar: it stores cryptographic proofs, not your data.

---

## Upgrading to v0.6.1

**Delegation trees (new):** `witnessDelegationTree()`, `delegationTreeFromTools()`, `delegationTreeFromCapabilities()` added. AI-DEL.1 procedure. No breaking changes.

**Resource consumption (new):** `witnessResourceConsumption()` now accepts optional `deploymentContext` field. No breaking changes.

**Deployment detection (new):** `import { detectDeploymentContext } from "@tenova/swt3-ai"`. New module, no changes to existing code.

## Upgrading to v0.6.0

**Lifecycle chains (new):** `beginLifecycle()`, `resumeLifecycle()` added. New exports: `LifecycleChainHandle`, `OVERRIDE_TRIGGER_CODES`, `AUTHORIZATION_LEVEL_CODES`, `FALLBACK_STATE_CODES`, `CONSEQUENCE_CATEGORY_CODES`, `DRIFT_RESPONSE_CODES`. No breaking changes. All existing code works unchanged.

**3 new procedures:** `witnessOperationalOverride()` (AI-EMRG.1), `witnessDriftConsequence()` (AI-DRIFT.2), `witnessChampionChallenger()` (AI-ASSESS.1). These are additive -- no existing behavior changes.

**Crosswalks updated:** 27 frameworks bundled (was 28). 4 new: TN-SB-1580, RI-AI-LAWS, VN-LAW-134, HEALTH-INS-AI.

## Upgrading to v0.5.9

**Local mode (new):** `new Witness()` with no args enters local mode. No breaking changes. Existing code with endpoint/apiKey/tenantId works exactly as before. `WitnessOptions` fields `endpoint`, `apiKey`, and `tenantId` are now optional.

**Compliance intelligence (new):** `resolve()`, `coverage()`, `crosswalkVersion()` added. New exports: `resolve`, `resolveFramework`, `crosswalkFrameworks`, `crosswalkProcedures`, `crosswalkVersion`. No breaking changes.

**coverage() return keys:** When called with a framework argument, the result uses `remaining` and `remaining_count` (not `missing`). `total_controls` and `covered_count` are also included.

**Buffer CTA updated:** The console message after first flush no longer shows the signup link or EU AI Act deadline. Connected users see a dashboard link instead.

### Previous versions

**v0.5.8:** Cross-silicon hardware, AGT + LangGraph adapters, K8s DaemonSet.

**v0.5.7:** Agent transactions, Google ADK, CrewAI, A2A.

**v0.5.2:** Policy-as-Code, `swt3 init`, built-in profiles.

**v0.5.0:** Trust Mesh, `presentCredential()`, `verifyTrust()`.

---

## Documentation

- [SDK Reference](https://sovereign.tenova.io/docs/) -- full API, all providers, clearing levels, configuration
- [10-Minute Quickstart](https://sovereign.tenova.io/guides/ai-witness-quickstart.html) -- from install to first anchor
- [SWT3 Protocol Spec](https://swt3.ai/spec) -- formal specification with ABNF grammar
- [Design Rationale](https://sovereign.tenova.io/guides/swt3-design-rationale.html) -- why every protocol decision was made
- [UCT™ Registry](https://swt3.ai/registry) -- full procedure catalog with factor definitions
- [Anchor Verifier](https://swt3.ai/verify) -- verify any anchor, zero server calls
- [Before & After](https://sovereign.tenova.io/guides/developer-before-after.html) -- manual audit evidence vs. cryptographic witness anchors
- [Integration Patterns](https://sovereign.tenova.io/guides/developer-integration-patterns.html) -- 8 instrumentation patterns mapped to regulatory requirements
- [What Your Auditor Sees](https://sovereign.tenova.io/guides/developer-auditor-bridge.html) -- both sides of a witness anchor, developer to auditor
- [CI/CD Integration](https://sovereign.tenova.io/guides/developer-cicd-guide.html) -- validate compliance configuration in your pipeline
- [Assessment Mapping](https://swt3.ai/registry) -- which procedures satisfy which regulatory requirements
- [Assessor Hot Sheet](https://sovereign.tenova.io/guides/assessor-hot-sheet.html) -- 2-page printable guide to hand your assessor during compliance reviews
- [Edge Attestation](https://sovereign.tenova.io/guides/edge-attestation.html) -- on-device AI witnessing for Apple platforms and edge K8s
- [Crosswalk Resolver API](https://sovereign.tenova.io/api/v1/crosswalks/resolve?procedure=AI-FAIR.1) -- query any procedure or framework control across 189 frameworks
- [All 330 Guides](https://sovereign.tenova.io/guides/) -- regulatory crosswalks, assessor walkthroughs, integration guides

---

*SWT3: Sovereign Witness Traceability. We don't run your models. We witness them.*

SWT3, swt3-ai, TeNova, Axiom Sovereign Engine, UCT, and Sovereign Score are trademarks of Tenable Nova LLC. Patent pending. Apache 2.0 licensed.

This project is not affiliated with, endorsed by, or sponsored by any third-party AI provider. All third-party trademarks are the property of their respective owners: OpenAI and GPT (OpenAI, Inc.); Claude and Anthropic (Anthropic PBC); Google, Gemini, Vertex AI, and ADK (Google LLC); Azure, Foundry, and Microsoft (Microsoft Corporation); AWS and Bedrock (Amazon Web Services, Inc.); NVIDIA and Dynamo (NVIDIA Corporation); Meta and Llama (Meta Platforms, Inc.); Ollama (Ollama, Inc.); CrewAI (CrewAI, Inc.); Vercel and Next.js (Vercel, Inc.); MCP (Anthropic PBC); vLLM (vLLM Project); LangGraph and LangChain (LangChain, Inc.). Use of these names is for identification and interoperability purposes only.
