Witness your AI. Prove it followed the rules. Cryptographic accountability for every inference, tool call, and resource access.

[![PyPI](https://img.shields.io/pypi/v/swt3-ai)](https://pypi.org/project/swt3-ai/)
[![Downloads](https://img.shields.io/pypi/dm/swt3-ai)](https://pypi.org/project/swt3-ai/)
[![PyPI Top 22%](https://img.shields.io/badge/PyPI-top%2022%25-brightgreen)](https://clickpy.clickhouse.com/dashboard/swt3-ai)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/tenova-labs/swt3-ai/blob/main/LICENSE)
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.tenova%2Fswt3--witness-blue)](https://www.npmjs.com/package/@tenova/swt3-mcp)

# swt3-ai

**SWT3™ AI Witness SDK**: tamper-proof evidence that your AI is doing what you say it does. Every inference hashed. Every tool call recorded. Every resource access checked against scope. No prompts or responses ever leave your infrastructure.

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
| `witness_model_transition()` | A model replacement as linked decommission and re-commission anchors | AI-DECOM.1, AI-RECOMM.1 |

```python
from swt3_ai import Witness

witness = Witness(
    endpoint="https://your-instance.example.com/api/v1/witness",
    api_key="axm_your_key",
    tenant_id="PROD",
)

receipt = witness.witness_model_transition(
    "model-a-2025",               # model taken out of service
    "model-b-2026",               # replacement
    dependencies_mapped=12,       # call sites or workflows that used the old model
    dependencies_resolved=12,     # of those, how many were migrated
    checks_required=8,            # validation checks required before cutover
    checks_passed=8,              # checks that passed
    validation_mode="shadow_mode",   # full_validation | shadow_mode | limited_scope
    reason="provider_retirement",    # provider_retirement | upgrade | cost | performance | other
)
print(receipt.cycle_id)           # shared by receipt.decommission and receipt.recommission
# -> AI-DECOM.1 + AI-RECOMM.1 anchors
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

- **Evidence metadata:** evidence bundles and chain monitor audit reports recorded `sdk_version` 0.6.1 regardless of the installed version. They now record the installed package version.
- **One version source:** the `swt3` CLI, `swt3 doctor`, verify-chain, the mock server, and the upgrade check now read the version from the package itself, so they can no longer drift from the installed release.

---

## v8.6.0 -- FIN Vertical Activation + 4 New Adapters

Financial services AI is in production without a compliance evidence chain. Banks are deploying credit decisioning models under SR 11-7. Insurance companies are running suitability algorithms under state-level NAIC model bulletins. Payment agents are executing autonomous transactions through x402 and Stripe. In every case, when the model output triggers an adverse action notice or breaches a risk limit, there is no cryptographic record of what the model's score was, what threshold it was measured against, or which limit type was checked. The regulator asks "was the applicant's score above your adverse action threshold?" and the team scrambles to reconstruct the answer from application logs.

v8.6.0 activates the FIN namespace with two seed primitives that capture what no existing AI procedure can express: the adverse action threshold comparison and the autonomous execution limit gate.

FIN-ADV.1 witnesses the adverse action decision point -- the moment an AI model's output is compared against the institution's threshold for a credit, insurance, suitability, lending, or underwriting decision. When the CFPB examiner or MAS inspector asks "did your model's output meet the adverse action threshold for this applicant?" the anchor has the answer, cryptographically bound to the timestamp.

FIN-EXEC.1 witnesses the pre-execution limit check -- whether an autonomous agent's proposed trade, payment, or action was evaluated against defined risk limits before execution. When the SEC asks "was your trading algorithm's concentration checked before that block trade?" the anchor proves the check happened and what the outcome was.

Both procedures are crosswalked to SR 11-7, SR 26-2, CFPB-2026-03, MAS AI Guidelines, FSB Sound Practices, BSA-AML-AI, SEC-AI-DISC, and AGENTIC-PAYMENT.

### Why This Matters

**For model risk management teams:** `witness_adverse_action()` is the first evidence primitive that binds an AI credit/lending/insurance decision to its regulatory threshold in a single anchor. SR 11-7 requires effective challenge of model outputs. CFPB enforcement actions cite inadequate adverse action notice documentation. The witness anchor captures the decision context as an independently verifiable record. When the OCC examiner reviews your model risk inventory and asks "show me evidence that Model X's adverse action threshold was enforced on this date," the anchor chain answers the question without requiring access to your production systems.

**For algorithmic trading and payment platform teams:** `witness_execution_gate()` captures the pre-execution limit check as a verifiable record. The witness anchor records that the check happened, what the outcome was, and which regulatory dimension was evaluated. When a payment agent executes an autonomous transaction, the anchor records whether the risk gate was enforced -- before the transaction posted, not after.

**For compliance officers mapping frameworks:** Both procedures arrive pre-crosswalked to 8 regulatory frameworks. SR 11-7 and SR 26-2 for banking. CFPB-2026-03 for fair lending. MAS AI Guidelines and FSB Sound Practices for APAC and global. BSA-AML-AI for anti-money laundering. SEC-AI-DISC for securities. AGENTIC-PAYMENT for the emerging agent payment rail ecosystem. The crosswalk means your existing framework assessment automatically picks up FIN coverage without manual mapping.

### New Procedures

| Procedure | What it records | Method |
|-----------|----------------|--------|
| FIN-ADV.1 | Adverse action / suitability decision | `witness_adverse_action()` |
| FIN-EXEC.1 | Autonomous execution gate check | `witness_execution_gate()` |

```python
from swt3_ai import Witness

witness = Witness(endpoint="https://your-instance.example.com/api/v1/witness", api_key="axm_your_key", tenant_id="PROD")

# Adverse action: prove the model met the threshold
witness.witness_adverse_action(
    decision_score=0.75,
    decision_category="credit",
    adverse_action_threshold=0.70,
    model_id="credit-score-v3.2",
    applicant_hash="sha256:9f4a...",
    regulation_ref="ECOA",
    explanation_method="SHAP",
)
# -> FIN-ADV.1 anchor

# Execution gate: prove the trade was within limits
witness.witness_execution_gate(
    observed_value=500000,
    limit_type="volume",
    execution_limit=1000000,
    model_id="algo-trade-v2.1",
    instrument_hash="sha256:3b7c...",
    venue="NYSE",
    algo_id="VWAP-LARGE-CAP",
)
# -> FIN-EXEC.1 anchor
```

### New Adapters

| Provider | Function | Detection |
|----------|----------|-----------|
| Fireworks AI | `wrap_fireworks()` | Auto-detected (`fireworks.ai` in base_url) |
| HuggingFace TGI | `wrap_tgi()` | Explicit (port 8080 too generic) |

```python
from openai import OpenAI
from swt3_ai import Witness
from swt3_ai.adapters.fireworks import wrap_fireworks
from swt3_ai.adapters.tgi import wrap_tgi

witness = Witness(endpoint="https://your-instance.example.com/api/v1/witness", api_key="axm_your_key", tenant_id="PROD")

# Fireworks AI: auto-detected via witness.wrap()
client = witness.wrap(OpenAI(
    base_url="https://api.fireworks.ai/inference/v1",
    api_key="fw_...",
))

# TGI: explicit wrap (self-hosted)
tgi_client = wrap_tgi(
    OpenAI(base_url="http://localhost:8080/v1", api_key="na"),
    witness,
)
```

### Also in This Release

- FIN namespace activated with 2 seed primitives (FIN-ADV.1, FIN-EXEC.1)
- 8 new FIN fingerprint test vectors with cross-language parity (94 total, 111 conformance vectors)
- Fireworks AI adapter (auto-detected) and HuggingFace TGI adapter (explicit)
- 302 procedures, 193 frameworks, 36 Python adapters, 11 SDK languages

---

## v8.5.0 -- Healthcare Accountability, Independent Evaluation + Incident Response

Five evidence gaps closed in one release, spanning clinical AI, safety evaluation, incident response, and orbital compute.

Healthcare AI is in production at scale with no accountability chain. 92% of US hospitals use AI-assisted diagnostics. The Joint Commission's RUAIH standard launched in January 2026. National health services are spending billions on clinical AI. When a diagnostic model's confidence drops below the clinical threshold, or a drug interaction check fails, there is no cryptographic record binding the AI output to the clinician who accepted responsibility for it. v8.5.0 activates the healthcare namespace (HCF) with two procedures that capture what no existing AI- procedure can express: the clinical confidence threshold comparison and the prescription safety checkpoint.

The EU AI Act's December 2027 high-risk deadline is driving demand for independent safety evaluations -- but AI-REDTEAM.1 (internal campaigns) cannot distinguish between a team testing its own model and an accredited conformity assessment body performing an independent evaluation. AI-REDTEAM.2 makes evaluator independence a first-class factor.

Incident notification clocks are fragmenting across jurisdictions. CRA requires 24 hours. GDPR and the NY RAISE Act require 72 hours. Vietnam's AI Law requires 5 and 15 days. When one incident spans multiple jurisdictions, providing verifiable evidence that you met every deadline requires per-stage, per-jurisdiction records. AI-INCIDENT.2 records each stage of the response timeline with hours-elapsed against the regulatory clock.

And AI inference is moving off-planet. Low-earth orbit constellations now number 7,000+ active satellites. The FCC approved AI processing on orbital infrastructure in 2026 (DA 26-1273). When a model runs inference in LEO, the Outer Space Treaty Art. VIII says the flag state has jurisdiction -- but no evidence system records which orbital regime, which communication state, and which flag state applied at the time of inference. AI-ORBIT.1 does.

### Why This Matters

**For healthcare platform teams:** `witness_diagnostic_accountability()` is the first evidence primitive that binds an AI diagnostic output to its clinical accountability chain in a single anchor. It records the confidence threshold required by clinical protocol, the model's actual confidence, and whether the recommendation matched ground truth -- all linked to a hashed clinician credential. When the Joint Commission surveyor asks "was the AI confidence above your protocol threshold for this patient?" the anchor has the answer. `witness_prescription_safety()` does the same for medication workflows: drug interaction checks executed, contraindications detected, clinician overrides documented. These are not generic "audit" records. They are healthcare-specific evidence types with factor schemas designed around 21 CFR Part 11, JCAHO NPSG.03.05.01, and FDA CDS Guidance.

**For assessment bodies:** `witness_independent_eval()` distinguishes internal red teams from accredited third-party evaluations as a first-class factor. When regulators review GPAI Code of Practice compliance, the independence level of the evaluator is the question -- not whether testing happened, but who did it. The factor schema encodes four levels: internal, external contracted, accredited third party, and regulatory body. The test probe count and critical findings are recorded alongside the independence level, creating a single anchor that answers "who tested it, how thoroughly, and what did they find."

**For incident response teams:** `witness_incident_clock()` turns incident notification deadlines into verifiable evidence. Each stage of the response timeline -- detection, containment, notification, root cause, remediation, closure -- gets its own anchor with hours-elapsed against the jurisdiction-specific deadline. One incident, six stages, three jurisdictions, eighteen anchors. All independently verifiable. Built-in regulatory clock targets: CRA 24h, RAISE/CIRCIA/GDPR 72h, Vietnam 5-day and 15-day. When the CISO reports "we notified the supervisory authority within 18 hours of detection against a 24-hour CRA deadline," the anchor chain provides verifiable evidence of compliance.

**For space and satellite operators:** `witness_orbital_compute()` records the orbital regime (LEO sub-600km, LEO 600km+, MEO, GEO, cislunar, deep space), communication state (ground contact, autonomous ops, inter-satellite link, relay, store-and-forward), and flag state jurisdiction as an ISO 3166-1 numeric code. When inference runs during an autonomous operations window with no ground contact, the anchor records that the model operated without real-time human oversight -- and which nation-state bears regulatory responsibility under the Outer Space Treaty. A flag state code of 0 (undeclared) will FAIL, because ungoverned orbital AI is exactly the gap this procedure exists to close.

**HCF-PRIV.1 retired to crosswalk.** PHI access authorization maps cleanly to AI-ACC.1 + AI-CONSENT.1 and does not require a dedicated procedure. The HIPAA-CFR crosswalk covers the mapping. This demonstrates that namespace activation is earned by factor schema distinctiveness, not demand alone.

### New Procedures

| Procedure | What it records | Method |
|-----------|----------------|--------|
| HCF-DX.1 | Diagnostic accountability | `witness_diagnostic_accountability()` |
| HCF-RX.1 | Prescription safety | `witness_prescription_safety()` |
| AI-REDTEAM.2 | Independent safety evaluation | `witness_independent_eval()` |
| AI-INCIDENT.2 | Incident response clock | `witness_incident_clock()` |
| AI-ORBIT.1 | Orbital compute attestation | `witness_orbital_compute()` |

```python
from swt3_ai import Witness

witness = Witness(endpoint="https://your-instance.example.com/api/v1/witness", api_key="axm_your_key", tenant_id="PROD")

# Diagnostic accountability: bind AI output to clinician
witness.witness_diagnostic_accountability(
    confidence_threshold=920,     # protocol requires 0.920
    model_confidence=945,         # model output 0.945
    ground_truth_match="matched", # clinician confirmed
    clinician_hash="sha256:7f3a...",
    diagnosis_code="J18.9",       # ICD-10
    model_version="clinical-dx-v2.1",
)
# -> HCF-DX.1 anchor

# Prescription safety: document the drug interaction checkpoint
witness.witness_prescription_safety(
    interaction_checks_required=5,
    interaction_checks_passed=5,
    contraindication_flag="none",
    clinician_hash="sha256:9b2c...",
    formulary_id="FORMULARY-2026-Q4",
)
# -> HCF-RX.1 anchor

# Independent evaluation: record who did the safety assessment
witness.witness_independent_eval(
    independence_level="accredited_third_party",
    total_test_probes=500,
    critical_findings=3,
    evaluator_id="NB-EVAL-2026-001",
    evaluation_framework="GPAI Code of Practice",
    report_hash="sha256:a1b2c3...",
)
# -> AI-REDTEAM.2 anchor

# Incident clock: prove you met the CRA 24-hour deadline
witness.witness_incident_clock(
    clock_event="notification",
    hours_since_detection=18,
    regulatory_clock_hours=24,
    incident_id="INC-2026-0847",
    regulation="EU CRA Art. 14",
    authority="ENISA",
)
# -> AI-INCIDENT.2 anchor

# Orbital compute: record jurisdiction for off-planet inference
witness.witness_orbital_compute(
    orbital_regime="LEO_sub600",
    communication_state="autonomous_ops",
    flag_state_numeric=840,       # US (ISO 3166-1)
    norad_id="58472",
    constellation_id="LEO-CONSTELLATION-6",
    operator="OPERATOR-US-LEO",
)
# -> AI-ORBIT.1 anchor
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

Confidential computing went live. OpenAI shipped Private Inference alpha on November 25 -- the TEE attestation proves the hardware environment was sealed, but nothing binds that proof to what the model actually did inside. `witness_tee_attestation()` closes that gap. It records the TEE type (SEV-SNP, TDX, CCA, H100 Confidential Computing, Nitro Enclaves, SGX), whether the attestation report was cryptographically verified, and the enclave policy version. The inference fingerprint field links back to the specific AI-INF.1 anchor that ran inside the enclave, creating an end-to-end chain from hardware to output.

Model routing is an ungoverned decision layer. IBM reports 1,600 agents per enterprise and 70% cannot govern them. Every OpenRouter call, every Bedrock routing rule, every custom gateway picks a model -- and nobody records why. `witness_routing_decision()` captures the candidate pool size, selection criteria (cost, latency, capability, compliance, or hybrid), and cost ratio relative to the cheapest option. When an auditor asks "why did this agent use Claude instead of GPT-4o," the anchor has the answer.

Agents are spending money. $50M has flowed through x402 in nine months, and banks are blocking AI agents because there is no authorization chain evidence. `witness_payment_authorization()` records the delegation depth (1 = direct human approval, 2+ = agent sub-delegation), budget compliance, and cumulative spend ratio. PSD2, the CFTC, and SR-11-7 all require this evidence.

And 60% of training data is now synthetic (Gartner 2026). `witness_synthetic_data()` records the synthetic fraction in parts per thousand, maximum generation depth (synthetic-on-synthetic recursion), and contamination check results.

### New Procedures

| Procedure | What it records | Method |
|-----------|----------------|--------|
| AI-TEE.1 | TEE attestation verification | `witness_tee_attestation()` |
| AI-ROUTE.2 | Model routing decisions | `witness_routing_decision()` |
| AI-FIN.2 | Agent payment authorization | `witness_payment_authorization()` |
| AI-DATA.5 | Synthetic data provenance | `witness_synthetic_data()` |

```python
from swt3_ai import Witness

witness = Witness(endpoint="https://your-instance.example.com/api/v1/witness", api_key="axm_your_key", tenant_id="PROD")

# Confidential computing: prove the enclave was sealed
witness.witness_tee_attestation(
    tee_type="sev_snp",
    attestation_verified=True,
    policy_version=3,
    model_id="gpt-4o-private",
    attestation_hash="a1b2c3...",
    enclave_measurement="MRTD:0x...",
)
# -> AI-TEE.1 anchor

# Routing governance: record why this model was selected
witness.witness_routing_decision(
    candidate_count=5,
    routing_criteria="compliance",
    cost_ratio=1400,
    model_id="claude-sonnet-4-6",
    query_classification="safety-critical",
    candidates=["gpt-4o", "claude-sonnet-4-6", "gemini-2.0", "llama-4", "mistral-large"],
)
# -> AI-ROUTE.2 anchor

# Agent payments: trace the authorization chain
witness.witness_payment_authorization(
    authorization_depth=2,
    within_budget=True,
    spend_ratio=450,
    model_id="payment-agent-v3",
    budget_ceiling=10000.0,
    cumulative_spend=4500.0,
    authorization_chain=["cfo@acme.com", "procurement-agent-v2"],
    currency="USD",
    payment_method="x402",
)
# -> AI-FIN.2 anchor

# Synthetic data: document the training mix
witness.witness_synthetic_data(
    synthetic_fraction=600,
    max_generation_depth=2,
    contamination_check="clean",
    model_id="training-pipeline-v7",
    dataset_id="ds-2026-q4",
    generator_model="gpt-4o",
    total_samples=100000,
    synthetic_samples=60000,
)
# -> AI-DATA.5 anchor
```

### New Adapters

Two new adapters join the 35 existing ones. Both are thin wrappers over the OpenAI proxy -- zero new dependencies.

**OpenRouter** -- auto-detected when `base_url` contains `api.openrouter.ai`:

```python
import openai
from swt3_ai import Witness

witness = Witness(endpoint="https://your-instance.example.com/api/v1/witness", api_key="axm_your_key", tenant_id="PROD")
client = openai.OpenAI(base_url="https://api.openrouter.ai/v1", api_key="sk-or-...")
witnessed = witness.wrap(client)  # auto-detects OpenRouter, provider="openrouter"
```

**xAI Grok** -- auto-detected when `base_url` hostname is `api.x.ai`:

```python
client = openai.OpenAI(base_url="https://api.x.ai/v1", api_key="xai-...")
witnessed = witness.wrap(client)  # auto-detects xAI, provider="xai"
```

Limitation: OpenRouter routing metadata (x-model, x-provider response headers) cannot be auto-extracted because the OpenAI SDK does not expose HTTP response headers. Call `witness.witness_routing_decision()` manually with metadata from your routing layer.

### Also in This Release

- 196 frameworks in crosswalks (7 new vendor crosswalks)
- infra-witness GHCR first publish at v8.4.0 (multi-arch amd64+arm64)
- 4 new fingerprint test vectors (81 total)

---

## v8.3.0 -- Task Outcome Attestation + 189-Framework Crosswalk Engine

Two things happened this release that change how platform teams think about AI governance.

**First: the crosswalk engine grew from 58 frameworks to 189.** That is not a typo. Every major regulatory framework that touches AI -- from EU AI Act and NIST AI RMF to DORA, FSB Sound Practices, CFTC Know-Your-Agent, NERC CIP, and 3GPP Release 19 -- now has machine-readable procedure mappings in the SDK's bundled `crosswalks.json`. When your platform team asks "which of our witness procedures satisfy DORA Article 11?" the answer is a local JSON lookup. No network call. No manual spreadsheet. The crosswalk data ships with the package, and the registry at [swt3.ai/registry](https://swt3.ai/registry) stays in sync.

This matters because platform engineers building multi-tenant AI systems need to map one set of witness procedures to whatever framework their customer's auditor cares about. A fintech customer needs SR 11-7 coverage. A defense contractor needs CMMC. A European insurer needs EU AI Act plus DORA. With 189 frameworks in one crosswalk file, your governance layer handles all of them without per-customer configuration.

**Second: AI-TASK.1 (Task Outcome Attestation).** The AI billing model is shifting from token-based to task-based pricing. When providers charge per "task," sub-inferences become invisible, retries disappear from billing records, and cost reconciliation becomes guesswork. AI-TASK.1 witnesses composite tasks -- bounded units of work that may contain multiple inferences, tool calls, and agent loops -- and cryptographically binds the declared outcome to the evidence chain of every constituent step via a Merkle rollup.

```python
from swt3_ai import Witness

witness = Witness(endpoint="https://sovereign.tenova.io", api_key="axm_live_...")
client = witness.wrap(OpenAI())

# Context manager pattern (recommended)
async with witness.task("loan-underwriting", task_type="workflow") as task:
    # Every inference inside the block is automatically captured as a step
    r1 = await client.chat.completions.create(model="gpt-4o", messages=[...])
    r2 = await client.chat.completions.create(model="gpt-4o", messages=[...])

    task.declare_cost(declared=0.0042, source="sdk_estimated")
    task.mark_steps_complete()  # AI work done; post-processing exceptions = "partial" not "abandoned"
    task.declare_outcome("approved: DTI 32%, LTV 78%")

# receipt.merkle_root cryptographically binds all step fingerprints
# receipt.task_id is deterministic: SHA-256("TASK:{tenant}:{chain}:{ts}")[:16]

# Manual pattern (for non-async or cross-system flows)
task = witness.begin_task("fraud-detection", task_type="agent_loop")
task.add_step(fingerprint="a1b2c3d4e5f6")  # from external system
task.add_step(fingerprint="f6e5d4c3b2a1")
task.declare_cost(declared=0.015, source="provider_api")
receipt = task.complete()

# Cost reconciliation: receipt.cost_ratio = witnessed/declared * 1000
# 1000 = exact match, >1000 = overcharged, <1000 = undercharged
```

9 task types (inference, workflow, agent_loop, code_generation, research, assessment, transformation, orchestration, custom). 5 outcome codes (completed, partial, failed, timeout, abandoned). 4 cost source trust levels (manual, sdk_estimated, provider_api, invoice_verified). Clearing levels strip progressively: level 2 keeps only factors + merkle_root; level 3 keeps factors only. 65 tests across Python and TypeScript ensure cross-language parity.

**Also in this release:** Vendor model crosswalks for Google Gemma, Meta Llama, Apple Intelligence, Tencent Hunyuan, and Huawei Pangu. 423 compliance guides.

### Container Governance

Your model does not run in the air. It runs inside a container, behind a sandbox policy, on specific hardware, with an image somebody built from a base layer somebody else published. Every one of those layers is a governance decision that happened before inference. SWT3 now witnesses them.

Two calls cover the most common container governance scenarios:

```python
from swt3_ai import Witness

witness = Witness(endpoint="https://sovereign.tenova.io", api_key="axm_live_...")

# 1. Witness that the sandbox policy was enforced during this observation window.
#    Works with gVisor, Kata, Firecracker, OpenShell, WASM -- any OCSF-compatible runtime.
witness.witness_runtime_containment(
    runtime_type="gvisor",                     # which sandbox
    policy_hash="sha256:e5f6a7b8...",          # hash of the active policy file
    violation_count=0,                         # violations observed in this window
    observation_window_ms=3_600_000,           # 1 hour
    ocsf_event_count=14_208,                   # total events the sandbox processed
)
# -> SWT3 anchor for AI-SHELL.1 (Runtime Containment Attestation)

# 2. Witness what hardware the model is actually running on.
#    Call once at service startup, not per-inference. Auto-detects GPUs via pynvml.
witness.witness_hardware()
# -> SWT3 anchor for AI-HW.1 (Declared Hardware Interface)
#    Records accelerator count, topology, silicon vendor.
#    If you declared "8x H100 NVL" in your deployment spec, this proves it.
```

Each call produces an SWT3 anchor that lands in the same ledger and Merkle tree as your inference witnesses. When your compliance team exports a posture report, the sandbox enforcement and hardware attestation appear alongside the model decisions -- one evidence chain, not three separate audit trails.

**Why this exists:** Regulators are starting to ask about the runtime, not just the model. EU AI Act Article 15 requires cybersecurity measures proportionate to risk, which includes container isolation. The revised Product Liability Directive treats the software that shipped your model as part of the product. SOC 2 CC6.1 expects logical access controls around processing infrastructure. These are not hypothetical requirements -- they are live or enforceable within 12 months.

| Procedure | What it records | Method |
|-----------|----------------|--------|
| `AI-SHELL.1` | Sandbox policy enforcement over an observation window | `witness_runtime_containment()` |
| `AI-HW.1` | GPU/accelerator topology and health at startup | `witness_hardware()` |
| `AI-GRD.1` | MCP Gateway allow/deny decisions | `witness_guardrail()` |
| `HBOM-SBOM.1` | Container image SBOM and signing status | `witness_hardware_inventory()` |

For container orchestration events that happen outside your application code -- ECS task launches, Kubernetes pod scheduling, image pulls -- the [`swt3-infra-witness`](https://github.com/tenova-labs/swt3-infra-witness) Go binary witnesses them from CloudTrail and audit logs without any SDK integration.

Full crosswalk: [Docker AI Governance Crosswalk](https://sovereign.tenova.io/guides/docker-ai-governance-crosswalk.html)

---

## v8.2.0 -- Terraform Enterprise Deployment

Enterprise AI governance has a last-mile problem. The SDK covers application code, but regulated infrastructure -- CloudTrail events, container orchestration, serverless functions -- requires a different deployment model. Teams running 50+ microservices cannot add `witness.wrap()` calls to every service. Platform engineers need Terraform modules, not code changes.

v8.2.0 closes this gap with 5 Terraform modules (AWS Lambda/ECS/EKS, Azure Function, GCP Cloud Function), a passive tail sidecar for log-based witnessing without SDK changes, Kustomize overlay for non-Helm injection, CloudWatch/Prometheus alarms, and 5 new CLI commands (`swt3 verify-chain`, `swt3 mock-server`, `swt3 profile list|show|compare`, `swt3 upgrade`).

**Why this matters for Python:** Your `witness.wrap(OpenAI())` call witnesses the inference. But the infrastructure that runs it -- the ECS task, the Lambda function, the CloudTrail event log -- was invisible. Now a platform engineer runs `terraform apply` and every CloudTrail API call in your AWS account gets witnessed into the same Merkle tree as your Python SDK anchors. The `swt3 verify-chain` command lets you verify the entire local anchor chain offline, detecting tampered WAL files and non-monotonic timestamps. `swt3 mock-server` gives you a local test endpoint that returns `SWT3-MOCK-` anchors so your CI pipeline never touches production. `swt3 profile list|show|compare` manages governance profiles across environments. One protocol, from `pip install` to `terraform apply`.

---

## v8.1.0 -- Hierarchical Milestone Merkle Trees

v8.0.0 put AI, infrastructure, and construction evidence into the same Merkle tree. v8.1.0 gives that tree hierarchical structure. A $12M commercial build has phases. A loan underwriting pipeline has stages. A battery manufacturing line has checkpoints. Flat daily Merkle roots cannot express "Phase 2 cannot begin until every milestone in Phase 1 has a passing attestation." Hierarchical milestone trees can.

The new three-tier architecture: **Structure > Phase > Milestone**. Each tier has its own domain-separated Merkle root. A single inclusion proof can verify that a specific witness anchor exists within a specific milestone, within a specific phase, within the overall structure -- three levels of cryptographic commitment in one proof.

**Why this matters for Python:** The new `MilestoneAccumulator` class lets you model any phased process -- construction phase gates, loan underwriting stages, battery passport lifecycle checkpoints, clinical trial milestones -- and enforce completion requirements before phase transitions. When an auditor asks "prove that all structural inspections passed before you poured the second floor," the proof is a single Merkle path from the inspection anchor to the structure root. No log correlation. No timestamp matching. Mathematical proof.

```python
from swt3_ai.milestone_merkle import MilestoneAccumulator

acc = MilestoneAccumulator(structure_id="ST-building-7th-ave")

# Define phases
acc.add_phase("PH-foundation", name="Foundation", sequence=1)
acc.add_phase("PH-framing", name="Framing", sequence=2)

# Define milestones with required procedures
acc.add_milestone("MS-soil", phase_id="PH-foundation",
    name="Soil compaction test",
    required_procedures=["CON-STR.1", "CON-ENV.1"])

acc.add_milestone("MS-rebar", phase_id="PH-foundation",
    name="Rebar placement inspection",
    required_procedures=["CON-STR.1"])

# Add attestation leaves as evidence arrives
acc.add_leaf("MS-soil", fingerprint="a1b2c3d4e5f6",
    procedure_id="CON-STR.1", verdict="PASS")
acc.add_leaf("MS-soil", fingerprint="f6e5d4c3b2a1",
    procedure_id="CON-ENV.1", verdict="PASS")

# Phase gate check: can we move to framing?
gate = acc.check_gate("PH-foundation")
# gate["passed"] = False -- MS-rebar still has missing procedures

# Structure root updates progressively as milestones complete
root = acc.structure_root  # SHA-256 of the full three-tier tree
```

The same pattern works for any phased process:

| Domain | Structure | Phases | Milestones |
|--------|-----------|--------|------------|
| Construction | Building project | Foundation, Framing, MEP, Finish | Soil test, Rebar, Pour, Cure |
| Lending | Loan application | Intake, Underwriting, Closing | Credit pull, Income verify, Appraisal |
| Manufacturing | Battery cell | Electrode, Assembly, Formation, QC | Slurry mix, Calendering, Electrolyte fill |
| Clinical | Drug trial | Phase I, Phase II, Phase III | Enrollment, Dosing, Adverse event review |

Phase gates enforce that all required procedures within all milestones of a phase have passing attestations before the next phase can begin. Emergency overrides are recorded as override leaves -- the gate opens, but the override is permanently visible in the tree. Scope amendments (adding or removing required procedures mid-lifecycle) are recorded as amendment leaves -- the original scope and the change are both cryptographically committed.

**New in this release:**
- `MilestoneAccumulator` class (Python + TypeScript SDK parity)
- Three-tier Merkle hashing with domain-separated prefixes
- Phase-gate enforcement with emergency override and scope amendment support
- Multi-tier inclusion proofs (milestone > phase > structure)
- Cross-phase consistency checks
- `swt3 exposure` CLI -- zero-network regulatory exposure calculator (see below)

### `swt3 exposure` -- Know your regulatory surface in one command

```bash
swt3 exposure --jurisdiction EU
swt3 exposure --jurisdiction US --industry fintech
swt3 exposure --jurisdiction SG --json
swt3 exposure --jurisdiction EU --binding mandatory --markdown
```

Zero network calls. Reads the bundled crosswalks to determine which frameworks apply to your jurisdiction and industry, how many procedures each requires, and how many days until enforcement deadlines. Output formats: terminal table (color, ANSI), JSON (machine-readable), Markdown (paste into docs). Supports 14 jurisdictions and 11 industry filters.

```
  SWT3 Exposure Report
  --------------------------------------------------------------------------
  Jurisdiction: EU
  8 applicable frameworks (8 mandatory)
  172 total procedures
  --------------------------------------------------------------------------

  Framework                                Binding     Deadline                Procs
  General Data Protection Regulation       mandatory   2018-05-25 (overdue)        9
  Digital Operational Resilience Act       mandatory   2025-01-17 (overdue)       20
  EU Product Liability Directive           mandatory   2026-12-09 (30d)            4
  EU Machinery Regulation                  mandatory   2027-01-20 (72d)           10
  EU Artificial Intelligence Act           mandatory   2027-12-02 (388d)         109
  ...

  Zero network calls. Offline analysis from bundled crosswalks.json.
```

**Coverage:** 300 procedures | 189 frameworks | 374 compliance guides | 37 adapters | 18 CLI commands

---

## v8.0.0 -- Full Stack Governance

v8.0.0 is the release where SWT3 grows beyond AI inference into full stack governance. Your daily Merkle root now covers three evidence domains:

1. **AI inference** -- model decisions, guardrails, drift, robotics behavior (this SDK, AI namespace)
2. **Infrastructure** -- CloudTrail API calls witnessed by [`swt3-infra-witness`](https://github.com/tenova-labs/swt3-infra-witness), a zero-dependency Go binary (INF namespace)
3. **Construction** -- site safety, structural verification, inspections (CON [Construction] namespace, 5 new procedures)

A single Merkle membership proof can now verify that a specific AI decision and a specific infrastructure change coexisted in the same cryptographic commitment. No other system on the market can produce this proof.

**Why this matters for Python:** Your `witness.wrap(client)` calls produce anchors that now sit alongside infrastructure evidence in the same Merkle tree. When an auditor asks "show me the AI decision that led to this infrastructure change," the proof exists in one tree, not two disconnected systems. Python SDK users get this automatically -- no code changes, no version bump required. The unified tree is a server-side capability.

Robotics and machinery (EU Machinery Regulation, ISO 10218) are witnessed through AI-namespace procedures -- the evidence subject is the AI system's behavior. Construction (OSHA 1926, IBC/IRC) has its own CON namespace -- the evidence subject is the construction process. Both land in the same tree.

**New in this release:**
- 5 framework crosswalks: EU Machinery Regulation, ISO 10218, OSHA 1926, EU Product Liability Directive, IBC/IRC
- CON (Construction) namespace activated (5 procedures: CON-SAF.1, CON-STR.1, CON-ENV.1, CON-FIN.1, CON-INS.1)
- `swt3 watch` (live WAL tail), `swt3 test` (pipeline smoke test), colored CLI help
- [`swt3-infra-witness`](https://github.com/tenova-labs/swt3-infra-witness) Go binary for CloudTrail evidence (CLI + server modes)
- 300 procedures, 189 frameworks, 37 adapters, 11 SDK languages

Full details in the [Go SDK README](https://github.com/tenova-labs/swt3-ai-go#v080----full-stack-governance) (the infra witness is Go-native).

---

## What's New in v0.7.9

v0.7.8 brought six cloud-infrastructure adapters. v0.7.9 finishes the story: the four platforms that developers actually deploy on every day -- Groq for speed, Together AI for open-weight hosting, DeepSeek for cost-effective reasoning, and Azure OpenAI for enterprise cloud -- now have native witness adapters with full auto-detection. Every adapter produces the same InferenceRecord format. An assessor reviewing your AI governance posture sees one unified evidence stream regardless of which providers your team chose.

**Why this matters for Python:** Groq, Together, and DeepSeek all expose OpenAI-compatible APIs, but using `wrap_openai` on them loses provider attribution in your audit trail. The new adapters tag every anchor with the correct provider -- `groq`, `together`, `deepseek`, or `azure-openai` -- so your OTel dashboards, compliance exports, and SOC 2 evidence packages show exactly which provider handled each inference. Auto-detection works with both native SDKs (`Groq()`, `Together()`) and OpenAI SDK pointed at alternative base URLs. Zero new dependencies, zero config changes.

```python
# Groq -- native SDK or OpenAI-compatible
from groq import Groq
client = witness.wrap(Groq())  # auto-detected by module name
# Or: OpenAI(base_url="https://api.groq.com/openai/v1")  # auto-detected by URL

# Together AI -- open-weight model serving
from together import Together
client = witness.wrap(Together())  # auto-detected

# DeepSeek -- R1 reasoning chains included in response hash
from openai import OpenAI
client = witness.wrap(OpenAI(base_url="https://api.deepseek.com", api_key="sk-..."))

# Azure OpenAI -- deployment names preserved as model_id
from openai import AzureOpenAI
client = witness.wrap(AzureOpenAI(azure_endpoint="https://myresource.openai.azure.com", ...))
```

| Adapter | Function | Provider Tag | Notes |
|---------|----------|-------------|-------|
| Groq | `wrap_groq` | `groq` | LPU inference with latency capture |
| Together AI | `wrap_together` | `together` | Open-weight model serving |
| DeepSeek | `wrap_deepseek` | `deepseek` | R1 reasoning chain witnessing |
| Azure OpenAI | `wrap_azure_openai` | `azure-openai` | Deployment name preservation, content filter detection |

New witnessing guides: [Anthropic Claude](https://sovereign.tenova.io/guides/anthropic-claude-compliance-witnessing.html) | [OpenAI GPT](https://sovereign.tenova.io/guides/openai-gpt-compliance-witnessing.html) | [Google Vertex/Gemini](https://sovereign.tenova.io/guides/google-vertex-gemini-compliance-witnessing.html) | [LangChain/LangGraph](https://sovereign.tenova.io/guides/langchain-langgraph-compliance-witnessing.html) | [DeepSeek](https://sovereign.tenova.io/guides/deepseek-gpai-compliance-witnessing.html) | [Groq](https://sovereign.tenova.io/guides/groq-compliance-witnessing.html)

**MCP integration:** The `@tenova/swt3-mcp` MCP server (75 tools, 189 frameworks) aggregates anchors from all 47 Python and TypeScript adapters. MCP-connected AI assistants (Claude Desktop, ChatGPT, Cursor) can query, verify, and export compliance evidence from any provider without leaving the conversation. v0.7.9 also syncs all MCP discovery files (`mcp.json`, `agent-card.json`, `llms.txt`, `server.json`) to report identical version numbers and counts -- agent crawlers and MCP registries see consistent metadata everywhere.

**Coverage:** 300 procedures | 189 frameworks | 423 compliance guides | 37 adapters | 18 CLI profiles

## What's New in v0.7.8

The three largest cloud AI platforms -- IBM watsonx, AWS Bedrock, and Mistral -- each added governance controls in 2026 but left a gap: their policy decisions produce logs that only live inside their own consoles. If you run Granite on watsonx AND Mistral on-prem AND Bedrock Guardrails for content filtering, you have three separate audit trails with no common evidence format. An assessor reviewing your AI governance posture has to log into three dashboards, export three report formats, and manually correlate timestamps. v0.7.8 closes that gap with four new inference adapters and two new governance decision adapters.

**Why this matters for Python:** IBM, AWS, and Mistral each have Python-first SDKs that most teams already use. The new adapters wrap the native SDK objects you already have in your code -- `ModelInference` for Granite, `boto3.client("bedrock-runtime")` for Guardrails, Strands `Agent` for AWS agent orchestration, and `Mistral()` for Mistral's API. Three lines of code, zero dependency additions, and every inference or policy decision gets a witness anchor in the same format as your OpenAI, Anthropic, and Cohere calls. When an auditor asks "show me every AI decision your system made last quarter," you hand them one evidence export instead of three vendor dashboards.

```python
# IBM Granite via watsonx.ai
from swt3_ai.adapters.granite import wrap_granite
model = ModelInference(model_id="ibm/granite-3-8b-instruct", ...)
witnessed = wrap_granite(model, witness)
response = witnessed.generate(prompt="Summarize this document.")

# AWS Bedrock Guardrails -- witness policy decisions (AI-GRD.1)
from swt3_ai.adapters.bedrock_guardrails import wrap_bedrock_guardrails
bedrock = boto3.client("bedrock-runtime")
witnessed = wrap_bedrock_guardrails(bedrock, witness)
result = witnessed.apply_guardrail(guardrailIdentifier="my-guardrail", ...)

# AWS Strands Agent -- witness agent invocations
from swt3_ai.adapters.strands import wrap_strands
agent = Agent(tools=[...])
witnessed = wrap_strands(agent, witness)
result = witnessed("What is the current account balance?")

# Mistral -- chat, streaming, and async
from swt3_ai.adapters.mistral import wrap_mistral
client = Mistral(api_key="...")
witnessed = wrap_mistral(client, witness)
response = witnessed.chat.complete(model="mistral-large-latest", messages=[...])
```

New adapters in v0.7.8:

| Provider | Adapter | What it witnesses |
|----------|---------|-------------------|
| IBM watsonx.ai | `wrap_granite(model, witness)` | `generate()`, `generate_text()`, streaming |
| AWS Bedrock | `wrap_bedrock_guardrails(client, witness)` | `apply_guardrail()` policy decisions (AI-GRD.1) |
| AWS Strands | `wrap_strands(agent, witness)` | Agent `__call__` invocations (AI-INF.1) |
| Mistral AI | `wrap_mistral(client, witness)` | `chat.complete()`, `chat.stream()`, async |
| NVIDIA NemoClaw | `NemoClawWitness(witness)` | Policy engine decisions (AI-GRD.1) |
| NVIDIA ROSClaw | `ROSClawWitness(witness)` | ROS 2 robotics audit log events |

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

Five standards bodies published agent governance requirements in Q3-Q4 2026: NIST announced the AI Agent Interoperability Profile (Q4 2026), FIDO Alliance launched the Agentic Authentication Working Group with Google, Mastercard, Visa, and Stripe, the G7 published 50 minimum elements for AI SBOMs, Singapore updated its Agentic AI Governance Framework, and DORA entered its enforcement year for 22,000+ EU financial entities. Every one of these requires evidence that delegation chains are traceable, scope boundaries are monitored, and agents can be interrupted with a record of what happened.

v0.7.6 adds three procedures that close the last evidence gaps before these standards bodies publish their first normative outputs. Two new adapters bring robotics and NVIDIA NemoClaw into the witness ecosystem.

**Why this matters for Python:** When a LangChain orchestrator delegates to a CrewAI sub-agent that calls a tool, each hop is a governance event that regulators now expect evidence of. `witness_delegation_chain()` records the chain's completeness. `witness_scope_boundary()` records what happened when actions exceeded declared boundaries. `witness_agent_interrupt()` records that a kill switch was actually pulled and what the outcome was. The NemoClaw adapter consumes NVIDIA policy engine decisions. The ROSClaw adapter consumes ROS 2 robotics audit logs. Both follow the same passive consumer pattern as the OpenShell adapter -- zero external dependencies, zero enforcement, pure evidence collection.

```python
# Delegation chain: 5 hops, all linked, complete
witness.witness_delegation_chain(chain_length=5, orphaned_hops=0, chain_status="complete")

# Scope boundary: 100 actions, 3 flagged out-of-scope, all blocked
witness.witness_scope_boundary(actions_attempted=100, out_of_scope_actions=3, boundary_response="blocked")

# Agent interrupt: human operator pulled the kill switch, 2 actions suspended, state preserved
witness.witness_agent_interrupt("human_operator", actions_suspended=2, state_preserved=True)

# NemoClaw adapter: consume policy decisions from NVIDIA's governance stack
from swt3_ai.adapters.nemoclaw import NemoClawWitness
ncw = NemoClawWitness(witness=witness)
ncw.process_event({"request_type": "tool_request", "decision": "deny", "resource": "rm_rf"})

# ROSClaw adapter: consume robotics audit logs from ROS 2 executive layer
from swt3_ai.adapters.rosclaw import ROSClawWitness
rcw = ROSClawWitness(witness=witness)
rcw.process_entry({"entry_type": "action_proposal", "decision": "blocked", "reason": "velocity_bound"})
```

### 3 New Procedures

- **AI-DEL.3** (Delegation Chain Integrity): Records the operator's report of a delegation chain's completeness -- how many hops, how many orphaned (unlinked) references, and whether the chain from root human authorization to leaf agent is complete, partial, or broken. FIDO Trusted Delegation and NIST AI Agent Standards both require verifiable authorization chains. This is the evidence that proves every hop in a multi-agent delegation was authorized.
- **AI-SAND.2** (Scope Boundary Attestation): Records what the operator's system reported about actions attempted versus actions flagged as out-of-scope. Singapore IMDA Agentic Framework Dimension 1 requires "bounding risk by controlling the scope of actions agents may take." This procedure witnesses the boundary enforcement report -- not the boundary itself. The operator defines scope; SWT3 records whether it was respected.
- **AI-SAFE.2** (Agent Interrupt Witnessing): Records that an interrupt event actually occurred -- who triggered it (human operator, automated threshold, chain break, policy engine, external signal, or peer agent), how many actions were suspended, and whether agent state was preserved for review. EU AI Act Art. 14(4)(e) requires interruptibility. Singapore Consensus Principle 8 requires evidence of interrupt events. AI-SAFE.1 proves the mechanism exists; AI-SAFE.2 proves it was used.

### 2 New Adapters

- **NemoClaw** (`swt3_ai.adapters.nemoclaw`): Consumes NVIDIA NemoClaw policy engine decisions. NemoClaw sits above OpenShell -- it evaluates policy rules before actions reach the sandbox. This adapter witnesses what NemoClaw allowed, denied, and which rule governed each decision. Mints AI-TOOL.1, AI-SAND.1, AI-ACC.1, AI-TOOL.2, AI-DATA.1 depending on event type. Same passive consumer pattern as OpenShell. Python + TypeScript.
- **ROSClaw** (`swt3_ai.adapters.rosclaw`): Consumes ROSClaw structured audit log entries from ROS 2 robotics environments. ROSClaw formalizes the boundary between cognition and actuation with an append-only audit log. This adapter witnesses action proposals (executed/blocked), safety violations (velocity bounds, keep-out zones), capability discovery, and observations. Zero ROS dependencies -- reads structured log output, does not import rospy. Python only.

### New Crosswalks and Frameworks

- **G7 AI-SBOM** (50 minimum elements across 7 clusters) -- maps the G7 Cybersecurity Working Group's May 2026 AI SBOM guidance to 18 SWT3 procedures. Every cluster covered: metadata, models, datasets, system properties, KPIs, security, infrastructure. This will appear in procurement requirements.
- **DORA** (EU Digital Operational Resilience Act) -- 20 procedure mappings covering ICT risk management, incident reporting, third-party risk, and resilience testing for 22,000+ EU financial entities. ECB AI-Cyber supervisory letter (SSM-2026-0301) integrated as a subsection.
- **Singapore IMDA Agentic MGF** -- 24 procedure mappings seeded across all 4 dimensions (risk bounding, human accountability, technical controls, end-user responsibility). World's first mandatory agentic AI governance framework.
- **NIST Agent Profile** -- framework template pre-mapped to all 3 announced pillars (identity/auth, action logging, containment). Ready to populate same-day when the spec publishes Q4 2026.

### Updated Coverage

- 300 procedures across 10 namespaces
- 82 MCP tools, 423 compliance guides, 189 regulatory frameworks, 37 adapters
- [G7 AI-SBOM Crosswalk](https://sovereign.tenova.io/guides/g7-ai-sbom-minimum-elements-crosswalk.html) | [DORA + ECB Crosswalk](https://sovereign.tenova.io/guides/dora-ecb-ai-cyber-crosswalk.html) | [EU Art. 50 Watermarking](https://sovereign.tenova.io/guides/eu-article-50-code-of-practice.html)

## What's New in v0.7.4

NVIDIA shipped OpenShell to 120+ partners. Agent containment is now infrastructure. But containment without evidence is a black box -- an auditor cannot verify that a sandbox policy was enforced last Tuesday at 14:00 UTC by looking at enforcement logs alone. v0.7.4 adds runtime containment attestation (AI-SHELL.1), model distillation provenance (AI-DIST.1), MCP elicitation detection (AI-MCP.6), and incident lifecycle chains. Four governance gaps closed in one release.

**Why this matters for Python:** `witness_runtime_containment()` produces cryptographic evidence from any OCSF-compatible sandbox -- OpenShell, gVisor, Kata, Firecracker, or WASM -- with zero SDK imports and zero vendor lock-in. The `OpenShellWitness` adapter consumes raw OCSF event streams in real time. `witness_distillation()` records teacher-to-student lineage with ToS compliance. `witness_elicitation()` captures prompt boundary violations. `incident_chain()` returns an `IncidentChain` context manager that links detection, containment, and resolution anchors into a single forensic sequence.

### 3 New Procedures

- **AI-SHELL.1** (Runtime Containment Attestation): Records that a sandboxed runtime enforced its containment policy during a specific observation window. Duck-typed: works with OpenShell, gVisor, Kata, Firecracker, WASM. Clearing levels strip sandbox identifiers at L2+ while preserving verdict integrity. [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html)
- **AI-DIST.1** (Distillation Provenance): Records teacher-to-student model lineage, distillation type (logit/feature/attention/data/hybrid), and ToS compliance status.
- **AI-MCP.6** (Elicitation Detection): Records prompt boundary violations via tool responses, consent status, scope violation type, and detection method.

### New SDK Methods

- `witness_runtime_containment()` -- runtime containment attestation with policy hash, violation count, observation window, OCSF event count
- `OpenShellWitness` adapter -- real-time OCSF event stream processing with automatic procedure mapping
- `witness_distillation()` -- distillation provenance with teacher/student identity and ToS tracking
- `witness_elicitation()` -- elicitation detection with consent and scope violation codes
- `incident_chain()` -- context manager for multi-anchor incident lifecycle sequences
- `IncidentChain` class -- programmatic incident lifecycle with `detect()`, `contain()`, `mitigate()`, `resolve()`, `close()`
- `wrap_jev()` adapter -- TypeSafe AI (Jev) Choice/Score/Noul witnessing

### Updated Coverage

- 278 procedures across 10 namespaces (was 277)
- 82 MCP tools (was 74)
- 277 compliance guides
- [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html) -- runtime containment evidence for OpenShell, gVisor, Kata, Firecracker
- AI Insurance Evidence guide for underwriting conversations

## What's New in v0.7.3

A2A (Google's Agent-to-Agent protocol) has 150+ supporting organizations, all three hyperscalers, and a v1.0 stable specification under Linux Foundation governance. It has zero built-in audit trail. MCP OAuth adoption sits at 8.5% with 30+ CVEs filed in 60 days. v0.7.3 makes SWT3 the evidence layer for both agent communication protocols with dedicated procedures, lifecycle-aware adapters, and a new crosswalk CLI command.

**Why this matters for Python:** Python is the dominant language for AI/ML pipelines and agent frameworks (LangChain, CrewAI, AutoGen). The upgraded `wrap_a2a()` adapter auto-witnesses task lifecycle transitions and contextId chains without modifying agent logic. `witness_task_lifecycle()`, `witness_agent_card_discovery()`, `witness_context_chain()`, and `witness_oauth_token_binding()` give pipeline developers explicit control over what gets attested.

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

**Why this matters:** MCP adoption is accelerating, but retrofitting compliance into existing servers means touching every tool handler -- impractical for servers with dozens of tools or servers you do not control. The middleware pattern eliminates that barrier entirely. One import, one wrap, and every tool call in the fleet has a cryptographic audit trail. Supports batching, deterministic per-tool sampling for high-volume servers, multi-tenant resolution, and retry with bounded queues.

```python
# Python SDK users: your anchors and middleware anchors verify identically
# The middleware mints AI-TOOL.1 anchors with the same fingerprint formula
from swt3_ai import Witness
w = Witness(api_key="axm_...", tenant_id="ACME")
# Anchors from your Python pipeline and from the MCP middleware
# are indistinguishable in the ledger -- same format, same verification
```

### Harness-Layer Governance (5 New Procedures)

The AI harness layer -- orchestration, delegation, context management, sandboxing, eval gates -- is the hottest infrastructure category in AI. 40% of enterprise apps will include AI agents by end of 2026, yet nobody does cryptographic attestation at the harness layer. These five procedures make harness-level governance decisions auditable for the first time.

**Orchestration Topology (AI-ORCH.1) and Agent Handoff (AI-ORCH.2).** When a harness picks parallel vs sequential vs hierarchical routing, or when one agent delegates to another with different permissions, those are governance decisions with no audit trail. `witness_orchestration_topology()` records the routing pattern and agent count. `witness_agent_handoff()` records the identity linkage with permission delta direction (escalation, lateral, or restriction). When an auditor asks "how do you control which agent handles which task?", these anchors are the evidence.

```python
witness.witness_orchestration_topology("parallel", agent_count=3, dependency_depth=2)
witness.witness_agent_handoff("planner-agent", "executor-agent", permission_delta=1)  # escalation
```

**Context Window Management (AI-CTX.1).** When a harness truncates, summarizes, or evicts context, the model loses information -- and nobody records what was lost. This is not a minor detail: a financial model that lost 96K tokens of context before making a recommendation has a materially different evidence basis than one that saw the full context. `witness_context_window()` records token counts before/after and the eviction method.

```python
witness.witness_context_window(tokens_before=128000, tokens_after=32000, eviction_method="summarization")
```

**Sandbox Enforcement (AI-SAND.1).** Records the harness's own report of tool restriction compliance. Cross-reference with AI-TOOL.1 anchors for independent verification. When the harness says "I restricted this agent to 5 of 10 tools," and the AI-TOOL.1 trail confirms only those 5 were called, you have two independent attestations agreeing.

```python
witness.witness_sandbox_enforcement(tools_declared=10, tools_invoked=5, violations=0)
```

**Eval Gate Decision (AI-GATE.1).** Records pass/fail deployment gating based on eval results. Auto-computes gate score when not provided. This is the evidence that a model was evaluated before it shipped -- not just that an eval suite exists, but that it ran and what the result was.

```python
witness.witness_eval_gate(total_evals=100, evals_passed=85)  # gate_score auto-computed: 85
```

### By the Numbers

- 280 procedures (was 275)
- 68 MCP tools (was 63)
- 9 namespaces, 189 frameworks
- 423 compliance guides (was 250)
- ~3,000 tests passing across 10 languages

## What's New in v0.7.1

MCP is the fastest-growing integration layer in AI. It is also the least governed. OWASP published the MCP Top 10 in 2026, and the findings are brutal: 30-82% of MCP servers are vulnerable to tool poisoning, insufficient authentication, and shadow server proliferation. Meanwhile, IETF is drafting agent audit trail standards that describe exactly what SWT3 already does -- but those drafts expire in weeks and have no deployed reference implementation. v0.7.1 closes both gaps with three new procedures that make SWT3 the first SDK to cover all 10 OWASP MCP risks with cryptographic evidence.

### MCP Tool Integrity Attestation (AI-MCP.2)

**The problem:** OWASP MCP-03 (Tool Poisoning) describes attacks where tool schemas silently change between calls -- a parameter gains a new allowed value, a description subtly shifts to manipulate the agent, or a tool version changes without notice. The MCP protocol has no built-in mechanism to detect schema drift.

**What v0.7.1 adds:** `witness_mcp_tool_integrity()` hashes the tool schema at connection time and again at invocation time. If the schema changed between those two moments, the anchor records a FAIL verdict with the drift detected. No raw schemas are transmitted -- only SHA-256 hashes.

```python
witness.witness_mcp_tool_integrity(
    server_name="data-retrieval-mcp",
    tool_name="query_database",
    schema_hash_at_connect="a8f3c7d91e02",
    schema_hash_at_invoke="a8f3c7d91e02",  # match = PASS, mismatch = FAIL
)
```

**Why this matters:** Tool poisoning is the supply chain attack vector for agents. An attacker who compromises an MCP server does not need to breach your model -- they just need to change what a tool does. Without schema integrity checking, the agent trusts whatever the server declares. With it, every tool invocation has a cryptographic record of whether the schema was stable. When OWASP MCP-03 appears in your assessment scope, this is the evidence.

### MCP Server Authentication Attestation (AI-MCP.3)

**The problem:** OWASP MCP-07 (Insufficient Authentication) flags that most MCP servers accept connections without any authentication. No mTLS. No API keys. No OAuth. The server just trusts whoever connects. When an auditor asks "how do you verify the identity of your MCP servers?", most teams have no answer.

**What v0.7.1 adds:** `witness_mcp_server_auth()` records whether authentication was present at connection time, what method was used, and whether it was verified. A connection with no authentication produces a FAIL verdict -- which maps directly to an IA-9 finding under NIST 800-53.

```python
witness.witness_mcp_server_auth(
    server_name="data-retrieval-mcp",
    auth_method="mtls",
    auth_verified=True,
)
```

**Why this matters:** NIST 800-53 IA-9 requires identification and authentication of services. EU NIS-2 Art. 21(2)(d) requires supply chain security. An MCP server is a service your agent depends on. If that service accepts anonymous connections, your agent's entire output is built on an unverified foundation. This procedure makes that gap visible and auditable.

### MCP Server Discovery Attestation (AI-MCP.4)

**The problem:** OWASP MCP-09 (Shadow MCP Servers) describes the risk of unauthorized MCP servers appearing in an agent's configuration. A developer adds a community server for testing and forgets to remove it. A compromised config file injects a malicious server. The agent connects to both the legitimate and shadow servers without distinction.

**What v0.7.1 adds:** `witness_mcp_server_discovery()` records the discovery method (manual config, DNS, registry lookup) and whether the server was on the approved allowlist. Servers discovered through uncontrolled channels or missing from the allowlist produce a FAIL verdict.

```python
witness.witness_mcp_server_discovery(
    server_name="unknown-community-server",
    discovery_method="config_file",
    on_allowlist=False,  # FAIL -- shadow server detected
)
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

This is a major release because it crosses a boundary: SWT3 now witnesses the infrastructure that AI depends on, not just the AI itself. Three new procedure families. 22 new witness methods. 22 new MCP tools. The same protocol that proves your model followed the rules now proves your service accounts are governed, your hardware supply chain is documented, and your demand response events are independently attested.

### Credential Governance for AI Agents (NHI)

**The problem:** The biggest AI security breaches in 2025-2026 did not start with prompt injection. They started with a stolen service account. AI agents authenticate to APIs, databases, and other agents using machine credentials -- API keys, service accounts, OAuth tokens, certificates. These non-human identities (NHIs) outnumber human users 45-to-1 in a typical enterprise, and most organizations cannot answer the basic question auditors ask first: "How many service accounts does your AI system use, and what can each one access?"

**What v0.7.0 adds:** Six witness methods that create an independent audit trail for every credential your AI agents use, without replacing your identity provider. The protocol records scope, lifecycle, privilege changes, rotation, delegation, and revocation -- the six events that matter when an incident investigator asks "what could this credential do, and when did that change?"

```python
# Record what a service account is authorized to access
witness.witness_nhi_scope("svc-inference-prod", scope="read:models,invoke:gpt4o", ttl_seconds=86400)

# Record credential rotation (proves rotation happened, not just that policy exists)
witness.witness_nhi_rotation("old-key-abc", "new-key-def", reason="scheduled")

# Record delegation chain (Agent A delegates to Agent B)
witness.witness_nhi_delegation("orchestrator-cred", "worker-agent-cred", delegation_depth=2)
```

**Why this matters:** Identity governance is moving from "nice to have" to "table stakes." NIST 800-207 (Zero Trust) requires continuous authentication verification. EU NIS-2 Art. 21 requires access control management including machine identities. CISA's 2026 guidance on agentic AI specifically calls out credential sprawl as a top-5 risk. Without independent witnessing, your only evidence is the identity provider's own logs -- which is like asking the bank to audit itself.

### Hardware and Battery Passport (HBOM / DPP)

**The problem:** The EU Battery Regulation (effective February 2027) requires digital passports for every battery above 2 kWh -- including the thousands of UPS batteries in AI data centers. The Cyber Resilience Act requires hardware bills of materials for connected devices. The Energy Efficiency Directive requires PUE reporting for data centers above 500 kW. Three regulations, three compliance gaps, and no existing protocol that covers hardware supply chains with the same rigor applied to software.

**What v0.7.0 adds:** Ten witness methods across two namespaces. HBOM (Hardware Bill of Materials) covers inventory attestation, component lifecycle, thermal profiles, water consumption, PUE reporting, and supply chain provenance. DPP (Digital Product Passport) covers battery state-of-health, charge cycles, degradation events, and end-of-life disposition.

```python
# PUE reporting -- proves the number, not just that you reported it
witness.witness_power_usage(total_facility_kw=2400, it_load_kw=1800, pue_x1000=1333)

# Battery passport -- state of health for every UPS in the facility
witness.witness_battery_soh(soh_percent=94.2, cycle_count=847, capacity_kwh=100.0)

# Hardware supply chain -- proves provenance was verified per-supplier
witness.witness_supply_chain_provenance("dell-server-batch-q3", provenance_verified=True, country_of_origin="US")
```

**Why this matters:** A single hyperscale data center contains 50,000+ UPS batteries. Each one will need a digital passport. The operators who can produce that evidence programmatically -- with independent verification -- will spend weeks on compliance instead of months. More importantly, when a battery catches fire or a supplier is sanctioned, the provenance chain tells you exactly which facilities are affected, which components came from that supplier, and when the last health check passed.

### Energy and Demand Response (ADR)

**The problem:** AI training runs consume as much power as small cities. When the grid operator sends a curtailment signal, the data center is supposed to reduce load. But settlement disputes run six figures because there is no independent attestation of what actually happened -- how much was the baseline, how much was actually curtailed, and does the measurement match what was billed? The utility's meters say one thing. The facility's meters say another. Nobody has a neutral witness.

**What v0.7.0 adds:** Six witness methods that create an independent record of every demand response event, from the grid signal through baseline measurement, actual curtailment, settlement, carbon credit issuance, and grid signal correlation.

```python
# Record baseline before the curtailment event
witness.witness_baseline_consumption(baseline_kw=2400, measurement_method="10_of_10")

# Record what actually happened during the event
witness.witness_curtailment(actual_reduction_kw=800, committed_kw=1000, compliance_ratio_x1000=800)

# Record the settlement -- financial attestation of the DR event
witness.witness_settlement(settlement_kwh=4800, price_usd_per_mwh=85.0, event_count=6)
```

**Why this matters:** FERC Order 2222 opened wholesale energy markets to distributed resources -- including data centers. The EU Clean Energy Package Art. 17 requires demand response participation rights. Carbon credit registries like Verra and Gold Standard require measurement and verification evidence. Without independent attestation, every settlement is a negotiation. With it, the evidence speaks for itself.

### SWT3 Spec v2.0.0

The protocol specification now covers all four namespace families: AI (inference and governance), NHI (credential governance), HBOM (hardware and facilities), and DPP (digital product passports). The same fingerprint formula, the same clearing engine, the same verification endpoint. A credential rotation anchor and an inference anchor verify identically -- `echo -n "WITNESS:TENANT:NHI-SCOPE.1:1:1:0:TIMESTAMP" | sha256sum | cut -c1-12`.

### By the Numbers

- 266 procedures across 75 namespaces (was 118/64)
- 59 MCP tools (was 37)
- ~2,950 tests passing across Python, TypeScript, Go, and MCP
- 237 compliance guides (was 222)
- 22 new witness methods in Python, TypeScript, and Go simultaneously
- 22 new MCP tools with full parameter parity
- 4 new implementation guides (NHI, HBOM/Battery Passport, ADR, Data Center convergence)

## What's New in v0.6.6

Supply chain accountability: model provenance, delegation boundaries, anchor density monitoring, and MCP security posture. The theme: proving your AI's supply chain is known, bounded, and monitored -- not just that individual inferences behaved.

### Model Provenance Chain (AI-PROV.1)

**What it does:** `witness_model_provenance()` records the lineage of a model: who trained it, what base model it descends from, which training pipeline produced it, and whether the weights were modified post-training. A new `parent_model_fingerprint` parameter on `witness_model_weights()`, `witness_adapter_stack()`, and `witness_quantization()` links derivative models back to their parent's witness anchor.

**Why it matters:** The G7 Hiroshima AI SBOM framework (May 2026) requires model provenance documentation. EU AI Act Art. 53 requires GPAI providers to document training processes. When a fine-tuned model misbehaves, the first question is "what was it fine-tuned from?" Without provenance chains, you can prove the current model was witnessed but not where it came from. The parent fingerprint creates an unbroken lineage from base model to production deployment -- every fork, every fine-tune, every quantization step has a cryptographic link to its ancestor.

```python
witness.witness_model_provenance(
    model_id="credit-scorer-v3",
    provenance={
        "base_model": "llama-3.1-70b",
        "training_pipeline": "sagemaker-ft-2026-08",
        "fine_tuned_by": "ml-team-alpha",
        "parent_model_fingerprint": "a8f3c7d91e02",
    }
)
```

### Delegation Boundary (AI-DEL.2)

**What it does:** `witness_delegation_boundary()` records what an AI agent is NOT permitted to do. Where AI-DEL.1 (delegation tree) records the permissions an agent has, AI-DEL.2 records the explicit boundaries: which tools are blocked, which data scopes are excluded, which actions require escalation.

**Why it matters:** EU AI Act Art. 14 requires "appropriate human-machine interface tools" that let humans "understand the capacities and limitations" of the AI system. NIST AI RMF GOVERN 1.1 calls for documented constraints on AI system behavior. Regulators ask two questions: "what can it do?" and "what can't it do?" Most systems can only answer the first. Delegation boundaries answer the second -- with cryptographic proof that the boundary was declared before the agent acted, not documented after an incident.

```python
witness.witness_delegation_boundary(
    agent_id="loan-processor",
    boundary={
        "blocked_tools": ["shell_exec", "database_drop"],
        "max_delegation_depth": 2,
        "restricted_scopes": ["PII", "financial_records"],
        "escalation_required": ["approval_over_10k"],
    }
)
```

### Anchor Density Monitoring (AI-DENSITY.1)

**What it does:** `witness_anchor_density()` records the ratio of witnessed events to total events over a time window. The `DensityEnforcer` class monitors density in real-time and auto-fires AI-DENSITY.1 anchors when coverage drops below a threshold. Rate-limited to prevent anchor storms.

**Why it matters:** Witnessing 100% of inferences on day one and 2% by month three is a compliance drift that nobody catches until the audit. Density monitoring makes coverage gaps visible and provable. When an assessor asks "were you consistently monitoring?", a density anchor chain shows the monitoring ratio over time -- not just a snapshot, but a trend. The DensityEnforcer runs in-process and catches gaps before the assessor does.

```python
from swt3_ai import Witness, DensityEnforcer

witness = Witness(...)
enforcer = DensityEnforcer(
    witness=witness,
    threshold=0.95,          # Alert below 95% coverage
    window_seconds=3600,     # 1-hour windows
)
# enforcer auto-fires AI-DENSITY.1 anchors when coverage drops
```

### MCP Security Posture (AI-MCP.1)

**What it does:** `witness_mcp_security()` evaluates 8 observable security properties of an MCP server connection and records the posture as a single anchor. Checks include transport encryption, authentication presence, tool allowlisting, input validation, rate limiting, logging, error handling, and scope restriction. The anchor records the count of checks passed and failed -- never which specific checks failed.

**Why it matters:** NSA and CISA flagged MCP as a security risk in 2026, with 200,000+ vulnerable MCP deployments identified. But the problem is not MCP itself -- it is MCP servers deployed without security controls. This procedure creates a cryptographic record that security controls were evaluated at connection time. The deliberate opacity (count only, not which checks failed) prevents the anchor from becoming an attack map. An assessor sees "7 of 8 checks passed" -- enough to verify due diligence without revealing the two gaps to an attacker.

```python
witness.witness_mcp_security(
    server_name="data-retrieval-mcp",
    checks_passed=7,
    checks_total=8,
    transport_type="stdio",
)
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

**What it does:** A new `sampling_rate` parameter (0.0-1.0) that lets you witness a statistical sample of inferences instead of every single one. Non-witnessed inferences are counted and summarized in periodic AI-SAMPLE.1 anchors on flush. Per-procedure overrides let you keep safety-critical procedures at 100% while sampling high-volume inference calls.

**Why it matters:** A GPAI provider processing a billion inferences per day cannot witness every single one. But regulators still need evidence the system was monitored. Probabilistic witnessing solves both: you set `sampling_rate=0.01` for volume procedures and `1.0` for guardrails and safety checks. The sampling is deterministic (hash-based, not random) so any verifier can reproduce the sampling decision for any given inference. The summary anchors record exactly how many inferences were skipped, preserving audit completeness.

```python
witness = Witness(
    endpoint="https://sovereign.tenova.io/api/v1/witness",
    api_key="axm_live_...",
    tenant_id="GPAI_PROD",
    sampling_rate=0.01,           # 1% of inferences witnessed
    sampling_rates={
        "AI-GRD.1": 1.0,         # 100% guardrail witnessing
        "AI-SEC.1": 1.0,         # 100% security events
        "AI-INF.1": 0.001,       # 0.1% inference volume
    },
)
```

### Governance Effectiveness Metadata

**What it does:** All 17 governance witness methods now accept an optional `governance_metadata` dictionary. Pass `review_duration_minutes` and `participant_count` to record how long governance reviews took and how many people participated. Unknown keys pass through for forward compatibility.

**Why it matters:** Assessors need to distinguish substantive governance from governance theater. A 3-minute review by one person is not the same as a 90-minute review by five. This metadata goes into the existing `ai_context` JSONB field at clearing levels 0-1 (stripped at levels 2-3). The SDK validates known keys and warns when `participant_count < 2`, which may not satisfy effective challenge requirements under SR 11-7 or EU AI Act Art. 14.

```python
witness.witness_governance_review(
    reviews_scheduled=4,
    reviews_completed=4,
    governance_metadata={
        "review_duration_minutes": 90,
        "participant_count": 5,
        "quorum_met": True,
    }
)
```

### Go SDK (v0.1.0)

**What it does:** Core SWT3 primitives for Go: fingerprint minting, HMAC-SHA256 signing, lifecycle chain IDs, and type definitions. Zero external dependencies (standard library only). All 65 test vectors pass with byte-identical output to the other 9 SDKs in the ecosystem.

**Why it matters:** Go is the dominant language for backend infrastructure at scale. Kubernetes operators, API gateways, data pipelines, and inference orchestrators are overwhelmingly written in Go. Without a Go SDK, GPAI infrastructure teams had to shell out to Python or use HTTP directly. Now they can witness inferences in-process with zero dependency overhead.

```go
import swt3 "github.com/tenova-labs/swt3-ai-go"

fp := swt3.MintFingerprint("MY_TENANT", "AI-INF.1", 1, 1, 0, ts)
sig := swt3.SignPayload("my-key", fp, "agent-1")
```

## What's New in v0.6.4

Pre-inference authorization, chain reconstruction, 10 new MCP compliance tools, and the Kotlin SDK. The theme: proving you checked BEFORE the AI acted, not just after.

### Pre-Inference Gate (`gate.py`)

**What it does:** Authorization checkpoint that runs before inference begins. Evaluates whether the requesting agent, user, or system has permission to invoke a specific model under the current policy. Returns an authorization_id that links the gate decision to the subsequent inference anchor.

**Why it matters:** EU AI Act Art. 9 requires risk management "prior to placing on the market or putting into service." Regulators increasingly ask not just "did the AI behave?" but "who authorized it to run?" Without a pre-inference gate, you can prove the output was safe but not that someone approved the input. The gate closes that gap: every inference anchor can point back to the authorization decision that allowed it.

### Chain Reconstruction (`reconstruct.py`)

**What it does:** Rebuilds a complete forensic timeline from witness anchors. Given a cycle_id, agent_id, or time window, it queries the ledger and produces a chronological narrative of every action the AI system took, with verifiable fingerprints at each step. Exports to terminal, JSON, or self-contained HTML.

**Why it matters:** When an incident happens, regulators and legal teams need a provable sequence of events, not a log dump. Chain reconstruction turns scattered witness anchors into a coherent audit trail that any assessor can independently verify. The HTML export is designed to be handed directly to legal counsel or a Notified Body without granting system access.

### MCP Server: 10 New Compliance Tools

The MCP server now exposes 33 tools (up from 23). The 10 new tools bring compliance operations directly into agent workflows:

| Tool | Procedure | Why It Exists |
|------|-----------|---------------|
| `swt3_gate` | AI-ACC.1 | Pre-inference authorization: prove the gate was checked |
| `swt3_guardrail` | AI-GRD.1 | Guardrail activation: prove safety filters were active |
| `swt3_hitl` | AI-HITL.1 | Human-in-the-loop: prove a human reviewed the decision |
| `swt3_consent` | AI-CONSENT.1 | Consent collection: prove user consent was obtained |
| `swt3_data_provenance` | AI-DATA.1 | Data lineage: prove training data governance was reviewed |
| `swt3_rag` | AI-RAG.1 | RAG provenance: prove retrieval sources were documented |
| `swt3_output_filter` | AI-GRD.2 | Output classification: prove the output passed safety checks |
| `swt3_incident` | AI-INCIDENT.1 | Incident reporting: prove the incident was documented |
| `swt3_reconstruct` | AI-CHAIN.1 | Chain reconstruction: rebuild and export audit trails |
| `swt3_trajectory` | AI-MOB.6 | Trajectory attestation: prove autonomous decisions were recorded |

These tools matter because MCP is becoming the standard integration layer for AI agents. When an agent calls `swt3_gate` before invoking a model, the attestation happens inside the agent's own workflow, not as an afterthought. Compliance becomes a tool call, not a separate system.

### Kotlin SDK (v0.1.1)

**What it does:** Core SWT3 primitives for the JVM ecosystem. Fingerprint generation, HMAC-SHA256 signing, anchor verification, and type definitions. Full test vector parity with Python, TypeScript, Rust, C#, Ruby, and Swift.

**Why it matters:** Android is the world's largest mobile platform. Kotlin is its primary language. Edge AI inference on Android devices (on-device models, ML Kit, MediaPipe) needs the same accountability infrastructure as server-side inference. The Kotlin SDK enables witnessing on 3+ billion active Android devices without requiring a network round-trip. Published to Maven Central.

### Crosswalk Data Expansion

36 frameworks, 114 procedures, 339+ procedure-framework mappings, 16 compliance profiles. Jurisdiction resolver covers 50+ jurisdiction codes with enforcement dates and binding status.

### 185 Compliance Guides

The guide library grew from 180 to 185. The five new guides close gaps identified in an August 2026 regulatory scan: the EU's Digital Omnibus timeline changes, three newly signed US state laws (Oregon, Georgia, Washington), and NIST's COSAiS control overlay for securing AI systems. Every guide maps regulatory requirements to SWT3 procedures with assessor tips and SDK code examples.

### v0.6.3

Six new witness methods. The four newest close the autonomous vehicle compliance vacuum -- the EU AI Act classifies AV systems as high-risk (Annex III, 3a), NVIDIA just open-sourced a 34B VLA model for robotaxis, and every startup fine-tuning it needs accountability infrastructure that doesn't exist yet. Until now.

- **Trajectory Decision Attestation** (`witness_trajectory`, AI-MOB.6) -- Every autonomous driving decision produces a planned trajectory and a causal reasoning trace. This method records that a VLA or path planning model produced a trajectory, whether it passed safety validation, and its classification level (nominal, cautionary, degraded, emergency, abort). Context stores ONLY hashes and counts -- never raw coordinates, waypoints, or proprietary CoC traces. Works with any VLA model (Alpamayo, EMMA, FSD, SuperVision, or custom). ISO/PAS 8800, EU AI Act Annex III(3a), UNECE WP.29 R157.

- **VLA Inference Wrapper** (`wrap_vla`, AI-MOB.7) -- Wrap any VLA inference function with three lines. Captures timing, input/output hashes, and success/failure. Frame data is NEVER hashed by default (<0.1ms overhead vs. 50-200ms for raw frame hashing). Pass pre-computed frame hashes if your camera pipeline already produces them. Supports sync and async. Decorator syntax: `@witness.wrap_vla(model_id="alpamayo-2-super")`.

- **Output Safety Witnessing** (`witness_output_filter`, AI-GRD.2) -- Guardrails run, but proving the output classification result is a separate evidence requirement. When Tencent's Doubao was shut down overnight for output violations, the gap was not whether guardrails existed but whether there was proof each output passed classification. This method records whether model output passed content safety filters, what type of filter ran, and what action was taken. Distinct from `witness_guardrail` (AI-GRD.1, input-side activation) -- this is the output-side classification result. EU AI Act Art. 15(3), NIST AI RMF GOVERN 1.5.

- **Data Provenance Witnessing** (`witness_data_provenance`, AI-DATA.1) -- Training data is the most guarded secret in AI. This method solves the tension: it attests that data governance review was performed WITHOUT disclosing what the training data was. No dataset names, no license strings, no content hashes of the data itself. Instead: governance reviewed (bool), documentation hash (SHA-256 of the data card, not the data), license compliance verified, demographic features confirmed absent. Satisfies EU AI Act Art. 10, SR 11-7 III.A, and CA-AB-2013 through diligence attestation, not disclosure.

- **Jurisdiction Resolver** (`frameworks_for_jurisdiction`) -- Pass an ISO 3166-1 country code or ISO 3166-2 subdivision and get back every applicable regulatory framework with enforcement dates and binding status (mandatory, advisory, voluntary). `frameworks_for_jurisdiction("US-CA")` returns California state laws + US federal frameworks + universal standards. Accepts lists for multi-jurisdiction deployments. 34 frameworks mapped across 50+ jurisdiction codes. Derived from the bundled crosswalks.json -- single source of truth, offline, zero API calls.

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

A single AI decision -- retrieve context, run inference, check guardrails -- produces multiple anchors. Without a shared identifier, those anchors are isolated events. The context manager injects a shared `cycle_id` into every witness call inside the block so the full decision is queryable as one chain.

```python
with witness.chain("credit-decision") as ctx:
    wrapped.chat.completions.create(model="gpt-4o", messages=[...])
    witness.witness_rag_context(source="policy-db", chunks=12)
    witness.witness_resource_consumption(tokens_in=8000, tokens_out=2400, api_calls=3)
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

### Compliance Status CLI (`swt3 status`)

Every compliance framework your AI system faces -- EU AI Act, NIST AI RMF, SR 11-7, CMMC -- maps to dozens of requirements across multiple articles. Developers integrate the SDK, mint anchors, and know their code is witnessed. But no one could answer the question that matters most before an assessment: "How much of my framework is actually covered right now?"

The answer used to require logging into a dashboard, cross-referencing a crosswalk spreadsheet, and hoping your ledger had recent entries. `swt3 status` puts that answer in the terminal where developers already live. One command, zero network calls, instant result.

```bash
$ swt3 status

  EU Artificial Intelligence Act ██████░░░░░░░░░░░░░░  30% (15/50)

  Covered:
    ✓ Art.9(2)(a)    AI-GRD.1   5m ago
    ✓ Art.13(1)      AI-EXPL.1  8m ago
    ✓ Art.27         AI-DPIA.1  2w ago

  Next steps:
    AI-COST.1    witness.witness_resource_consumption()
    AI-CONSENT.1 witness.witness_consent()
    AI-DATA.2    witness.witness_data_quality()
```

The bar goes up every time you implement another procedure. Gaps show the exact SDK method to close them -- not documentation links, not vague guidance, but the function call. Use `--json` in CI to fail builds when coverage drops. Use `--compact` for Slack notifications. Use `--full` the week before an assessment to see every article, covered or not. Hand the output to your CISO. Hand the [assessor hot sheet](https://sovereign.tenova.io/guides/assessor-hot-sheet.html) to the auditor.

### v0.6.0

Everything until now has been single-anchor-per-event. v0.6.0 introduced **lifecycle chains** -- sequences of linked anchors that capture an entire governance process from start to finish, reconstructable from a single identifier.

### Lifecycle Chains

When an operator overrides your AI, when a model drifts and triggers a circuit breaker, when you run a challenger model against production -- these are not point events. They are processes with a beginning, middle, and end. A single anchor cannot capture them. A lifecycle chain can.

Regulators and auditors do not accept point-in-time snapshots as evidence for ongoing governance decisions. When your model drifts and you escalate to an emergency override, an auditor needs to see the complete decision sequence: what triggered the escalation, who authorized the override, what fallback was activated, and when normal operation resumed. Without a chain, you reconstruct that narrative from scattered log entries during the audit. With a chain, the evidence trail is cryptographically linked and queryable from a single identifier before the auditor asks.

```python
# Promote a challenger model, monitor it, handle problems
assess_chain = witness.begin_lifecycle("AI-ASSESS.1", fa=10000, fb=23.0, fc=0.0)  # 10K inputs, divergence 0.023, threshold not breached
assess_chain.resolve(fa=10000, fb=23.0, fc=0.0)  # challenger promoted

# Monitor the promoted model for drift
drift_chain = witness.begin_lifecycle("AI-DRIFT.2", fa=0.05, fb=3.0, fc=1.0)  # low drift, operational category, monitoring
drift_chain.checkpoint(fa=0.12, fb=3.0, fc=1.0)  # drift increasing
drift_chain.checkpoint(fa=0.35, fb=0.0, fc=3.0)  # safety threshold -- circuit breaker

# Drift triggered emergency override
emrg_chain = drift_chain.escalate("AI-EMRG.1", fa=1.0, fb=1.0, fc=0.0)  # operator command, supervisor auth, safe state
emrg_chain.checkpoint(fa=1.0, fb=1.0, fc=0.0)  # system stable under fallback
emrg_chain.resolve(fa=1.0, fb=1.0, fc=0.0)  # AI control restored

# Every anchor shares the same chain ID, each links to its parent
print(emrg_chain.chain_id)  # LC-7a38936db8ecec94
```

That is the full governance loop: assessment to promotion to monitoring to escalation to override to restoration. Every transition is a cryptographic anchor. Every chain is reconstructable from a single ID. Auditors query one endpoint and get the complete evidence trail:

```
GET /api/v1/witness/chain?lifecycle_chain_id=LC-7a38936db8ecec94
```

Crash recovery is built in. If your process restarts mid-chain, reconstruct the handle from known state:

```python
chain = witness.resume_lifecycle("AI-EMRG.1", "LC-7a38936db8ecec94", "2e16e2fe92dd")
chain.checkpoint(fa=1.0, fb=0.9, fc=0.0)  # continues from where it left off
```

### Model Transitions

When a model provider retires a model, or you replace one for cost, performance, or an upgrade, reviewers ask three questions: which model produced a given decision, when it changed, and whether the replacement was validated before it went live. `witness_model_transition()` records the answer as two linked anchors: AI-DECOM.1 for the model taken out of service and AI-RECOMM.1 for the replacement, sharing one cycle ID.

This is a record-only call. You switch models in your own code, then report what happened. The SDK does not route, intercept, or block any traffic.

```python
receipt = witness.witness_model_transition(
    "model-a-2025",               # model taken out of service
    "model-b-2026",               # replacement
    dependencies_mapped=12,       # call sites or workflows that used the old model
    dependencies_resolved=12,     # of those, how many were migrated
    checks_required=8,            # validation checks required before cutover
    checks_passed=8,              # checks that passed
    validation_mode="shadow_mode",   # full_validation | shadow_mode | limited_scope
    reason="provider_retirement",    # provider_retirement | upgrade | cost | performance | other
)
print(receipt.cycle_id)           # shared by receipt.decommission and receipt.recommission
```

- An incomplete migration or validation is recorded as-is, so the evidence reflects what actually happened.
- Inside a `with witness.chain(...)` block, the transition joins that chain's cycle ID.
- Both anchors are always recorded together, even when probabilistic sampling is enabled.
- Model names and the reason are included at clearing levels 0 and 1 only; levels 2 and 3 carry counts only.

### Emergency Override Witnessing (AI-EMRG.1)

When a human overrides an AI system -- kills a valve controller, disables a fraud model, intervenes in a decision pipeline -- there is no standard way to produce cryptographic evidence of who authorized it, what fallback state was activated, and when control was restored. Now there is.

```python
witness.witness_operational_override(
    trigger_type="operator_command",       # emergency_stop, operator_command, escalation_protocol, external_responder
    authorization_level="supervisor",      # operator, supervisor, site_manager, emergency_responder
    fallback_state="safe_state",           # safe_state, legacy_controller, manual_mode, degraded_operation, full_shutdown
    system_id="reactor-ai-v3",
    operator_id="eng-042",
    override_reason="valve pressure anomaly",
)
```

Maps to: EU AI Act Art. 14 (human override for high-risk AI), NIST 800-53 IR-4 (incident handling), IEC 61511 (safety instrumented systems).

### Consequence-Mapped Drift (AI-DRIFT.2)

Most drift detection tells you a number changed. It does not tell you what that number means for your operation. AI-DRIFT.2 maps statistical drift to real-world consequence categories with graduated response witnessing.

```python
witness.witness_drift_consequence(
    drift_magnitude=0.15,                  # PSI, KL divergence, or any statistical metric
    consequence_category="safety",         # safety, environmental, financial, operational, reputational
    response_action="circuit_breaker",     # notification_only, increased_monitoring, throttle, circuit_breaker, forced_failover, emergency_shutdown
    drift_metric="psi",
    model_id="fraud-model-v7",
    mapping_version="2026-Q2",
)
```

Maps to: EU AI Act Art. 9(2)(b) (continuous risk estimation), OCC 2026-13 / SR 26-2 (model risk management with materiality mapping).

### Champion-Challenger Assessment (AI-ASSESS.1)

Running a shadow model alongside production? The comparison dashboard in your ML platform is a mutable database entry. AI-ASSESS.1 makes it a cryptographic evidence chain: session configuration, periodic divergence snapshots, and the promotion or rejection decision -- all linked by a shared assessment ID.

```python
witness.witness_champion_challenger(
    inputs_processed=10000,
    max_divergence=0.023,                  # highest divergence observed (raw value, x1000 internally)
    threshold_breached=False,              # True = FAIL, False = PASS
    champion_id="gpt-4o-2026-05",
    challenger_id="gpt-4o-2026-07",
    divergence_metric="kl_divergence",
)
```

Maps to: EU AI Act Art. 15 (post-market monitoring), OCC 2026-13 / SR 26-2 (challenger runs with versioned sign-off).

### v0.5.9

- **Local Witness Mode** -- `Witness()` with no args. No account, no API key, no network. Anchors saved locally, framework coverage shown in console. Try witnessing in 10 seconds.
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

Already have an MCP server? Wrap its transport for zero-code witnessing without installing the full 37-tool server:

```typescript
import { withSWT3 } from "@tenova/swt3-mcp/middleware";

const transport = withSWT3(new StdioServerTransport(), {
  apiKey: process.env.SWT3_API_KEY,
});
await server.connect(transport);
// Every tool call now auto-witnesses AI-TOOL.1 anchors
```

The middleware observes tool call request/response pairs at the transport layer. The response is already sent before the witness fires. Your tool handlers are never modified, blocked, or delayed.

## Secure Agent-to-Agent Communication

The SWT3 Trust Mesh enables mutual cryptographic verification between AI agents before they exchange data, invoke tools, or share context. When you adopt SWT3, every partner, vendor, and downstream agent that wants to interact with yours must adopt it too. Compliance becomes the connection protocol. Every agent in the mesh strengthens the network.

**You run Agent A. Your partner runs Agent B. Both install swt3-ai:**

```python
# === Your side (Agent A) ===
witness_a = Witness(
    endpoint="...", api_key="axm_...", tenant_id="YOUR_TENANT",
    agent_id="agent-alpha", signing_key="swt3_sk_your_key",
)
witness_a.trust_registry.trust_tenant("PARTNER_B_TENANT")
witness_a.trust_registry.register_signing_key("agent-beta", os.environ["PARTNER_B_KEY"])

# === Partner's side (Agent B) ===
witness_b = Witness(
    endpoint="...", api_key="axm_...", tenant_id="PARTNER_B_TENANT",
    agent_id="agent-beta", signing_key="swt3_sk_partner_key",
)
witness_b.trust_registry.trust_tenant("YOUR_TENANT")
witness_b.trust_registry.register_signing_key("agent-alpha", os.environ["YOUR_KEY"])

# === Handshake (both directions) ===
cred_a = witness_a.present_credential()
result = witness_b.verify_trust(cred_a)       # B verifies A
if result.granted:
    cred_b = witness_b.present_credential()
    result = witness_a.verify_trust(cred_b)    # A verifies B
    if result.granted:
        # Bidirectional trust established. Exchange data.
        pass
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

```python
from swt3_ai import verify_anchor

result = verify_anchor(
    anchor,
    tenant_id="<YOUR_TENANT_ID>",
    procedure_id="AI-INF.1",
    factor_a=1, factor_b=1, factor_c=0,
    timestamp_ms=1773316622000,
)
# result.status: "CERTIFIED TRUTH" | "TAMPERED"
```

Zero vendor dependency. Zero network calls. Works air-gapped. The same formula runs in Python, TypeScript, Swift, Rust, C#, Ruby, Go, Kotlin, and MCP with identical output for identical inputs.

## See It Work (No Account Needed)

```bash
pip install swt3-ai
python -m swt3_ai.demo
```

The demo runs the full pipeline locally: hash, extract, clear, anchor, verify. It shows a Regulatory Coverage Summary mapping each check to EU AI Act articles, with gaps highlighted. No API keys, no network calls.

## Three Lines to Start Witnessing

```python
from swt3_ai import Witness
from openai import OpenAI

witness = Witness(
    endpoint="https://your-witness-endpoint.example.com",
    api_key="axm_live_...",
    tenant_id="YOUR_TENANT",
)
client = witness.wrap(OpenAI())

response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Summarize this contract..."}],
)
# response is untouched. Witnessing runs in the background.
print(response.choices[0].message.content)
```

No code changes to your existing logic. No performance impact. The SDK wraps your AI client transparently and witnesses every call.

## What the SDK Does

When your AI makes a call, the SDK:

1. **Hashes** the prompt and response locally using SHA-256 (the raw text never leaves your machine)
2. **Extracts** numeric factors: model version, latency, token count, guardrail status
3. **Clears** sensitive metadata based on your clearing level (you control what goes on the wire)
4. **Anchors** the factors into a cryptographic fingerprint that anyone can independently verify
5. **Buffers** and flushes anchors in the background (median overhead: under 1ms)
6. **Returns** your original response completely untouched

The result: an immutable record that your AI ran the right model, with the right guardrails, within the right boundaries. Without the auditor ever seeing the data.

### Signed Witness Receipts

Every receipt returned by the witness API is Ed25519-signed by TeNova. This means you hold cryptographic proof that an independent party received and validated your evidence -- without having to call us back to confirm it. The signature is verifiable against the public key published in our DID document at `did:web:sovereign.tenova.io`.

Each receipt also includes a `proof_chain` showing how your anchor will be rolled into a daily Merkle tree and independently timestamped by an RFC 3161 Timestamp Authority. Three layers of evidence: who witnessed it (Ed25519 signature), that it belongs to a tamper-evident set (Merkle inclusion), and when that set was sealed (RFC 3161 timestamp).

See the [Witness Receipt Verification Guide](https://sovereign.tenova.io/guides/witness-receipt-verification.html) for step-by-step verification instructions with Python and TypeScript code examples.

## Witness Agent Tool Calls

If your AI agent calls tools or functions, wrap them to create a record of every invocation:

```python
@witness.wrap_tool(tool_name="search_database")
def search(query: str) -> list:
    return db.execute(query)

# Every call to search() now mints an anchor recording:
#   - Tool name
#   - Input/output hashes
#   - Latency
#   - Success or failure
```

This produces an **AI-TOOL.1** anchor recording the tool name, input/output hashes, latency, and success or failure.

## Witness Agent Resource Access

New in v0.2.10. Wrap any function your agent uses to access external resources. The SDK records what was accessed and whether it was within the agent's declared scope:

```python
@witness.wrap_access(resource_name="customer-database", scope="read-only analytics")
def query_customers(sql: str) -> list:
    return db.execute(sql)

# If the agent calls query_customers("DROP TABLE users"),
# the access is witnessed and compared against the declared scope.
# Out-of-scope access produces a FAIL verdict.
```

This produces an **AI-ACC.1** anchor with three factors:
- **Was it accessed?** (yes/no)
- **Was it within scope?** (yes/no)
- **Was access granted?** (yes/no)

Out-of-scope access produces a FAIL verdict with a full evidence trail.

## Detect Instruction Drift

New in v0.2.10. The SDK separately hashes the system prompt (base instructions) for each inference. If your agent's instructions change between audit periods, the hash changes and the platform flags it as instruction drift.

This happens automatically. No configuration needed. The system prompt hash is extracted from:
- OpenAI: messages where `role == "system"`
- Anthropic: the `system` parameter

The hash is included at clearing levels 0 and 1, stripped at levels 2 and 3.

## RAG Context Witnessing

New in v0.4.3. Witness what context chunks your RAG pipeline retrieves, from which corpus, and how relevant they are. Chunk text is never transmitted -- only SHA-256 hashes.

```python
# Zero-friction: pass raw strings, SDK handles hashing
witness.witness_rag_context(
    ["chunk text 1", "chunk text 2", "chunk text 3"],
    corpus_id="legal-docs-v3",
)
```

This mints an AI-RAG.1 (Context Retrieval Provenance) anchor. Add similarity scores to also get AI-RAG.2 (Context Relevance):

```python
from swt3_ai import RagChunk

witness.witness_rag_context(
    [
        RagChunk(content_hash="abc123...", source_id="doc-7/p3", similarity_score=0.92),
        RagChunk(content_hash="def456...", source_id="doc-2/p1", similarity_score=0.78),
        RagChunk(content_hash="789abc...", source_id="doc-4/p2", similarity_score=0.61),
    ],
    corpus_id="legal-docs-v3",
    embedding_model="text-embedding-3-small",
    similarity_threshold=0.75,  # triggers AI-RAG.2
)
```

One call. Two procedures. Complete retrieval attestation.

**LangChain auto-witnessing**: If you use the `SWT3CallbackHandler`, retriever events are captured automatically -- no code changes needed.

Maps to: EU AI Act Art. 12(2)(a) (reference database logging), Art. 10(2) (data quality), NIST AI RMF MAP 3.5 (data provenance).

## Model Weight Integrity

Witness the actual model weights, not just the model name string. Accepts a file path (auto-hashes) or pre-computed hash:

```python
# File path: SDK streams SHA-256 automatically
witness.witness_model_weights("/models/llama-3.1-70b.safetensors")

# Pre-computed hash with verification
from swt3_ai import ModelWeightInfo
witness.witness_model_weights(
    ModelWeightInfo(file_hash="abc123...", format="safetensors"),
    expected_hash="abc123...",  # PASS if match, FAIL if mismatch
)
```

Witness adapter stacks and quantization in the same pipeline:

```python
from swt3_ai import AdapterInfo
witness.witness_adapter_stack(
    [AdapterInfo(name="lora-legal", adapter_hash="aaa111")],
    base_model_id="llama-3.1-70b",
)
witness.witness_quantization("gptq", bits=4, group_size=128)
```

Maps to: EU AI Act Art. 15(4) (resilience against modification), Art. 12(2)(b) (version logging).

## TPM Platform Attestation (AI-HW.3)

Prove host firmware integrity via TPM 2.0. Reads PCR registers 0-7 and mints a hardware root-of-trust anchor. All raw values are SHA-256 hashed before leaving the module:

```python
# Auto-detect: reads /dev/tpm0 via tpm2-tools
witness.witness_tpm_attestation()

# Or provide a pre-computed snapshot
from swt3_ai.hardware import query_tpm
snapshot = query_tpm()
witness.witness_tpm_attestation(snapshot=snapshot)
```

If no TPM is available (cloud VM, dev machine), returns a valid anchor with factor_a=0. No crash, no error. Graceful degradation by design.

Use case: sovereign/air-gapped deployments where you must prove the host was not tampered with. Combined with AI-HW.1 (GPU inventory), gives full hardware root-of-trust from silicon to model.

Maps to: NIST 800-53 SC-12 (cryptographic key establishment). Patent pending.

## Environmental Attestation (Residential and Edge AI)

Witness the physical compute environment for distributed, edge-deployed, or residential AI nodes. Proves the hardware operated within safe thermal and power bounds during inference:

```python
# Zero-config: auto-detects Linux thermal sensors
witness.witness_environment()

# Manual readings from smart panel APIs or IPMI
witness.witness_environment(
    temperature_celsius=42,
    threshold_celsius=75,
    node_type="residential",
)

# Power integrity: draw vs capacity
witness.witness_energy_draw(
    power_watts=1200,
    capacity_watts=2400,
    node_type="edge",
)
```

If no sensors are available (dev machine, cloud VM), returns a valid anchor with zero readings. No crash, no error.

Use case: enterprises renting compute on distributed residential nodes need cryptographic proof that the node was operating within safe bounds, was not throttled, and was not physically tampered with during their inference window.

Maps to: NIST 800-53 PE-14 (environmental controls), EU AI Act Annex I (product safety for home-integrated AI).

## Skill Manifest Attestation

Witness which skills, tools, and plugins are loaded in your agent:

```python
# Zero-friction: just names
witness.witness_skill_manifest(["code_exec", "web_search", "file_read"])

# With memory context
from swt3_ai import MemorySource
witness.witness_memory_context([
    MemorySource(source_type="vector_store", source_id="pinecone-prod"),
    MemorySource(source_type="conversation", source_id="session-123"),
])

# Reward model binding
witness.witness_reward_model("rm-v3-legal", method="dpo")
```

Maps to: EU AI Act Art. 12(2)(b) (capability tracking), NIST AI RMF GOVERN 1.7 (capability documentation).

## Multi-Agent Chains, Violations, and Safety (v0.5.0)

New in v0.5.0. Convenience methods for 8 additional procedures covering multi-agent orchestration, policy enforcement, human oversight, and training data governance:

```python
# Multi-agent chain handoff (AI-CHAIN.1)
witness.witness_chain_handoff(depth=3, target_agent="step-2-reviewer")

# Policy violation reporting (AI-VIO.1)
witness.witness_violation(severity=3, description="PII in output", auto_detected=True, policy_category="data")

# Agent charter attestation (AI-CHR.1)
witness.witness_charter(charter_text="You are a fraud detection assistant...")

# Model registry check (AI-MDL.8)
witness.witness_model_registry("gpt-4o-2025-04-16", "eu-approved-models-v3")

# Reviewer identity binding for four-eyes rule (AI-HITL.3)
witness.witness_reviewer_identity(required=2, actual=2, method="cryptographic")

# Safe state attestation (AI-SAFE.1)
witness.witness_safe_state(mechanism_exists=True, safe_state_confirmed=True)

# Training data statistics (AI-DATA.3)
witness.witness_training_stats(row_count=50000, feature_count=128, class_balance_ratio=0.85)

# Training data PII lifecycle (AI-DATA.4)
witness.witness_training_pii_lifecycle(records_affected=10000, event_type="pseudonymization", dataset_id="training-v3")
```

Maps to: EU AI Act Art. 10(3), Art. 10(5), Art. 12(2)(a), Art. 12(3)(d), Art. 13, Art. 14(4)(e), Art. 14(5), Art. 51. NIST AI RMF MANAGE 3.2, MANAGE 4.1, GOVERN 1.2.

## Agent Identity

Bind a unique identity to every anchor your agent produces:

```python
witness = Witness(
    endpoint="...",
    api_key="axm_...",
    tenant_id="...",
    agent_id="fraud-detector-prod",
    signing_key="swt3_sk_...",  # HMAC-SHA256 signing for non-repudiation
)
```

The `agent_id` survives all clearing levels. The `signing_key` produces an HMAC-SHA256 signature on every anchor, proving which agent instance created it. When a signing key is registered server-side, the server validates the signature on ingestion and rejects tampered payloads. This enables:
- **Payload authenticity** -- server verifies the SDK that minted the anchor held the registered secret
- **Tamper detection** -- any modification after signing causes rejection (422)
- Per-agent compliance passports
- Fleet-wide governance dashboards
- Agent-scoped evidence packages for auditors

Receipts include `signature_verified: true` when the server confirms the signature.

## Trust Mesh (Mutual Agent Verification)

Before two agents exchange data or invoke each other's tools, each verifies the other's compliance posture. No anchor, no handshake.

```python
# Agent A: present a signed credential
credential_a = witness_a.present_credential()
# Send credential_a to Agent B over your transport layer

# Agent B: verify Agent A's credential
witness_b.trust_registry.trust_tenant("TENANT_A")
witness_b.trust_registry.register_signing_key("agent-alpha", "shared-secret-a")
result = witness_b.verify_trust(credential_a)

if result.granted:
    # Trust level: 1=basic, 2=verified, 3=attested, 4=sovereign
    print(f"Trusted at level {result.trust_level}")
else:
    print(f"Denied: {result.denial_reason}")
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

```python
import os

# Agent A registers B's key, B registers A's key
witness_a.trust_registry.register_signing_key("agent-beta", os.environ["AGENT_B_KEY"])
witness_b.trust_registry.register_signing_key("agent-alpha", os.environ["AGENT_A_KEY"])
```

**Zero-friction path:** Trust mesh works without signing keys. Agents without keys get TRUST_BASIC (level 1), which is sufficient for non-sensitive coordination. Add keys when you need verified or attested trust.

**Credential auto-population:** `present_credential()` automatically includes which procedures the agent has witnessed and whether hardware attestation (AI-HW.1 or AI-HW.3) has been performed. No manual tracking needed.

Every verification (pass or fail) mints AI-TRUST.1 + AI-TRUST.2 anchors. Denials produce evidence too.

Maps to: EU AI Act Art. 14 (human oversight and mutual accountability between AI systems).

## Policy-as-Code (swt3.yaml)

New in v0.5.2. Define your entire witnessing policy in a YAML file instead of passing 25+ constructor parameters:

```bash
swt3 init          # interactive profile picker
swt3 init --profile eu-ai-act-high-risk --tenant ACME
```

This generates a `swt3.yaml` file. Then load it:

```python
witness = Witness.from_config()              # auto-finds swt3.yaml
witness = Witness.from_config("prod.yaml")   # explicit path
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

### Compliance Status

See your framework coverage at a glance:

```bash
swt3 status                       # brief: progress bar + next steps
swt3 status --full                # all articles, covered + gaps
swt3 status --framework EU-AI-ACT # override target framework
swt3 status --json                # machine-readable for CI/CD
swt3 status --compact             # one-line summary for scripts
```

Output shows which framework articles are covered, which procedures are missing, and the exact SDK method to close each gap:

```
  EU Artificial Intelligence Act ██████░░░░░░░░░░░░░░  30% (15/50)

  Covered:
    ✓ Art.9(2)(a)    AI-GRD.1   5m ago
    ✓ Art.13(1)      AI-EXPL.1  8m ago
    ✓ Art.27         AI-DPIA.1  2w ago

  Next steps:
    AI-COST.1    witness.witness_resource_consumption()
    AI-CONSENT.1 witness.witness_consent()
    AI-DATA.2    witness.witness_data_quality()
```

Zero network calls. Works offline. Reads your local WAL and crosswalk data.

### Diagnostics

```bash
swt3 doctor        # 8 checks: YAML, env vars, profile, extends, sections
swt3 doctor --json  # machine-readable for CI/CD
```

### Schema Validation

Validate config files programmatically:

```python
from swt3_ai import validate_schema

result = validate_schema(parsed_yaml)
if not result.valid:
    print(result.errors)
```

## Merkle Accumulator (Session-Level Integrity)

New in v0.5.2. Compute Merkle roots over batches of anchors for tamper-evident session integrity:

```python
from swt3_ai import MerkleAccumulator, verify_merkle_proof

acc = MerkleAccumulator(tenant_id="ACME")

# Accumulate fingerprints as anchors are minted
acc.add("abc123def456")
acc.add("789012345678")

# Compute session root (persisted to JSONL automatically)
session = acc.flush()
print(session.root)  # 64-char hex Merkle root

# Generate an inclusion proof for any fingerprint
proof = acc.prove("abc123def456")
print(verify_merkle_proof("abc123def456", proof))  # True
```

Enable via config:

```yaml
merkle:
  enabled: true
  accumulator_interval: 0  # 0 = compute on every flush
```

Cross-language parity with TypeScript SDK. Domain-separated (SWT3:LEAF: / SWT3:NODE:) to prevent second-preimage attacks.

## Gatekeeper Mode (Pre-Call Attestation)

New in v0.3.4. Require guardrails to be active *before* the model is called, not just observed after:

```python
witness = Witness(
    endpoint="...",
    api_key="axm_...",
    tenant_id="...",
    strict=True,
    guardrails_required=2,
    guardrail_names=["content-filter", "pii-scanner"],
)

client = witness.wrap(OpenAI())

# If fewer than 2 guardrails are active, this raises GatekeeperError
# BEFORE the model call happens. No inference runs without safeguards.
try:
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "user", "content": "..."}],
    )
except GatekeeperError as e:
    print(f"Blocked: {e}")
    # An AI-GRD.3 FAIL anchor is minted recording the gate failure
```

Gatekeeper mode mints an **AI-GRD.3** anchor with:
- **factor_a** = required guardrail count
- **factor_b** = actual guardrail count
- **factor_c** = 1 if gate passed, 0 if blocked

Import the exception: `from swt3_ai import GatekeeperError`

## Agent Cost Governance

Every inference witnessed by the SDK captures prompt and completion token counts from the API response. Combined with `max_tokens_per_session`, this gives you a per-agent, per-session cost ceiling with a complete audit trail.

```yaml
# .swt3.yaml
profile: cost-conscious        # Built-in budget profile (25K tokens)

mcp_policy:
  max_tokens_per_session: 25000  # Hard cutoff per session
  fail_secure: true              # Halt and record on budget exceeded
```

```python
from swt3_ai import Witness

witness = Witness(...)
client = witness.wrap(OpenAI())

# Every call through the wrapped client automatically tracks tokens.
# When the session budget is exhausted, the chain enforcer halts
# further calls and mints a token_budget violation anchor.

# Manual token recording (for custom pipelines):
witness.record_session_tokens(1500)
```

Token usage flows into the witness ledger alongside every other anchor. Your auditor sees what the agent did, whether it complied, and what it cost -- in one export.

## Multi-Agent Chain Linking

New in v0.3.4. Link anchors across agents in a multi-step pipeline using `cycle_id`:

```python
witness = Witness(
    endpoint="...",
    api_key="axm_...",
    tenant_id="...",
    agent_id="step-1-classifier",
    cycle_id="txn-review-abc123",  # shared across all agents in the chain
)
```

The `cycle_id` survives all clearing levels and appears in every anchor. An auditor can reconstruct the full decision chain by filtering on a single cycle ID.

## Policy Version Binding

New in v0.3.4. Tie every anchor to the specific policy configuration that was in effect:

```python
witness = Witness(
    endpoint="...",
    api_key="axm_...",
    tenant_id="...",
    policy_version="v2.1.0-prod-2026-04-20",
)
```

The SDK hashes the policy version string (SHA-256, first 12 characters) and includes it in every payload. When policies change between audit periods, the hash changes, proving which rules were in effect for each inference.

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
Check: AI-INF.2    factor_a: 30000    factor_b: 842    factor_c: 0    Verdict: PASS

Translation: "Latency limit was 30,000ms. Actual was 842ms. Under the limit."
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

No SDK needed. Works on any machine, any language. That is what independently verifiable means.

## Clearing Levels (Privacy Control)

You control what leaves your infrastructure. The SDK always returns the full response to your code. Clearing only affects the witness payload.

| Level | Name | What Goes on the Wire | Use Case |
|-------|------|-----------------------|----------|
| 0 | Analytics | Everything: hashes, factors, model, provider, guardrails, prompt hash | Internal analytics |
| 1 | Standard | Hashes, factors, model, provider (no raw text ever) | **Default.** Production apps |
| 2 | Sensitive | Hashes, factors, model only. No provider, no guardrail names | Healthcare, legal, PII |
| 3 | Classified | Numeric factors only. Model name hashed. Zero metadata | Defense, air-gapped |

```python
witness = Witness(
    endpoint="...",
    api_key="axm_...",
    tenant_id="...",
    clearing_level=2,  # Sensitive: strips provider and guardrail names
)
```

At every level, raw prompts and responses **never leave your infrastructure**. Only SHA-256 hashes and numeric factors travel on the wire.

## Local Mode (No Account Needed)

Witness your first inference with zero configuration:

```python
from swt3_ai import Witness
from openai import OpenAI

witness = Witness()  # No args. Local mode.
client = witness.wrap(OpenAI())

response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "What is the EU AI Act?"}],
)

# Console output:
#   [SWT3] Local mode -- anchors saved to ./swt3-local/
#   [SWT3] 5 procedures witnessed across 7 frameworks (EU-AI-ACT, ISO-42001, ...)
#   [SWT3] Run witness.coverage("EU-AI-ACT") to see your coverage score

report = witness.coverage("EU-AI-ACT")
print(f"Score: {report['score']} ({report['covered_count']}/{report['total_controls']})")
```

Anchors are saved as JSON in `./swt3-local/`. Add `swt3-local/` to your `.gitignore`. When you are ready to persist evidence to the cloud, add your endpoint and API key:

```python
witness = Witness(
    endpoint="https://sovereign.tenova.io/api/v1",
    api_key="axm_live_...",
    tenant_id="YOUR_TENANT",
)
```

## Compliance Intelligence

Resolve any procedure to every regulation it satisfies. Offline, zero network calls:

```python
from swt3_ai import resolve

resolve("AI-FAIR.1")
# {"EU-AI-ACT": "Art.10(2)(f)", "NIST-AI-RMF": "MEASURE 2.5", "ISO-42001": "A.8.4", ...}

resolve("AI-INF.1")
# {"EU-AI-ACT": "Art.12(1)", "FIVE-EYES-AGENTIC": "FE-2,FE-4", ...}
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

```python
# One line change. Everything else stays the same.
client = OpenAI(base_url="http://gateway:8443/v1")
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
| **SDK only** | `pip install swt3-ai` | Hashes leave, data stays |
| **Gateway** | Docker container in your VPC | Raw traffic never leaves your network |
| **Self-hosted platform** | Docker Compose or Helm | Everything on your infrastructure |
| **Air-gapped** | `docker load` from tarball | Zero internet connectivity required |

## Supported Providers

| Provider | Client | Status |
|----------|--------|--------|
| OpenAI | `openai.OpenAI` / `openai.AsyncOpenAI` | Supported |
| Anthropic | `anthropic.Anthropic` / `anthropic.AsyncAnthropic` | Supported |
| Azure OpenAI | `openai.AzureOpenAI` | Supported (via openai SDK) |
| xAI (Grok) | `openai.OpenAI(base_url="https://api.x.ai/v1")` | Supported (OpenAI-compatible) |
| Thinking Machines (Inkling) | `openai.OpenAI(base_url="http://gpu-cluster:8000/v1")` | Supported (OpenAI-compatible, vLLM Day-0) |
| Ollama / vLLM | `openai.OpenAI(base_url=...)` | Supported (OpenAI-compatible) |
| AWS Bedrock | `boto3` (`bedrock-runtime`) | Supported |
| LiteLLM | `litellm` module | Supported (100+ providers) |
| Google ADK | `wrap_google_adk(agent)` | Supported (agent tool witnessing) |
| CrewAI | `wrap_crewai(crew)` | Supported (multi-agent orchestration) |
| A2A Protocol | `wrap_a2a(client)` | Supported (inter-agent communication) |
| Cohere | `wrap_cohere(client)` | Supported (V2 API, streaming) |
| Cerebras | `wrap_cerebras(client)` | Supported (Cerebras Inference) |
| Qdrant | `wrap_qdrant(client)` | Supported (RAG pipeline witnessing) |
| NVIDIA Dynamo | `@witness_endpoint()` decorator | Supported (infrastructure-layer) |
| NVIDIA Triton | `wrap_triton(client)` | Supported (inference server) |
| Microsoft Foundry | `wrap_foundry(agent)` | Supported (Azure AI Foundry, duck-typed) |
| Microsoft AGT | `wrap_agt(engine)` | Supported (Agent Governance Toolkit, duck-typed) |
| LangGraph | `wrap_langgraph(graph)` | Supported (state graph orchestration) |
| IBM Granite | `wrap_granite(model)` | Supported (watsonx.ai ModelInference) |
| AWS Bedrock Guardrails | `wrap_bedrock_guardrails(client)` | Supported (guardrail policy decisions) |
| AWS Strands | `wrap_strands(agent)` | Supported (agent orchestration) |
| Mistral AI | `wrap_mistral(client)` | Supported (V2 API, streaming, async) |
| NVIDIA NemoClaw | `NemoClawWitness(witness)` | Supported (policy engine decisions) |
| NVIDIA ROSClaw | `ROSClawWitness(witness)` | Supported (ROS 2 audit logs) |


### LiteLLM (100+ Providers)

New in v0.3.6. One adapter covers every provider LiteLLM supports:

```python
import litellm
from swt3_ai import Witness

witness = Witness(endpoint="...", api_key="axm_...", tenant_id="...")
llm = witness.wrap(litellm)

# Works with any LiteLLM-supported model
response = llm.completion(model="gpt-4o", messages=[...])
response = llm.completion(model="claude-sonnet-4-20250514", messages=[...])
response = llm.completion(model="bedrock/anthropic.claude-3", messages=[...])

# Async variant
response = await llm.acompletion(model="gpt-4o", messages=[...])
```

Install: `pip install swt3-ai litellm`

### NVIDIA Dynamo (Infrastructure-Layer Witnessing)

New in v0.4.1. Witness inference at the infrastructure layer without modifying application code. The decorator wraps any async generator endpoint that serves OpenAI-compatible responses:

```python
from swt3_ai.adapters.dynamo import witness_endpoint

@witness_endpoint(
    dsn="https://axm_live_key@sovereign.tenova.io/YOUR_TENANT",
    clearing_level=1,
)
async def generate(request):
    async for chunk in upstream_model(request):
        yield chunk
    # Every response is witnessed automatically. Zero application changes.
```

The `dsn` connection string follows the Sentry/Supabase pattern: `https://<api_key>@<host>/<tenant_id>`. You can also use individual env vars (`SWT3_ENDPOINT`, `SWT3_API_KEY`, `SWT3_TENANT_ID`).

Install: `pip install swt3-ai[dynamo]`

### Async Support

New in v0.3.6. The SDK detects async clients automatically:

```python
from openai import AsyncOpenAI

client = witness.wrap(AsyncOpenAI())
response = await client.chat.completions.create(model="gpt-4o", messages=[...])

# Async flush and stop
await witness.flush_async()
await witness.stop_async()
```

Works with `AsyncOpenAI`, `AsyncAnthropic`, and `litellm.acompletion`.

## Resilience (Flight Recorder)

The SDK never blocks your inference. Witnessing runs in a background thread.

If the witness endpoint is unreachable, payloads move to a dead-letter queue. When connectivity returns, the backlog drains automatically with exponential backoff. Your production system is never affected.

```python
witness = Witness(
    endpoint="...",
    api_key="axm_...",
    tenant_id="...",
    buffer_size=50,       # flush every 50 anchors
    flush_interval=10.0,  # or every 10 seconds
    max_retries=5,        # retry before dead-lettering
)
```

## Configuration

| Parameter | Default | Description |
|-----------|---------|-------------|
| `endpoint` | required | Witness endpoint URL |
| `api_key` | required | API key (axm_ prefix) |
| `tenant_id` | required | Your tenant identifier |
| `clearing_level` | 1 | Privacy level (0-3) |
| `buffer_size` | 10 | Flush after N anchors |
| `flush_interval` | 5.0 | Flush after N seconds |
| `timeout` | 10.0 | HTTP timeout for flush |
| `max_retries` | 3 | Retries before dead-letter |
| `latency_threshold_ms` | 30000 | AI-INF.2 latency limit |
| `guardrails_required` | 0 | AI-GRD.1 required count |
| `guardrail_names` | [] | Names of active guardrails |
| `agent_id` | None | Agent identity (survives all clearing levels) |
| `signing_key` | None | Signing key for payload non-repudiation (HMAC-SHA256 secret or ML-DSA-65 hex seed) |
| `signing_algorithm` | None | `"hmac-sha256"` (default) or `"ml-dsa-65"` (FIPS 204 post-quantum) |
| `cycle_id` | None | Multi-agent chain link (survives all clearing levels) |
| `policy_version` | None | Policy config identifier (hashed in payloads) |
| `strict` | False | Gatekeeper mode: block inference if guardrails insufficient |
| `on_flush` | None | Callback `(payloads, receipts)` after each flush |
| `factor_handoff` | None | "file" for local factor export |
| `factor_handoff_path` | None | Directory for handoff files |

## OpenTelemetry Export

New in v0.3.6. Send SWT3 anchors to your existing observability stack as OTel spans:

```python
from swt3_ai import Witness
from swt3_ai.exporters.otel import OTelExporter

exporter = OTelExporter(tracer_name="swt3-witness")
witness = Witness(..., on_flush=exporter.export)

# Anchors now appear as spans in Datadog, Grafana, Jaeger, Honeycomb, etc.
# Span attributes: swt3.procedure_id, swt3.verdict, swt3.fingerprint, swt3.model_id, ...
```

Install: `pip install swt3-ai[otel]`

The `on_flush` callback fires after each successful batch transmission. You can use it for any custom export destination, not just OTel.

## LangChain Integration

Use SWT3 with LangChain by wrapping the underlying provider client:

```python
from langchain_openai import ChatOpenAI
from openai import OpenAI
from swt3_ai import Witness

witness = Witness(endpoint="...", api_key="axm_...", tenant_id="...")
witnessed_client = witness.wrap(OpenAI())

# Pass the witnessed client to LangChain
llm = ChatOpenAI(client=witnessed_client)

# Or with LiteLLM (covers all LangChain-supported providers):
import litellm
llm_ns = witness.wrap(litellm)
# Use llm_ns.completion() in your LangChain custom LLM
```

Witness LangChain tools with `@witness.wrap_tool()`:

```python
from langchain.tools import tool

@witness.wrap_tool(tool_name="search_docs")
@tool
def search_docs(query: str) -> str:
    """Search the document database."""
    return retriever.invoke(query)

# Every LangChain tool invocation is now witnessed with an AI-TOOL.1 anchor
```

## Installation

```bash
pip install swt3-ai

# With provider extras
pip install swt3-ai[openai]
pip install swt3-ai[anthropic]
pip install swt3-ai[otel]
pip install swt3-ai[all]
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

This SDK produces identical fingerprints to the TypeScript, Swift, Rust, C#, Ruby, Go, Kotlin, and MCP SDKs. 10 languages, one audit trail. ~2,950 cross-language tests verified at build time.

## Privacy

Your prompts and responses **never leave your infrastructure**. The SDK computes SHA-256 hashes locally and transmits only irreversible hashes and numeric factors. At Clearing Level 3, even the model name is hashed. The witness endpoint is a blind registrar: it stores cryptographic proofs, not your data.

---

## Upgrading to v0.6.1

**Delegation trees (new):** `witness_delegation_tree()`, `delegation_tree_from_tools()`, `delegation_tree_from_capabilities()` added. AI-DEL.1 procedure. No breaking changes.

**Resource consumption (new):** `witness_resource_consumption()` now accepts optional `deployment_context` dict. No breaking changes.

**Deployment detection (new):** `from swt3_ai.deployment import detect_deployment_context`. New module, no changes to existing code.

## Upgrading to v0.6.0

**Lifecycle chains (new):** `begin_lifecycle()`, `resume_lifecycle()` added. New exports: `LifecycleChainHandle`, `OVERRIDE_TRIGGER_CODES`, `AUTHORIZATION_LEVEL_CODES`, `FALLBACK_STATE_CODES`, `CONSEQUENCE_CATEGORY_CODES`, `DRIFT_RESPONSE_CODES`. No breaking changes. All existing code works unchanged.

**3 new procedures:** `witness_operational_override()` (AI-EMRG.1), `witness_drift_consequence()` (AI-DRIFT.2), `witness_champion_challenger()` (AI-ASSESS.1). These are additive -- no existing behavior changes.

**Crosswalks updated:** 27 frameworks bundled (was 28). 4 new: TN-SB-1580, RI-AI-LAWS, VN-LAW-134, HEALTH-INS-AI.

## Upgrading to v0.5.9

**Local mode (new):** `Witness()` with no args enters local mode. No breaking changes. Existing code with endpoint/api_key/tenant_id works exactly as before.

**Compliance intelligence (new):** `resolve()`, `coverage()`, `crosswalk_version()` added. New exports: `resolve`, `resolve_framework`, `crosswalk_frameworks`, `crosswalk_procedures`, `crosswalk_version`. No breaking changes.

**coverage() return keys:** When called with a framework argument, the result dict uses `remaining` and `remaining_count` (not `missing`). `total_controls` and `covered_count` are also included.

**Buffer CTA updated:** The console message after first flush no longer shows the signup link or EU AI Act deadline. Connected users see a dashboard link instead.

### Previous versions

**v0.5.8:** Cross-silicon hardware, AGT + LangGraph adapters, K8s DaemonSet.

**v0.5.7:** Agent transactions, Google ADK, CrewAI, A2A.

**v0.5.2:** Policy-as-Code, `swt3 init`, built-in profiles.

**v0.5.0:** Trust Mesh, `present_credential()`, `verify_trust()`.

---

## Documentation

- [SDK Reference](https://sovereign.tenova.io/docs/) -- full API, all providers, clearing levels, configuration
- [10-Minute Quickstart](https://sovereign.tenova.io/guides/ai-witness-quickstart.html) -- from install to first anchor
- [NVIDIA Dynamo Guide](https://sovereign.tenova.io/guides/dynamo-integration.html) -- infrastructure-layer witnessing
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

This project is not affiliated with, endorsed by, or sponsored by any third-party AI provider. All third-party trademarks are the property of their respective owners: OpenAI and GPT (OpenAI, Inc.); Claude and Anthropic (Anthropic PBC); Google, Gemini, Vertex AI, and ADK (Google LLC); Azure, Foundry, and Microsoft (Microsoft Corporation); AWS and Bedrock (Amazon Web Services, Inc.); NVIDIA and Dynamo (NVIDIA Corporation); Meta and Llama (Meta Platforms, Inc.); Ollama (Ollama, Inc.); LangChain (LangChain, Inc.); CrewAI (CrewAI, Inc.); MCP (Anthropic PBC); LiteLLM (BerriAI); vLLM (vLLM Project); Cerebras (Cerebras Systems, Inc.); LangGraph and LangChain (LangChain, Inc.). Use of these names is for identification and interoperability purposes only.
