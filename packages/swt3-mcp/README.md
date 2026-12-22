# @tenova/swt3-mcp

> Listed on the [MCP Registry](https://github.com/modelcontextprotocol/servers) as `io.tenova/swt3-witness`

MCP server for the SWT3™ AI Witness protocol. Adds cryptographic compliance attestation to any MCP-compatible AI agent.

SWT3 (Sovereign Witness Traceability) works by hashing your AI's inputs and outputs locally, extracting numeric factors (latency, token count, guardrail status), and anchoring them into a cryptographic fingerprint that anyone can independently verify. Your prompts and responses never leave your machine. The auditor gets tamper-proof evidence. You keep your data.

> **Protocol Spec:** [swt3.ai/spec](https://swt3.ai/spec) | **Registry:** [swt3.ai/registry](https://swt3.ai/registry) | **Verify:** [swt3.ai/verify](https://swt3.ai/verify)

---

## v8.7.0 -- Model Continuity + Registry Sync

Hosted AI models have finite lifetimes. Providers publish deprecation schedules and retire model versions on fixed dates, and several widely used hosted models are being retired in early 2027. Every affected workload has to move to a replacement. Months later, a reviewer will ask which model produced a given decision, when the model changed, and whether the replacement was validated before it went live. Deployment logs answer part of that, but they are written and stored by the party being reviewed.

v8.7.0 adds a model transition helper to the Python and TypeScript SDKs. It records a model replacement as two linked anchors that share one cycle ID: AI-DECOM.1 for the model taken out of service and AI-RECOMM.1 for its replacement. It is a record-only call. It does not route, intercept, or block traffic, and an incomplete migration or validation is recorded as it happened. The helper is not yet exposed as an MCP tool. Its anchors use the locked fingerprint formula and verify with `verify_anchor` like any other anchor.

### Why This Matters for MCP

**Tool-call evidence now matches its public definition.** The MCP middleware records each witnessed tool call as an AI-TOOL.1 anchor with three factors: the call was witnessed, its latency in milliseconds, and its outcome. The UCT Registry previously described different factors for AI-TOOL.1. It now matches what this server records, so an auditor who checks a tool-call anchor against the registry reads the same definition the anchor was recorded under. No fingerprint or verdict change; existing anchors are unaffected.

**Procedure discovery reflects the full registry.** `list_procedures` reads the public UCT Registry, which now includes AI-TASK.1 (Task Outcome Attestation) and NHI-EXPIRE.1 (Credential Expiration Attestation). NHI-EXPIRE.1 is the procedure this server already records through `witness_nhi_expiration`, so agents can now look up its registered definition as well as record it. The SDK procedure catalogs are aligned with the registry, with parity tests that fail if they drift.

**Model transitions are verifiable from any agent.** When an agent is asked which model produced a decision, or whether a replacement was validated, it can verify the AI-DECOM.1 and AI-RECOMM.1 anchors with `verify_anchor`, the same way it verifies inference and tool-call anchors.

| Anchor | factor_a | factor_b | factor_c |
|--------|----------|----------|----------|
| AI-DECOM.1 (model taken out of service) | Dependencies mapped (call sites, workflows) | Dependencies resolved | Disposal method: 0 archived, 1 destroyed, 2 isolated, 3 transferred |
| AI-RECOMM.1 (replacement) | Validation checks required | Checks passed | Validation type: 0 full validation, 1 shadow mode, 2 limited scope |

**AIUC-1 crosswalk.** AIUC-1, a certification standard for AI agent security, safety, and reliability, is now in the public crosswalk registry. Its change accountability control (E004) maps to both transition anchors, and its pre-deployment testing control (C002) maps to AI-RECOMM.1. `resolve_crosswalk` uses the crosswalk data bundled with `@tenova/swt3-ai`, which will include AIUC-1 in a later release; until then, see the [AIUC-1 crosswalk](https://sovereign.tenova.io/guides/aiuc-1-crosswalk.html).

- 4 new cross-language fingerprint vectors for model transitions (98 total)
- 304 procedures and 194 frameworks in the public registry, 11 SDK languages
- Guide: [Model Retirement Continuity](https://sovereign.tenova.io/guides/model-retirement-continuity.html)

**Fixed in this release.**

- **Clean installs work again.** Versions 0.6.0 through 8.6.0 were published with a dependency on a local path (`file:../swt3-ai-ts`) instead of a registry version, so `npx @tenova/swt3-mcp` and other fresh installs failed at startup with `Cannot find package '@tenova/swt3-ai'`. 8.7.0 depends on `@tenova/swt3-ai` `^8.7.0` from npm, and the package now refuses to publish with a local dependency path.
- **Server version:** `serverInfo.version` reported 0.7.9. It now reports the installed package version.
- **Shutdown:** the stdio server ignored SIGTERM and Ctrl+C (since 0.5.2); it only exited when the client closed stdin. It now stops background work and exits on either signal. The HTTP server no longer adds signal listeners on every request.
- **HTTP health check:** `GET /health` on `swt3-mcp-http` reported a fixed tool count of 82. It now reports the number of tools the server exposes.
- **Upgrade:** run `npx @tenova/swt3-mcp@8.7.0`, or update the version in your MCP client configuration.

---

## v8.6.0 -- FIN Vertical Activation + 4 New Adapters

### Why This Matters for MCP

Financial services AI is in production without a compliance evidence chain. v8.6.0 activates the FIN namespace with two seed primitives as MCP tools.

**Adverse action witnessing enters the MCP tool surface.** `witness_adverse_action` captures the moment an AI model's output is compared against the institution's threshold for a credit, insurance, suitability, lending, or underwriting decision. When an MCP agent assists with credit decisioning, the tool binds the decision score to its regulatory threshold in a single anchor. When the CFPB examiner asks "did your model's output meet the adverse action threshold?" the anchor has the answer.

**Autonomous execution gates get pre-trade evidence.** `witness_execution_gate` captures the pre-execution limit check -- whether an autonomous agent's proposed trade, payment, or action was evaluated against defined risk limits before execution. For MCP servers that orchestrate payment agents or trading algorithms, each limit check becomes a witnessed event with regulatory classification.

| Procedure | MCP tool | What it records |
|-----------|----------|----------------|
| FIN-ADV.1 | `witness_adverse_action` | Decision score, threshold, decision category |
| FIN-EXEC.1 | `witness_execution_gate` | Observed value, execution limit, limit type |

Both are crosswalked to SR 11-7, SR 26-2, CFPB-2026-03, MAS AI Guidelines, FSB Sound Practices, BSA-AML-AI, SEC-AI-DISC, and AGENTIC-PAYMENT.

82 MCP tools. 302 procedures, 193 frameworks, 425 compliance guides, 11 SDK languages.

---

## v8.5.0 -- Healthcare Accountability, Independent Evaluation + Incident Response

### Why This Matters for MCP

Five new tools spanning healthcare, evaluation, incident response, and orbital compute.

**Healthcare enters the MCP tool surface.** MCP servers are entering clinical environments. Healthcare systems integrating AI diagnostics through MCP tool calls need per-interaction evidence that the AI confidence met the clinical protocol threshold and that the accountable clinician was recorded. `witness_diagnostic_accountability` creates that evidence as a first-class MCP tool -- the AI agent calls it after every diagnostic inference, binding the output to its clinical accountability chain. `witness_prescription_safety` does the same for medication workflows: when an MCP agent assists with prescribing decisions, the drug interaction checkpoint becomes a witnessed event. These are healthcare-specific factor schemas designed around 21 CFR Part 11, JCAHO NPSG.03.05.01, and FDA CDS Guidance.

**Independent evaluation becomes a protocol primitive.** `witness_independent_eval` distinguishes internal red teams from accredited third-party evaluations as a first-class factor. When the EU AI Office reviews GPAI Code of Practice compliance, the independence level of the evaluator is the question. The factor schema encodes four levels: internal, external contracted, accredited third party, and regulatory body. For MCP servers that orchestrate evaluation pipelines, this means the evaluation agent can self-attest its independence level alongside probe count and findings.

**Incident clocks get per-stage evidence.** `witness_incident_clock` records each stage of an incident response timeline -- detection through closure -- with hours-elapsed against the jurisdiction-specific deadline. CRA 24h, GDPR 72h, NY RAISE 72h, Vietnam 5/15 days. For MCP incident management agents, each stage transition becomes a witnessed event with regulatory clock comparison.

**Orbital compute gets jurisdiction binding.** `witness_orbital_compute` records the orbital regime, communication state, and flag state for AI inference on orbital infrastructure. When an MCP server routes tool calls to satellite-based compute, the anchor records which nation-state bears jurisdiction under the Outer Space Treaty Art. VIII. Flag state 0 (undeclared) will FAIL.

HCF-PRIV.1 (PHI access audit) was retired to a crosswalk mapping (AI-ACC.1 + AI-CONSENT.1) because its factor schema is not distinct. Namespace activation is earned, not given.

| Procedure | MCP tool | What it records |
|-----------|----------|----------------|
| HCF-DX.1 | `witness_diagnostic_accountability` | Confidence threshold, model confidence, ground truth match |
| HCF-RX.1 | `witness_prescription_safety` | Interaction checks, contraindication status, override rationale |
| AI-REDTEAM.2 | `witness_independent_eval` | Independence level, test probes, critical findings |
| AI-INCIDENT.2 | `witness_incident_clock` | Clock event stage, hours elapsed, regulatory deadline |
| AI-ORBIT.1 | `witness_orbital_compute` | Orbital regime, communication state, flag state jurisdiction |

82 MCP tools. 300 procedures, 189 frameworks, 423 compliance guides, 37 adapters, 11 SDK languages.

---

## v8.4.0 -- Confidential Compute, Routing Governance + Agent Payments

### Why This Matters for MCP

Every MCP server that proxies to multiple models is making a routing decision -- which model serves this tool call, this prompt, this agent step. That decision is invisible today. IBM reports 1,600 agents per enterprise and 70% cannot govern the model selection. AI-ROUTE.2 makes the routing decision a first-class witness event: candidate count, selection criteria (cost, latency, capability, compliance, hybrid), and cost ratio. When an auditor asks "why did this MCP server route a safety-critical tool call to a cheaper model," the anchor has the answer.

AI-TEE.1 matters for MCP servers running inside confidential computing environments -- the attestation proves the MCP process itself was running in a sealed enclave, not just the model it called. AI-FIN.2 captures the authorization chain when MCP tool calls trigger financial transactions ($50M has flowed through x402 in nine months, and banks are blocking AI agents because there is no evidence trail). AI-DATA.5 records synthetic data composition for MCP servers that serve training pipeline tools.

| Procedure | MCP tool | What it records |
|-----------|----------|----------------|
| AI-TEE.1 | `tee_attestation` | TEE type, verification status, policy version |
| AI-ROUTE.2 | `routing_decision` | Candidates, criteria, cost ratio |
| AI-FIN.2 | `payment_authorization` | Delegation depth, budget compliance, spend ratio |
| AI-DATA.5 | `synthetic_data` | Synthetic fraction, generation depth, contamination |

Two new adapters join the provider surface: **OpenRouter** (auto-detected via URL, provider="openrouter") and **xAI Grok** (auto-detected via strict hostname match on `api.x.ai`, provider="xai"). Both are thin wrappers -- zero new dependencies. 196 frameworks in crosswalks.

---

## v8.3.0 -- Task Outcome Attestation + 189-Framework Crosswalk Engine

Two things happened this release that change what MCP agents can prove to auditors.

**The crosswalk engine grew from 58 frameworks to 189.** Every major regulatory framework that touches AI -- EU AI Act, NIST AI RMF, DORA, FSB Sound Practices, CFTC Know-Your-Agent, NERC CIP, 3GPP Release 19, and 150 more -- now has machine-readable procedure mappings bundled with the server. When an MCP agent tool needs to answer "does this action satisfy DORA Article 11?" the lookup is local, instant, and offline-capable. No external API. No manual mapping.

This matters because MCP agents are increasingly deployed across regulatory jurisdictions. The same agent that handles EU customer data (EU AI Act + GDPR) also processes US financial transactions (SR 11-7 + BSA/AML) and operates in Singapore (IMDA Agentic AI). With 189 frameworks in one crosswalk file, the `resolve_crosswalk` tool maps witness procedures to whatever framework the auditor needs -- without per-deployment configuration or separate compliance plugins.

**AI-TASK.1 (Task Outcome Attestation)** witnesses composite tasks -- the bounded units of work that MCP agents actually execute. An agent that researches a topic, drafts a report, and emails it is one task with three tool calls. AI-TASK.1 binds the declared outcome to every constituent step via a Merkle rollup, capturing cost, duration, and completion status. 9 task types, 5 outcome codes, 4 cost source trust levels. When providers shift to task-based billing, the evidence chain shows exactly what happened inside each task.

**Also in this release:** Vendor model crosswalks for Google Gemma, Meta Llama, Apple Intelligence, Tencent Hunyuan, and Huawei Pangu. 423 compliance guides. 300 procedures, 189 frameworks, 82 MCP tools.

### Container Governance

MCP agents run inside containers. The sandbox policy that isolates the agent, the MCP Gateway that controls which tools are exposed, and the hardware the agent executes on are all governance decisions that happen before the first tool call. SWT3 now witnesses them. A `witness_runtime_containment` tool records which sandbox policy was enforced during an observation window. A `witness_hardware` tool records the GPU topology. A `witness_guardrail` tool records MCP Gateway allow/deny decisions -- which tools were accessible and which were blocked.

This is the layer MCP has been missing. The protocol defines tool authorization, but until now there was no independent evidence that the authorization was actually enforced at runtime. An MCP Gateway can declare "this agent only has access to 12 of 75 tools" -- container governance witnessing proves it. The sandbox attestation, the gateway decision, and the tool call witness all land in the same Merkle tree. When an auditor asks "how do you know the agent couldn't access the production database?" the answer is a cryptographic proof chain, not a configuration screenshot. EU AI Act Article 14 (human oversight of agent actions), NIST AI 600-1 (computing environment integrity), and SOC 2 CC6.1 (logical access controls) all require evidence at this layer. Full code examples in the [Python SDK](https://pypi.org/project/swt3-ai/) and [TypeScript SDK](https://www.npmjs.com/package/@tenova/swt3-ai) READMEs. Crosswalk: [Docker AI Governance Crosswalk](https://sovereign.tenova.io/guides/docker-ai-governance-crosswalk.html)

---

## v8.2.0 -- Terraform Enterprise Deployment

Enterprise AI governance has a last-mile problem. MCP agents orchestrate tool calls, but the infrastructure those tools touch -- CloudTrail events, container orchestration, serverless functions -- was invisible to the witness protocol. Teams running 50+ microservices cannot add SDK calls to every service.

v8.2.0 closes this gap with 5 Terraform modules (AWS Lambda/ECS/EKS, Azure Function, GCP Cloud Function), a passive tail sidecar for log-based witnessing without SDK changes, Kustomize overlay for non-Helm injection, and CloudWatch/Prometheus alarms.

**Why this matters for MCP:** When an MCP agent calls a tool that provisions infrastructure, the agent tool call is witnessed by `@tenova/swt3-mcp`. But the downstream CloudTrail event was invisible. Now a platform engineer runs `terraform apply` and every infrastructure API call gets witnessed into the same Merkle tree as the MCP tool call anchors. The MCP server witnesses the agent's decisions. The Terraform modules witness the infrastructure's state changes. The hierarchical Merkle tree from v8.1.0 ties them together: agent decision (Phase 1) -> infrastructure change (Phase 2) -> validation (Phase 3), with cryptographic gate enforcement at each transition. One protocol, from MCP tool call to CloudTrail event.

---

## v8.1.0 -- Hierarchical Milestone Merkle Trees

v8.0.0 put AI, infrastructure, and construction evidence into the same Merkle tree. v8.1.0 gives that tree hierarchical structure. The new three-tier architecture -- **Structure > Phase > Milestone** -- lets each tier carry its own domain-separated Merkle root. A single inclusion proof can verify that a specific witness anchor exists within a specific milestone, within a specific phase, within the overall structure.

**Why this matters for MCP:** MCP agents don't execute single actions -- they execute workflows. A coding agent reviews code, runs tests, creates a PR, and waits for CI. A compliance agent gathers evidence, runs checks, generates a report, and files it. Each workflow is a phased process with dependencies. With hierarchical milestone trees, the MCP server can now witness each tool call as a milestone leaf within a phase, enforce that prerequisite phases completed before downstream tools execute, and produce a single proof that covers the entire agent workflow from first tool call to final output. When an AI agent orchestrates a multi-step deployment -- provision infrastructure (Phase 1), deploy application (Phase 2), run smoke tests (Phase 3) -- the MCP server witnesses each tool call as a milestone, the `swt3-infra-witness` binary captures the CloudTrail events, and the hierarchical tree enforces that Phase 2 cannot begin until all Phase 1 milestones pass. One proof. Three evidence domains. Ordered phases with cryptographic gate enforcement.

**New in this release:**
- Three-tier Merkle hashing with domain-separated prefixes
- Phase-gate enforcement with emergency override and scope amendment support
- Multi-tier inclusion proofs (milestone > phase > structure)
- 300 procedures, 189 frameworks, 82 MCP tools, 37 adapters

---

## v8.0.0 -- Full Stack Governance

v8.0.0 grows SWT3 beyond AI inference into full stack governance. Three evidence domains in one Merkle tree: AI decisions (SDK/MCP), infrastructure changes (CloudTrail via `swt3-infra-witness`), and construction process accountability (CON namespace). 300 procedures, 189 frameworks. Full details in the [Go SDK README](https://github.com/tenova-labs/swt3-ai-go#v080----full-stack-governance).

---

## What's New in v0.7.9

v0.7.9 is the ecosystem adapter release. The four platforms that developers actually deploy on every day -- Groq for speed, Together AI for open-weight hosting, DeepSeek for cost-effective reasoning, and Azure OpenAI for enterprise cloud -- now have native witness adapters with full auto-detection in both Python and TypeScript. Six new provider-specific witnessing guides walk through setup from first install to production deployment. The adapter ecosystem now covers 47 providers across 11 SDK languages.

**Why this matters for MCP:** The MCP server is the integration point where all of this converges. When a Claude Desktop user invokes an MCP tool that calls Groq for fast inference and Azure OpenAI for a secondary check, both calls produce witness anchors in the same format. The MCP server's `swt3_query_anchors` tool lets the user inspect, filter, and export those anchors without knowing which provider handled which call. With v0.7.9, every major commercial inference provider -- OpenAI, Anthropic, Google Vertex, AWS Bedrock, IBM Granite, Mistral, Groq, Together AI, DeepSeek, Azure OpenAI, Cohere, and NVIDIA -- produces anchors that flow through the MCP server's 75 tools. No provider-specific configuration. No separate audit dashboards. One MCP server, one evidence stream.

The six new guides cover the most common MCP deployment patterns:

| Guide | What it covers |
|-------|---------------|
| [OpenAI GPT Witnessing](https://sovereign.tenova.io/guides/openai-gpt-compliance-witnessing.html) | GPT-4o, o1, o3 with streaming and system fingerprint capture |
| [Anthropic Claude Witnessing](https://sovereign.tenova.io/guides/anthropic-claude-compliance-witnessing.html) | Claude with streaming, tool use chains, and extended thinking |
| [Google Vertex/Gemini Witnessing](https://sovereign.tenova.io/guides/google-vertex-gemini-compliance-witnessing.html) | Vertex AI via OpenAI-compatible endpoint + Google ADK agent witnessing |
| [DeepSeek GPAI Witnessing](https://sovereign.tenova.io/guides/deepseek-gpai-compliance-witnessing.html) | R1 reasoning chain capture, GPAI Code of Practice mapping |
| [Groq Witnessing](https://sovereign.tenova.io/guides/groq-compliance-witnessing.html) | LPU inference with latency attestation |
| [LangChain/LangGraph Witnessing](https://sovereign.tenova.io/guides/langchain-langgraph-compliance-witnessing.html) | Callback handler + proxy adapter for chain and graph orchestration |

### New Adapters in v0.7.9

| Adapter | Provider Tag | Notes |
|---------|-------------|-------|
| `wrap_groq` / `wrapGroq` | `groq` | LPU inference with latency capture |
| `wrap_together` / `wrapTogether` | `together` | Open-weight model serving |
| `wrap_deepseek` / `wrapDeepSeek` | `deepseek` | R1 reasoning chain witnessing |
| `wrap_azure_openai` / `wrapAzureOpenAI` | `azure-openai` | Deployment name preservation, content filter detection |

### Discovery File Sync

v0.7.9 also aligns all MCP discovery metadata. The `mcp.json`, `agent-card.json`, `llms.txt`, and `server.json` files now report identical version numbers, framework counts, and guide counts. MCP crawlers and agent discovery bots see consistent metadata across every endpoint.

### Updated Coverage

- 300 procedures across 10 namespaces
- 82 MCP tools, 423 compliance guides, 189 regulatory frameworks, 37 adapters, 11 SDK languages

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

**Why this matters for MCP:** MCP servers orchestrate tool calls across providers. When a Granite model triggers a Bedrock Guardrail that gates a Strands agent, the MCP server now has visibility into the full decision chain through a single witness stream. The 6 new adapters mean MCP-connected tools running on any major cloud AI platform produce anchors that the MCP server can aggregate, query, and export without provider-specific integration work.

## What's New in v0.7.6

Five standards bodies converged on agent governance requirements in Q3-Q4 2026: NIST, FIDO Alliance, G7, Singapore IMDA, and the EU (DORA). v0.7.6 adds three procedures that close the last evidence gaps for delegation chain traceability, scope boundary monitoring, and agent interruptibility.

**Why this matters for MCP:** The MCP protocol is explicitly named in the NIST AI Agent Interoperability Profile as a "structural development that requires governance input before fragmentation sets in." Agent interrupt witnessing (AI-SAFE.2) and scope boundary attestation (AI-SAND.2) are directly relevant to MCP tool servers -- when an MCP client's tool call is blocked by policy, that's a governance event that auditors need evidence of. The NIST Agent Profile framework template is pre-mapped and ready to populate same-day when the spec publishes Q4 2026.

### 3 New Procedures

- **AI-DEL.3** (Delegation Chain Integrity): Records delegation chain completeness across multi-agent handoffs. When an MCP client delegates to a sub-agent, the chain's integrity is now witnessable.
- **AI-SAND.2** (Scope Boundary Attestation): Records boundary enforcement reports. When a tool server restricts actions to a declared scope, this procedure witnesses compliance with those boundaries.
- **AI-SAFE.2** (Agent Interrupt Witnessing): Records kill switch events with trigger source, suspended actions, and state preservation. Directly maps to EU AI Act Art. 14(4)(e) interruptibility.

### New Crosswalks

- **G7 AI-SBOM** -- 50 minimum elements mapped to 18 SWT3 procedures
- **DORA** -- 20 procedure mappings for EU financial entities
- **Singapore IMDA Agentic MGF** -- 24 procedure mappings across 4 governance dimensions
- **NIST Agent Profile** -- framework template pre-mapped to 3 pillars (identity, logging, containment)

### Updated Coverage

- 300 procedures across 10 namespaces
- 82 MCP tools, 423 compliance guides, 189 regulatory frameworks
- [G7 AI-SBOM Crosswalk](https://sovereign.tenova.io/guides/g7-ai-sbom-minimum-elements-crosswalk.html) | [DORA + ECB Crosswalk](https://sovereign.tenova.io/guides/dora-ecb-ai-cyber-crosswalk.html)

## What's New in v0.7.4

NVIDIA shipped OpenShell to 120+ partners. Agent containment is now infrastructure. But no MCP tool existed to attest that a sandbox policy was enforced. v0.7.4 adds `witness_runtime_containment` alongside distillation provenance and elicitation detection. Three new tools, three governance gaps closed.

**Why this matters for MCP Server:** `witness_runtime_containment` lets any MCP client produce cryptographic containment evidence from OpenShell, gVisor, Kata, Firecracker, or WASM sandboxes -- with zero SDK imports. `witness_distillation` records teacher-to-student model lineage. `witness_elicitation` records prompt boundary violations. All duck-typed, all clearing-level aware.

### 3 New MCP Tools (75 total)

| Tool | Procedure | What It Records |
|------|-----------|-----------------|
| `witness_runtime_containment` | AI-SHELL.1 | Runtime sandbox policy enforcement, violation count, OCSF event count, observation window |
| `witness_distillation` | AI-DIST.1 | Teacher-to-student model lineage, distillation type (logit/feature/attention/data/hybrid), ToS compliance |
| `witness_elicitation` | AI-MCP.6 | Prompt boundary violations via tool responses, consent status, scope violation type, detection method |

### Updated Coverage

- 278 procedures across 10 namespaces (was 277)
- 82 MCP tools (was 74)
- 277 compliance guides
- [NVIDIA OpenShell Crosswalk](https://sovereign.tenova.io/guides/nvidia-openshell-crosswalk.html) -- runtime containment evidence for OpenShell, gVisor, Kata, Firecracker
- AI Insurance Evidence guide for underwriting conversations
- Streamable HTTP transport (`swt3-mcp-http`) for Meta Muse and other HTTP-native MCP clients

## What's New in v0.7.3

A2A (Google's Agent-to-Agent protocol) has 150+ supporting organizations, all three hyperscalers, and a v1.0 stable specification under Linux Foundation governance. It has zero built-in audit trail. MCP OAuth adoption sits at 8.5% with 30+ CVEs filed in 60 days. v0.7.3 makes SWT3 the evidence layer for both agent communication protocols with dedicated procedures, lifecycle-aware adapters, and a new crosswalk CLI command.

**Why this matters for MCP Server:** Four new tools bring the total to 72. `witness_task_lifecycle`, `witness_agent_card_discovery`, and `witness_context_chain` let any MCP client witness A2A delegation flows without SDK integration. `witness_oauth_token_binding` records the 8 OAuth lifecycle events that OWASP MCP-07 identifies as under-attested.

### 4 New MCP Tools (72 total)

| Tool | Procedure | What It Records |
|------|-----------|-----------------|
| `witness_task_lifecycle` | AI-A2A.1 | Task state transitions (submitted/working/input_required/completed/failed/canceled/rejected) with delegation depth and latency |
| `witness_agent_card_discovery` | AI-A2A.2 | Agent discovery via well-known URLs, registries, or referrals, with verified credential count |
| `witness_context_chain` | AI-A2A.3 | contextId linkage across multi-agent delegation chains for forensic reconstruction |
| `witness_oauth_token_binding` | AI-MCP.5 | 8 OAuth lifecycle events (discovery through revocation) with binding strength and scope governance |

### Updated Coverage

- 284 procedures across 10 namespaces (was 280/9)
- 72 MCP tools (was 68)
- A2A namespace added (10th namespace)
- `swt3 crosswalk <procedure>` CLI command for offline framework mapping lookup
- 269 compliance guides

## What's New in v0.7.2

Every MCP server in production today ships without compliance evidence. Tool calls flow through with no attestation, no audit trail, no proof of what happened. v0.7.2 changes that with one function call: `withSWT3(transport)`. The Witness Middleware wraps any MCP transport -- Stdio, SSE, HTTP, custom -- and auto-mints AI-TOOL.1 anchors for every tool call. No code changes to tool handlers. The response is already on the wire before the witness fires -- it cannot block, cannot fail your tools, cannot add latency to the critical path. For platform teams running fleets of MCP servers, this is the difference between "we should add compliance" and "compliance is already there."

### Witness Middleware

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

One line. Every tool call witnessed. Works with any MCP server, not just ours.

**Why this is significant:** MCP adoption is accelerating but compliance evidence is an afterthought. Retrofitting witnessing into existing MCP servers means touching every tool handler -- impractical for servers with dozens of tools or servers you do not own. The middleware pattern eliminates that barrier. It observes the JSON-RPC layer, extracts tool name and timing, mints the anchor, and flushes in the background. Existing servers gain cryptographic attestation without refactoring. The middleware also supports:

- **Batching** -- buffers payloads, flushes on size threshold, time interval, or transport close
- **Sampling** -- deterministic hash-based per-tool sampling rates for high-volume servers. Skipped calls are counted and summarized in AI-SAMPLE.1 anchors
- **Multi-tenant resolution** -- callback to resolve which tenant each tool call belongs to. One middleware instance covers the entire fleet
- **Retry** -- in-memory bounded queue with exponential backoff for failed batches
- **Demo mode** -- logs to stderr when no API key is configured, so you can see anchors without a backend

### 5 New Harness Governance Procedures

The AI harness layer -- orchestration, delegation, context management, sandboxing, eval gates -- is the hottest infrastructure category in AI. 40% of enterprise apps will include AI agents by end of 2026, yet nobody does cryptographic attestation at the harness layer. v0.7.2 adds five procedures that make harness-level governance decisions auditable.

| Tool | Procedure | What It Records |
|------|-----------|-----------------|
| `witness_orchestration_topology` | AI-ORCH.1 | Routing pattern (parallel/sequential/hierarchical), agent count, dependency depth |
| `witness_agent_handoff` | AI-ORCH.2 | Delegator-to-delegate identity link, permission delta direction |
| `witness_context_window` | AI-CTX.1 | Token count before/after eviction, eviction method |
| `witness_sandbox_enforcement` | AI-SAND.1 | Tools declared vs. invoked, violation count |
| `witness_eval_gate` | AI-GATE.1 | Eval pass/fail counts, auto-computed gate score |

### By the Numbers

- 68 MCP tools (was 63)
- 280 procedures across 77 namespaces (was 275)
- ~3,000 tests passing
- 423 compliance guides (was 250)

## What's New in v0.7.1

MCP is the fastest-growing integration layer in AI. It is also the least governed. OWASP published the MCP Top 10 in 2026 -- 30-82% of MCP servers are vulnerable to tool poisoning, insufficient authentication, and shadow server proliferation. v0.7.1 adds 3 new tools that close the remaining OWASP gaps. SWT3 is now the first MCP server to cover all 10 OWASP MCP risks with cryptographic evidence.

### 3 New MCP Tools (68 total)

| Tool | Procedure | What It Records | OWASP MCP Risk |
|------|-----------|-----------------|----------------|
| `witness_mcp_tool_integrity` | AI-MCP.2 | Schema hash at connect vs. invocation time. FAIL on drift. | MCP-03 Tool Poisoning |
| `witness_mcp_server_auth` | AI-MCP.3 | Auth method, verification status. FAIL when no auth = IA-9 finding. | MCP-07 Insufficient Auth |
| `witness_mcp_server_discovery` | AI-MCP.4 | Discovery method, allowlist check. FAIL on shadow servers. | MCP-09 Shadow Servers |

### OWASP MCP Top 10: Full Coverage

| OWASP MCP Risk | SWT3 Tool(s) |
|----------------|-------------|
| MCP-01 Token Mismanagement | `witness_nhi_rotation`, `witness_nhi_expiration` |
| MCP-02 Privilege Escalation | `witness_nhi_scope`, `witness_nhi_privilege_change`, `witness_access` |
| MCP-03 Tool Poisoning | **`witness_mcp_tool_integrity`** (NEW) |
| MCP-04 Supply Chain Tampering | `witness_sbom`, `witness_model_provenance` |
| MCP-05 Command Injection | `witness_guardrail`, `witness_output_filter` |
| MCP-06 Intent Flow Subversion | `witness_chain_handoff`, `witness_trajectory` |
| MCP-07 Insufficient Auth | **`witness_mcp_server_auth`** (NEW) |
| MCP-08 Lack of Audit/Telemetry | SWT3 protocol (all 68 tools) |
| MCP-09 Shadow MCP Servers | **`witness_mcp_server_discovery`** (NEW) |
| MCP-10 Context Injection | `witness_guardrail`, clearing levels |

## What's New in v0.7.0

AI does not run in a vacuum. It authenticates with service accounts, runs on hardware with supply chains, and consumes enough electricity to reshape power grids. v0.7.0 adds 22 new MCP tools that extend witnessing down the full AI infrastructure stack. 59 tools total.

### 22 New MCP Tools (59 total)

Three new tool families cover the infrastructure AI depends on:

**Credential Governance (NHI) -- 6 tools.** AI agents authenticate to APIs with service accounts, OAuth tokens, and API keys. These non-human identities outnumber human users 45-to-1 in a typical enterprise. When the auditor asks "how many service accounts does your AI use?", most organizations have no answer. These tools create an independent audit trail for credential scope, lifecycle, privilege changes, rotation, delegation, and revocation -- without replacing your identity provider.

| Tool | Procedure | What It Records |
|------|-----------|-----------------|
| `witness_nhi_scope` | NHI-SCOPE.1 | What a service account is authorized to access |
| `witness_nhi_lifecycle` | NHI-LIFE.1 | Credential provisioning, activation, suspension, deprovisioning |
| `witness_nhi_privilege_change` | NHI-PRIV.1 | Scope modifications on a credential |
| `witness_nhi_rotation` | NHI-ROT.1 | Credential rotation events (proves rotation happened) |
| `witness_nhi_delegation` | NHI-DEL.1 | Agent-to-agent credential delegation with depth tracking |
| `witness_nhi_revocation` | NHI-REV.1 | Credential revocation with cascade support |

**Hardware and Battery Passport (HBOM/DPP) -- 10 tools.** The EU Battery Regulation requires digital passports for every battery above 2 kWh. The Cyber Resilience Act requires hardware bills of materials. The Energy Efficiency Directive requires PUE reporting. A single hyperscale data center contains 50,000+ UPS batteries -- each one will need a digital passport by February 2027.

| Tool | Procedure | What It Records |
|------|-----------|-----------------|
| `witness_hardware_inventory` | HBOM-INV.1 | Component count, manifest hash, baseline delta |
| `witness_component_lifecycle` | HBOM-LIFE.1 | Component provisioning, maintenance, decommission |
| `witness_thermal_profile` | HBOM-THERM.1 | Ambient and component temperatures, threshold alerts |
| `witness_water_consumption` | HBOM-WATER.1 | Water usage and WUE ratio |
| `witness_power_usage` | HBOM-PUE.1 | Facility power, IT load, PUE |
| `witness_supply_chain_provenance` | HBOM-SUPPLY.1 | Supplier verification and country of origin |
| `witness_battery_soh` | DPP-SOH.1 | Battery state of health, cycle count, capacity |
| `witness_charge_cycle` | DPP-CHRG.1 | Charge/discharge events with peak temperature |
| `witness_degradation_event` | DPP-DEGRAD.1 | Battery degradation events |
| `witness_end_of_life` | DPP-EOL.1 | End-of-life disposition and recycler handoff |

**Energy and Demand Response (ADR) -- 6 tools.** AI training consumes as much power as small cities. Settlement disputes over demand response events run six figures because there is no independent attestation of what actually happened. These tools cover the full lifecycle: grid signal, baseline, curtailment, settlement, carbon credits, and grid correlation.

| Tool | Procedure | What It Records |
|------|-----------|-----------------|
| `witness_demand_response` | ADR-EVENT.1 | Demand response event phases and committed load |
| `witness_baseline_consumption` | ADR-BASE.1 | Pre-event baseline with measurement method |
| `witness_curtailment` | ADR-CURT.1 | Actual vs. committed reduction |
| `witness_settlement` | ADR-SETTLE.1 | Financial settlement data |
| `witness_carbon_credit` | ADR-CARBON.1 | Carbon credit and REC attestation |
| `witness_grid_signal` | ADR-GRID.1 | Grid signal correlation and response latency |

### Why These Tools Matter Together

The original 37 tools covered the AI lifecycle: inference, governance, authorization, trust. These 22 new tools cover the infrastructure lifecycle: who the agent authenticates as, what hardware it runs on, and how much energy it consumes. An AI agent using SWT3 via MCP now has coverage from the credential it uses to authenticate, through the inference it produces, down to the power consumed to produce it. 59 tools total.

### By the Numbers

- 59 MCP tools (was 37)
- 266 procedures across 75 namespaces (was 118/64)
- ~2,950 tests passing
- 237 compliance guides (was 222)

## What's New in v0.6.6

Supply chain accountability: 4 new tools (37 total), TypeScript SDK governance parity, OTel GenAI conventions, and a CI/CD gate action. The theme: proving your AI's supply chain is known, bounded, and monitored -- not just that individual inferences behaved.

### 4 New MCP Tools (37 total)

| Tool | Procedure | What It Does | Why It Matters |
|------|-----------|-------------|----------------|
| `witness_model_provenance` | AI-PROV.1 | Records model lineage: base model, training pipeline, fine-tuning ancestry, parent model fingerprint | G7 Hiroshima AI SBOM and EU AI Act Art. 53 require provenance documentation. Links derivative models to their ancestors with cryptographic fingerprints. |
| `witness_delegation_boundary` | AI-DEL.2 | Records what an agent is NOT permitted to do: blocked tools, restricted scopes, escalation triggers | EU AI Act Art. 14 requires documented AI limitations. Proves constraints were declared before the agent acted. |
| `witness_anchor_density` | AI-DENSITY.1 | Records the ratio of witnessed events to total events over a time window | Catches coverage drift from 100% to 2% before the assessor does. Proves monitoring was consistent, not just configured. |
| `witness_mcp_security` | AI-MCP.1 | Evaluates 8 security properties of an MCP server connection. Records checks passed vs. total -- never which specific checks failed | NSA/CISA flagged 200K+ vulnerable MCP deployments. Creates security evaluation evidence without becoming an attack map. |

### Why These 4 Tools Matter Together

The original 33 tools covered the witness lifecycle (mint, verify, sign) and the governance lifecycle (authorize, filter, review, consent). These 4 new tools cover the supply chain lifecycle: where the model came from, what the agent cannot do, whether monitoring stayed consistent, and whether the MCP connection was secured. An agent using SWT3 via MCP now has end-to-end coverage -- from model provenance through runtime behavior to monitoring fidelity. One tool call per compliance obligation. 37 tools total.

### TypeScript SDK Governance Parity

The TypeScript SDK now has full parity with Python for governance witnessing: 10 new methods including `witnessGovernanceReview()`, `witnessGovernanceConfig()`, `witnessGovernanceException()`, and `witnessPolicyEnforcement()`. TypeScript teams building MCP-enabled agents are no longer second-class citizens for governance evidence.

### OTel GenAI Semantic Conventions

The Python and TypeScript OTel exporters now emit `gen_ai.system`, `gen_ai.request.model`, and token usage attributes following OpenTelemetry GenAI semantic conventions. Witness anchors exported via OTel are now natively compatible with AI observability platforms that consume GenAI spans.

### GitHub Action

`tenova-labs/swt3-gate-action@v1` evaluates `.swt3-gate.yml` policies in CI/CD pipelines. 7 inputs, 3 outputs. Fails the build when compliance coverage drops below the declared threshold. MCP servers can be gated in CI -- if the server does not meet the declared compliance policy, the pipeline fails before deployment.

```yaml
- uses: tenova-labs/swt3-gate-action@v1
  with:
    api-key: ${{ secrets.SWT3_API_KEY }}
    tenant-id: MY_TENANT
    framework: EU-AI-ACT
```

## What's New in v0.6.5

Scale governance for MCP ecosystems. The middleware layer, probabilistic witnessing support, and 4 hardening features make SWT3 production-ready for GPAI-scale agent deployments.

### Witness Middleware

**What it does:** `withSWT3(transport)` wraps any MCP transport to auto-witness every tool call as an AI-TOOL.1 anchor. Zero code changes to tool handlers. Response is already sent before the witness fires -- cannot block, cannot fail your tools. Works with any MCP server, not just ours. Supports batching, sampling, multi-tenant resolution, and retry with bounded queues. See [Witness Middleware](#witness-middleware) below.

**Why it matters:** MCP adoption is accelerating, but most MCP servers ship without any compliance evidence. The middleware pattern means existing servers gain cryptographic attestation by adding one line. No refactoring, no tool handler changes, no performance impact. The response is already on the wire before the witness fires. For platform teams operating multiple MCP servers, the multi-tenant callback resolves which tenant each tool call belongs to -- a single middleware instance covers the entire fleet.

### Probabilistic Witnessing Compatibility

The Python and TypeScript SDKs now support `sampling_rate` for billion-inference GPAI deployments. AI-SAMPLE.1 summary anchors record exactly how many inferences were skipped. The MCP server's `list_procedures` and `resolve_crosswalk` tools now include AI-SAMPLE.1 in the registry. Anchors from sampled inferences verify identically through the MCP `verify_anchor` tool.

### Go SDK (v0.1.0)

The 10th language in the SWT3 ecosystem. Go covers the infrastructure layer -- Kubernetes operators, API gateways, inference orchestrators. Fingerprints minted by Go services verify identically through MCP's `verify_anchor` tool. Same formula, same output, same audit trail.

### v0.6.4

10 new compliance tools, 1 prompt template, and the pre-inference gate. The MCP server now exposes 37 tools covering the full AI governance lifecycle: from authorization before inference to incident reporting after.

### 10 New Compliance Tools

| Tool | Procedure | What It Does | Why It Matters |
|------|-----------|-------------|----------------|
| `swt3_gate` | AI-ACC.1 | Pre-inference authorization checkpoint | Proves someone approved the AI to run before it acted. EU AI Act Art. 9 requires risk management prior to deployment. |
| `swt3_guardrail` | AI-GRD.1 | Records guardrail activation status | Proves safety filters were active at inference time, not just configured. |
| `swt3_hitl` | AI-HITL.1 | Records human review completion | Proves a qualified human reviewed the AI decision. Required by EU AI Act Art. 14. |
| `swt3_consent` | AI-CONSENT.1 | Records consent collection | Proves user consent was obtained before data processing. GDPR Art. 6/7. |
| `swt3_data_provenance` | AI-DATA.1 | Records training data governance review | Proves data governance was performed without disclosing the data itself. |
| `swt3_rag` | AI-RAG.1 | Records RAG retrieval provenance | Proves which sources were retrieved and their relevance scores. |
| `swt3_output_filter` | AI-GRD.2 | Records output safety classification result | Proves the output passed content safety filters. Distinct from input-side guardrails. |
| `swt3_incident` | AI-INCIDENT.1 | Records incident documentation | Proves the incident was reported and documented per policy. |
| `swt3_reconstruct` | AI-CHAIN.1 | Rebuilds forensic chain from anchors | Produces a verifiable timeline for incident response or audit. |
| `swt3_trajectory` | AI-MOB.6 | Records autonomous trajectory decisions | Proves VLA/path planning models documented their decisions. ISO/PAS 8800. |

### Compliance Check Prompt

New prompt template `compliance-check` guides LLMs through a structured compliance evaluation. The prompt takes a framework ID and returns a step-by-step assessment plan using the available SWT3 tools. Assessors can run it directly in Claude Desktop, Cursor, or any MCP client.

### Why 33 Tools Matters

The original 23 tools covered the witness lifecycle: mint, verify, sign, query. The 10 new tools cover the governance lifecycle: authorize, filter, review, consent, reconstruct. An AI agent using SWT3 via MCP can now handle the complete compliance workflow without leaving the MCP protocol. No separate SDK integration. No separate API calls. One tool call per compliance obligation.

### v0.6.3

Six new tools, one prompt template. The newest closes the autonomous vehicle compliance vacuum: NVIDIA open-sourced a 34B VLA model for robotaxis, the EU AI Act classifies AV as high-risk (Annex III, 3a), and every company fine-tuning open VLA models needs accountability infrastructure that doesn't exist yet.

- **Trajectory Decision Attestation** (AI-MOB.6) -- `witness_trajectory` tool. Every autonomous driving decision produces a planned trajectory and a causal reasoning trace. This tool records that a VLA or path planning model produced a trajectory, whether it passed safety validation, and its classification level (nominal, cautionary, degraded, emergency, abort). Context stores ONLY hashes and counts -- never raw coordinates, waypoints, or proprietary CoC traces. Model-agnostic -- works with any VLA, path planner, or motion model. ISO/PAS 8800, EU AI Act Annex III(3a), UNECE WP.29 R157.

- **RAG Context Witnessing** (AI-RAG.1/RAG.2) -- `witness_rag_context` tool. Every RAG pipeline retrieves chunks, but none can prove which chunks were used, from which corpus, at what relevance score. This tool mints a provenance anchor for every retrieval: chunk count, corpus identity, embedding model. Chunk text is hashed locally and never sent to the server. When similarity scores and a threshold are provided, a second AI-RAG.2 anchor records context relevance -- proving the retrieval met quality thresholds, not just that it happened. EU AI Act Art. 12 (record-keeping) and NIST AI RMF MEASURE 2.6 require this evidence. Without it, a RAG system has no provenance chain.

- **Guardrail Witnessing** (AI-GRD.1) -- `witness_guardrail` tool. Guardrails run, but there is no proof they ran. When a content filter blocks a response, a PII redactor strips sensitive data, or a toxicity classifier flags output, this tool creates a cryptographic record: which guardrail, whether it triggered, and what action it took (blocked, redacted, flagged, allowed). This is the evidence gap that EU AI Act Art. 9 (risk management measures) and NIST AI RMF GOVERN 1.7 require. Evidence only -- never blocks execution.

- **Human Review Witnessing** (AI-HITL.1) -- `witness_human_review` tool. Regulators require proof that a human reviewed AI output before consequential decisions. This tool records the review outcome (approved, rejected, modified, escalated), binds it to a hashed reviewer identity, and captures review latency. EU AI Act Art. 14 (human oversight), GDPR Art. 22 (automated decision-making), and SR 11-7 Section III.A (effective challenge) all require evidence that human review occurred -- not just that it was possible. The difference between "we have a review process" and "here is the anchor proving reviewer #a8f3 approved output #7c91 after 45 seconds of review."

- **Governance Gate Evaluation** -- `gate_evaluate` tool. Teams define compliance policies in `.swt3-gate.yml` files, but until now those policies were only checkable from the CLI. This tool parses and validates gate configs directly from any MCP client: gate counts, framework coverage, model risk assignments, and warnings. Set `evaluate_live: true` to check policy against actual witness anchors on the server -- answering "does my running system satisfy my declared policy right now?" Offline validation runs without network calls.

- **Forensic Timeline Reconstruction** -- `reconstruct_timeline` tool. When an incident occurs, auditors need the full sequence of what happened, in order, with no cherry-picking. This tool queries the server for a chronological view of all witness anchors matching a cycle, agent, fingerprint, chain, or time window. Returns procedure labels, verdicts, cost data, and drift/override/violation flags. The evidence an incident response team needs to answer "what did the AI do and when" without depending on application logs that may be incomplete or tampered with.

- **Compliance Check Prompt** -- `compliance-check` prompt template. Generates an adaptive session prompt for any of the 34 supported regulatory frameworks. Lists which procedures apply to the framework, which MCP tools cover them, and guides the session from audit start to coverage report. Reduces the "where do I start?" friction for developers new to compliance witnessing.

- **Consent Witnessing** (AI-CONSENT.1) -- `witness_consent` tool. GDPR Art. 6/7 consent is the single most litigated AI compliance topic in Europe. This tool records that consent or lawful basis was documented before processing: legal basis type (consent, contract, legitimate interest, etc.), subject count, withdrawal mechanism availability, and jurisdiction. CJT fields (jurisdiction, legal_basis, purpose_class) survive all clearing levels -- even at Level 3 (classified), the regulatory metadata is preserved. The evidence that an auditor asks for first.

- **Output Safety Witnessing** (AI-GRD.2) -- `witness_output_filter` tool. Distinct from `witness_guardrail` (AI-GRD.1, which witnesses guardrail activation). This tool records the classification RESULT on the output side: did the model output pass content safety filters? What filter type ran? What action was taken? When regulators shut down AI systems for output violations, the gap is not whether guardrails existed but whether there is proof each output was classified. EU AI Act Art. 15(3).

- **Incident Witnessing** (AI-INCIDENT.1) -- `witness_incident` tool. NIS-2 requires incident reporting within 24 hours. EU AI Act Art. 62 requires serious incident reporting. This tool creates a tamper-evident record of when an incident was detected, its severity, type, and whether authorities were notified. The anchor timestamp is the proof of detection time -- critical when the regulatory window is 24 hours and the question is "when did you know?"

- **Data Provenance Witnessing** (AI-DATA.1) -- `witness_data_provenance` tool. Attests that training data governance review was performed WITHOUT disclosing training data contents. No dataset names, no license strings -- just governance reviewed (bool), documentation hash (of the data card, not the data), license verified, demographic features confirmed absent. Designed for the tension between EU AI Act Art. 10 (training data documentation) and trade secret protection. The evidence says "we did our diligence" not "here is our data."

- **Jurisdiction Resolver** -- `resolve_jurisdiction` tool. Pass an ISO 3166-1 country code (e.g., "JP", "DE") or ISO 3166-2 subdivision (e.g., "US-CA") and get back every applicable regulatory framework, grouped by binding status: mandatory (laws with enforcement), advisory (government guidance), and voluntary (industry standards). For subdivisions, returns both local and national frameworks. 34 frameworks mapped across 50+ jurisdiction codes. The answer to "I deploy in Germany -- what frameworks apply to me?" without reading 34 crosswalk tables.

- **33 tools**, 1 prompt, 36 frameworks, 114 procedures, 2 resources.

### v0.6.1

- **Delegation Tree Witnessing** (AI-DEL.1) -- `witness_delegation_tree` tool.
- **Resource Consumption Witnessing** (AI-COST.1) -- `witness_resource_consumption` tool.

### v0.6.0

- **Lifecycle Chains** -- multi-anchor governance sequences. Emergency override, consequence-mapped drift, and champion-challenger assessment witnessing. 3 new procedures (AI-EMRG.1, AI-DRIFT.2, AI-ASSESS.1).

### v0.5.9

- **Compliance Intelligence** -- `resolve_crosswalk` maps any procedure to every framework control it satisfies (36 frameworks, 118 procedures, offline). `coverage_report` shows which procedures your audit session has covered for a given framework, with a score and remaining gaps.
- Aligned with core SDK v0.5.9 (`resolve()`, `coverage()`, local witness mode).

## Witness Middleware

Zero-integration compliance witnessing for any MCP server. Wrap your transport and every tool call automatically mints an AI-TOOL.1 witness anchor. No code changes to your tool handlers. No SDK integration. One line.

```typescript
import { withSWT3 } from "@tenova/swt3-mcp/middleware";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

const transport = withSWT3(new StdioServerTransport(), {
  apiKey: process.env.SWT3_API_KEY,
});
await server.connect(transport);
// Every tool call now auto-witnesses AI-TOOL.1 anchors
```

**How it works:** The middleware wraps the transport's `send()` and `onmessage` to observe `tools/call` request/response pairs. After the response is already committed to the wire, it fires a witness POST. The tool handler never knows SWT3 exists. Failures never propagate. Your tool calls cannot be blocked, delayed, or affected in any way.

**Works with any transport:** Stdio, SSE, HTTP, WebSocket, custom. The middleware duck-types the MCP Transport interface -- no dependency on `@modelcontextprotocol/sdk`.

**Demo mode:** Omit the `apiKey` and anchors are logged to stderr instead of POSTed. Useful for local development.

### Configuration

| Option | Default | Description |
|--------|---------|-------------|
| `endpoint` | `https://sovereign.tenova.io` | Axiom API endpoint |
| `apiKey` | demo mode | API key (`axm_...`) |
| `tenantId` | auto-resolved | Tenant ID |
| `clearingLevel` | `1` | Data clearing level (0-3) |
| `agentId` | | Agent identity (AI-ID.1) |
| `signingKey` | | HMAC signing key |
| `maxBuffer` | `100` | Max pending calls tracked before drop-oldest eviction |
| `onWitness` | | Callback fired after each witness attempt |

### Callback

```typescript
withSWT3(transport, {
  apiKey: process.env.SWT3_API_KEY,
  onWitness: (receipt) => {
    console.log(`${receipt.toolName} -> ${receipt.fingerprint} (${receipt.latencyMs}ms)`);
    if (receipt.error) console.warn(`Witness failed: ${receipt.error}`);
  },
});
```

The callback fires for every tool call regardless of witness success or failure. The `error` field is set only when the witness POST failed -- the tool call itself was never affected.

## Why This Exists

In 2026, MCP configuration injection in Flowise led to arbitrary code execution across thousands of AI workflow instances. A compromised third-party AI tool (Context.ai) pivoted into Vercel's internal systems. Microsoft disclosed RCE vulnerabilities in Semantic Kernel. 65% of firms reported AI agent incidents. Only 14.4% of agents go live with full compliance approval.

Every tool call your agent makes should be witnessed. This server records those calls, evaluates them against declared policy, and produces a cryptographic evidence chain that proves what happened. The audit trail is immutable. If a tool call doesn't match policy, the witness records the violation -- creating proof of what was attempted and what rule applied.

## Trust Mesh -- Secure Agent-to-Agent Communication

Witnessing your own agent is step one. The next question is: can you trust the agent on the other side? Before two agents exchange data, invoke each other's tools, or share context, each side verifies the other's compliance posture. No anchor, no handshake.

**You run Agent A. Your partner runs Agent B. Here's what happens:**

```
Your Agent (A)                    Partner's Agent (B)
     |                                  |
     |--- presentCredential() --------->|
     |                                  |-- verifyTrust(credential)
     |                                  |-- signed? yes
     |                                  |-- procedures witnessed? 12 of 12
     |                                  |-- trust level? 2 (verified)
     |<---------- GRANTED --------------|
     |                                  |
     |    (data exchange begins)        |
     |                                  |
     |<-- presentCredential() ----------|
     |-- verifyTrust(credential)        |
     |-- signed? yes                    |
     |-- trusted tenant? yes            |
     |------------ GRANTED ------------>|
     |                                  |
     |    (bidirectional trust)         |
```

**What each side needs:**

1. Both agents install the SDK (`pip install swt3-ai` or `npm install @tenova/swt3-ai`)
2. Both configure `.swt3.yaml` with signing keys and trust boundaries
3. Both add each other's tenant to `trusted_tenants`
4. Exchange signing keys out-of-band (env vars, secrets manager, KMS)
5. Call `presentCredential()` / `verifyTrust()` before any data exchange

That's it. When you adopt the SWT3 witness layer, your partners and vendors must adopt it too in order to interact with your agents. Compliance becomes the connection protocol. Every agent in the mesh strengthens the network.

```yaml
# Your .swt3.yaml
trust_mesh:
  mode: strict
  min_trust_level: 2
  require_signature: true
  trusted_tenants: ["PARTNER_B_TENANT"]

# Partner's .swt3.yaml
trust_mesh:
  mode: strict
  min_trust_level: 2
  require_signature: true
  trusted_tenants: ["YOUR_TENANT"]
```

**Trust levels:**

| Level | Name | What It Means |
|-------|------|---------------|
| 1 | Basic | Valid credential, no signature verified |
| 2 | Verified | Credential + HMAC signature confirmed |
| 3 | Attested | Verified + hardware attestation + guardrails |
| 4 | Sovereign | Attested + clearing level 2+ |

Unsigned agents are capped at level 1. You decide the minimum level your agents accept. All verification is local. Zero cloud overhead. No data leaves until both sides clear the gate.

## Policy-as-Code (swt3.yaml)

Define your entire witnessing policy in a YAML file. No constructor parameters, no environment variable sprawl:

```bash
# Generate a config from a built-in profile
npx @tenova/swt3-mcp  # reads .swt3.yaml automatically
```

```yaml
# .swt3.yaml
endpoint: https://sovereign.tenova.io
tenant_id: YOUR_TENANT
api_key_env: SWT3_API_KEY
clearing_level: 2
signing_key_env: SWT3_SIGNING_KEY
agent_id: my-agent

trust_mesh:
  mode: strict
  min_trust_level: 2
  require_signature: true

mcp_policy:
  require_witness: true
  blocked_tools: ["shell_exec", "rm_rf"]
```

Layer configs with `extends:` for environment-specific overrides. Three built-in profiles ship with the SDK: `eu-ai-act-high-risk`, `nist-ai-rmf`, and `minimal`.

Validate your config:

```bash
npx swt3 doctor       # 8 checks: YAML, env vars, profile, trust mesh
```

## Zero-config start

```bash
npx @tenova/swt3-mcp
```

That's it. No account, no API key, no configuration. The server starts in demo mode and mints local witness anchors immediately.

Ask your agent to witness an inference and you'll see:

```
Verdict: PASS
Anchor: SWT3-DEMO-LOCAL-AI-AIINF1-PASS-1779146826-ed28dc4c2698
Procedure: AI-INF.1
Model: gpt-4o
Clearing Level: 1
Fingerprint: ed28dc4c2698
```

That fingerprint is a SHA-256 hash of the tenant, procedure, factors, and timestamp. Anyone can recompute it independently. If it matches, the anchor is real. If a single bit changed, the hash breaks.

When you're ready to persist anchors to the SWT3 ledger, use the `signup` tool from within your agent conversation -- no need to leave your editor.

## Setup

### Streamable HTTP Transport (Meta Muse, remote agents)

For MCP clients that connect over HTTP instead of stdio (Meta Muse, remote agent orchestrators, web-based MCP clients):

```bash
npx swt3-mcp-http
```

This starts a stateless HTTP server on `127.0.0.1:3100` that accepts streamable HTTP MCP connections.

**Bearer token auth** (recommended when using a real API key):

```bash
SWT3_MCP_TOKEN=mysecret SWT3_API_KEY=axm_live_... npx swt3-mcp-http
# Clients must send: Authorization: Bearer mysecret
```

**Browser CORS** is disabled by default. Opt in with an explicit origin:

```bash
SWT3_MCP_CORS_ORIGIN=http://localhost:5173 npx swt3-mcp-http
```

| Variable | Default | Description |
|---|---|---|
| `SWT3_MCP_PORT` | `3100` | Listen port |
| `SWT3_MCP_TOKEN` | _(none)_ | Bearer token for HTTP auth |
| `SWT3_MCP_CORS_ORIGIN` | _(none)_ | Allowed browser origin (CORS disabled when unset) |

See the [Muse Connector Guide](https://sovereign.tenova.io/guides/muse-connector.html) for copy-paste setup instructions.

### Claude Desktop

Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "swt3": {
      "command": "npx",
      "args": ["@tenova/swt3-mcp"]
    }
  }
}
```

### Cursor

Add to `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "swt3": {
      "command": "npx",
      "args": ["@tenova/swt3-mcp"]
    }
  }
}
```

### Claude Code

```bash
claude mcp add swt3 -- npx @tenova/swt3-mcp
```

## How it works

```
1. Add server to your MCP config         (one line)
2. Start using AI tools as normal         (zero code changes)
3. Ask your agent to witness inferences   (anchors minted locally)
4. Use the signup tool when ready          (free account, never leave your editor)
5. Anchors persist to the SWT3 ledger     (cryptographic compliance trail)
```

## Three modes

| Mode | Config needed | What happens |
|------|--------------|--------------|
| **Demo** | Nothing | Local-only anchors, instant start |
| **API key only** | `SWT3_API_KEY` | Tenant auto-resolved, anchors persisted |
| **Full config** | `SWT3_API_KEY` + `SWT3_TENANT_ID` | Explicit tenant, anchors persisted |

## Regulatory Coverage

Every anchor maps to specific regulatory obligations:

- **EU AI Act**: Articles 9, 10, 12, 13, 14, 53, 72
- **NIST AI RMF**: GOVERN, MAP, MEASURE, MANAGE functions
- **OWASP Agentic Top 10**: Tool abuse, prompt injection, chain exploitation
- **CMMC**: Level 2 evidence automation for defense contractors
- **NIST 800-53**: SI-7 (integrity), AU-2/AU-3 (audit), AC controls
- **SR 11-7**: Model risk management for financial services
- **ISO 42001**: Annex A AI management controls

## Tools (75)

**Witnessing:**
`witness_inference` -- mint a cryptographic anchor for any AI inference. Prompt and response are hashed locally, never sent to the server. Returns verdict (PASS/FAIL), anchor token, and verification URL.
`witness_rag_context` -- witness RAG retrieval provenance and optional relevance scoring (AI-RAG.1/RAG.2). Chunks are hashed locally.
`witness_guardrail` -- witness guardrail implementation and activation state (AI-GRD.1). Records trigger status and action taken.
`witness_human_review` -- witness human-in-the-loop review of AI output (AI-HITL.1). Records outcome, reviewer binding, and latency.

**Delegation and Resource Governance:**
`witness_delegation_tree` -- witness hierarchical permission delegation with scope binding, cascade revocation, and depth tracking (AI-DEL.1).
`witness_resource_consumption` -- witness cumulative token usage, API call counts, and estimated cost (AI-COST.1).

**Governance Gates:**
`gate_evaluate` -- parse and validate .swt3-gate.yml governance configs. Offline validation or live evaluation against server anchors.

**Forensic Reconstruction:**
`reconstruct_timeline` -- reconstruct a forensic timeline of witness anchors by cycle, agent, fingerprint, chain, or time window.

**Verification:**
`verify_anchor` -- verify the cryptographic integrity of an existing anchor.

**Trust Mesh:**
`verify_agent_trust` -- verify another agent's compliance credential.
`present_trust_credential` -- present your agent's credential for verification.

**Audit Sessions:**
`start_audit_session` -- begin a scoped audit session with a session ID.
`end_audit_session` -- close the session and get a summary with Merkle root.

**Agent Chains:**
`start_chain` -- initialize a multi-agent chain with a cycle ID.
`chain_handoff` -- record a handoff between agents in the chain.
`report_violation` -- report a policy violation with severity and category.

**Model Governance:**
`witness_model_integrity` -- witness model weight hashes for tamper detection.
`witness_adapter_stack` -- witness LoRA/adapter configurations.

**Skill Attestation:**
`attest_skill_manifest` -- witness which skills and plugins are loaded.
`attest_memory_context` -- witness which memory sources the agent accesses.

**Authorization:**
`witness_authorization` -- witness pre-inference authorization decisions.

**Compliance Intelligence:**
`resolve_crosswalk` -- look up regulatory crosswalk mappings. Given a procedure (e.g., AI-FAIR.1), returns all framework controls it satisfies. Given a framework (e.g., EU-AI-ACT), returns all mapped requirements. Offline, no API calls.
`coverage_report` -- report framework coverage for procedures witnessed in the current audit session. Shows covered/remaining procedures with a coverage percentage.

**Discovery:**
`list_procedures` -- browse the UCT™ procedure registry (300 procedures, 10 namespaces).
`suggest_procedures` -- get recommended procedures based on your use case.
`check_posture` -- check current tenant compliance posture.
`signup` -- create a free account without leaving your editor.

## Prompts (1)

`compliance-check` -- generates an adaptive compliance witnessing session prompt for a regulatory framework. Arguments: `framework` (required), `model_id` (optional), `context` (optional). Lists applicable procedures, available MCP tools, and session workflow.

## Environment variables (optional)

| Variable | Default | Description |
|----------|---------|-------------|
| `SWT3_API_KEY` | demo mode | API key (starts with `axm_`) |
| `SWT3_TENANT_ID` | auto-resolved | Tenant ID (resolved from API key if omitted) |
| `SWT3_ENDPOINT` | `https://sovereign.tenova.io` | Witness endpoint |
| `SWT3_CLEARING_LEVEL` | `1` | Data clearing (0=analytics, 1=standard, 2=sensitive, 3=classified) |
| `SWT3_AGENT_ID` | | Agent identity for AI-ID.1 |
| `SWT3_SIGNING_KEY` | | HMAC-SHA256 signing key (register server-side for validation) |

## Clearing levels

| Level | What leaves the wire |
|-------|---------------------|
| 0 | All metadata |
| 1 | Hashes + model ID + context |
| 2 | Hashes + model ID only |
| 3 | Factors only, model ID hashed |

Raw prompt and response text never leaves your machine at any clearing level.

## Resources

- [SWT3 Protocol Spec](https://swt3.ai/spec) -- formal specification with ABNF grammar
- [UCT Registry](https://swt3.ai/registry) -- full procedure catalog with factor definitions
- [Anchor Verifier](https://swt3.ai/verify) -- verify any anchor, zero server calls
- [Conformance Vectors](https://swt3.ai/vectors) -- 13 test vectors for cross-language parity
- `swt3://registry/procedures` -- MCP resource: full UCT procedure catalog
- `swt3://health` -- MCP resource: service health status

## License

Apache 2.0. Patent pending.

Built by [TeNova™](https://tenova.io). Questions: engineering@tenovaai.com

SWT3, swt3-ai, TeNova, Axiom Sovereign Engine, UCT, and Sovereign Score are trademarks of Tenable Nova LLC. This project is not affiliated with, endorsed by, or sponsored by any third-party AI provider. MCP (Model Context Protocol) is a trademark of Anthropic PBC. All other third-party trademarks are the property of their respective owners. Use of these names is for identification and interoperability purposes only.
