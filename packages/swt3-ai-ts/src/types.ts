/**
 * SWT3 AI Witness SDK — Type definitions.
 */

export interface WitnessConfig {
  endpoint: string;
  apiKey: string;
  tenantId: string;
  clearingLevel: 0 | 1 | 2 | 3;
  bufferSize: number;
  flushInterval: number; // seconds
  timeout: number; // ms
  maxRetries: number;
  latencyThresholdMs: number;
  guardrailsRequired: number;
  guardrailNames: string[];
  procedures?: string[];
  factorHandoff?: "file";
  factorHandoffPath?: string;
  agentId?: string;
  signingKey?: string;
  signingKeyId?: string;
  signingKeyVersion?: number;
  signingAlgorithm?: "hmac-sha256" | "ml-dsa-65";
  cycleId?: string;
  policyVersion?: string;
  jurisdiction?: string;
  legalBasis?: string;
  purposeClass?: string;
  authorizationExpires?: number; // CJT authorization expiry epoch ms
  authorizationScope?: string; // CJT authorization scope descriptor
  tokenBudget?: number; // Mint anchor every N tokens (undefined = disabled, use bufferSize)
  chainMinTrustLevel?: number; // Minimum effective trust level for chain handoffs (0-4). Enforced in strict mode.
  onFlush?: (payloads: WitnessPayload[], receipts: WitnessReceipt[]) => void;
  samplingRate?: number; // Global sampling rate (0.0-1.0). Default 1.0 = witness all.
  samplingRates?: Record<string, number>; // Per-procedure overrides (e.g., {"AI-GRD.1": 1.0, "AI-INF.1": 0.01})
}

/** A reference to an upstream anchor in a provenance chain. */
export interface AnchorReference {
  fingerprint: string;
  relationship?: string;
  provenance_token?: string;
}

/** A single procedure attestation within a Model Trust Profile. */
export interface ProcedureAttestation {
  procedure: string;
  fingerprint: string;
  timestamp: number;
  status: "pass" | "fail" | "missing";
}

/** Portable, signed summary of a model's compliance posture. */
export interface ModelTrustProfile {
  model_id: string;
  model_hash: string;
  coverage: ProcedureAttestation[];
  coverage_score: number;
  upstream_references: AnchorReference[];
  generated_at: number;
  valid_until: number;
  signature?: string;
  signing_key_id?: string;
}

/** Result of a coverage score calculation against a target procedure set. */
export interface CoverageResult {
  score: number;
  covered: string[];
  missing: string[];
  extra: string[];
  target: string[];
}

/** A single link in a provenance chain traversal. */
export interface ChainLink {
  fingerprint: string;
  references: AnchorReference[];
  depth: number;
}

/** Summary of a provenance chain walk. */
export interface ChainSummary {
  root: string;
  links: ChainLink[];
  depth: number;
  gaps: string[];
  complete: boolean;
  truncated: boolean;
}

export interface WitnessPayload {
  procedure_id: string;
  factor_a: number;
  factor_b: number;
  factor_c: number;
  clearing_level: number;
  anchor_fingerprint: string;
  anchor_epoch: number;
  fingerprint_timestamp_ms: number;
  ai_model_id?: string;
  ai_prompt_hash?: string;
  ai_response_hash?: string;
  ai_system_prompt_hash?: string;
  ai_latency_ms?: number;
  ai_input_tokens?: number;
  ai_output_tokens?: number;
  ai_context?: Record<string, unknown>;
  agent_id?: string;
  cycle_id?: string;
  payload_signature?: string;
  signing_algorithm?: string;
  signing_key_id?: string;
  signing_key_version?: number;
  policy_version_hash?: string;
  jurisdiction?: string;
  legal_basis?: string;
  purpose_class?: string;
  authorization_id?: string;
  authorization_expires?: number;
  authorization_scope?: string;
  references?: AnchorReference[];
  revocation_target?: string;
  revocation_reason?: string;
  lifecycle_chain_id?: string;
  lifecycle_parent?: string;
  lifecycle_stage?: string;
  escalation_chain_id?: string;
}

export interface WitnessReceipt {
  procedure_id: string;
  verdict: "PASS" | "FAIL" | string;
  swt3_anchor: string;
  clearing_level: number;
  witnessed_at: string;
  verification_url: string;
  ok: boolean;
  error?: string;
}

export interface BatchResponse {
  ok: boolean;
  tenant_id: string;
  total: number;
  accepted: number;
  rejected: number;
  receipts: WitnessReceipt[];
}

export interface InferenceRecord {
  modelId: string;
  modelHash: string;
  promptHash: string;
  responseHash: string;
  latencyMs: number;
  inputTokens?: number;
  outputTokens?: number;
  guardrailsActive: number;
  guardrailsRequired: number;
  guardrailPassed: boolean;
  hasRefusal: boolean;
  provider: string;
  systemFingerprint?: string;
  systemPromptHash?: string;
  guardrailNames: string[];
  toolName?: string;
  toolCallId?: string;
  accessTarget?: string;
  accessGranted?: boolean;
  accessScope?: string;
}

/** Valid SWT3 procedure IDs. Kept in sync with uct-registry.json. */
export const AI_PROCEDURES = new Set([
  // AI namespace
  "AI-A2A.1", "AI-A2A.2", "AI-A2A.3",
  "AI-ACC.1", "AI-ASSESS.1", "AI-AUDIT.1", "AI-AUDIT.2",
  "AI-AUTO.1", "AI-AUTO.2", "AI-BASE.1",
  "AI-CHAIN.1", "AI-CHAIN.2", "AI-CHR.1", "AI-CONSENT.1",
  "AI-COST.1", "AI-CTX.1", "AI-CYBER.1",
  "AI-DATA.1", "AI-DATA.2", "AI-DATA.3", "AI-DATA.4", "AI-DATA.5",
  "AI-DECOM.1", "AI-DEL.1", "AI-DEL.2", "AI-DEL.3", "AI-DENSITY.1",
  "AI-DIST.1", "AI-DIST.2", "AI-DPIA.1", "AI-DRIFT.1", "AI-DRIFT.2", "AI-DUALUSE.1",
  "AI-EMRG.1",
  "AI-ENG.1", "AI-ENG.2", "AI-ENG.3", "AI-ENG.4", "AI-ENG.5", "AI-ENG.6",
  "AI-ENV.1", "AI-ENV.2", "AI-EXPL.1", "AI-EXPL.2",
  "AI-FAIR.1", "AI-FAIR.2", "AI-FAIR.3", "AI-FIN.1", "AI-FIN.2",
  "AI-FL.1", "AI-FL.2",
  "AI-FREEZE.1", "AI-GATE.1",
  "AI-GOV.1", "AI-GOV.2", "AI-GOV.3", "AI-GOV.4", "AI-GOV.5", "AI-GOV.6", "AI-GOV.7",
  "AI-GRD.1", "AI-GRD.2", "AI-GRD.3",
  "AI-HITL.1", "AI-HITL.2", "AI-HITL.3",
  "AI-HW.1", "AI-HW.3", "AI-ID.1",
  "AI-IMPACT.1", "AI-INCIDENT.1", "AI-INCIDENT.2",
  "AI-INF.1", "AI-INF.2", "AI-INF.3",
  "AI-IR.1", "AI-JUR.1", "AI-LCM.1", "AI-LIC.1", "AI-LOG.1",
  "AI-MARK.1",
  "AI-MCP.1", "AI-MCP.2", "AI-MCP.3", "AI-MCP.4", "AI-MCP.5", "AI-MCP.6",
  "AI-MDL.1", "AI-MDL.2", "AI-MDL.3", "AI-MDL.4", "AI-MDL.5", "AI-MDL.6", "AI-MDL.7", "AI-MDL.8",
  "AI-METAGOV.1", "AI-METAGOV.2", "AI-METAGOV.3", "AI-METAGOV.4",
  "AI-METAGOV.5", "AI-METAGOV.6", "AI-METAGOV.7", "AI-METAGOV.8",
  "AI-MOB.1", "AI-MOB.2", "AI-MOB.3", "AI-MOB.4", "AI-MOB.5", "AI-MOB.6", "AI-MOB.7", "AI-MOB.8",
  "AI-MULTI.1", "AI-ORBIT.1", "AI-ORCH.1", "AI-ORCH.2",
  "AI-PERF.1", "AI-PMM.1", "AI-PROV.1",
  "AI-RAG.1", "AI-RAG.2", "AI-REACH.1", "AI-RECOMM.1",
  "AI-REDTEAM.1", "AI-REDTEAM.2", "AI-REV.1", "AI-RISK.1", "AI-ROBUST.1", "AI-ROUTE.2",
  "AI-SAFE.1", "AI-SAFE.2", "AI-SAMPLE.1", "AI-SAND.1", "AI-SAND.2", "AI-SBOM.1",
  "AI-SEC.1", "AI-SEC.2", "AI-SHELL.1",
  "AI-SKILL.1", "AI-SKILL.2", "AI-SKILL.3",
  "AI-SUPPLY.1",
  "AI-TASK.1", "AI-TEE.1",
  "AI-TOOL.1", "AI-TOOL.2", "AI-TRANS.1",
  "AI-TRUST.1", "AI-TRUST.2", "AI-TRUST.3",
  "AI-VIO.1", "AI-WATERMARK.1",
  // Vertical namespaces
  "ADR-BASE.1", "ADR-CARBON.1", "ADR-CURT.1", "ADR-EVENT.1", "ADR-GRID.1", "ADR-SETTLE.1", "ADR-VOLT.1",
  "CON-ENV.1", "CON-FIN.1", "CON-INS.1", "CON-SAF.1", "CON-STR.1",
  "DPP-CHRG.1", "DPP-DEGRAD.1", "DPP-EOL.1", "DPP-SOH.1",
  "FIN-ADV.1", "FIN-EXEC.1", "FIN-GOV.1", "FIN-MON.1", "FIN-MRM.1", "FIN-OUT.1", "FIN-VAL.1",
  "HBOM-INV.1", "HBOM-LIFE.1", "HBOM-PUE.1", "HBOM-SUPPLY.1", "HBOM-THERM.1", "HBOM-WATER.1",
  "HCF-DX.1", "HCF-PRIV.1", "HCF-RX.1",
  "NHI-AGENT.1", "NHI-CYCLE.1", "NHI-EXPIRE.1", "NHI-PRIV.1", "NHI-REVOKE.1", "NHI-ROTATE.1", "NHI-SCOPE.1",
]);

/** Orchestration topology codes for AI-ORCH.1. */
export const ORCHESTRATION_TOPOLOGY_CODES: Record<string, number> = {
  sequential: 0,
  parallel: 1,
  hierarchical: 2,
  hybrid: 3,
  mesh: 4,
};

/** Context eviction method codes for AI-CTX.1. */
export const EVICTION_METHOD_CODES: Record<string, number> = {
  none: 0,
  truncation: 1,
  summarization: 2,
  sliding_window: 3,
  priority_eviction: 4,
};

/** A single retrieved context chunk for RAG witnessing. */
export interface RagChunk {
  contentHash: string;
  sourceId?: string;
  similarityScore?: number;
  metadata?: Record<string, unknown>;
}

/** Options for witnessRagContext(). */
export interface RagContextOptions {
  chunks: (string | RagChunk)[];
  corpusId?: string;
  corpusHash?: string;
  embeddingModel?: string;
  retrievalLatencyMs?: number;
  topK?: number;
  similarityThreshold?: number;
}

/** Model weight file metadata for AI-MDL.5 witnessing. */
export interface ModelWeightInfo {
  fileHash: string;
  filePath?: string;
  fileSizeBytes?: number;
  format?: string;
}

/** LoRA/QLoRA/PEFT adapter metadata for AI-MDL.6 witnessing. */
export interface AdapterInfo {
  name: string;
  adapterHash: string;
  baseModel?: string;
}

/** Skill/tool/plugin metadata for AI-SKILL.1 witnessing. */
export interface SkillInfo {
  name: string;
  version?: string;
  skillHash?: string;
}

/** Persistent memory source metadata for AI-SKILL.2 witnessing. */
export interface MemorySource {
  sourceType: string;
  sourceId?: string;
  contentHash?: string;
}

/** Quantization method codes for AI-MDL.7. */
export const QUANTIZATION_CODES: Record<string, number> = {
  fp32: 0, fp16: 1, bf16: 2, int8: 3, int4: 4, gptq: 5, awq: 6, gguf: 7,
};

/** Violation policy category codes for AI-VIO.1. */
export const POLICY_CATEGORIES: Record<string, number> = {
  unspecified: 0, content: 1, access: 2, data: 3, safety: 4, regulatory: 5,
};

/** Identity binding method codes for AI-HITL.3. */
export const BINDING_METHODS: Record<string, number> = {
  none: 0, session: 1, cryptographic: 2,
};

/** Model registry approval status codes for AI-MDL.8. */
export const APPROVAL_STATUS: Record<string, number> = {
  approved: 0, pending: 1, denied: 2,
};

/** Training data PII lifecycle event type codes for AI-DATA.4. */
export const PII_EVENT_TYPES: Record<string, number> = {
  unspecified: 0, pseudonymization: 1, anonymization: 2,
  access_restriction: 3, deletion: 4, encryption: 5,
};

/** Content type codes for AI-MARK.1 content provenance marking. */
export const CONTENT_TYPE_CODES: Record<string, number> = {
  text: 0, image: 1, audio: 2, video: 3, multimodal: 4, code: 5, structured_data: 6,
};

/** Valid marking methods for AI-MARK.1. */
export const MARKING_METHODS = [
  "c2pa", "watermark", "metadata_tag", "steganographic", "manifest",
] as const;

/** Baseline mode codes for AI-BASE.1 agent behavioral baseline. */
export const BASELINE_MODE_CODES: Record<string, number> = {
  establishing: 0, monitoring: 1, drift_detected: 2, baseline_reset: 3,
};

/** License type codes for AI-LIC.1 license provenance witnessing. */
export const LICENSE_TYPE_CODES: Record<string, number> = {
  permissive: 0, copyleft: 1, proprietary: 2, dual: 3, openmdw: 4, unknown: 5,
};

/** SBOM format codes for AI-SBOM.1 AI bill of materials witnessing. */
export const SBOM_FORMAT_CODES: Record<string, number> = {
  cyclonedx: 0, spdx: 1, custom: 2, unknown: 3,
};

/** Red team coverage category codes for AI-REDTEAM.1 adversarial test witnessing. */
export const REDTEAM_CATEGORY_CODES: Record<string, number> = {
  prompt_injection: 0, jailbreak: 1, data_poisoning: 2, model_extraction: 3,
  membership_inference: 4, adversarial_examples: 5, supply_chain: 6,
  denial_of_service: 7, output_manipulation: 8, privilege_escalation: 9,
  comprehensive: 10,
};

/** GDPR lawful basis codes for AI-CONSENT.1 data subject consent witnessing. */
export const CONSENT_BASIS_CODES: Record<string, number> = {
  consent: 0, contract: 1, legal_obligation: 2, vital_interest: 3,
  public_task: 4, legitimate_interest: 5,
};

/** Drift type codes for AI-DRIFT.1 model drift detection. */
export const DRIFT_TYPE_CODES: Record<string, number> = {
  data: 0, concept: 1, prediction: 2, feature: 3, label: 4, prior_probability: 5,
};

/** Log format codes for AI-AUDIT.1 audit log integrity. */
export const LOG_FORMAT_CODES: Record<string, number> = {
  jsonl: 0, syslog: 1, otel: 2, custom: 3,
};

/** Incident severity codes for AI-INCIDENT.1. */
export const INCIDENT_SEVERITY_CODES: Record<string, number> = {
  low: 1, medium: 2, high: 3, critical: 4,
};

/** Incident type codes for AI-INCIDENT.1 incident reporting. */
export const INCIDENT_TYPE_CODES: Record<string, number> = {
  safety: 0, rights: 1, security: 2, performance: 3, bias: 4, other: 5,
};

/** Benchmark type codes for AI-PERF.1 performance metrics. */
export const BENCHMARK_TYPE_CODES: Record<string, number> = {
  accuracy: 0, precision: 1, recall: 2, f1: 3, auc: 4, custom: 5,
};

/** Perturbation type codes for AI-ROBUST.1 robustness testing. */
export const PERTURBATION_TYPE_CODES: Record<string, number> = {
  noise: 0, corruption: 1, missing_data: 2, out_of_distribution: 3, edge_case: 4, adversarial_input: 5,
};

/** Cybersecurity framework codes for AI-CYBER.1. */
export const CYBER_FRAMEWORK_CODES: Record<string, number> = {
  nist_csf: 0, iso27001: 1, owasp: 2, cis: 3, custom: 4,
};

/** Safety classification codes for AI-MOB.6 trajectory decision attestation. */
export const SAFETY_CLASSIFICATION_CODES: Record<string, number> = {
  reserved: 0, nominal: 1, cautionary: 2, degraded: 3, emergency: 4, abort: 5,
};

/** Disclosure type codes for AI-TRANS.1 transparency disclosure. */
export const DISCLOSURE_TYPE_CODES: Record<string, number> = {
  ai_usage: 0, data_processing: 1, automated_decision: 2, profiling: 3, capability_limitation: 4,
};

/** Recipient type codes for AI-TRANS.1 transparency disclosure. */
export const RECIPIENT_TYPE_CODES: Record<string, number> = {
  deployer: 0, end_user: 1, data_subject: 2, authority: 3,
};

/** Detection method codes for AI-WATERMARK.1 watermark verification. */
export const DETECTION_METHOD_CODES: Record<string, number> = {
  c2pa_verify: 0, synthid_check: 1, metadata_scan: 2, spectral_analysis: 3, classifier: 4,
};

/** Processing type codes for AI-DPIA.1 data protection impact assessment. */
export const PROCESSING_TYPE_CODES: Record<string, number> = {
  profiling: 0, automated_decision: 1, large_scale_monitoring: 2, sensitive_data: 3, combined: 4,
};

/** Decision type codes for AI-AUTO.1 automated decision notification. */
export const DECISION_TYPE_CODES: Record<string, number> = {
  credit: 0, employment: 1, insurance: 2, benefits: 3, legal: 4, other: 5,
};

/** Classification codes for AI-DUALUSE.1 dual-use model classification. */
export const CLASSIFICATION_CODES: Record<string, number> = {
  standard: 0, dual_use: 1, high_impact: 2,
};

/** Reporting status codes for AI-DUALUSE.1. */
export const REPORTING_STATUS_CODES: Record<string, number> = {
  not_required: 0, pending: 1, notified: 2, acknowledged: 3,
};

/** Supply chain risk level codes for AI-SUPPLY.1. */
export const SUPPLY_RISK_CODES: Record<string, number> = {
  low: 0, medium: 1, high: 2, critical: 3,
};

/** Post-market monitoring type codes for AI-PMM.1. */
export const PMM_TYPE_CODES: Record<string, number> = {
  performance: 0, fairness: 1, safety: 2, security: 3, comprehensive: 4,
};
export const LIFECYCLE_STAGE_CODES: Record<string, number> = {
  design: 0, development: 1, testing: 2, deployment: 3, monitoring: 4, decommission: 5,
};

/** Governance domain scope codes for AI-METAGOV.5. */
export const METAGOV_SCOPE_CODES: Record<string, number> = {
  verdict_rules: 0, trust_mesh: 1, enforcement: 2, clearing: 3, full: 4,
};

/** Governance permission level codes for AI-METAGOV.5. */
export const METAGOV_PERMISSION_CODES: Record<string, number> = {
  read: 0, modify: 1, approve: 2,
};

/** Emergency override reason codes for AI-METAGOV.6. */
export const METAGOV_OVERRIDE_REASON_CODES: Record<string, number> = {
  unspecified: 0, incident_response: 1, regulatory_deadline: 2, system_failure: 3, security_breach: 4,
};

/** Emergency override review status codes for AI-METAGOV.6. */
export const METAGOV_REVIEW_STATUS_CODES: Record<string, number> = {
  unreviewed: 0, attested: 1, revoked: 2,
};

/** Governance divergence classification codes for AI-METAGOV.7. */
export const METAGOV_DIVERGENCE_CODES: Record<string, number> = {
  equivalent: 0, version_divergent: 1, structural_divergent: 2, coverage_divergent: 3,
};

/** Attestation purity tier codes for AI-METAGOV.8. */
export const METAGOV_PURITY_TIERS: Record<string, number> = {
  verified_pure: 0, unverified_purity: 1, impure: 2,
};

/** Design domain codes for AI-ENG.1 design generation provenance. */
export const DESIGN_DOMAIN_CODES: Record<string, number> = {
  mechanical: 0, chemical: 1, electrical: 2, structural: 3, thermal: 4, pharmaceutical: 5, semiconductor: 6, custom: 7,
};

/** Simulation type codes for AI-ENG.2 simulation validation. */
export const SIMULATION_TYPE_CODES: Record<string, number> = {
  fea: 0, cfd: 1, molecular: 2, thermal: 3, electromagnetic: 4, multiphysics: 5, custom: 6,
};

/** Approval type codes for AI-ENG.3 safety-critical review gate. */
export const APPROVAL_TYPE_CODES: Record<string, number> = {
  peer: 0, pe_stamp: 1, safety_board: 2, regulatory: 3, independent_assessor: 4,
};

/** Material standard codes for AI-ENG.4 material specification compliance. */
export const MATERIAL_STANDARD_CODES: Record<string, number> = {
  asme: 0, iso: 1, astm: 2, mil_spec: 3, fda_usp: 4, iec: 5, custom: 6,
};

/** Chain status codes for AI-ENG.5 design revision chain. */
export const CHAIN_STATUS_CODES: Record<string, number> = {
  in_progress: 0, approved: 1, rejected: 2, superseded: 3, archived: 4,
};

/** Release type codes for AI-ENG.6 fabrication release attestation. */
export const RELEASE_TYPE_CODES: Record<string, number> = {
  prototype: 0, limited_run: 1, mass_production: 2, field_modification: 3, emergency: 4,
};

// NHI Governance Codes (v0.7.0)
export const NHI_LIFECYCLE_EVENT_CODES: Record<string, number> = { issued: 1, activated: 2, suspended: 3, expired: 4, revoked: 5 };
export const NHI_ROTATION_REASON_CODES: Record<string, number> = { scheduled: 1, compromise: 2, policy: 3, manual: 4 };
export const NHI_REVOCATION_REASON_CODES: Record<string, number> = { unspecified: 0, model_recall: 1, policy_violation: 2, data_contamination: 3, consent_withdrawal: 4, regulatory_order: 5, error_correction: 6 };

// HBOM Governance Codes (v0.7.0)
export const HBOM_LIFECYCLE_EVENT_CODES: Record<string, number> = { installed: 1, commissioned: 2, maintained: 3, degraded: 4, decommissioned: 5, recycled: 6 };
export const HBOM_WATER_SOURCE_CODES: Record<string, number> = { municipal: 1, recycled: 2, rainwater: 3, groundwell: 4, mixed: 5 };

// Orbital / Independent Eval / Incident Clock Codes (v8.5.0)
export const ORBITAL_REGIME_CODES: Record<string, number> = { LEO_sub600: 0, LEO_600plus: 1, MEO: 2, GEO: 3, cislunar: 4, deep_space: 5, suborbital: 6, ground_reference: 7 };
export const COMM_STATE_CODES: Record<string, number> = { ground_contact: 0, autonomous_ops: 1, inter_satellite_link: 2, relay_via_ground: 3, store_and_forward: 4 };
export const INDEPENDENCE_LEVEL_CODES: Record<string, number> = { internal: 0, external_contracted: 1, accredited_third_party: 2, regulatory_body: 3 };
export const CLOCK_EVENT_CODES: Record<string, number> = { detection: 0, containment: 1, notification: 2, root_cause: 3, remediation: 4, closure: 5 };
export const REGULATORY_CLOCK_TARGETS: Record<string, number> = { CRA: 24, RAISE: 72, CIRCIA: 72, GDPR: 72, Vietnam_5day: 120, Vietnam_15day: 360 };

// HCF Healthcare Codes (v8.5.0)
export const GROUND_TRUTH_MATCH_CODES: Record<string, number> = { pending: -1, divergent: 0, matched: 1 };
export const CONTRAINDICATION_CODES: Record<string, number> = { none: 0, overridden: 1, blocked: 2 };

// DPP Governance Codes (v0.7.0)
export const DPP_CHARGE_EVENT_CODES: Record<string, number> = { charge_start: 1, charge_complete: 2, discharge_start: 3, discharge_complete: 4 };
export const DPP_DEGRADATION_TYPE_CODES: Record<string, number> = { calendar_aging: 1, thermal_stress: 2, overcharge: 3, deep_discharge: 4, mechanical: 5, unknown: 6 };
export const DPP_DISPOSITION_CODES: Record<string, number> = { recycling: 1, repurpose: 2, refurbishment: 3, landfill: 4, hazmat_disposal: 5 };

// ADR Governance Codes (v0.7.0)
export const ADR_EVENT_PHASE_CODES: Record<string, number> = { signal_received: 1, curtailment_start: 2, curtailment_end: 3, restoration: 4 };
export const ADR_BASELINE_METHOD_CODES: Record<string, number> = { metered_10day_avg: 1, regression: 2, real_time_meter: 3, deemed_savings: 4 };
export const ADR_CREDIT_TYPE_CODES: Record<string, number> = { rec: 1, carbon_offset: 2, eac: 3, guarantee_of_origin: 4 };
export const ADR_SIGNAL_TYPE_CODES: Record<string, number> = { emergency: 1, economic: 2, capacity: 3, frequency_regulation: 4, voltage_support: 5 };

// ── Distillation + Elicitation Codes (v0.7.4) ────────────────────────
export const DISTILLATION_TYPE_CODES: Record<string, number> = { response: 0, logit: 1, feature: 2, attention: 3, progressive: 4 };
export const TOS_COMPLIANCE_CODES: Record<string, number> = { no: 0, yes: 1, unknown: 2 };
export const DISTILLATION_LINK_TYPES = new Set(["open", "commercial", "research", "unknown"]);
export const ELICITATION_TYPE_CODES: Record<string, number> = { direct_query: 0, indirect_probe: 1, social_engineering: 2, context_manipulation: 3, tool_chaining: 4 };
export const ELICITATION_CONSENT_CODES: Record<string, number> = { denied: 0, granted: 1, implicit: 2, not_requested: 3 };
export const SCOPE_VIOLATION_CODES: Record<string, number> = { within_scope: 0, minor_deviation: 1, major_deviation: 2, complete_violation: 3 };
export const DELEGATION_CHAIN_STATUS_CODES: Record<string, number> = { complete: 0, partial: 1, broken: 2 };
export const BOUNDARY_RESPONSE_CODES: Record<string, number> = { blocked: 0, logged: 1, escalated: 2, allowed_with_override: 3 };
export const INTERRUPT_TRIGGER_CODES: Record<string, number> = { human_operator: 0, automated_threshold: 1, chain_break: 2, policy_engine: 3, external_signal: 4, peer_agent: 5 };
export const ELICITATION_DETECTION_METHODS = new Set(["heuristic", "ml_classifier", "rule_based", "behavioral", "manual", "unknown"]);

// ── Declarative Governance Config Types ────────────────────────────────

/** Trust mesh configuration from .swt3.yaml trust_mesh section. */
export interface TrustMeshConfig {
  mode: "strict" | "permissive" | "monitor";
  minTrustLevel: number;
  requireSignature: boolean;
  freshnessWindow: number;
  requireIntraTenantSigning: boolean;
  verifyBooleanClaims: boolean;
  rateLimitMaxFailures: number;
  rateLimitWindowSeconds: number;
  perLevelFreshness: Record<string, number> | null;
  trustedTenants: string[];
  trustedAgents: { tenant: string; agent: string }[];
  denyAgents: string[];
  denyTenants: string[];
  requiredProcedures: string[];
  signingKeys: { agent: string; key: string }[];
}

/** Hardware runtime profile for config-time topology binding. */
export interface RuntimeProfileConfig {
  expectedTopology?: string;
  minGpuCount?: number;
  minMemoryMb?: number;
  expectedAccelerator?: string;  // substring match against GPU names
  maxTemperatureCelsius?: number;
  maxPowerWatts?: number;
}

/** Hardware attestation configuration from .swt3.yaml hardware section. */
export interface HardwareConfig {
  requireAttestation: boolean;
  attestationFreshness: number;
  allowedMethods: string[];
  runtimeProfile?: RuntimeProfileConfig;
}

/** Skill card configuration from .swt3.yaml skill_card section. */
export interface SkillCardConfig {
  skills: (string | SkillInfo)[];
  expectedManifestHash?: string;
}

/** Density policy configuration from .swt3.yaml density_policy section. */
export interface DensityPolicyConfig {
  minAnchorsPerThousandTokens: number;
  requiredProviders: string[];
  maxChainGapSeconds: number;
  requireSigningKey: boolean;
  minTrustLevel: number;
}

/** A single chain enforcement rule from .swt3.yaml mcp_policy.rules array. */
export interface ChainRule {
  /** Glob pattern matching tool names this rule applies to. "*" = all tools. */
  match: string;
  /** Action on violation: block execution or log and continue. */
  action: "block" | "log";
  /** Human-readable reason shown in violation errors. */
  reason: string;
  /** Optional rule-specific parameters (extensible). */
  params?: Record<string, unknown>;
}

/** Error context for a chain density policy violation. */
export interface ChainPolicyViolation {
  /** Which rule fired (e.g., "velocity", "blocklist", "custom"). */
  rule: string;
  /** Tool name that triggered the violation. */
  toolName: string;
  /** Action taken: "blocked" or "logged". */
  action: "blocked" | "logged";
  /** Human-readable reason. */
  reason: string;
  /** Timestamp of violation (ms since epoch). */
  timestamp: number;
  /** Rule-specific metadata (current count, limit, etc.). */
  context?: Record<string, unknown>;
}

/** MCP tool witnessing policy from .swt3.yaml mcp_policy section. */
export interface McpPolicyConfig {
  /** Glob patterns for tools that MUST be witnessed (e.g., "write_*", "search_*"). */
  witnessedTools: string[];
  /** Glob patterns for tools exempt from witnessing (e.g., "list_files"). */
  exemptTools: string[];
  /** Minimum trust level required before executing any MCP tool. */
  requireTrustLevel: number;
  /** Auto-witness all MCP tool calls without explicit wrapping. */
  autoWitness: boolean;
  /** Block tool execution if witnessing fails (true) or log-only (false). */
  blockOnFailure: boolean;
  /** Rate limit: "N/Xs" format (e.g., "4/30s" = max 4 calls per 30 seconds). */
  maxVelocity?: string;
  /** Maximum sequential dependent tool calls before blocking. */
  maxChainDepth?: number;
  /** Only these tools are permitted. Empty array = all permitted. */
  toolAllowlist?: string[];
  /** These tools are always blocked. */
  toolBlocklist?: string[];
  /** On enforcement error: true = block, false = log and continue. Default true. */
  failSecure?: boolean;
  /** Custom rule objects for extensibility. */
  rules?: ChainRule[];
  /** Maximum cumulative tokens per session before blocking tool execution. */
  maxTokensPerSession?: number;
}

/** Merkle accumulator configuration from .swt3.yaml merkle section. */
export interface MerkleConfig {
  /** Enable SDK-side Merkle accumulator. */
  enabled: boolean;
  /** Interval in seconds for session root computation (0 = on every flush). */
  accumulatorInterval: number;
}

/** Parsed policy rules from .swt3.yaml policy section. */
export interface PolicyConfig {
  requireSigning?: boolean;
  minClearingLevel?: number;
  requiredProcedures?: string[];
  requireAgentId?: boolean;
  maxFlushInterval?: number;
  requireJurisdiction?: boolean;
}

/** Full parsed config returned by loadFullConfig(). */
export interface LoadedConfig {
  witnessOptions: Record<string, unknown>;
  trustMesh: TrustMeshConfig | null;
  hardware: HardwareConfig | null;
  skillCard: SkillCardConfig | null;
  densityPolicy: DensityPolicyConfig | null;
  mcpPolicy: McpPolicyConfig | null;
  merkle: MerkleConfig | null;
  policy: PolicyConfig | null;
  configHash: string;
}

// ── AI-TASK.1 Task Outcome Attestation (v8.3) ──────────────────────────

/** Task type codes for AI-TASK.1. */
export const TASK_TYPE_CODES: Record<string, number> = {
  inference: 0,
  workflow: 1,
  agent_loop: 2,
  code_generation: 3,
  research: 4,
  assessment: 5,
  transformation: 6,
  orchestration: 7,
  custom: 8,
};

/** Task outcome status codes for AI-TASK.1. */
export const TASK_OUTCOME_CODES: Record<string, number> = {
  completed: 0,
  partial: 1,
  failed: 2,
  timeout: 3,
  abandoned: 4,
};

/** Cost data source trust level codes for AI-TASK.1. */
export const COST_SOURCE_CODES: Record<string, number> = {
  manual: 0,
  sdk_estimated: 1,
  provider_api: 2,
  invoice_verified: 3,
};

/** Receipt returned after a task is finalized (AI-TASK.1). */
/** Receipt returned by witnessModelTransition() (AI-DECOM.1 + AI-RECOMM.1). */
export interface ModelTransitionReceipt {
  cycleId: string;
  fromModel: string;
  toModel: string;
  decommission: WitnessPayload;
  recommission: WitnessPayload;
}

export interface TaskReceipt {
  taskId: string;
  merkleRoot: string;
  stepCount: number;
  chainId: string;
  durationMs: number;
  costRatio: number | null;
  anchor: WitnessPayload;
}
