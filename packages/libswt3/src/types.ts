// ── SWT3 Protocol Types ───────────────────────────────────────────
//
// Zero-dependency type definitions for the SWT3 protocol.
// See SWT3-SPEC-v1.0.md for the full specification.

/** Deployment tier of the witnessed environment. */
export type Tier = "E" | "S" | "H";

/** Infrastructure provider identifier. */
export type Provider = "VULTR" | "AWS" | "AZURE" | "GCP" | "HYBRID" | "ON-PREM";

/** Universal Control Taxonomy — Core codes (required). */
export type UCTCore = "ACC" | "AUD" | "CFG" | "CRY" | "IDN" | "INT" | "NET" | "BCP" | "GOV" | "IRP" | "PHY";

/** Universal Control Taxonomy — Extended codes (optional per implementation). */
export type UCTExtended = "ACQ" | "AI" | "CHG" | "CON" | "DEV" | "EVI" | "FIN" | "HCF" | "HRS" | "MON" | "OT" | "PRI" | "RSK" | "TRN" | "VUL";

/** Universal Control Taxonomy category (UCT Registry v1.0). */
export type UCT = UCTCore | UCTExtended;

/** Compliance verdict. */
export type Verdict = "PASS" | "FAIL" | "INHERITED" | "LAPSED" | "UNKNOWN";

/** The three measurable inputs to a compliance determination. */
export interface Factors {
  procedure_id: string;
  tenant_id: string;
  factor_a: number;
  factor_b: number;
  factor_c: number;
  timestamp_ms: number;
}

/** Parsed components of an SWT3 anchor token. */
export interface AnchorComponents {
  protocol: "SWT3";
  tier: string;
  provider: string;
  uct: string;
  procedure: string;
  verdict: string;
  epoch: number;
  fingerprint: string;
}

/** Parameters for minting a new SWT3 anchor. */
export interface MintParams {
  tier: Tier;
  provider: Provider;
  uct: UCT;
  procedure_id: string;
  tenant_id: string;
  verdict: Verdict;
  factor_a: number;
  factor_b: number;
  factor_c: number;
  /** Millisecond-precision timestamp. If omitted, Date.now() is used. */
  timestamp_ms?: number;
}

/** Result of anchor minting. */
export interface MintResult {
  anchor: string;
  fingerprint: string;
  fingerprint_full: string;
  epoch: number;
  timestamp_ms: number;
  factors: Factors;
}

/** Result of anchor verification. */
export interface VerifyResult {
  verified: boolean;
  status: "CERTIFIED TRUTH" | "TAMPERED" | "INVALID TOKEN" | "MISSING INPUT";
  claimed_fingerprint: string;
  recomputed_fingerprint: string;
  factors?: Factors;
}

/** Enclave integrity summary. */
export interface EnclaveIntegrity {
  total: number;
  verified: number;
  tampered: number;
  enclave_signature: string;
  /** Tamper-evident integrity digest for rollup verification. */
  integrity_digest?: string;
}

/** Internal: proof step (not exported from public API). */
export interface MerkleProofStep {
  hash: string;
  position: "left" | "right";
}

/** Internal: inclusion proof (not exported from public API). */
export interface MerkleProof {
  fingerprint: string;
  leaf_hash: string;
  root: string;
  steps: MerkleProofStep[];
}

/** Canonical JSON transport format for SWT3 evidence (Spec Section 8.1). */
export interface EvidenceFactor {
  swt3_version: "1.0";
  anchor: string;
  factors: Factors;
  verdict: Verdict;
  witnessed_at: string;
  metadata?: Record<string, unknown>;
}

// ── Lifecycle Chains (v6.0) ─────────────────────────────────────────

/** Canonical lifecycle chain stage codes. */
export const LIFECYCLE_CHAIN_STAGES = {
  initiated: 0,
  checkpoint: 1,
  escalated: 2,
  resolved: 3,
  abandoned: 4,
  superseded: 5,
} as const;

/** Valid lifecycle stage name. */
export type LifecycleStage = keyof typeof LIFECYCLE_CHAIN_STAGES;

/** Lifecycle chain metadata carried in observations JSONB (survives all clearing levels). */
export interface LifecycleChainMeta {
  /** Deterministic chain ID: LC- + 16 hex chars. Groups all anchors in a lifecycle. */
  lifecycle_chain_id: string;
  /** 12-char fingerprint of the previous anchor in the chain. */
  lifecycle_parent?: string;
  /** Canonical stage of this anchor within its lifecycle. */
  lifecycle_stage: LifecycleStage;
  /** Chain ID of an escalation target (cross-procedure linking). */
  escalation_chain_id?: string;
}

// ── Trust Propagation (v7.0) ──────────────────────────────────────

/** Agent node in the trust graph, aggregated from witness ledger data. */
export interface TrustNode {
  /** Agent DID (did:web:...) or agent_id slug. */
  agent_did: string;
  /** Total operational transactions (excludes AI-TRUST.* meta-procedures). */
  transaction_count: number;
  /** Transactions with PASS verdict. */
  pass_count: number;
  /** Total revocations issued against this agent. */
  revocation_count: number;
  /** Severity-weighted revocation penalty (sum of per-reason weights). */
  revocation_severity: number;
  /** Epoch ms of most recent operational transaction. */
  last_transaction_ms: number;
  /** Highest clearing level successfully handled without incident. */
  clearing_level_max: number;
  /** Whether this agent holds a valid W3C Verifiable Credential. */
  has_valid_credential: boolean;
  /** Distinct agents transacted with (Sybil resistance). */
  unique_counterparties: number;
  /** Distinct procedure types used (Sybil resistance). */
  procedure_diversity: number;
}

/** Directed trust edge between two agents. */
export interface TrustEdge {
  from: string;
  to: string;
  /** Computed trust score: 0.0 (no trust) to 1.0 (full trust). */
  direct_score: number;
  /** Confidence based on transaction volume. */
  confidence: "low" | "medium" | "high";
  /** Number of operational transactions between these agents. */
  transaction_count: number;
  /** Human-readable basis string. */
  basis: string;
}

/** Result of a trust score computation. */
export interface TrustScore {
  /** Trust score: 0.0 to 1.0. */
  score: number;
  /** Confidence based on evidence volume. */
  confidence: "low" | "medium" | "high";
  /** How the score was derived. */
  path_type: "direct" | "transitive" | "none";
  /** Number of intermediary hops (0 for direct). */
  hops: number;
  /** Human-readable summary of scoring inputs. */
  basis: string;
  /** Recommended clearing level based on score thresholds. */
  recommended_clearing: number;
  /** When this score was computed. */
  computed_at_ms: number;
}

/** Immutable trust assertion record (minted as AI-TRUST.3 anchor). */
export interface TrustAssertion {
  /** Agent DID of the asserter. */
  asserter: string;
  /** Agent DID of the subject being assessed. */
  subject: string;
  /** Computed trust score at time of assertion. */
  score: number;
  /** How the score was derived. */
  path_type: "direct" | "transitive";
  /** Transaction count at time of assertion. */
  transaction_count: number;
  /** Epoch ms when assertion was made. */
  timestamp_ms: number;
}

// ── Hierarchical Milestone Merkle Trees (PPA #34) ──────────────────

/** Domain-separated hash prefixes for the 3-tier milestone Merkle tree (Claim 1g). */
export const MILESTONE_MERKLE_PREFIXES = {
  MILESTONE_LEAF: "SWT3:MILESTONE_LEAF:",
  MILESTONE_NODE: "SWT3:MILESTONE_NODE:",
  PHASE_LEAF: "SWT3:PHASE_LEAF:",
  PHASE_NODE: "SWT3:PHASE_NODE:",
  STRUCTURE_LEAF: "SWT3:STRUCTURE_LEAF:",
  STRUCTURE_NODE: "SWT3:STRUCTURE_NODE:",
} as const;

/** Tier in the hierarchical Merkle tree. */
export type MilestoneTier = "milestone" | "phase" | "structure";

/** Leaf type classification for milestone attestation leaves. */
export type MilestoneLeafType =
  | "attestation"
  | "scope_amendment"
  | "remediation_fail"
  | "remediation_pass"
  | "override"
  | "sensor"
  | "policy_state"
  | "gate_result"
  | "policy_discontinuity";

/** A single leaf in a milestone Merkle tree. */
export interface MilestoneLeaf {
  fingerprint: string;
  leaf_type: MilestoneLeafType;
  procedure_id: string;
  verdict: Verdict;
  timestamp_ms: number;
  clearing_level: number;
  frameworks?: string[];
  process_version?: string;
  sensor_data_hash?: string;
  amendment_ref?: string;
  override_identity_hash?: string;
  override_reason?: string;
  unresolved_fails?: string[];
  milestone_root_at_override?: string;
  gate_status?: "GATE_OPEN" | "GATE_BLOCKED";
  milestone_root_hash?: string;
  authorized_parties?: string[];
}

/** Status of a milestone within a phase. */
export type MilestoneStatus = "open" | "closed" | "gated" | "overridden";

/** Status of a phase within a structure. */
export type PhaseStatus = "pending" | "active" | "complete" | "overridden";

/** Definition of a milestone (collection of attestation leaves). */
export interface MilestoneDefinition {
  milestone_id: string;
  name: string;
  required_procedures: string[];
  status: MilestoneStatus;
  milestone_root: string;
  leaves: MilestoneLeaf[];
  scope_amendments: ScopeAmendment[];
  min_attestation_count: number;
  created_at_ms: number;
  closed_at_ms?: number;
}

/** Definition of a phase (collection of milestones). */
export interface PhaseDefinition {
  phase_id: string;
  name: string;
  sequence: number;
  milestone_ids: string[];
  status: PhaseStatus;
  phase_root: string;
  min_clearing_level: number;
  required_framework?: string;
  process_version?: string;
}

/** Definition of a structure (top-level container of phases). */
export interface StructureDefinition {
  structure_id: string;
  tenant_id: string;
  name: string;
  domain: string;
  phase_ids: string[];
  structure_root: string;
  intermediate_interval_ms: number;
}

/** Boundary marker between tiers in a multi-tier proof (Claim 6). */
export interface TierBoundary {
  from_tier: MilestoneTier;
  to_tier: MilestoneTier;
  transition_hash: string;
}

/** Multi-tier inclusion proof spanning all 3 tiers (Claim 6). */
export interface MultiTierProof {
  fingerprint: string;
  leaf_hash: string;
  milestone_steps: MerkleProofStep[];
  milestone_root: string;
  phase_steps: MerkleProofStep[];
  phase_root: string;
  structure_steps: MerkleProofStep[];
  structure_root: string;
  boundaries: TierBoundary[];
  total_steps: number;
}

/** Result of a phase-gate evaluation (Claim 2). */
export interface PhaseGateResult {
  passed: boolean;
  failing_milestones: string[];
  unresolved_fails: Array<{ milestone_id: string; procedure_id: string; fingerprint: string }>;
  missing_procedures: Array<{ milestone_id: string; procedure_id: string }>;
  below_min_count: Array<{ milestone_id: string; required: number; actual: number }>;
  override_active: boolean;
  override_fingerprint?: string;
  gate_attestation: MilestoneLeaf;
}

/** Scope amendment record (Claim 3). */
export interface ScopeAmendment {
  amendment_ref: string;
  procedures_added: string[];
  procedures_removed: string[];
  authorized_by: string;
  authorized_at_ms: number;
}

/** Result of cross-phase consistency check (Claim 8). */
export interface ConsistencyCheckResult {
  passed: boolean;
  clearing_level_monotonic: boolean;
  framework_consistent: boolean;
  process_version_consistent: boolean;
  violations: Array<{
    type: "clearing_level_decrease" | "framework_mismatch" | "version_mismatch";
    phase_id: string;
    detail: string;
  }>;
  discontinuity_attestations: MilestoneLeaf[];
}
