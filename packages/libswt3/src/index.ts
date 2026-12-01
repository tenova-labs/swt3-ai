// ── libswt3 — SWT3 Protocol Reference Implementation ──────────────
//
// Sovereign Witness Traceability Protocol v1.0
// Provenance → Verification → Clearing
// Zero-dependency, open-source, auditor-verifiable.
//
// See SWT3-SPEC-v1.0.md for the full protocol specification.
//
// Copyright (c) 2026 Tenable Nova LLC — Apache 2.0 — Patent pending

export { mintAnchor, parseAnchor, extractFingerprint } from "./anchor.js";
export {
  generateFingerprint,
  generateFingerprintFull,
  sha256,
  computeEnclaveSignature,
  buildFingerprintInput,
  FINGERPRINT_LENGTH,
} from "./fingerprint.js";
export { verifyAnchor, verifyEnclave } from "./verify.js";
export {
  generateLifecycleChainId,
  isLifecycleChainId,
  validateLifecycleStage,
  isTerminalStage,
  isValidFingerprint,
} from "./lifecycle.js";
export {
  computeDirectTrust,
  computeTransitiveTrust,
  buildTrustScore,
  buildNoTrust,
  trustToClearingLevel,
  computeConfidence,
  trustAssertionFingerprint,
  isOperationalProcedure,
  REVOCATION_SEVERITY,
  DEFAULT_DECAY_FACTOR,
} from "./trust-graph.js";
export {
  hashMilestoneLeaf,
  hashMilestoneNode,
  hashPhaseLeaf,
  hashPhaseNode,
  hashStructureLeaf,
  hashStructureNode,
  generateMilestoneId,
  generatePhaseId,
  generateStructureId,
  computeMilestoneRoot,
  computePhaseRoot,
  computeStructureRoot,
  getTerminalVerdict,
  getMultiTierProof,
  verifyMultiTierProof,
  computeIntermediateStructureRoot,
  anchorIntermediateRoot,
  createScopeAmendmentLeaf,
  computeSensorFingerprint,
  createSensorLeaf,
  createPolicyStateLeaf,
} from "./milestone-merkle.js";
export {
  checkPhaseGate,
  createGateAttestationLeaf,
  createOverrideLeaf,
  applyScopeAmendments,
  checkCrossPhaseConsistency,
} from "./phase-gate.js";
export type {
  Tier,
  Provider,
  UCT,
  Verdict,
  Factors,
  AnchorComponents,
  MintParams,
  MintResult,
  VerifyResult,
  EnclaveIntegrity,
  EvidenceFactor,
  LifecycleStage,
  LifecycleChainMeta,
  TrustNode,
  TrustEdge,
  TrustScore,
  TrustAssertion,
  MilestoneTier,
  MilestoneLeafType,
  MilestoneLeaf,
  MilestoneStatus,
  PhaseStatus,
  MilestoneDefinition,
  PhaseDefinition,
  StructureDefinition,
  TierBoundary,
  MultiTierProof,
  PhaseGateResult,
  ScopeAmendment,
  ConsistencyCheckResult,
} from "./types.js";
export { LIFECYCLE_CHAIN_STAGES, MILESTONE_MERKLE_PREFIXES } from "./types.js";
