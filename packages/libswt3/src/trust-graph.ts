// ── SWT3 Trust Propagation Engine ──────────────────────────────────
//
// Deterministic trust scoring from witness anchor history.
// Zero dependencies. Pure functions. Auditor-verifiable.
//
// Scores are computed from operational transaction data in the
// sovereign witness ledger. Trust assertions (AI-TRUST.3) are
// excluded from scoring to prevent feedback loops.
//
// Spec reference: SWT3-SPEC-v1.0.md, Section 9 (Trust Propagation)
//
// Copyright (c) 2026 Tenable Nova LLC -- Apache 2.0 -- Patent pending

import { sha256 } from "./fingerprint.js";
import type { TrustNode, TrustEdge, TrustScore, TrustAssertion } from "./types.js";

// ── Constants ─────────────────────────────────────────────────────

/** Domain separation prefix for trust operations. */
const TRUST_PREFIX = "SWT3:TRUST:";

/** Bayesian prior: assume 50% reliability with 5 pseudo-observations. */
const BAYESIAN_PRIOR_SUCCESSES = 2.5;
const BAYESIAN_PRIOR_TOTAL = 5;

/** Sybil resistance thresholds. */
const MIN_COUNTERPARTIES = 3;
const MIN_PROCEDURE_TYPES = 2;
const SYBIL_CAP = 0.6;

/** Recency decay: score decays 30% over 1 year of inactivity. */
const RECENCY_DECAY_MAX = 0.3;
const RECENCY_DECAY_WINDOW_MS = 365 * 24 * 60 * 60 * 1000;

/** Default transitive trust decay factor (configurable, not protocol-locked). */
export const DEFAULT_DECAY_FACTOR = 0.7;

/** Clearing level weights: higher-stakes transactions carry more signal. */
const CLEARING_WEIGHTS: Record<number, number> = {
  0: 1.0,
  1: 1.5,
  2: 2.0,
  3: 3.0,
};

/** Clearing level thresholds derived from trust scores. */
const CLEARING_THRESHOLDS = [0.3, 0.6, 0.85] as const;

/** Credential bonus for agents holding a valid W3C VC. */
const CREDENTIAL_BONUS = 0.05;

/**
 * Revocation severity weights by reason code.
 * Lower values = benign corrections. Higher values = serious violations.
 */
export const REVOCATION_SEVERITY: Record<string, number> = {
  error_correction: 0.05,
  unspecified: 0.10,
  consent_withdrawal: 0.10,
  model_recall: 0.15,
  data_contamination: 0.20,
  policy_violation: 0.25,
  regulatory_order: 0.30,
};

// ── Helpers ───────────────────────────────────────────────────────

/**
 * Returns true if a procedure ID represents an operational transaction
 * (not a trust meta-procedure). Trust assertions (AI-TRUST.*) are
 * excluded from scoring to prevent feedback loops.
 */
export function isOperationalProcedure(procedureId: string): boolean {
  return !procedureId.startsWith("AI-TRUST.");
}

/**
 * Compute confidence level from transaction volume.
 * <10 = low, 10-100 = medium, 100+ = high.
 */
export function computeConfidence(
  txnCount: number,
): "low" | "medium" | "high" {
  if (txnCount >= 100) return "high";
  if (txnCount >= 10) return "medium";
  return "low";
}

/**
 * Map a trust score to a recommended clearing level.
 * 0.0-0.3 = L0, 0.3-0.6 = L1, 0.6-0.85 = L2, 0.85+ = L3.
 */
export function trustToClearingLevel(score: number): number {
  if (score >= CLEARING_THRESHOLDS[2]) return 3;
  if (score >= CLEARING_THRESHOLDS[1]) return 2;
  if (score >= CLEARING_THRESHOLDS[0]) return 1;
  return 0;
}

/**
 * Clamp a value to [min, max].
 */
function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

/**
 * Format a human-readable basis string from node data.
 */
function formatBasis(node: TrustNode, ageDays: number): string {
  const parts: string[] = [];
  parts.push(`${node.transaction_count} txns`);
  parts.push(`${node.revocation_count} revocation${node.revocation_count !== 1 ? "s" : ""}`);
  if (ageDays >= 30) {
    const months = Math.floor(ageDays / 30);
    parts.push(`${months}mo history`);
  } else {
    parts.push(`${Math.floor(ageDays)}d history`);
  }
  parts.push(`${node.unique_counterparties} counterpart${node.unique_counterparties !== 1 ? "ies" : "y"}`);
  return parts.join(", ");
}

// ── Core Scoring ──────────────────────────────────────────────────

/**
 * Compute direct trust score from a TrustNode's transaction history.
 *
 * The formula applies:
 * 1. Bayesian smoothing (cold start = 0.5)
 * 2. Recency decay (30% loss over 1 year of inactivity)
 * 3. Severity-weighted revocation penalties
 * 4. Credential bonus (+5% for valid VC holders)
 * 5. Sybil resistance cap (0.6 max if diversity thresholds not met)
 */
export function computeDirectTrust(
  node: TrustNode,
  nowMs: number,
): TrustEdge {
  // Step 1: Bayesian-smoothed pass rate
  const smoothedPassRate =
    (node.pass_count + BAYESIAN_PRIOR_SUCCESSES) /
    (node.transaction_count + BAYESIAN_PRIOR_TOTAL);

  // Step 2: Recency decay
  const ageMs = Math.max(0, nowMs - node.last_transaction_ms);
  const ageFraction = Math.min(ageMs / RECENCY_DECAY_WINDOW_MS, 1);
  const recency = 1 - ageFraction * RECENCY_DECAY_MAX;

  // Step 3: Severity-weighted revocation penalty
  const revocationPenalty = node.revocation_severity;

  // Step 4: Credential bonus
  const credBonus = node.has_valid_credential ? CREDENTIAL_BONUS : 0;

  // Step 5: Sybil resistance diversity gate
  const diversityMet =
    node.unique_counterparties >= MIN_COUNTERPARTIES &&
    node.procedure_diversity >= MIN_PROCEDURE_TYPES;
  const diversityCap = diversityMet ? 1.0 : SYBIL_CAP;

  // Final score
  const rawScore = smoothedPassRate * recency - revocationPenalty + credBonus;
  const finalScore = clamp(Math.min(rawScore, diversityCap), 0, 1);

  const ageDays = ageMs / (24 * 60 * 60 * 1000);

  return {
    from: "", // caller sets context
    to: node.agent_did,
    direct_score: Math.round(finalScore * 1000) / 1000, // 3 decimal places
    confidence: computeConfidence(node.transaction_count),
    transaction_count: node.transaction_count,
    basis: formatBasis(node, ageDays),
  };
}

/**
 * Compute transitive trust with decay and negative propagation.
 *
 * If the intermediary (B) has revoked the target (C), the transitive
 * path returns zero regardless of individual scores.
 *
 * transitive_score = score_a_b * score_b_c * decay_factor
 */
export function computeTransitiveTrust(
  edgeAB: TrustEdge,
  edgeBC: TrustEdge,
  bRevokedC: boolean,
  decayFactor: number = DEFAULT_DECAY_FACTOR,
): TrustEdge {
  // Negative propagation: intermediary revoked target = zero trust
  if (bRevokedC) {
    return {
      from: edgeAB.from,
      to: edgeBC.to,
      direct_score: 0,
      confidence: "low",
      transaction_count: 0,
      basis: `blocked: intermediary ${edgeAB.to} revoked ${edgeBC.to}`,
    };
  }

  const transitiveScore = edgeAB.direct_score * edgeBC.direct_score * decayFactor;
  const score = Math.round(clamp(transitiveScore, 0, 1) * 1000) / 1000;

  // Confidence is the lower of the two edges
  const confRank = { low: 0, medium: 1, high: 2 } as const;
  const minConf = confRank[edgeAB.confidence] <= confRank[edgeBC.confidence]
    ? edgeAB.confidence
    : edgeBC.confidence;

  return {
    from: edgeAB.from,
    to: edgeBC.to,
    direct_score: score,
    confidence: minConf,
    transaction_count: Math.min(edgeAB.transaction_count, edgeBC.transaction_count),
    basis: `transitive via ${edgeAB.to}: ${edgeAB.direct_score} * ${edgeBC.direct_score} * ${decayFactor}`,
  };
}

/**
 * Build a full TrustScore result from a TrustEdge.
 */
export function buildTrustScore(
  edge: TrustEdge,
  pathType: "direct" | "transitive" | "none",
  hops: number,
  nowMs: number,
): TrustScore {
  return {
    score: edge.direct_score,
    confidence: edge.confidence,
    path_type: pathType,
    hops,
    basis: edge.basis,
    recommended_clearing: trustToClearingLevel(edge.direct_score),
    computed_at_ms: nowMs,
  };
}

/**
 * Build a TrustScore for the "no relationship" case.
 */
export function buildNoTrust(nowMs: number): TrustScore {
  return {
    score: 0,
    confidence: "low",
    path_type: "none",
    hops: 0,
    basis: "no transaction history",
    recommended_clearing: 0,
    computed_at_ms: nowMs,
  };
}

// ── Trust Assertion Fingerprint ───────────────────────────────────

/**
 * Generate a deterministic, domain-separated fingerprint for a trust assertion.
 *
 * Format: SHA256("SWT3:TRUST:{asserter}:{subject}:{score_int}:{txn_count}:{ts_ms}")[0:12]
 *
 * The score is stored as an integer (score * 1000) for deterministic
 * cross-language hashing (no floating point representation issues).
 */
export function trustAssertionFingerprint(assertion: TrustAssertion): string {
  const scoreInt = Math.round(assertion.score * 1000);
  const input = [
    TRUST_PREFIX + assertion.asserter,
    assertion.subject,
    String(scoreInt),
    String(assertion.transaction_count),
    String(assertion.timestamp_ms),
  ].join(":");
  return sha256(input).slice(0, 12);
}
