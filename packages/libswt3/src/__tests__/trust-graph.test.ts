// ── SWT3 Trust Propagation Engine — Test Suite ────────────────────
//
// Validates trust scoring, Sybil resistance, revocation severity,
// transitive decay, negative propagation, and clearing level mapping.
// Uses Node.js built-in test runner (zero dependencies).

import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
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
} from "../trust-graph.js";

import type { TrustNode, TrustEdge, TrustAssertion } from "../types.js";

// ── Test Helpers ─────────────────────────────────────────────────

const NOW = 1790000000000; // fixed reference time

function makeNode(overrides: Partial<TrustNode> = {}): TrustNode {
  return {
    agent_did: "did:web:agent-test.example.com",
    transaction_count: 100,
    pass_count: 98,
    revocation_count: 0,
    revocation_severity: 0,
    last_transaction_ms: NOW - 3600_000, // 1 hour ago
    clearing_level_max: 2,
    has_valid_credential: false,
    unique_counterparties: 5,
    procedure_diversity: 4,
    ...overrides,
  };
}

function makeEdge(overrides: Partial<TrustEdge> = {}): TrustEdge {
  return {
    from: "did:web:agent-a.example.com",
    to: "did:web:agent-b.example.com",
    direct_score: 0.9,
    confidence: "high",
    transaction_count: 500,
    basis: "test edge",
    ...overrides,
  };
}

// ── 1. Determinism ───────────────────────────────────────────────

describe("computeDirectTrust", () => {
  it("is deterministic (same inputs = same score)", () => {
    const node = makeNode();
    const edge1 = computeDirectTrust(node, NOW);
    const edge2 = computeDirectTrust(node, NOW);
    assert.equal(edge1.direct_score, edge2.direct_score);
    assert.equal(edge1.confidence, edge2.confidence);
    assert.equal(edge1.basis, edge2.basis);
  });

  // ── 2. Perfect Agent ──────────────────────────────────────────

  it("scores a perfect high-volume agent above 0.9", () => {
    const node = makeNode({
      transaction_count: 1000,
      pass_count: 998,
      revocation_count: 0,
      revocation_severity: 0,
      has_valid_credential: true,
      unique_counterparties: 15,
      procedure_diversity: 8,
    });
    const edge = computeDirectTrust(node, NOW);
    assert.ok(edge.direct_score >= 0.9, `Expected >= 0.9, got ${edge.direct_score}`);
    assert.equal(edge.confidence, "high");
  });

  // ── 3. Bad Agent ──────────────────────────────────────────────

  it("scores a bad agent with policy violations near zero", () => {
    const severity =
      3 * REVOCATION_SEVERITY["policy_violation"]; // 3 * 0.25 = 0.75
    const node = makeNode({
      transaction_count: 10,
      pass_count: 5,
      revocation_count: 3,
      revocation_severity: severity,
      unique_counterparties: 4,
      procedure_diversity: 3,
    });
    const edge = computeDirectTrust(node, NOW);
    assert.ok(edge.direct_score <= 0.1, `Expected <= 0.1, got ${edge.direct_score}`);
  });

  // ── 4. Stale Agent ────────────────────────────────────────────

  it("decays score for agents inactive for 11 months", () => {
    const elevenMonthsMs = 330 * 24 * 60 * 60 * 1000;
    const freshNode = makeNode({ last_transaction_ms: NOW - 3600_000 });
    const staleNode = makeNode({ last_transaction_ms: NOW - elevenMonthsMs });

    const freshEdge = computeDirectTrust(freshNode, NOW);
    const staleEdge = computeDirectTrust(staleNode, NOW);

    assert.ok(
      staleEdge.direct_score < freshEdge.direct_score,
      `Stale ${staleEdge.direct_score} should be < fresh ${freshEdge.direct_score}`,
    );
  });

  // ── 5. Cold Start (Bayesian) ──────────────────────────────────

  it("gives a cold start agent a score of 0.5", () => {
    const node = makeNode({
      transaction_count: 0,
      pass_count: 0,
      revocation_count: 0,
      revocation_severity: 0,
      last_transaction_ms: NOW,
      unique_counterparties: 0,
      procedure_diversity: 0,
    });
    const edge = computeDirectTrust(node, NOW);
    // Bayesian prior: 2.5/5 = 0.5, capped by Sybil at 0.5 (below 0.6)
    assert.ok(edge.direct_score === 0.5, `Expected 0.5, got ${edge.direct_score}`);
  });

  // ── 6. Sybil Resistance: Counterparties ───────────────────────

  it("caps score at 0.6 when counterparty count is below threshold", () => {
    const node = makeNode({
      transaction_count: 1000,
      pass_count: 998,
      unique_counterparties: 2, // below MIN_COUNTERPARTIES (3)
      procedure_diversity: 5,
    });
    const edge = computeDirectTrust(node, NOW);
    assert.ok(edge.direct_score <= 0.6, `Expected <= 0.6, got ${edge.direct_score}`);
  });

  // ── 7. Sybil Resistance: Procedure Diversity ─────────────────

  it("caps score at 0.6 when procedure diversity is below threshold", () => {
    const node = makeNode({
      transaction_count: 1000,
      pass_count: 998,
      unique_counterparties: 10,
      procedure_diversity: 1, // below MIN_PROCEDURE_TYPES (2)
    });
    const edge = computeDirectTrust(node, NOW);
    assert.ok(edge.direct_score <= 0.6, `Expected <= 0.6, got ${edge.direct_score}`);
  });

  // ── 10. Revocation Severity ───────────────────────────────────

  it("penalizes regulatory_order more than error_correction", () => {
    const mildNode = makeNode({
      revocation_count: 1,
      revocation_severity: REVOCATION_SEVERITY["error_correction"],
    });
    const severeNode = makeNode({
      revocation_count: 1,
      revocation_severity: REVOCATION_SEVERITY["regulatory_order"],
    });
    const mildEdge = computeDirectTrust(mildNode, NOW);
    const severeEdge = computeDirectTrust(severeNode, NOW);
    assert.ok(
      mildEdge.direct_score > severeEdge.direct_score,
      `Mild ${mildEdge.direct_score} should be > severe ${severeEdge.direct_score}`,
    );
  });

  // ── 12. Credential Bonus ──────────────────────────────────────

  it("gives +0.05 bonus for valid credential holders", () => {
    const withoutVC = makeNode({ has_valid_credential: false });
    const withVC = makeNode({ has_valid_credential: true });
    const edgeWithout = computeDirectTrust(withoutVC, NOW);
    const edgeWith = computeDirectTrust(withVC, NOW);
    const diff = edgeWith.direct_score - edgeWithout.direct_score;
    assert.ok(
      diff > 0 && diff <= 0.05,
      `Expected positive bonus up to 0.05, got ${diff}`,
    );
  });

  // ── Score bounds ──────────────────────────────────────────────

  it("never returns a score below 0 or above 1", () => {
    // Extreme bad case
    const terribleNode = makeNode({
      transaction_count: 5,
      pass_count: 0,
      revocation_count: 10,
      revocation_severity: 10 * REVOCATION_SEVERITY["regulatory_order"],
      unique_counterparties: 10,
      procedure_diversity: 5,
    });
    const edge = computeDirectTrust(terribleNode, NOW);
    assert.ok(edge.direct_score >= 0, `Score should be >= 0, got ${edge.direct_score}`);
    assert.ok(edge.direct_score <= 1, `Score should be <= 1, got ${edge.direct_score}`);
  });
});

// ── 8. Transitive Trust ─────────────────────────────────────────

describe("computeTransitiveTrust", () => {
  it("applies decay factor to transitive score", () => {
    const edgeAB = makeEdge({ direct_score: 0.9 });
    const edgeBC = makeEdge({ direct_score: 0.9, to: "did:web:agent-c.example.com" });
    const result = computeTransitiveTrust(edgeAB, edgeBC, false);
    const expected = Math.round(0.9 * 0.9 * DEFAULT_DECAY_FACTOR * 1000) / 1000;
    assert.equal(result.direct_score, expected);
    assert.equal(result.from, edgeAB.from);
    assert.equal(result.to, edgeBC.to);
  });

  // ── 9. Negative Propagation ─────────────────────────────────

  it("returns zero when intermediary has revoked target", () => {
    const edgeAB = makeEdge({ direct_score: 0.95 });
    const edgeBC = makeEdge({ direct_score: 0.9, to: "did:web:agent-c.example.com" });
    const result = computeTransitiveTrust(edgeAB, edgeBC, true);
    assert.equal(result.direct_score, 0);
    assert.ok(result.basis.includes("blocked"));
    assert.equal(result.confidence, "low");
  });

  it("accepts custom decay factor", () => {
    const edgeAB = makeEdge({ direct_score: 0.8 });
    const edgeBC = makeEdge({ direct_score: 0.8 });
    const result = computeTransitiveTrust(edgeAB, edgeBC, false, 0.5);
    const expected = Math.round(0.8 * 0.8 * 0.5 * 1000) / 1000;
    assert.equal(result.direct_score, expected);
  });

  it("uses lower confidence of the two edges", () => {
    const edgeAB = makeEdge({ confidence: "high" });
    const edgeBC = makeEdge({ confidence: "low" });
    const result = computeTransitiveTrust(edgeAB, edgeBC, false);
    assert.equal(result.confidence, "low");
  });
});

// ── 11. Clearing Level Mapping ──────────────────────────────────

describe("trustToClearingLevel", () => {
  it("maps score 0.0-0.29 to L0", () => {
    assert.equal(trustToClearingLevel(0), 0);
    assert.equal(trustToClearingLevel(0.29), 0);
  });

  it("maps score 0.3-0.59 to L1", () => {
    assert.equal(trustToClearingLevel(0.3), 1);
    assert.equal(trustToClearingLevel(0.59), 1);
  });

  it("maps score 0.6-0.84 to L2", () => {
    assert.equal(trustToClearingLevel(0.6), 2);
    assert.equal(trustToClearingLevel(0.84), 2);
  });

  it("maps score 0.85-1.0 to L3", () => {
    assert.equal(trustToClearingLevel(0.85), 3);
    assert.equal(trustToClearingLevel(1.0), 3);
  });
});

// ── Confidence ──────────────────────────────────────────────────

describe("computeConfidence", () => {
  it("returns low for < 10 transactions", () => {
    assert.equal(computeConfidence(0), "low");
    assert.equal(computeConfidence(9), "low");
  });

  it("returns medium for 10-99 transactions", () => {
    assert.equal(computeConfidence(10), "medium");
    assert.equal(computeConfidence(99), "medium");
  });

  it("returns high for 100+ transactions", () => {
    assert.equal(computeConfidence(100), "high");
    assert.equal(computeConfidence(10000), "high");
  });
});

// ── 13. Trust Assertion Fingerprint ─────────────────────────────

describe("trustAssertionFingerprint", () => {
  it("produces a deterministic 12-char hex fingerprint", () => {
    const assertion: TrustAssertion = {
      asserter: "did:web:agent-a.example.com",
      subject: "did:web:agent-b.example.com",
      score: 0.94,
      path_type: "direct",
      transaction_count: 847,
      timestamp_ms: 1790000000000,
    };
    const fp1 = trustAssertionFingerprint(assertion);
    const fp2 = trustAssertionFingerprint(assertion);
    assert.equal(fp1, fp2);
    assert.equal(fp1.length, 12);
    assert.match(fp1, /^[0-9a-f]{12}$/);
  });

  it("produces different fingerprints for different assertions", () => {
    const a1: TrustAssertion = {
      asserter: "did:web:agent-a.example.com",
      subject: "did:web:agent-b.example.com",
      score: 0.94,
      path_type: "direct",
      transaction_count: 847,
      timestamp_ms: 1790000000000,
    };
    const a2: TrustAssertion = {
      ...a1,
      score: 0.5, // different score
    };
    assert.notEqual(
      trustAssertionFingerprint(a1),
      trustAssertionFingerprint(a2),
    );
  });

  it("uses integer score representation for cross-language parity", () => {
    // 0.94 * 1000 = 940, 0.941 * 1000 = 941 -- must differ
    const a1: TrustAssertion = {
      asserter: "a", subject: "b", score: 0.94,
      path_type: "direct", transaction_count: 100, timestamp_ms: NOW,
    };
    const a2: TrustAssertion = { ...a1, score: 0.941 };
    // 940 vs 941 -- different integers, different fingerprints
    assert.notEqual(
      trustAssertionFingerprint(a1),
      trustAssertionFingerprint(a2),
    );
  });
});

// ── 14. Operational Procedure Filter ────────────────────────────

describe("isOperationalProcedure", () => {
  it("excludes AI-TRUST.* procedures", () => {
    assert.equal(isOperationalProcedure("AI-TRUST.1"), false);
    assert.equal(isOperationalProcedure("AI-TRUST.2"), false);
    assert.equal(isOperationalProcedure("AI-TRUST.3"), false);
  });

  it("includes operational procedures", () => {
    assert.equal(isOperationalProcedure("AI-INF.1"), true);
    assert.equal(isOperationalProcedure("AI-TOOL.1"), true);
    assert.equal(isOperationalProcedure("AI-RAG.1"), true);
    assert.equal(isOperationalProcedure("AI-GRD.1"), true);
    assert.equal(isOperationalProcedure("AI-REV.1"), true);
    assert.equal(isOperationalProcedure("AI-ID.1"), true);
  });
});

// ── buildTrustScore / buildNoTrust ──────────────────────────────

describe("buildTrustScore", () => {
  it("builds a complete TrustScore from an edge", () => {
    const edge = makeEdge({ direct_score: 0.87 });
    const ts = buildTrustScore(edge, "direct", 0, NOW);
    assert.equal(ts.score, 0.87);
    assert.equal(ts.path_type, "direct");
    assert.equal(ts.hops, 0);
    assert.equal(ts.recommended_clearing, 3);
    assert.equal(ts.computed_at_ms, NOW);
  });
});

describe("buildNoTrust", () => {
  it("returns zero score with no-relationship basis", () => {
    const ts = buildNoTrust(NOW);
    assert.equal(ts.score, 0);
    assert.equal(ts.path_type, "none");
    assert.equal(ts.recommended_clearing, 0);
    assert.equal(ts.basis, "no transaction history");
  });
});
