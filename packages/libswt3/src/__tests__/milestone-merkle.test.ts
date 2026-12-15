// ── Milestone Merkle Test Suite ───────────────────────────────────
//
// ~50 tests covering hierarchical milestone Merkle trees.
// Uses Node.js built-in test runner (zero dependencies).

import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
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
  createScopeAmendmentLeaf,
  computeSensorFingerprint,
  createSensorLeaf,
  createPolicyStateLeaf,
} from "../milestone-merkle.js";

import { getMerkleRoot } from "../merkle.js";
import type { MilestoneLeaf, MilestoneDefinition, ScopeAmendment } from "../types.js";

// ── Helpers ──────────────────────────────────────────────────────

function makeLeaf(overrides: Partial<MilestoneLeaf> & { fingerprint: string }): MilestoneLeaf {
  return {
    leaf_type: "attestation",
    procedure_id: "TEST-1",
    verdict: "PASS",
    timestamp_ms: 1700000000000,
    clearing_level: 1,
    ...overrides,
  };
}

function makeMilestone(overrides: Partial<MilestoneDefinition> & { milestone_id: string; leaves: MilestoneLeaf[] }): MilestoneDefinition {
  return {
    name: "Test Milestone",
    required_procedures: [],
    status: "open",
    milestone_root: "",
    scope_amendments: [],
    min_attestation_count: 1,
    created_at_ms: 1700000000000,
    ...overrides,
  };
}

// ── Tier Hashing Tests (8) ───────────────────────────────────────

describe("Tier-specific hashing (Claim 1 c/e/f/g)", () => {
  const INPUT = "abc123def456";

  it("hashMilestoneLeaf produces 64-char hex", () => {
    const h = hashMilestoneLeaf(INPUT);
    assert.equal(h.length, 64);
    assert.match(h, /^[0-9a-f]{64}$/);
  });

  it("hashMilestoneNode produces 64-char hex", () => {
    const h = hashMilestoneNode("aaa", "bbb");
    assert.equal(h.length, 64);
  });

  it("milestone leaf != phase leaf for same input", () => {
    assert.notEqual(hashMilestoneLeaf(INPUT), hashPhaseLeaf(INPUT));
  });

  it("phase leaf != structure leaf for same input", () => {
    assert.notEqual(hashPhaseLeaf(INPUT), hashStructureLeaf(INPUT));
  });

  it("milestone leaf != structure leaf for same input", () => {
    assert.notEqual(hashMilestoneLeaf(INPUT), hashStructureLeaf(INPUT));
  });

  it("milestone node != phase node for same children", () => {
    assert.notEqual(hashMilestoneNode("a", "b"), hashPhaseNode("a", "b"));
  });

  it("node hash differs from leaf hash at same tier", () => {
    // hashMilestoneLeaf("a:b") != hashMilestoneNode("a", "b")
    assert.notEqual(hashMilestoneLeaf("a:b"), hashMilestoneNode("a", "b"));
  });

  it("all 6 functions produce distinct results for same input pair", () => {
    const results = new Set([
      hashMilestoneLeaf(INPUT),
      hashPhaseLeaf(INPUT),
      hashStructureLeaf(INPUT),
      hashMilestoneNode(INPUT, INPUT),
      hashPhaseNode(INPUT, INPUT),
      hashStructureNode(INPUT, INPUT),
    ]);
    assert.equal(results.size, 6);
  });
});

// ── ID Generation Tests (6) ─────────────────────────────────────

describe("ID generation", () => {
  it("generateMilestoneId has MS- prefix + 16 hex", () => {
    const id = generateMilestoneId("ST-abc", "phase1", "milestone1", 1700000000000);
    assert.match(id, /^MS-[0-9a-f]{16}$/);
  });

  it("generatePhaseId has PH- prefix + 16 hex", () => {
    const id = generatePhaseId("ST-abc", "phase1", 1, 1700000000000);
    assert.match(id, /^PH-[0-9a-f]{16}$/);
  });

  it("generateStructureId has ST- prefix + 16 hex", () => {
    const id = generateStructureId("TENANT_1", "Building Alpha", 1700000000000);
    assert.match(id, /^ST-[0-9a-f]{16}$/);
  });

  it("IDs are deterministic", () => {
    const a = generateMilestoneId("ST-x", "p", "m", 1000);
    const b = generateMilestoneId("ST-x", "p", "m", 1000);
    assert.equal(a, b);
  });

  it("different inputs produce different IDs", () => {
    const a = generateMilestoneId("ST-x", "p", "m1", 1000);
    const b = generateMilestoneId("ST-x", "p", "m2", 1000);
    assert.notEqual(a, b);
  });

  it("different timestamps produce different IDs", () => {
    const a = generateStructureId("T", "N", 1000);
    const b = generateStructureId("T", "N", 2000);
    assert.notEqual(a, b);
  });
});

// ── computeMilestoneRoot Tests (6) ───────────────────────────────

describe("computeMilestoneRoot (Claim 1)", () => {
  it("empty leaves returns empty string", () => {
    assert.equal(computeMilestoneRoot([]), "");
  });

  it("single leaf returns 64-char hex", () => {
    const root = computeMilestoneRoot([makeLeaf({ fingerprint: "fp1" })]);
    assert.equal(root.length, 64);
  });

  it("multiple leaves returns 64-char hex", () => {
    const root = computeMilestoneRoot([
      makeLeaf({ fingerprint: "fp1" }),
      makeLeaf({ fingerprint: "fp2" }),
      makeLeaf({ fingerprint: "fp3" }),
    ]);
    assert.equal(root.length, 64);
  });

  it("order-independent (sorted internally)", () => {
    const a = computeMilestoneRoot([
      makeLeaf({ fingerprint: "fp2" }),
      makeLeaf({ fingerprint: "fp1" }),
    ]);
    const b = computeMilestoneRoot([
      makeLeaf({ fingerprint: "fp1" }),
      makeLeaf({ fingerprint: "fp2" }),
    ]);
    assert.equal(a, b);
  });

  it("adding a remediation changes root", () => {
    const base = [makeLeaf({ fingerprint: "fp1" })];
    const withRemediation = [
      ...base,
      makeLeaf({ fingerprint: "fp2", leaf_type: "remediation_pass" }),
    ];
    assert.notEqual(computeMilestoneRoot(base), computeMilestoneRoot(withRemediation));
  });

  it("adding a scope amendment leaf changes root", () => {
    const base = [makeLeaf({ fingerprint: "fp1" })];
    const withAmendment = [
      ...base,
      makeLeaf({ fingerprint: "fp_amend", leaf_type: "scope_amendment" }),
    ];
    assert.notEqual(computeMilestoneRoot(base), computeMilestoneRoot(withAmendment));
  });
});

// ── computePhaseRoot Tests (5) ───────────────────────────────────

describe("computePhaseRoot (Claim 1)", () => {
  it("empty returns empty string", () => {
    assert.equal(computePhaseRoot([]), "");
  });

  it("single root returns 64-char hex", () => {
    const root = computePhaseRoot(["milestoneroot1"]);
    assert.equal(root.length, 64);
  });

  it("multiple roots returns 64-char hex", () => {
    const root = computePhaseRoot(["mr1", "mr2", "mr3"]);
    assert.equal(root.length, 64);
  });

  it("tier separation: milestone root hashed with wrong prefix differs", () => {
    // Using hashPhaseLeaf vs hashMilestoneLeaf on same input
    const input = "some_milestone_root";
    assert.notEqual(hashPhaseLeaf(input), hashMilestoneLeaf(input));
  });

  it("order-independent", () => {
    const a = computePhaseRoot(["mr2", "mr1"]);
    const b = computePhaseRoot(["mr1", "mr2"]);
    assert.equal(a, b);
  });
});

// ── computeStructureRoot Tests (5) ───────────────────────────────

describe("computeStructureRoot (Claim 5)", () => {
  it("empty returns empty string", () => {
    assert.equal(computeStructureRoot([]), "");
  });

  it("single root returns 64-char hex", () => {
    const root = computeStructureRoot(["phaseroot1"]);
    assert.equal(root.length, 64);
  });

  it("multiple roots returns 64-char hex", () => {
    const root = computeStructureRoot(["pr1", "pr2"]);
    assert.equal(root.length, 64);
  });

  it("tier separation: differs from flat getMerkleRoot of same data", () => {
    const data = ["pr1", "pr2", "pr3"];
    const hierarchical = computeStructureRoot(data);
    const flat = getMerkleRoot(data);
    assert.notEqual(hierarchical, flat);
  });

  it("order-independent", () => {
    const a = computeStructureRoot(["pr2", "pr1"]);
    const b = computeStructureRoot(["pr1", "pr2"]);
    assert.equal(a, b);
  });
});

// ── getMultiTierProof Tests (7) ──────────────────────────────────

describe("getMultiTierProof (Claims 5, 6)", () => {
  // Build a 2-phase, 2-milestone-per-phase structure
  const leaf1 = makeLeaf({ fingerprint: "fp_a" });
  const leaf2 = makeLeaf({ fingerprint: "fp_b" });
  const leaf3 = makeLeaf({ fingerprint: "fp_c" });
  const leaf4 = makeLeaf({ fingerprint: "fp_d" });

  const ms1 = makeMilestone({ milestone_id: "MS-0001", leaves: [leaf1, leaf2] });
  const ms2 = makeMilestone({ milestone_id: "MS-0002", leaves: [leaf3, leaf4] });
  const ms3 = makeMilestone({ milestone_id: "MS-0003", leaves: [makeLeaf({ fingerprint: "fp_e" })] });
  const ms4 = makeMilestone({ milestone_id: "MS-0004", leaves: [makeLeaf({ fingerprint: "fp_f" })] });

  const phase1 = { milestones: [ms1, ms2], phase_root: "" };
  const phase2 = { milestones: [ms3, ms4], phase_root: "" };
  const structure = { phases: [phase1, phase2], structure_root: "" };

  it("returns null for missing fingerprint", () => {
    const proof = getMultiTierProof("not_here", ms1, phase1, structure);
    assert.equal(proof, null);
  });

  it("returns proof for valid fingerprint", () => {
    const proof = getMultiTierProof("fp_a", ms1, phase1, structure);
    assert.notEqual(proof, null);
    assert.equal(proof!.fingerprint, "fp_a");
  });

  it("proof has correct leaf_hash", () => {
    const proof = getMultiTierProof("fp_a", ms1, phase1, structure);
    assert.equal(proof!.leaf_hash, hashMilestoneLeaf("fp_a"));
  });

  it("proof has 2 boundary markers", () => {
    const proof = getMultiTierProof("fp_a", ms1, phase1, structure);
    assert.equal(proof!.boundaries.length, 2);
    assert.equal(proof!.boundaries[0].from_tier, "milestone");
    assert.equal(proof!.boundaries[0].to_tier, "phase");
    assert.equal(proof!.boundaries[1].from_tier, "phase");
    assert.equal(proof!.boundaries[1].to_tier, "structure");
  });

  it("total_steps = sum of all tier steps", () => {
    const proof = getMultiTierProof("fp_a", ms1, phase1, structure);
    assert.equal(
      proof!.total_steps,
      proof!.milestone_steps.length + proof!.phase_steps.length + proof!.structure_steps.length,
    );
  });

  it("single leaf milestone still produces valid proof", () => {
    const singleMs = makeMilestone({ milestone_id: "MS-S", leaves: [makeLeaf({ fingerprint: "fp_solo" })] });
    const singlePhase = { milestones: [singleMs], phase_root: "" };
    const singleStructure = { phases: [singlePhase], structure_root: "" };
    const proof = getMultiTierProof("fp_solo", singleMs, singlePhase, singleStructure);
    assert.notEqual(proof, null);
    assert.equal(proof!.milestone_steps.length, 0); // single leaf = no siblings
  });

  it("proof from different milestone in same phase works", () => {
    const proof = getMultiTierProof("fp_c", ms2, phase1, structure);
    assert.notEqual(proof, null);
  });
});

// ── verifyMultiTierProof Tests (7) ──────────────────────────────

describe("verifyMultiTierProof (Claim 6)", () => {
  const leaf1 = makeLeaf({ fingerprint: "fp_v1" });
  const leaf2 = makeLeaf({ fingerprint: "fp_v2" });
  const ms1 = makeMilestone({ milestone_id: "MS-V1", leaves: [leaf1, leaf2] });
  const ms2 = makeMilestone({ milestone_id: "MS-V2", leaves: [makeLeaf({ fingerprint: "fp_v3" })] });
  const phase = { milestones: [ms1, ms2], phase_root: "" };
  const structure = { phases: [phase], structure_root: "" };

  it("valid proof verifies", () => {
    const proof = getMultiTierProof("fp_v1", ms1, phase, structure)!;
    assert.equal(verifyMultiTierProof("fp_v1", proof), true);
  });

  it("wrong fingerprint fails", () => {
    const proof = getMultiTierProof("fp_v1", ms1, phase, structure)!;
    assert.equal(verifyMultiTierProof("fp_wrong", proof), false);
  });

  it("tampered milestone_root fails", () => {
    const proof = getMultiTierProof("fp_v1", ms1, phase, structure)!;
    const tampered = { ...proof, milestone_root: "0".repeat(64) };
    assert.equal(verifyMultiTierProof("fp_v1", tampered), false);
  });

  it("tampered phase_root fails", () => {
    const proof = getMultiTierProof("fp_v1", ms1, phase, structure)!;
    const tampered = { ...proof, phase_root: "0".repeat(64) };
    assert.equal(verifyMultiTierProof("fp_v1", tampered), false);
  });

  it("tampered structure_root fails", () => {
    const proof = getMultiTierProof("fp_v1", ms1, phase, structure)!;
    const tampered = { ...proof, structure_root: "0".repeat(64) };
    assert.equal(verifyMultiTierProof("fp_v1", tampered), false);
  });

  it("tampered boundary hash fails", () => {
    const proof = getMultiTierProof("fp_v1", ms1, phase, structure)!;
    const tampered = {
      ...proof,
      boundaries: [
        { ...proof.boundaries[0], transition_hash: "0".repeat(64) },
        proof.boundaries[1],
      ],
    };
    assert.equal(verifyMultiTierProof("fp_v1", tampered), false);
  });

  it("tampered step hash fails", () => {
    const proof = getMultiTierProof("fp_v1", ms1, phase, structure)!;
    if (proof.milestone_steps.length > 0) {
      const tampered = {
        ...proof,
        milestone_steps: [
          { ...proof.milestone_steps[0], hash: "0".repeat(64) },
          ...proof.milestone_steps.slice(1),
        ],
      };
      assert.equal(verifyMultiTierProof("fp_v1", tampered), false);
    } else {
      // Single leaf -- tamper phase step instead
      if (proof.phase_steps.length > 0) {
        const tampered = {
          ...proof,
          phase_steps: [
            { ...proof.phase_steps[0], hash: "0".repeat(64) },
            ...proof.phase_steps.slice(1),
          ],
        };
        assert.equal(verifyMultiTierProof("fp_v1", tampered), false);
      }
    }
  });
});

// ── computeSensorFingerprint Tests (3) ───────────────────────────

describe("computeSensorFingerprint (Claim 9)", () => {
  it("different sensor data = different fingerprint", () => {
    const a = computeSensorFingerprint("CON-STR.1", { factor_a: 1, factor_b: 2, factor_c: 3 }, { temp: 22 });
    const b = computeSensorFingerprint("CON-STR.1", { factor_a: 1, factor_b: 2, factor_c: 3 }, { temp: 25 });
    assert.notEqual(a, b);
  });

  it("deterministic for same inputs", () => {
    const data = { humidity: 45, temp: 22 };
    const a = computeSensorFingerprint("CON-STR.1", { factor_a: 1, factor_b: 2, factor_c: 3 }, data);
    const b = computeSensorFingerprint("CON-STR.1", { factor_a: 1, factor_b: 2, factor_c: 3 }, data);
    assert.equal(a, b);
  });

  it("produces 12-char hex fingerprint", () => {
    const fp = computeSensorFingerprint("CON-STR.1", { factor_a: 1, factor_b: 2, factor_c: 3 }, { x: 1 });
    assert.match(fp, /^[0-9a-f]{12}$/);
  });
});

// ── createSensorLeaf Tests (2) ──────────────────────────────────

describe("createSensorLeaf (Claim 9)", () => {
  it("creates leaf with sensor type", () => {
    const leaf = createSensorLeaf("CON-STR.1", "abc123def456", 2, 1700000000000);
    assert.equal(leaf.leaf_type, "sensor");
    assert.equal(leaf.sensor_data_hash, "abc123def456");
  });

  it("participates in milestone root", () => {
    const leaf = createSensorLeaf("CON-STR.1", "abc123def456", 2, 1700000000000);
    const root = computeMilestoneRoot([leaf]);
    assert.equal(root.length, 64);
  });
});

// ── createPolicyStateLeaf Tests (3) ─────────────────────────────

describe("createPolicyStateLeaf (Claim 8)", () => {
  it("creates leaf with policy_state type", () => {
    const leaf = createPolicyStateLeaf(2, "NIST-800-53", "1.0", ["alice", "bob"]);
    assert.equal(leaf.leaf_type, "policy_state");
  });

  it("includes framework and version", () => {
    const leaf = createPolicyStateLeaf(2, "CMMC", "2.1", ["alice"]);
    assert.deepEqual(leaf.frameworks, ["CMMC"]);
    assert.equal(leaf.process_version, "2.1");
  });

  it("participates in milestone root", () => {
    const leaf = createPolicyStateLeaf(1, "AI-RMF", "1.0", []);
    const root = computeMilestoneRoot([leaf]);
    assert.equal(root.length, 64);
  });
});

// ── createScopeAmendmentLeaf Tests (2) ──────────────────────────

describe("createScopeAmendmentLeaf (Claim 3)", () => {
  it("creates leaf with scope_amendment type", () => {
    const amendment: ScopeAmendment = {
      amendment_ref: "AMD-001",
      procedures_added: ["CON-ENV.2"],
      procedures_removed: [],
      authorized_by: "inspector@example.com",
      authorized_at_ms: 1700000000000,
    };
    const leaf = createScopeAmendmentLeaf(amendment, "MS-test");
    assert.equal(leaf.leaf_type, "scope_amendment");
    assert.equal(leaf.amendment_ref, "AMD-001");
  });

  it("produces 12-char fingerprint", () => {
    const amendment: ScopeAmendment = {
      amendment_ref: "AMD-002",
      procedures_added: [],
      procedures_removed: ["CON-FIN.1"],
      authorized_by: "admin",
      authorized_at_ms: 1700000000000,
    };
    const leaf = createScopeAmendmentLeaf(amendment, "MS-test");
    assert.match(leaf.fingerprint, /^[0-9a-f]{12}$/);
  });
});

// ── Progressive Accumulation Tests (2) ──────────────────────────

describe("computeIntermediateStructureRoot (Claim 7)", () => {
  it("computes root from partial structure", () => {
    const ms1 = makeMilestone({ milestone_id: "MS-I1", leaves: [makeLeaf({ fingerprint: "fp_i1" })] });
    const ms2 = makeMilestone({ milestone_id: "MS-I2", leaves: [makeLeaf({ fingerprint: "fp_i2" })] });
    const phases = [{ milestones: [ms1] }, { milestones: [ms2] }];
    const root = computeIntermediateStructureRoot(phases);
    assert.equal(root.length, 64);
  });

  it("root changes as milestones accumulate", () => {
    const ms1 = makeMilestone({ milestone_id: "MS-P1", leaves: [makeLeaf({ fingerprint: "fp_p1" })] });
    const root1 = computeIntermediateStructureRoot([{ milestones: [ms1] }]);

    const ms2 = makeMilestone({ milestone_id: "MS-P2", leaves: [makeLeaf({ fingerprint: "fp_p2" })] });
    const root2 = computeIntermediateStructureRoot([{ milestones: [ms1] }, { milestones: [ms2] }]);

    assert.notEqual(root1, root2);
  });
});

// ── getTerminalVerdict Tests (5) ────────────────────────────────

describe("getTerminalVerdict (Claim 4)", () => {
  it("returns null for no matching leaves", () => {
    assert.equal(getTerminalVerdict([], "PROC-1"), null);
  });

  it("PASS only returns PASS", () => {
    const leaves = [makeLeaf({ fingerprint: "fp1", procedure_id: "PROC-1", verdict: "PASS", timestamp_ms: 1000 })];
    const result = getTerminalVerdict(leaves, "PROC-1");
    assert.equal(result!.verdict, "PASS");
  });

  it("FAIL only returns FAIL", () => {
    const leaves = [makeLeaf({ fingerprint: "fp1", procedure_id: "PROC-1", verdict: "FAIL", timestamp_ms: 1000 })];
    const result = getTerminalVerdict(leaves, "PROC-1");
    assert.equal(result!.verdict, "FAIL");
  });

  it("FAIL then PASS = resolved (PASS)", () => {
    const leaves = [
      makeLeaf({ fingerprint: "fp1", procedure_id: "PROC-1", verdict: "FAIL", timestamp_ms: 1000, leaf_type: "remediation_fail" }),
      makeLeaf({ fingerprint: "fp2", procedure_id: "PROC-1", verdict: "PASS", timestamp_ms: 2000, leaf_type: "remediation_pass" }),
    ];
    const result = getTerminalVerdict(leaves, "PROC-1");
    assert.equal(result!.verdict, "PASS");
    assert.equal(result!.history.length, 2);
  });

  it("FAIL-FAIL-PASS = resolved after multi-attempt", () => {
    const leaves = [
      makeLeaf({ fingerprint: "fp1", procedure_id: "PROC-1", verdict: "FAIL", timestamp_ms: 1000 }),
      makeLeaf({ fingerprint: "fp2", procedure_id: "PROC-1", verdict: "FAIL", timestamp_ms: 2000 }),
      makeLeaf({ fingerprint: "fp3", procedure_id: "PROC-1", verdict: "PASS", timestamp_ms: 3000 }),
    ];
    const result = getTerminalVerdict(leaves, "PROC-1");
    assert.equal(result!.verdict, "PASS");
    assert.equal(result!.history.length, 3);
  });
});
