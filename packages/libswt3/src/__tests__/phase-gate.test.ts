// ── Phase-Gate Test Suite ─────────────────────────────────────────
//
// ~30 tests covering PPA #34 Claims 2, 2a, 2b, 2c, 3, 8.
// Uses Node.js built-in test runner (zero dependencies).

import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
  checkPhaseGate,
  createGateAttestationLeaf,
  createOverrideLeaf,
  applyScopeAmendments,
  checkCrossPhaseConsistency,
} from "../phase-gate.js";

import {
  getTerminalVerdict,
  computeMilestoneRoot,
  getMultiTierProof,
  verifyMultiTierProof,
} from "../milestone-merkle.js";
import type {
  MilestoneLeaf,
  MilestoneDefinition,
  PhaseDefinition,
  ScopeAmendment,
} from "../types.js";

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

function makeMilestone(
  id: string,
  requiredProcs: string[],
  leaves: MilestoneLeaf[],
  overrides?: Partial<MilestoneDefinition>,
): MilestoneDefinition {
  return {
    milestone_id: id,
    name: `Milestone ${id}`,
    required_procedures: requiredProcs,
    status: "open",
    milestone_root: "",
    leaves,
    scope_amendments: [],
    min_attestation_count: 1,
    created_at_ms: 1700000000000,
    ...overrides,
  };
}

function makePhase(id: string, milestoneIds: string[], seq: number, overrides?: Partial<PhaseDefinition>): PhaseDefinition {
  return {
    phase_id: id,
    name: `Phase ${id}`,
    sequence: seq,
    milestone_ids: milestoneIds,
    status: "active",
    phase_root: "",
    min_clearing_level: 1,
    ...overrides,
  };
}

// ── checkPhaseGate Tests (9) ────────────────────────────────────

describe("checkPhaseGate (Claim 2)", () => {
  it("all procedures pass = gate open", () => {
    const ms = makeMilestone("MS-1", ["PROC-A", "PROC-B"], [
      makeLeaf({ fingerprint: "fp1", procedure_id: "PROC-A" }),
      makeLeaf({ fingerprint: "fp2", procedure_id: "PROC-B" }),
    ]);
    const phase = makePhase("PH-1", ["MS-1"], 1);
    const result = checkPhaseGate(phase, [ms]);
    assert.equal(result.passed, true);
    assert.equal(result.failing_milestones.length, 0);
  });

  it("missing procedure = gate blocked", () => {
    const ms = makeMilestone("MS-1", ["PROC-A", "PROC-B"], [
      makeLeaf({ fingerprint: "fp1", procedure_id: "PROC-A" }),
    ]);
    const phase = makePhase("PH-1", ["MS-1"], 1);
    const result = checkPhaseGate(phase, [ms]);
    assert.equal(result.passed, false);
    assert.equal(result.missing_procedures.length, 1);
    assert.equal(result.missing_procedures[0].procedure_id, "PROC-B");
  });

  it("unresolved FAIL = gate blocked", () => {
    const ms = makeMilestone("MS-1", ["PROC-A"], [
      makeLeaf({ fingerprint: "fp1", procedure_id: "PROC-A", verdict: "FAIL" }),
    ]);
    const phase = makePhase("PH-1", ["MS-1"], 1);
    const result = checkPhaseGate(phase, [ms]);
    assert.equal(result.passed, false);
    assert.equal(result.unresolved_fails.length, 1);
  });

  it("resolved FAIL (FAIL then PASS) = gate open", () => {
    const ms = makeMilestone("MS-1", ["PROC-A"], [
      makeLeaf({ fingerprint: "fp1", procedure_id: "PROC-A", verdict: "FAIL", timestamp_ms: 1000 }),
      makeLeaf({ fingerprint: "fp2", procedure_id: "PROC-A", verdict: "PASS", timestamp_ms: 2000 }),
    ]);
    const phase = makePhase("PH-1", ["MS-1"], 1);
    const result = checkPhaseGate(phase, [ms]);
    assert.equal(result.passed, true);
  });

  it("override bypasses checks", () => {
    const ms = makeMilestone("MS-1", ["PROC-A"], [
      makeLeaf({ fingerprint: "fp_override", leaf_type: "override", procedure_id: "OVERRIDE" }),
    ]);
    const phase = makePhase("PH-1", ["MS-1"], 1);
    const result = checkPhaseGate(phase, [ms]);
    assert.equal(result.override_active, true);
    assert.equal(result.override_fingerprint, "fp_override");
  });

  it("empty milestones = gate open (nothing to fail)", () => {
    const phase = makePhase("PH-1", [], 1);
    const result = checkPhaseGate(phase, []);
    assert.equal(result.passed, true);
  });

  it("multiple failing milestones reported", () => {
    const ms1 = makeMilestone("MS-1", ["PROC-A"], []);
    const ms2 = makeMilestone("MS-2", ["PROC-B"], []);
    const phase = makePhase("PH-1", ["MS-1", "MS-2"], 1);
    const result = checkPhaseGate(phase, [ms1, ms2]);
    assert.equal(result.passed, false);
    assert.equal(result.failing_milestones.length, 2);
  });

  it("scope-amended requirements are checked", () => {
    const amendment: ScopeAmendment = {
      amendment_ref: "AMD-1",
      procedures_added: ["PROC-C"],
      procedures_removed: [],
      authorized_by: "admin",
      authorized_at_ms: 1700000000000,
    };
    const ms = makeMilestone("MS-1", ["PROC-A"], [
      makeLeaf({ fingerprint: "fp1", procedure_id: "PROC-A" }),
    ], { scope_amendments: [amendment] });
    const phase = makePhase("PH-1", ["MS-1"], 1);
    const result = checkPhaseGate(phase, [ms]);
    assert.equal(result.passed, false);
    assert.equal(result.missing_procedures[0].procedure_id, "PROC-C");
  });

  it("min_attestation_count enforcement (Claim 2b)", () => {
    const ms = makeMilestone("MS-1", ["PROC-A"], [
      makeLeaf({ fingerprint: "fp1", procedure_id: "PROC-A" }),
    ], { min_attestation_count: 3 });
    const phase = makePhase("PH-1", ["MS-1"], 1);
    const result = checkPhaseGate(phase, [ms]);
    assert.equal(result.passed, false);
    assert.equal(result.below_min_count.length, 1);
    assert.equal(result.below_min_count[0].required, 3);
    assert.equal(result.below_min_count[0].actual, 1);
  });
});

// ── createGateAttestationLeaf Tests (4) ──────────────────────────

describe("createGateAttestationLeaf (Claim 2c)", () => {
  it("GATE_OPEN for passed=true", () => {
    const leaf = createGateAttestationLeaf("root123", true, 1700000000000);
    assert.equal(leaf.gate_status, "GATE_OPEN");
    assert.equal(leaf.verdict, "PASS");
  });

  it("GATE_BLOCKED for passed=false", () => {
    const leaf = createGateAttestationLeaf("root123", false, 1700000000000);
    assert.equal(leaf.gate_status, "GATE_BLOCKED");
    assert.equal(leaf.verdict, "FAIL");
  });

  it("includes milestone root hash", () => {
    const leaf = createGateAttestationLeaf("root_abc", true, 1700000000000);
    assert.equal(leaf.milestone_root_hash, "root_abc");
  });

  it("participates in milestone tree", () => {
    const leaf = createGateAttestationLeaf("root123", true, 1700000000000);
    const root = computeMilestoneRoot([leaf]);
    assert.equal(root.length, 64);
  });
});

// ── applyScopeAmendments Tests (4) ──────────────────────────────

describe("applyScopeAmendments (Claim 3)", () => {
  const base = makeMilestone("MS-1", ["PROC-A", "PROC-B"], []);

  it("adds procedures", () => {
    const amendment: ScopeAmendment = {
      amendment_ref: "AMD-1",
      procedures_added: ["PROC-C"],
      procedures_removed: [],
      authorized_by: "admin",
      authorized_at_ms: 1700000000000,
    };
    const result = applyScopeAmendments(base, [amendment]);
    assert.ok(result.required_procedures.includes("PROC-C"));
  });

  it("removes procedures", () => {
    const amendment: ScopeAmendment = {
      amendment_ref: "AMD-2",
      procedures_added: [],
      procedures_removed: ["PROC-B"],
      authorized_by: "admin",
      authorized_at_ms: 1700000000000,
    };
    const result = applyScopeAmendments(base, [amendment]);
    assert.ok(!result.required_procedures.includes("PROC-B"));
    assert.ok(result.required_procedures.includes("PROC-A"));
  });

  it("combined add and remove", () => {
    const amendment: ScopeAmendment = {
      amendment_ref: "AMD-3",
      procedures_added: ["PROC-D"],
      procedures_removed: ["PROC-A"],
      authorized_by: "admin",
      authorized_at_ms: 1700000000000,
    };
    const result = applyScopeAmendments(base, [amendment]);
    assert.deepEqual(result.required_procedures.sort(), ["PROC-B", "PROC-D"]);
  });

  it("multiple sequential amendments", () => {
    const amd1: ScopeAmendment = {
      amendment_ref: "AMD-1",
      procedures_added: ["PROC-C"],
      procedures_removed: [],
      authorized_by: "admin",
      authorized_at_ms: 1000,
    };
    const amd2: ScopeAmendment = {
      amendment_ref: "AMD-2",
      procedures_added: [],
      procedures_removed: ["PROC-A", "PROC-C"],
      authorized_by: "admin",
      authorized_at_ms: 2000,
    };
    const result = applyScopeAmendments(base, [amd1, amd2]);
    assert.deepEqual(result.required_procedures, ["PROC-B"]);
  });
});

// ── createOverrideLeaf Tests (5) ────────────────────────────────

describe("createOverrideLeaf (Claim 2a)", () => {
  it("creates leaf with override type", () => {
    const leaf = createOverrideLeaf("PROC-A", "admin@example.com", "emergency", ["PROC-B"], "root123", 1700000000000);
    assert.equal(leaf.leaf_type, "override");
  });

  it("contains hashed identity (not raw)", () => {
    const leaf = createOverrideLeaf("PROC-A", "admin@example.com", "emergency", [], "root123", 1700000000000);
    assert.ok(leaf.override_identity_hash);
    assert.notEqual(leaf.override_identity_hash, "admin@example.com");
    assert.match(leaf.override_identity_hash!, /^[0-9a-f]{12}$/);
  });

  it("contains reason code", () => {
    const leaf = createOverrideLeaf("PROC-A", "admin", "safety_critical", [], "root", 1700000000000);
    assert.equal(leaf.override_reason, "safety_critical");
  });

  it("contains milestone root at override time", () => {
    const leaf = createOverrideLeaf("PROC-A", "admin", "emergency", [], "root_at_time", 1700000000000);
    assert.equal(leaf.milestone_root_at_override, "root_at_time");
  });

  it("records unresolved failures", () => {
    const leaf = createOverrideLeaf("PROC-A", "admin", "emergency", ["PROC-B", "PROC-C"], "root", 1700000000000);
    assert.deepEqual(leaf.unresolved_fails, ["PROC-B", "PROC-C"]);
  });
});

// ── checkCrossPhaseConsistency Tests (6) ────────────────────────

describe("checkCrossPhaseConsistency (Claim 8)", () => {
  it("all consistent = passed", () => {
    const phases = [
      makePhase("PH-1", ["MS-1"], 1, { min_clearing_level: 1, required_framework: "NIST" }),
      makePhase("PH-2", ["MS-2"], 2, { min_clearing_level: 2, required_framework: "NIST" }),
    ];
    const result = checkCrossPhaseConsistency(phases, new Map());
    assert.equal(result.passed, true);
    assert.equal(result.violations.length, 0);
  });

  it("clearing level decrease = violation", () => {
    const phases = [
      makePhase("PH-1", [], 1, { min_clearing_level: 3 }),
      makePhase("PH-2", [], 2, { min_clearing_level: 1 }),
    ];
    const result = checkCrossPhaseConsistency(phases, new Map());
    assert.equal(result.clearing_level_monotonic, false);
    assert.ok(result.violations.some((v) => v.type === "clearing_level_decrease"));
  });

  it("framework mismatch = violation", () => {
    const phases = [
      makePhase("PH-1", [], 1, { required_framework: "NIST-800-53" }),
      makePhase("PH-2", [], 2, { required_framework: "CMMC" }),
    ];
    const result = checkCrossPhaseConsistency(phases, new Map());
    assert.equal(result.framework_consistent, false);
  });

  it("version mismatch = violation", () => {
    const phases = [
      makePhase("PH-1", [], 1, { process_version: "1.0" }),
      makePhase("PH-2", [], 2, { process_version: "2.0" }),
    ];
    const result = checkCrossPhaseConsistency(phases, new Map());
    assert.equal(result.process_version_consistent, false);
  });

  it("empty phases = consistent", () => {
    const result = checkCrossPhaseConsistency([], new Map());
    assert.equal(result.passed, true);
  });

  it("mints discontinuity attestation on violation (Claim 8c)", () => {
    const phases = [
      makePhase("PH-1", [], 1, { min_clearing_level: 3 }),
      makePhase("PH-2", [], 2, { min_clearing_level: 1 }),
    ];
    const result = checkCrossPhaseConsistency(phases, new Map());
    assert.ok(result.discontinuity_attestations.length > 0);
    assert.equal(result.discontinuity_attestations[0].leaf_type, "policy_discontinuity");
    assert.equal(result.discontinuity_attestations[0].verdict, "FAIL");
  });
});

// ── Construction E2E Test (Claim 18) ────────────────────────────

describe("Construction scenario (Claim 18 + 22)", () => {
  it("end-to-end: create structure, add leaves, check gate, generate and verify proof", () => {
    // Build structure: Building Alpha with 3 phases
    const foundationLeaves = [
      makeLeaf({ fingerprint: "fp_str1", procedure_id: "CON-STR.1", verdict: "PASS" }),
      makeLeaf({ fingerprint: "fp_ins1", procedure_id: "CON-INS.1", verdict: "PASS" }),
    ];
    const framingLeaves = [
      makeLeaf({ fingerprint: "fp_env1", procedure_id: "CON-ENV.1", verdict: "PASS" }),
      makeLeaf({ fingerprint: "fp_saf1", procedure_id: "CON-SAF.1", verdict: "PASS" }),
    ];
    const finishLeaves = [
      makeLeaf({ fingerprint: "fp_fin1", procedure_id: "CON-FIN.1", verdict: "PASS" }),
    ];

    const msFoundation = makeMilestone("MS-FOUND", ["CON-STR.1", "CON-INS.1"], foundationLeaves);
    const msFraming = makeMilestone("MS-FRAME", ["CON-ENV.1", "CON-SAF.1"], framingLeaves);
    const msFinish = makeMilestone("MS-FINISH", ["CON-FIN.1"], finishLeaves);

    const phase1 = makePhase("PH-FOUNDATION", ["MS-FOUND"], 1);
    const phase2 = makePhase("PH-FRAMING", ["MS-FRAME"], 2);
    const phase3 = makePhase("PH-FINISHES", ["MS-FINISH"], 3);

    // Check gates
    const gate1 = checkPhaseGate(phase1, [msFoundation]);
    assert.equal(gate1.passed, true, "Foundation gate should pass");

    const gate2 = checkPhaseGate(phase2, [msFraming]);
    assert.equal(gate2.passed, true, "Framing gate should pass");

    const gate3 = checkPhaseGate(phase3, [msFinish]);
    assert.equal(gate3.passed, true, "Finishes gate should pass");

    // Build structure for proof
    const phaseData1 = { milestones: [msFoundation], phase_root: "" };
    const phaseData2 = { milestones: [msFraming], phase_root: "" };
    const phaseData3 = { milestones: [msFinish], phase_root: "" };
    const structureData = { phases: [phaseData1, phaseData2, phaseData3], structure_root: "" };

    // Generate multi-tier proof for a foundation attestation
    const proof = getMultiTierProof("fp_str1", msFoundation, phaseData1, structureData);
    assert.notEqual(proof, null, "Should find proof for fp_str1");
    assert.equal(proof!.boundaries.length, 2, "Should have 2 tier boundaries");

    // Verify the proof
    const verified = verifyMultiTierProof("fp_str1", proof!);
    assert.equal(verified, true, "Multi-tier proof should verify");
  });
});
