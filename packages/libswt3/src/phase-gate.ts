// ── SWT3 Phase-Gate Enforcement Engine ────────────────────────────
//
// Evaluates whether a phase's milestones satisfy gate criteria before
// the process can advance (Claim 2). Supports overrides, scope
// amendments, and cross-phase consistency checks.
//
// Patent pending. See LICENSE for details.

import { sha256 } from "./fingerprint.js";
import { computeMilestoneRoot, getTerminalVerdict } from "./milestone-merkle.js";
import type {
  MilestoneLeaf,
  MilestoneDefinition,
  PhaseDefinition,
  PhaseGateResult,
  ScopeAmendment,
  ConsistencyCheckResult,
} from "./types.js";

// ── Phase-Gate Check (Claim 2) ────────────────────────────────────

export function checkPhaseGate(
  phase: PhaseDefinition,
  milestones: MilestoneDefinition[],
  opts?: { min_attestation_count?: number },
): PhaseGateResult {
  const failingMilestones: string[] = [];
  const unresolvedFails: PhaseGateResult["unresolved_fails"] = [];
  const missingProcedures: PhaseGateResult["missing_procedures"] = [];
  const belowMinCount: PhaseGateResult["below_min_count"] = [];
  let overrideActive = false;
  let overrideFingerprint: string | undefined;

  for (const ms of milestones) {
    if (!phase.milestone_ids.includes(ms.milestone_id)) continue;

    // Check for active override
    const overrideLeaf = ms.leaves.find((l) => l.leaf_type === "override");
    if (overrideLeaf) {
      overrideActive = true;
      overrideFingerprint = overrideLeaf.fingerprint;
      continue; // Overridden milestones skip normal checks
    }

    // Effective required procedures (after scope amendments)
    const effective = getEffectiveRequirements(ms);
    let msFailing = false;

    // Check each required procedure
    for (const procId of effective) {
      const terminal = getTerminalVerdict(ms.leaves, procId);
      if (!terminal) {
        missingProcedures.push({ milestone_id: ms.milestone_id, procedure_id: procId });
        msFailing = true;
      } else if (terminal.verdict === "FAIL") {
        unresolvedFails.push({
          milestone_id: ms.milestone_id,
          procedure_id: procId,
          fingerprint: terminal.fingerprint,
        });
        msFailing = true;
      }
    }

    // Check min attestation count (Claim 2b)
    const minCount = opts?.min_attestation_count ?? ms.min_attestation_count;
    const attestationCount = ms.leaves.filter(
      (l) => l.leaf_type === "attestation" || l.leaf_type === "remediation_pass",
    ).length;
    if (attestationCount < minCount) {
      belowMinCount.push({
        milestone_id: ms.milestone_id,
        required: minCount,
        actual: attestationCount,
      });
      msFailing = true;
    }

    if (msFailing) {
      failingMilestones.push(ms.milestone_id);
    }
  }

  const passed = failingMilestones.length === 0;

  // Create gate attestation leaf (Claim 2c)
  const milestoneRoot = computeMilestoneRoot(
    milestones
      .filter((m) => phase.milestone_ids.includes(m.milestone_id))
      .flatMap((m) => m.leaves),
  );

  const gateAttestation = createGateAttestationLeaf(
    milestoneRoot,
    passed,
    Date.now(),
  );

  return {
    passed,
    failing_milestones: failingMilestones,
    unresolved_fails: unresolvedFails,
    missing_procedures: missingProcedures,
    below_min_count: belowMinCount,
    override_active: overrideActive,
    override_fingerprint: overrideFingerprint,
    gate_attestation: gateAttestation,
  };
}

// ── Gate Attestation Leaf (Claim 2c) ──────────────────────────────

export function createGateAttestationLeaf(
  milestoneRoot: string,
  passed: boolean,
  timestampMs: number,
): MilestoneLeaf {
  const status = passed ? "GATE_OPEN" : "GATE_BLOCKED";
  const fp = sha256(
    `GATE:${status}:${milestoneRoot}:${timestampMs}`,
  ).slice(0, 12);

  return {
    fingerprint: fp,
    leaf_type: "gate_result",
    procedure_id: "GATE-CHECK",
    verdict: passed ? "PASS" : "FAIL",
    timestamp_ms: timestampMs,
    clearing_level: 0,
    gate_status: status,
    milestone_root_hash: milestoneRoot,
  };
}

// ── Override Leaf (Claim 2a) ──────────────────────────────────────

export function createOverrideLeaf(
  procId: string,
  authorizedBy: string,
  reason: string,
  unresolvedFails: string[],
  milestoneRoot: string,
  timestampMs: number,
): MilestoneLeaf {
  const identityHash = sha256(`OVERRIDE_IDENTITY:${authorizedBy}`).slice(0, 12);
  const fp = sha256(
    `OVERRIDE:${procId}:${identityHash}:${reason}:${milestoneRoot}:${timestampMs}`,
  ).slice(0, 12);

  return {
    fingerprint: fp,
    leaf_type: "override",
    procedure_id: procId,
    verdict: "PASS",
    timestamp_ms: timestampMs,
    clearing_level: 0,
    override_identity_hash: identityHash,
    override_reason: reason,
    unresolved_fails: unresolvedFails,
    milestone_root_at_override: milestoneRoot,
  };
}

// ── Scope Amendments (Claim 3) ────────────────────────────────────

export function applyScopeAmendments(
  milestone: MilestoneDefinition,
  amendments: ScopeAmendment[],
): MilestoneDefinition {
  let procedures = [...milestone.required_procedures];
  const allAmendments = [...milestone.scope_amendments, ...amendments];

  for (const amendment of amendments) {
    for (const proc of amendment.procedures_added) {
      if (!procedures.includes(proc)) {
        procedures.push(proc);
      }
    }
    procedures = procedures.filter((p) => !amendment.procedures_removed.includes(p));
  }

  return {
    ...milestone,
    required_procedures: procedures,
    scope_amendments: allAmendments,
  };
}

function getEffectiveRequirements(milestone: MilestoneDefinition): string[] {
  if (milestone.scope_amendments.length === 0) {
    return milestone.required_procedures;
  }
  return applyScopeAmendments(
    { ...milestone, scope_amendments: [] },
    milestone.scope_amendments,
  ).required_procedures;
}

// ── Cross-Phase Consistency (Claim 8) ─────────────────────────────

export function checkCrossPhaseConsistency(
  phases: PhaseDefinition[],
  milestoneMap: Map<string, MilestoneDefinition>,
): ConsistencyCheckResult {
  const violations: ConsistencyCheckResult["violations"] = [];
  const discontinuityAttestations: MilestoneLeaf[] = [];

  // Sort phases by sequence
  const sorted = [...phases].sort((a, b) => a.sequence - b.sequence);

  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1];
    const curr = sorted[i];

    // Clearing level must be monotonically non-decreasing (Claim 8a)
    if (curr.min_clearing_level < prev.min_clearing_level) {
      violations.push({
        type: "clearing_level_decrease",
        phase_id: curr.phase_id,
        detail: `Phase ${curr.name} clearing level ${curr.min_clearing_level} < previous phase ${prev.name} level ${prev.min_clearing_level}`,
      });
    }

    // Framework consistency
    if (
      curr.required_framework &&
      prev.required_framework &&
      curr.required_framework !== prev.required_framework
    ) {
      violations.push({
        type: "framework_mismatch",
        phase_id: curr.phase_id,
        detail: `Phase ${curr.name} framework ${curr.required_framework} != previous phase ${prev.name} framework ${prev.required_framework}`,
      });
    }

    // Process version consistency
    if (
      curr.process_version &&
      prev.process_version &&
      curr.process_version !== prev.process_version
    ) {
      violations.push({
        type: "version_mismatch",
        phase_id: curr.phase_id,
        detail: `Phase ${curr.name} version ${curr.process_version} != previous phase ${prev.name} version ${prev.process_version}`,
      });
    }
  }

  // Check for policy_state leaves at milestone boundaries (Claim 8a)
  for (const phase of sorted) {
    for (const msId of phase.milestone_ids) {
      const ms = milestoneMap.get(msId);
      if (!ms) continue;

      const policyLeaves = ms.leaves.filter((l) => l.leaf_type === "policy_state");
      for (const pl of policyLeaves) {
        if (
          pl.clearing_level !== phase.min_clearing_level ||
          (pl.frameworks && pl.frameworks[0] !== phase.required_framework)
        ) {
          violations.push({
            type: "clearing_level_decrease",
            phase_id: phase.phase_id,
            detail: `Policy state leaf in milestone ${msId} inconsistent with phase ${phase.name}`,
          });
        }
      }
    }
  }

  // Mint discontinuity attestations for violations (Claim 8c)
  for (const v of violations) {
    const ts = Date.now();
    const fp = sha256(
      `POLICY_DISCONTINUITY:${v.phase_id}:${v.type}:${v.detail}:${ts}`,
    ).slice(0, 12);

    discontinuityAttestations.push({
      fingerprint: fp,
      leaf_type: "policy_discontinuity",
      procedure_id: `CONSISTENCY-${v.type}`,
      verdict: "FAIL",
      timestamp_ms: ts,
      clearing_level: 0,
    });
  }

  return {
    passed: violations.length === 0,
    clearing_level_monotonic: !violations.some((v) => v.type === "clearing_level_decrease"),
    framework_consistent: !violations.some((v) => v.type === "framework_mismatch"),
    process_version_consistent: !violations.some((v) => v.type === "version_mismatch"),
    violations,
    discontinuity_attestations: discontinuityAttestations,
  };
}
