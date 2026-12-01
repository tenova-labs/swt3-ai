// ── SWT3 Hierarchical Milestone Merkle Engine ─────────────────────
//
// Three-tier Merkle tree for phased physical processes (PPA #34).
//
// Tier 1 (Milestone): Attestation fingerprints -> milestone root
// Tier 2 (Phase):     Milestone roots -> phase root
// Tier 3 (Structure): Phase roots -> structure root
//
// Each tier uses domain-separated leaf AND node prefixes to prevent
// cross-tier hash collisions at every level (Claim 1 c/e/f/g).
//
// The existing SWT3:LEAF:/SWT3:NODE: prefixes (flat daily rollup)
// are PROTOCOL-LOCKED and not modified here.
//
// Patent pending (PPA #34, 22 claims).

import { sha256 } from "./fingerprint.js";
import type {
  MilestoneLeaf,
  MilestoneLeafType,
  MilestoneDefinition,
  PhaseDefinition,
  StructureDefinition,
  MultiTierProof,
  TierBoundary,
  MerkleProofStep,
  ScopeAmendment,
  Verdict,
} from "./types.js";
import { MILESTONE_MERKLE_PREFIXES } from "./types.js";

// ── Tier-Specific Hashing (Claim 1 c/e/f/g) ──────────────────────

export function hashMilestoneLeaf(fingerprint: string): string {
  return sha256(MILESTONE_MERKLE_PREFIXES.MILESTONE_LEAF + fingerprint);
}

export function hashMilestoneNode(left: string, right: string): string {
  return sha256(MILESTONE_MERKLE_PREFIXES.MILESTONE_NODE + left + ":" + right);
}

export function hashPhaseLeaf(milestoneRoot: string): string {
  return sha256(MILESTONE_MERKLE_PREFIXES.PHASE_LEAF + milestoneRoot);
}

export function hashPhaseNode(left: string, right: string): string {
  return sha256(MILESTONE_MERKLE_PREFIXES.PHASE_NODE + left + ":" + right);
}

export function hashStructureLeaf(phaseRoot: string): string {
  return sha256(MILESTONE_MERKLE_PREFIXES.STRUCTURE_LEAF + phaseRoot);
}

export function hashStructureNode(left: string, right: string): string {
  return sha256(MILESTONE_MERKLE_PREFIXES.STRUCTURE_NODE + left + ":" + right);
}

// ── ID Generation ─────────────────────────────────────────────────

export function generateMilestoneId(
  structureId: string,
  phase: string,
  name: string,
  ts: number,
): string {
  const hash = sha256(`MS:${structureId}:${phase}:${name}:${ts}`);
  return `MS-${hash.slice(0, 16)}`;
}

export function generatePhaseId(
  structureId: string,
  name: string,
  seq: number,
  ts: number,
): string {
  const hash = sha256(`PH:${structureId}:${name}:${seq}:${ts}`);
  return `PH-${hash.slice(0, 16)}`;
}

export function generateStructureId(
  tenantId: string,
  name: string,
  ts: number,
): string {
  const hash = sha256(`ST:${tenantId}:${name}:${ts}`);
  return `ST-${hash.slice(0, 16)}`;
}

// ── Generic Binary Merkle Tree Builder ────────────────────────────

function buildMerkleTree(
  items: string[],
  hashLeafFn: (item: string) => string,
  hashNodeFn: (left: string, right: string) => string,
): { root: string; layers: string[][] } {
  if (items.length === 0) return { root: "", layers: [] };

  const sorted = [...items].sort();
  let level = sorted.map(hashLeafFn);
  const layers: string[][] = [level];

  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(hashNodeFn(level[i], level[i + 1]));
      } else {
        next.push(level[i]);
      }
    }
    level = next;
    layers.push(level);
  }

  return { root: level[0], layers };
}

function buildMerkleProofFromLayers(
  targetIndex: number,
  layers: string[][],
): MerkleProofStep[] {
  const steps: MerkleProofStep[] = [];
  let index = targetIndex;

  for (let lvl = 0; lvl < layers.length - 1; lvl++) {
    const level = layers[lvl];
    if (index % 2 === 0) {
      if (index + 1 < level.length) {
        steps.push({ hash: level[index + 1], position: "right" });
      }
      // else: odd node promoted, no sibling
    } else {
      steps.push({ hash: level[index - 1], position: "left" });
    }
    index = Math.floor(index / 2);
  }

  return steps;
}

// ── Tree Computation (Claim 1) ────────────────────────────────────

export function computeMilestoneRoot(leaves: MilestoneLeaf[]): string {
  const fingerprints = leaves.map((l) => l.fingerprint);
  const { root } = buildMerkleTree(fingerprints, hashMilestoneLeaf, hashMilestoneNode);
  return root;
}

export function computePhaseRoot(milestoneRoots: string[]): string {
  const { root } = buildMerkleTree(milestoneRoots, hashPhaseLeaf, hashPhaseNode);
  return root;
}

export function computeStructureRoot(phaseRoots: string[]): string {
  const { root } = buildMerkleTree(phaseRoots, hashStructureLeaf, hashStructureNode);
  return root;
}

// ── Remediation Loop (Claim 4) ────────────────────────────────────

export function getTerminalVerdict(
  leaves: MilestoneLeaf[],
  procedureId: string,
): { verdict: Verdict; fingerprint: string; history: MilestoneLeaf[] } | null {
  const history = leaves
    .filter((l) => l.procedure_id === procedureId)
    .sort((a, b) => a.timestamp_ms - b.timestamp_ms);

  if (history.length === 0) return null;

  const terminal = history[history.length - 1];
  return {
    verdict: terminal.verdict,
    fingerprint: terminal.fingerprint,
    history,
  };
}

// ── Multi-Tier Proof (Claims 5, 6) ───────────────────────────────

export function getMultiTierProof(
  fingerprint: string,
  milestone: MilestoneDefinition,
  phase: { milestones: MilestoneDefinition[]; phase_root: string },
  structure: { phases: Array<{ milestones: MilestoneDefinition[]; phase_root: string }>; structure_root: string },
): MultiTierProof | null {
  // Tier 1: Find fingerprint in milestone leaves
  const fps = milestone.leaves.map((l) => l.fingerprint);
  const sorted = [...fps].sort();
  const targetIndex = sorted.indexOf(fingerprint);
  if (targetIndex === -1) return null;

  const milestoneTree = buildMerkleTree(fps, hashMilestoneLeaf, hashMilestoneNode);
  const milestoneSteps = buildMerkleProofFromLayers(targetIndex, milestoneTree.layers);

  // Tier 2: Find milestone root in phase
  const milestoneRoots = phase.milestones.map((m) => computeMilestoneRoot(m.leaves));
  const sortedMR = [...milestoneRoots].sort();
  const mrIndex = sortedMR.indexOf(milestoneTree.root);
  if (mrIndex === -1) return null;

  const phaseTree = buildMerkleTree(milestoneRoots, hashPhaseLeaf, hashPhaseNode);
  const phaseSteps = buildMerkleProofFromLayers(mrIndex, phaseTree.layers);

  // Tier 3: Find phase root in structure
  const phaseRoots = structure.phases.map((p) => computePhaseRoot(
    p.milestones.map((m) => computeMilestoneRoot(m.leaves)),
  ));
  const sortedPR = [...phaseRoots].sort();
  const prIndex = sortedPR.indexOf(phaseTree.root);
  if (prIndex === -1) return null;

  const structureTree = buildMerkleTree(phaseRoots, hashStructureLeaf, hashStructureNode);
  const structureSteps = buildMerkleProofFromLayers(prIndex, structureTree.layers);

  // Tier boundaries (Claim 6)
  const boundaries: TierBoundary[] = [
    {
      from_tier: "milestone",
      to_tier: "phase",
      transition_hash: sha256(`BOUNDARY:milestone:phase:${milestoneTree.root}`),
    },
    {
      from_tier: "phase",
      to_tier: "structure",
      transition_hash: sha256(`BOUNDARY:phase:structure:${phaseTree.root}`),
    },
  ];

  return {
    fingerprint,
    leaf_hash: hashMilestoneLeaf(fingerprint),
    milestone_steps: milestoneSteps,
    milestone_root: milestoneTree.root,
    phase_steps: phaseSteps,
    phase_root: phaseTree.root,
    structure_steps: structureSteps,
    structure_root: structureTree.root,
    boundaries,
    total_steps: milestoneSteps.length + phaseSteps.length + structureSteps.length,
  };
}

export function verifyMultiTierProof(
  fingerprint: string,
  proof: MultiTierProof,
): boolean {
  // Verify milestone tier
  let current = hashMilestoneLeaf(fingerprint);
  for (const step of proof.milestone_steps) {
    if (step.position === "left") {
      current = hashMilestoneNode(step.hash, current);
    } else {
      current = hashMilestoneNode(current, step.hash);
    }
  }
  if (current !== proof.milestone_root) return false;

  // Verify boundary 1
  const expectedBoundary1 = sha256(`BOUNDARY:milestone:phase:${proof.milestone_root}`);
  if (proof.boundaries.length < 1 || proof.boundaries[0].transition_hash !== expectedBoundary1) return false;

  // Verify phase tier
  current = hashPhaseLeaf(proof.milestone_root);
  for (const step of proof.phase_steps) {
    if (step.position === "left") {
      current = hashPhaseNode(step.hash, current);
    } else {
      current = hashPhaseNode(current, step.hash);
    }
  }
  if (current !== proof.phase_root) return false;

  // Verify boundary 2
  const expectedBoundary2 = sha256(`BOUNDARY:phase:structure:${proof.phase_root}`);
  if (proof.boundaries.length < 2 || proof.boundaries[1].transition_hash !== expectedBoundary2) return false;

  // Verify structure tier
  current = hashStructureLeaf(proof.phase_root);
  for (const step of proof.structure_steps) {
    if (step.position === "left") {
      current = hashStructureNode(step.hash, current);
    } else {
      current = hashStructureNode(current, step.hash);
    }
  }
  if (current !== proof.structure_root) return false;

  return true;
}

// ── Progressive Accumulation (Claim 7) ────────────────────────────

export function computeIntermediateStructureRoot(
  phases: Array<{ milestones: MilestoneDefinition[] }>,
  milestoneMap?: Map<string, MilestoneDefinition>,
): string {
  const phaseRoots = phases.map((p) => {
    const roots = p.milestones.map((m) => {
      const def = milestoneMap?.get(m.milestone_id) ?? m;
      return computeMilestoneRoot(def.leaves);
    });
    return computePhaseRoot(roots);
  });
  return computeStructureRoot(phaseRoots);
}

export function anchorIntermediateRoot(
  root: string,
  _tsaUrl?: string,
): { intermediate_root: string; anchored_at_ms: number; tsa_token?: string; pqc_signature?: string } {
  // TSA and PQC are handled by the existing merkle-rollup-cron infrastructure.
  // This function returns the root for API callers to persist.
  return {
    intermediate_root: root,
    anchored_at_ms: Date.now(),
  };
}

// ── Scope Amendment (Claim 3) ─────────────────────────────────────

export function createScopeAmendmentLeaf(
  amendment: ScopeAmendment,
  milestoneId: string,
): MilestoneLeaf {
  const fp = sha256(
    `SCOPE_AMENDMENT:${milestoneId}:${amendment.amendment_ref}:${amendment.authorized_by}:${amendment.authorized_at_ms}`,
  ).slice(0, 12);

  return {
    fingerprint: fp,
    leaf_type: "scope_amendment",
    procedure_id: `SCOPE-${amendment.amendment_ref}`,
    verdict: "PASS",
    timestamp_ms: amendment.authorized_at_ms,
    clearing_level: 0,
    amendment_ref: amendment.amendment_ref,
  };
}

// ── Sensor Integration (Claim 9) ──────────────────────────────────

export function computeSensorFingerprint(
  procId: string,
  factors: { factor_a: number; factor_b: number; factor_c: number },
  sensorData: Record<string, unknown>,
): string {
  const sensorHash = sha256(JSON.stringify(sensorData));
  return sha256(
    `SENSOR:${procId}:${factors.factor_a}:${factors.factor_b}:${factors.factor_c}:${sensorHash}`,
  ).slice(0, 12);
}

export function createSensorLeaf(
  procId: string,
  sensorFingerprint: string,
  clearingLevel: number,
  timestampMs: number,
): MilestoneLeaf {
  return {
    fingerprint: sensorFingerprint,
    leaf_type: "sensor",
    procedure_id: procId,
    verdict: "PASS",
    timestamp_ms: timestampMs,
    clearing_level: clearingLevel,
    sensor_data_hash: sensorFingerprint,
  };
}

// ── Policy State (Claim 8) ────────────────────────────────────────

export function createPolicyStateLeaf(
  clearingLevel: number,
  framework: string,
  processVersion: string,
  authorizedParties: string[],
): MilestoneLeaf {
  const ts = Date.now();
  const fp = sha256(
    `POLICY_STATE:${clearingLevel}:${framework}:${processVersion}:${authorizedParties.join(",")}:${ts}`,
  ).slice(0, 12);

  return {
    fingerprint: fp,
    leaf_type: "policy_state",
    procedure_id: `POLICY-STATE`,
    verdict: "PASS",
    timestamp_ms: ts,
    clearing_level: clearingLevel,
    frameworks: [framework],
    process_version: processVersion,
    authorized_parties: authorizedParties,
  };
}
