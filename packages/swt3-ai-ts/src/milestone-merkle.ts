/**
 * SWT3 AI Witness SDK -- Hierarchical Milestone Merkle Trees (PPA #34).
 *
 * Three-tier Merkle tree for phased physical processes.
 * Uses domain-separated prefixes at each tier to prevent cross-tier
 * hash collisions (Claim 1 c/e/f/g).
 *
 * Patent pending (PPA #34, 22 claims).
 */

import { createHash } from "crypto";

function sha256(data: string): string {
  return createHash("sha256").update(data, "utf-8").digest("hex");
}

// -- Domain Separation Prefixes (Claim 1g) --

const P = {
  ML: "SWT3:MILESTONE_LEAF:",
  MN: "SWT3:MILESTONE_NODE:",
  PL: "SWT3:PHASE_LEAF:",
  PN: "SWT3:PHASE_NODE:",
  SL: "SWT3:STRUCTURE_LEAF:",
  SN: "SWT3:STRUCTURE_NODE:",
} as const;

// -- Tier-Specific Hashing --

export function hashMilestoneLeaf(fp: string): string { return sha256(P.ML + fp); }
export function hashMilestoneNode(l: string, r: string): string { return sha256(P.MN + l + ":" + r); }
export function hashPhaseLeaf(root: string): string { return sha256(P.PL + root); }
export function hashPhaseNode(l: string, r: string): string { return sha256(P.PN + l + ":" + r); }
export function hashStructureLeaf(root: string): string { return sha256(P.SL + root); }
export function hashStructureNode(l: string, r: string): string { return sha256(P.SN + l + ":" + r); }

// -- Types --

export interface MilestoneLeaf {
  fingerprint: string;
  leaf_type: string;
  procedure_id: string;
  verdict: string;
  timestamp_ms: number;
  clearing_level: number;
  [key: string]: unknown;
}

interface ProofStep { hash: string; position: "left" | "right" }

export interface MultiTierProof {
  fingerprint: string;
  leaf_hash: string;
  milestone_steps: ProofStep[];
  milestone_root: string;
  phase_steps: ProofStep[];
  phase_root: string;
  structure_steps: ProofStep[];
  structure_root: string;
  boundaries: Array<{ from_tier: string; to_tier: string; transition_hash: string }>;
  total_steps: number;
}

// -- Generic Merkle Builder --

function buildTree(
  items: string[],
  leafFn: (s: string) => string,
  nodeFn: (l: string, r: string) => string,
): { root: string; layers: string[][] } {
  if (items.length === 0) return { root: "", layers: [] };
  const sorted = [...items].sort();
  let level = sorted.map(leafFn);
  const layers: string[][] = [level];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) next.push(nodeFn(level[i], level[i + 1]));
      else next.push(level[i]);
    }
    level = next;
    layers.push(level);
  }
  return { root: level[0], layers };
}

function buildProofFromLayers(targetIdx: number, layers: string[][]): ProofStep[] {
  const steps: ProofStep[] = [];
  let idx = targetIdx;
  for (let lvl = 0; lvl < layers.length - 1; lvl++) {
    const level = layers[lvl];
    if (idx % 2 === 0) {
      if (idx + 1 < level.length) steps.push({ hash: level[idx + 1], position: "right" });
    } else {
      steps.push({ hash: level[idx - 1], position: "left" });
    }
    idx = Math.floor(idx / 2);
  }
  return steps;
}

// -- Root Computation --

export function computeMilestoneRoot(leaves: MilestoneLeaf[]): string {
  const { root } = buildTree(leaves.map(l => l.fingerprint), hashMilestoneLeaf, hashMilestoneNode);
  return root;
}

export function computePhaseRoot(milestoneRoots: string[]): string {
  const { root } = buildTree(milestoneRoots, hashPhaseLeaf, hashPhaseNode);
  return root;
}

export function computeStructureRoot(phaseRoots: string[]): string {
  const { root } = buildTree(phaseRoots, hashStructureLeaf, hashStructureNode);
  return root;
}

// -- Proof Verification --

export function verifyMultiTierProof(fingerprint: string, proof: MultiTierProof): boolean {
  let current = hashMilestoneLeaf(fingerprint);
  for (const step of proof.milestone_steps) {
    current = step.position === "left"
      ? hashMilestoneNode(step.hash, current)
      : hashMilestoneNode(current, step.hash);
  }
  if (current !== proof.milestone_root) return false;

  const b1 = sha256(`BOUNDARY:milestone:phase:${proof.milestone_root}`);
  if (!proof.boundaries[0] || proof.boundaries[0].transition_hash !== b1) return false;

  current = hashPhaseLeaf(proof.milestone_root);
  for (const step of proof.phase_steps) {
    current = step.position === "left"
      ? hashPhaseNode(step.hash, current)
      : hashPhaseNode(current, step.hash);
  }
  if (current !== proof.phase_root) return false;

  const b2 = sha256(`BOUNDARY:phase:structure:${proof.phase_root}`);
  if (!proof.boundaries[1] || proof.boundaries[1].transition_hash !== b2) return false;

  current = hashStructureLeaf(proof.phase_root);
  for (const step of proof.structure_steps) {
    current = step.position === "left"
      ? hashStructureNode(step.hash, current)
      : hashStructureNode(current, step.hash);
  }
  return current === proof.structure_root;
}

// -- Sensor Integration (Claim 9) --

export function computeSensorFingerprint(
  procId: string,
  factors: { factor_a: number; factor_b: number; factor_c: number },
  sensorData: Record<string, unknown>,
): string {
  const sensorHash = sha256(JSON.stringify(sensorData));
  return sha256(`SENSOR:${procId}:${factors.factor_a}:${factors.factor_b}:${factors.factor_c}:${sensorHash}`).slice(0, 12);
}

// -- MilestoneAccumulator (SDK-side convenience class) --

interface PhaseEntry {
  phase_id: string;
  name: string;
  sequence: number;
  milestone_ids: string[];
  min_clearing_level: number;
  required_framework?: string;
  process_version?: string;
}

interface MilestoneEntry {
  milestone_id: string;
  phase_id: string;
  name: string;
  required_procedures: string[];
  leaves: MilestoneLeaf[];
  min_attestation_count: number;
}

export class MilestoneAccumulator {
  structureId: string;
  private phases = new Map<string, PhaseEntry>();
  private milestones = new Map<string, MilestoneEntry>();

  constructor(structureId: string = "") {
    this.structureId = structureId;
  }

  addPhase(
    phaseId: string,
    name: string,
    sequence: number,
    opts?: { minClearingLevel?: number; requiredFramework?: string; processVersion?: string },
  ): string {
    this.phases.set(phaseId, {
      phase_id: phaseId,
      name,
      sequence,
      milestone_ids: [],
      min_clearing_level: opts?.minClearingLevel ?? 0,
      required_framework: opts?.requiredFramework,
      process_version: opts?.processVersion,
    });
    return phaseId;
  }

  addMilestone(
    milestoneId: string,
    phaseId: string,
    name: string,
    requiredProcedures: string[],
    minAttestationCount = 1,
  ): string {
    this.milestones.set(milestoneId, {
      milestone_id: milestoneId,
      phase_id: phaseId,
      name,
      required_procedures: requiredProcedures,
      leaves: [],
      min_attestation_count: minAttestationCount,
    });
    const phase = this.phases.get(phaseId);
    if (phase) phase.milestone_ids.push(milestoneId);
    return milestoneId;
  }

  addLeaf(
    milestoneId: string,
    fingerprint: string,
    procedureId: string,
    verdict = "PASS",
    clearingLevel = 0,
    leafType = "attestation",
  ): void {
    const ms = this.milestones.get(milestoneId);
    if (!ms) throw new Error(`Unknown milestone: ${milestoneId}`);
    ms.leaves.push({
      fingerprint,
      leaf_type: leafType,
      procedure_id: procedureId,
      verdict,
      timestamp_ms: Date.now(),
      clearing_level: clearingLevel,
    });
  }

  checkGate(phaseId: string): { passed: boolean; failingMilestones: string[]; missingProcedures: Array<{ milestoneId: string; procedureId: string }> } {
    const phase = this.phases.get(phaseId);
    if (!phase) throw new Error(`Unknown phase: ${phaseId}`);

    const failing: string[] = [];
    const missing: Array<{ milestoneId: string; procedureId: string }> = [];

    for (const msId of phase.milestone_ids) {
      const ms = this.milestones.get(msId);
      if (!ms) continue;
      if (ms.leaves.some(l => l.leaf_type === "override")) continue;

      let msFailing = false;
      for (const procId of ms.required_procedures) {
        const procLeaves = ms.leaves
          .filter(l => l.procedure_id === procId)
          .sort((a, b) => a.timestamp_ms - b.timestamp_ms);
        if (procLeaves.length === 0) {
          missing.push({ milestoneId: msId, procedureId: procId });
          msFailing = true;
        } else if (procLeaves[procLeaves.length - 1].verdict === "FAIL") {
          msFailing = true;
        }
      }
      if (msFailing) failing.push(msId);
    }

    return { passed: failing.length === 0, failingMilestones: failing, missingProcedures: missing };
  }

  get structureRoot(): string {
    const sorted = [...this.phases.values()].sort((a, b) => a.sequence - b.sequence);
    const phaseRoots = sorted.map(phase => {
      const msRoots = phase.milestone_ids
        .map(id => this.milestones.get(id))
        .filter(Boolean)
        .map(ms => computeMilestoneRoot(ms!.leaves));
      return computePhaseRoot(msRoots);
    });
    return computeStructureRoot(phaseRoots);
  }

  getMultiTierProof(fingerprint: string): MultiTierProof | null {
    // Find milestone
    let targetMs: MilestoneEntry | undefined;
    for (const ms of this.milestones.values()) {
      if (ms.leaves.some(l => l.fingerprint === fingerprint)) {
        targetMs = ms;
        break;
      }
    }
    if (!targetMs) return null;

    const phase = this.phases.get(targetMs.phase_id);
    if (!phase) return null;

    // Tier 1
    const fps = targetMs.leaves.map(l => l.fingerprint);
    const msTree = buildTree(fps, hashMilestoneLeaf, hashMilestoneNode);
    const sortedFps = [...fps].sort();
    const fpIdx = sortedFps.indexOf(fingerprint);
    if (fpIdx === -1) return null;
    const msSteps = buildProofFromLayers(fpIdx, msTree.layers);

    // Tier 2
    const msRoots = phase.milestone_ids
      .map(id => this.milestones.get(id))
      .filter(Boolean)
      .map(ms => computeMilestoneRoot(ms!.leaves));
    const phTree = buildTree(msRoots, hashPhaseLeaf, hashPhaseNode);
    const sortedMR = [...msRoots].sort();
    const mrIdx = sortedMR.indexOf(msTree.root);
    if (mrIdx === -1) return null;
    const phSteps = buildProofFromLayers(mrIdx, phTree.layers);

    // Tier 3
    const sorted = [...this.phases.values()].sort((a, b) => a.sequence - b.sequence);
    const phaseRoots = sorted.map(p => {
      const roots = p.milestone_ids
        .map(id => this.milestones.get(id))
        .filter(Boolean)
        .map(ms => computeMilestoneRoot(ms!.leaves));
      return computePhaseRoot(roots);
    });
    const stTree = buildTree(phaseRoots, hashStructureLeaf, hashStructureNode);
    const sortedPR = [...phaseRoots].sort();
    const prIdx = sortedPR.indexOf(phTree.root);
    if (prIdx === -1) return null;
    const stSteps = buildProofFromLayers(prIdx, stTree.layers);

    return {
      fingerprint,
      leaf_hash: hashMilestoneLeaf(fingerprint),
      milestone_steps: msSteps,
      milestone_root: msTree.root,
      phase_steps: phSteps,
      phase_root: phTree.root,
      structure_steps: stSteps,
      structure_root: stTree.root,
      boundaries: [
        { from_tier: "milestone", to_tier: "phase", transition_hash: sha256(`BOUNDARY:milestone:phase:${msTree.root}`) },
        { from_tier: "phase", to_tier: "structure", transition_hash: sha256(`BOUNDARY:phase:structure:${phTree.root}`) },
      ],
      total_steps: msSteps.length + phSteps.length + stSteps.length,
    };
  }
}
