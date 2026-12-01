"""SWT3 AI Witness SDK -- Hierarchical Milestone Merkle Trees (PPA #34).

Three-tier Merkle tree for phased physical processes.

    Tier 1 (Milestone): Attestation fingerprints -> milestone root
    Tier 2 (Phase):     Milestone roots -> phase root
    Tier 3 (Structure): Phase roots -> structure root

Each tier uses domain-separated leaf AND node prefixes to prevent
cross-tier hash collisions at every level (Claim 1 c/e/f/g).

The existing SWT3:LEAF:/SWT3:NODE: prefixes (flat daily rollup)
are PROTOCOL-LOCKED and not modified here.

Patent pending (PPA #34, 22 claims).
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

# -- Domain Separation Prefixes (Claim 1g) --

MILESTONE_LEAF_PREFIX = "SWT3:MILESTONE_LEAF:"
MILESTONE_NODE_PREFIX = "SWT3:MILESTONE_NODE:"
PHASE_LEAF_PREFIX = "SWT3:PHASE_LEAF:"
PHASE_NODE_PREFIX = "SWT3:PHASE_NODE:"
STRUCTURE_LEAF_PREFIX = "SWT3:STRUCTURE_LEAF:"
STRUCTURE_NODE_PREFIX = "SWT3:STRUCTURE_NODE:"


def _sha256(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


# -- Tier-Specific Hashing --

def hash_milestone_leaf(fingerprint: str) -> str:
    return _sha256(MILESTONE_LEAF_PREFIX + fingerprint)


def hash_milestone_node(left: str, right: str) -> str:
    return _sha256(MILESTONE_NODE_PREFIX + left + ":" + right)


def hash_phase_leaf(milestone_root: str) -> str:
    return _sha256(PHASE_LEAF_PREFIX + milestone_root)


def hash_phase_node(left: str, right: str) -> str:
    return _sha256(PHASE_NODE_PREFIX + left + ":" + right)


def hash_structure_leaf(phase_root: str) -> str:
    return _sha256(STRUCTURE_LEAF_PREFIX + phase_root)


def hash_structure_node(left: str, right: str) -> str:
    return _sha256(STRUCTURE_NODE_PREFIX + left + ":" + right)


# -- Generic Merkle Tree Builder --

def _build_tree(items: List[str], leaf_fn, node_fn) -> Tuple[str, List[List[str]]]:
    if not items:
        return "", []
    sorted_items = sorted(items)
    level = [leaf_fn(i) for i in sorted_items]
    layers = [level[:]]
    while len(level) > 1:
        next_level = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                next_level.append(node_fn(level[i], level[i + 1]))
            else:
                next_level.append(level[i])
        level = next_level
        layers.append(level[:])
    return level[0], layers


# -- Root Computation (Claim 1) --

def compute_milestone_root(leaves: List[Dict[str, Any]]) -> str:
    fps = [leaf["fingerprint"] for leaf in leaves]
    root, _ = _build_tree(fps, hash_milestone_leaf, hash_milestone_node)
    return root


def compute_phase_root(milestone_roots: List[str]) -> str:
    root, _ = _build_tree(milestone_roots, hash_phase_leaf, hash_phase_node)
    return root


def compute_structure_root(phase_roots: List[str]) -> str:
    root, _ = _build_tree(phase_roots, hash_structure_leaf, hash_structure_node)
    return root


# -- ID Generation --

def generate_milestone_id(structure_id: str, phase: str, name: str, ts: int) -> str:
    h = _sha256(f"MS:{structure_id}:{phase}:{name}:{ts}")
    return f"MS-{h[:16]}"


def generate_phase_id(structure_id: str, name: str, seq: int, ts: int) -> str:
    h = _sha256(f"PH:{structure_id}:{name}:{seq}:{ts}")
    return f"PH-{h[:16]}"


def generate_structure_id(tenant_id: str, name: str, ts: int) -> str:
    h = _sha256(f"ST:{tenant_id}:{name}:{ts}")
    return f"ST-{h[:16]}"


# -- Terminal Verdict (Claim 4) --

def get_terminal_verdict(
    leaves: List[Dict[str, Any]], procedure_id: str
) -> Optional[Dict[str, Any]]:
    history = sorted(
        [l for l in leaves if l.get("procedure_id") == procedure_id],
        key=lambda x: x.get("timestamp_ms", 0),
    )
    if not history:
        return None
    terminal = history[-1]
    return {
        "verdict": terminal["verdict"],
        "fingerprint": terminal["fingerprint"],
        "history": history,
    }


# -- Multi-Tier Proof (Claims 5, 6) --

def _build_proof_from_layers(
    target_index: int, layers: List[List[str]]
) -> List[Dict[str, str]]:
    steps = []
    index = target_index
    for lvl in range(len(layers) - 1):
        level = layers[lvl]
        if index % 2 == 0:
            if index + 1 < len(level):
                steps.append({"hash": level[index + 1], "position": "right"})
        else:
            steps.append({"hash": level[index - 1], "position": "left"})
        index //= 2
    return steps


def verify_multi_tier_proof(fingerprint: str, proof: Dict[str, Any]) -> bool:
    # Milestone tier
    current = hash_milestone_leaf(fingerprint)
    for step in proof["milestone_steps"]:
        if step["position"] == "left":
            current = hash_milestone_node(step["hash"], current)
        else:
            current = hash_milestone_node(current, step["hash"])
    if current != proof["milestone_root"]:
        return False

    # Boundary 1
    expected_b1 = _sha256(f"BOUNDARY:milestone:phase:{proof['milestone_root']}")
    if len(proof["boundaries"]) < 1 or proof["boundaries"][0]["transition_hash"] != expected_b1:
        return False

    # Phase tier
    current = hash_phase_leaf(proof["milestone_root"])
    for step in proof["phase_steps"]:
        if step["position"] == "left":
            current = hash_phase_node(step["hash"], current)
        else:
            current = hash_phase_node(current, step["hash"])
    if current != proof["phase_root"]:
        return False

    # Boundary 2
    expected_b2 = _sha256(f"BOUNDARY:phase:structure:{proof['phase_root']}")
    if len(proof["boundaries"]) < 2 or proof["boundaries"][1]["transition_hash"] != expected_b2:
        return False

    # Structure tier
    current = hash_structure_leaf(proof["phase_root"])
    for step in proof["structure_steps"]:
        if step["position"] == "left":
            current = hash_structure_node(step["hash"], current)
        else:
            current = hash_structure_node(current, step["hash"])
    if current != proof["structure_root"]:
        return False

    return True


# -- Sensor Integration (Claim 9) --

def compute_sensor_fingerprint(
    proc_id: str,
    factors: Dict[str, float],
    sensor_data: Dict[str, Any],
) -> str:
    sensor_hash = _sha256(json.dumps(sensor_data, sort_keys=True))
    return _sha256(
        f"SENSOR:{proc_id}:{factors['factor_a']}:{factors['factor_b']}:{factors['factor_c']}:{sensor_hash}"
    )[:12]


# -- MilestoneAccumulator (SDK-side convenience class) --

@dataclass
class MilestoneAccumulator:
    """SDK-side hierarchical Merkle accumulator for phased processes."""

    structure_id: str = ""
    _phases: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    _milestones: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def add_phase(
        self,
        phase_id: str,
        name: str,
        sequence: int,
        min_clearing_level: int = 0,
        required_framework: Optional[str] = None,
        process_version: Optional[str] = None,
    ) -> str:
        self._phases[phase_id] = {
            "phase_id": phase_id,
            "name": name,
            "sequence": sequence,
            "milestone_ids": [],
            "min_clearing_level": min_clearing_level,
            "required_framework": required_framework,
            "process_version": process_version,
        }
        return phase_id

    def add_milestone(
        self,
        milestone_id: str,
        phase_id: str,
        name: str,
        required_procedures: List[str],
        min_attestation_count: int = 1,
    ) -> str:
        self._milestones[milestone_id] = {
            "milestone_id": milestone_id,
            "phase_id": phase_id,
            "name": name,
            "required_procedures": required_procedures,
            "leaves": [],
            "min_attestation_count": min_attestation_count,
        }
        if phase_id in self._phases:
            self._phases[phase_id]["milestone_ids"].append(milestone_id)
        return milestone_id

    def add_leaf(
        self,
        milestone_id: str,
        fingerprint: str,
        procedure_id: str,
        verdict: str = "PASS",
        clearing_level: int = 0,
        leaf_type: str = "attestation",
    ) -> None:
        if milestone_id not in self._milestones:
            raise ValueError(f"Unknown milestone: {milestone_id}")
        self._milestones[milestone_id]["leaves"].append({
            "fingerprint": fingerprint,
            "leaf_type": leaf_type,
            "procedure_id": procedure_id,
            "verdict": verdict,
            "timestamp_ms": int(time.time() * 1000),
            "clearing_level": clearing_level,
        })

    def check_gate(self, phase_id: str) -> Dict[str, Any]:
        if phase_id not in self._phases:
            raise ValueError(f"Unknown phase: {phase_id}")
        phase = self._phases[phase_id]
        failing = []
        missing = []
        unresolved = []

        for ms_id in phase["milestone_ids"]:
            ms = self._milestones.get(ms_id)
            if not ms:
                continue
            override = any(l["leaf_type"] == "override" for l in ms["leaves"])
            if override:
                continue
            for proc_id in ms["required_procedures"]:
                tv = get_terminal_verdict(ms["leaves"], proc_id)
                if tv is None:
                    missing.append({"milestone_id": ms_id, "procedure_id": proc_id})
                    if ms_id not in failing:
                        failing.append(ms_id)
                elif tv["verdict"] == "FAIL":
                    unresolved.append({
                        "milestone_id": ms_id,
                        "procedure_id": proc_id,
                        "fingerprint": tv["fingerprint"],
                    })
                    if ms_id not in failing:
                        failing.append(ms_id)

        return {
            "passed": len(failing) == 0,
            "failing_milestones": failing,
            "missing_procedures": missing,
            "unresolved_fails": unresolved,
        }

    @property
    def structure_root(self) -> str:
        phase_roots = []
        for phase in sorted(self._phases.values(), key=lambda p: p["sequence"]):
            ms_roots = []
            for ms_id in phase["milestone_ids"]:
                ms = self._milestones.get(ms_id)
                if ms:
                    ms_roots.append(compute_milestone_root(ms["leaves"]))
            phase_roots.append(compute_phase_root(ms_roots))
        return compute_structure_root(phase_roots)

    def get_multi_tier_proof(self, fingerprint: str) -> Optional[Dict[str, Any]]:
        # Find which milestone contains this fingerprint
        target_ms = None
        target_phase = None
        for ms_id, ms in self._milestones.items():
            if any(l["fingerprint"] == fingerprint for l in ms["leaves"]):
                target_ms = ms
                target_phase_id = ms["phase_id"]
                target_phase = self._phases.get(target_phase_id)
                break

        if not target_ms or not target_phase:
            return None

        # Tier 1: Milestone
        fps = sorted([l["fingerprint"] for l in target_ms["leaves"]])
        idx = fps.index(fingerprint) if fingerprint in fps else -1
        if idx == -1:
            return None
        ms_root, ms_layers = _build_tree(
            [l["fingerprint"] for l in target_ms["leaves"]],
            hash_milestone_leaf,
            hash_milestone_node,
        )
        ms_steps = _build_proof_from_layers(sorted([l["fingerprint"] for l in target_ms["leaves"]]).index(fingerprint), ms_layers)

        # Tier 2: Phase
        ms_roots = []
        for mid in target_phase["milestone_ids"]:
            m = self._milestones.get(mid)
            if m:
                ms_roots.append(compute_milestone_root(m["leaves"]))
        ph_root, ph_layers = _build_tree(ms_roots, hash_phase_leaf, hash_phase_node)
        sorted_ms_roots = sorted(ms_roots)
        mr_idx = sorted_ms_roots.index(ms_root) if ms_root in sorted_ms_roots else -1
        if mr_idx == -1:
            return None
        ph_steps = _build_proof_from_layers(mr_idx, ph_layers)

        # Tier 3: Structure
        phase_roots = []
        for phase in sorted(self._phases.values(), key=lambda p: p["sequence"]):
            mrs = []
            for mid in phase["milestone_ids"]:
                m = self._milestones.get(mid)
                if m:
                    mrs.append(compute_milestone_root(m["leaves"]))
            phase_roots.append(compute_phase_root(mrs))
        st_root, st_layers = _build_tree(phase_roots, hash_structure_leaf, hash_structure_node)
        sorted_ph_roots = sorted(phase_roots)
        pr_idx = sorted_ph_roots.index(ph_root) if ph_root in sorted_ph_roots else -1
        if pr_idx == -1:
            return None
        st_steps = _build_proof_from_layers(pr_idx, st_layers)

        boundaries = [
            {"from_tier": "milestone", "to_tier": "phase", "transition_hash": _sha256(f"BOUNDARY:milestone:phase:{ms_root}")},
            {"from_tier": "phase", "to_tier": "structure", "transition_hash": _sha256(f"BOUNDARY:phase:structure:{ph_root}")},
        ]

        return {
            "fingerprint": fingerprint,
            "leaf_hash": hash_milestone_leaf(fingerprint),
            "milestone_steps": ms_steps,
            "milestone_root": ms_root,
            "phase_steps": ph_steps,
            "phase_root": ph_root,
            "structure_steps": st_steps,
            "structure_root": st_root,
            "boundaries": boundaries,
            "total_steps": len(ms_steps) + len(ph_steps) + len(st_steps),
        }
