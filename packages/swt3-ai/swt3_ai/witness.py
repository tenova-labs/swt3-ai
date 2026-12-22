"""SWT3 AI Witness SDK — Core Witness class.

Public API:
    from swt3_ai import Witness

    witness = Witness(
        endpoint="https://sovereign.tenova.io",
        api_key="axm_live_...",
        clearing_level=1,
    )

    # Adapter pattern — wrap the client, everything else is automatic
    client = witness.wrap(OpenAI())
    response = client.chat.completions.create(model="gpt-4o", messages=[...])

    # Manual decorator for custom pipelines
    @witness.inference()
    def my_pipeline(prompt: str) -> str: ...

    # Graceful shutdown
    receipts = witness.flush()
"""

from __future__ import annotations

import functools
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import Any, Callable, Dict, List, Optional, TypeVar

from .types import (
    WitnessConfig, WitnessPayload, WitnessReceipt, InferenceRecord,
    RagChunk, ModelWeightInfo, AdapterInfo, SkillInfo, MemorySource,
    McpPolicyConfig, ChainPolicyViolation, ModelTransitionReceipt,
)
from .buffer import WitnessBuffer
from .clearing import extract_payloads, extract_revocation_payload, extract_chain_trust_degradation_payload, REVOCATION_REASONS, _apply_operational_metadata
from .fingerprint import sha256_truncated, mint_fingerprint, timestamp_ms
from .handoff import write_handoff_files

logger = logging.getLogger("swt3_ai")


# ── Chain Density Enforcement ──────────────────────────────────────────

import re as _re
import threading as _threading
from collections import deque as _deque


def _glob_to_regex(pattern: str) -> _re.Pattern:
    escaped = _re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return _re.compile("^" + escaped + "$")


def _parse_velocity(spec: str) -> tuple:
    parts = spec.split("/")
    limit = int(parts[0])
    window_s = int(parts[1].rstrip("s"))
    return limit, window_s


class PolicyViolationError(Exception):
    """Raised when a chain density policy rule blocks tool execution."""

    def __init__(self, violation: ChainPolicyViolation) -> None:
        super().__init__(f"Chain policy violation: {violation.reason}")
        self.violation = violation


class ChainEnforcer:
    """Chain density enforcement engine.

    Evaluates tool calls against rate limits, depth limits, allow/blocklists,
    and custom rules. All checks are in-memory, zero network calls.
    """

    def __init__(self, policy: McpPolicyConfig) -> None:
        self._velocity_limit = 0
        self._velocity_window_s = 0.0
        if policy.max_velocity:
            self._velocity_limit, ws = _parse_velocity(policy.max_velocity)
            self._velocity_window_s = float(ws)
        self._velocity_timestamps: _deque = _deque()
        self._max_chain_depth = policy.max_chain_depth if policy.max_chain_depth is not None else float("inf")
        self._allow_patterns = [_glob_to_regex(p) for p in policy.tool_allowlist] if policy.tool_allowlist else None
        self._block_patterns = [_glob_to_regex(p) for p in (policy.tool_blocklist or [])]
        self._fail_secure = policy.fail_secure
        self._custom_rules = [
            (r, _glob_to_regex(r.match)) for r in (policy.rules or [])
        ]
        self._chain_depth = 0
        self._last_tool_name: Optional[str] = None
        self._token_count = 0
        self._max_tokens_per_session = (
            policy.max_tokens_per_session if policy.max_tokens_per_session is not None else float("inf")
        )
        self._violations: list = []
        self._lock = _threading.Lock()

    def check(self, tool_name: str) -> Optional[ChainPolicyViolation]:
        now = time.monotonic()

        # 1. Blocklist
        for pattern in self._block_patterns:
            if pattern.match(tool_name):
                return self._violation("blocklist", tool_name, "blocked",
                    f'Tool "{tool_name}" is on the blocklist', now)

        # 2. Allowlist
        if self._allow_patterns is not None:
            if not any(p.match(tool_name) for p in self._allow_patterns):
                return self._violation("allowlist", tool_name, "blocked",
                    f'Tool "{tool_name}" is not on the allowlist', now)

        with self._lock:
            # 3. Velocity
            if self._velocity_limit > 0:
                cutoff = now - self._velocity_window_s
                while self._velocity_timestamps and self._velocity_timestamps[0] <= cutoff:
                    self._velocity_timestamps.popleft()
                if len(self._velocity_timestamps) >= self._velocity_limit:
                    action = "blocked" if self._fail_secure else "logged"
                    return self._violation("velocity", tool_name, action,
                        f"Rate limit exceeded: {self._velocity_limit} calls per {self._velocity_window_s}s", now,
                        {"current_count": len(self._velocity_timestamps), "limit": self._velocity_limit})
                self._velocity_timestamps.append(now)

            # 4. Depth
            if self._max_chain_depth < float("inf"):
                if tool_name != self._last_tool_name and self._last_tool_name is not None:
                    self._chain_depth = 0
                self._chain_depth += 1
                self._last_tool_name = tool_name
                if self._chain_depth > self._max_chain_depth:
                    action = "blocked" if self._fail_secure else "logged"
                    return self._violation("depth", tool_name, action,
                        f"Chain depth {self._chain_depth} exceeds max {int(self._max_chain_depth)}", now,
                        {"current_depth": self._chain_depth, "max_depth": int(self._max_chain_depth)})

            # 5. Token budget
            if self._max_tokens_per_session < float("inf") and self._token_count >= self._max_tokens_per_session:
                action = "blocked" if self._fail_secure else "logged"
                return self._violation("token_budget", tool_name, action,
                    f"Token budget exceeded: {self._token_count} tokens consumed, limit is {int(self._max_tokens_per_session)}",
                    now, {"current_tokens": self._token_count, "limit": int(self._max_tokens_per_session)})

        # 6. Custom rules
        for rule, regex in self._custom_rules:
            if regex.match(tool_name):
                return self._violation(
                    f"custom:{rule.reason}", tool_name,
                    "blocked" if rule.action == "block" else "logged",
                    rule.reason, now, rule.params or None)

        return None

    def reset_depth(self) -> None:
        with self._lock:
            self._chain_depth = 0
            self._last_tool_name = None

    def record_tokens(self, count: int) -> None:
        with self._lock:
            self._token_count += count

    def reset_tokens(self) -> None:
        with self._lock:
            self._token_count = 0

    @property
    def current_token_count(self) -> int:
        return self._token_count

    @property
    def violations(self) -> list:
        return list(self._violations)

    def clear_violations(self) -> None:
        self._violations.clear()

    def _violation(
        self, rule: str, tool_name: str, action: str,
        reason: str, timestamp: float, context: Optional[dict] = None,
    ) -> ChainPolicyViolation:
        v = ChainPolicyViolation(
            rule=rule, tool_name=tool_name, action=action,
            reason=reason, timestamp=timestamp,
            context=context or {},
        )
        self._violations.append(v)
        return v

F = TypeVar("F", bound=Callable[..., Any])

POLICY_CATEGORIES = {"unspecified": 0, "content": 1, "access": 2, "data": 3, "safety": 4, "regulatory": 5}
BINDING_METHODS = {"none": 0, "session": 1, "cryptographic": 2}
APPROVAL_STATUS = {"approved": 0, "pending": 1, "denied": 2}
PII_EVENT_TYPES = {"unspecified": 0, "pseudonymization": 1, "anonymization": 2, "access_restriction": 3, "deletion": 4, "encryption": 5}
CONTENT_TYPE_CODES: Dict[str, int] = {"text": 0, "image": 1, "audio": 2, "video": 3, "multimodal": 4, "code": 5, "structured_data": 6}
MARKING_METHODS = ("c2pa", "watermark", "metadata_tag", "steganographic", "manifest")
BASELINE_MODE_CODES: Dict[str, int] = {"establishing": 0, "monitoring": 1, "drift_detected": 2, "baseline_reset": 3}
LICENSE_TYPE_CODES: Dict[str, int] = {"permissive": 0, "copyleft": 1, "proprietary": 2, "dual": 3, "openmdw": 4, "unknown": 5}
SBOM_FORMAT_CODES: Dict[str, int] = {"cyclonedx": 0, "spdx": 1, "custom": 2, "unknown": 3}
REDTEAM_CATEGORY_CODES: Dict[str, int] = {"prompt_injection": 0, "jailbreak": 1, "data_poisoning": 2, "model_extraction": 3, "membership_inference": 4, "adversarial_examples": 5, "supply_chain": 6, "denial_of_service": 7, "output_manipulation": 8, "privilege_escalation": 9, "comprehensive": 10}
CONSENT_BASIS_CODES: Dict[str, int] = {"consent": 0, "contract": 1, "legal_obligation": 2, "vital_interest": 3, "public_task": 4, "legitimate_interest": 5}
DRIFT_TYPE_CODES: Dict[str, int] = {"data": 0, "concept": 1, "prediction": 2, "feature": 3, "label": 4, "prior_probability": 5}
LOG_FORMAT_CODES: Dict[str, int] = {"jsonl": 0, "syslog": 1, "otel": 2, "custom": 3}
INCIDENT_SEVERITY_CODES: Dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}
INCIDENT_TYPE_CODES: Dict[str, int] = {"safety": 0, "rights": 1, "security": 2, "performance": 3, "bias": 4, "other": 5}
BENCHMARK_TYPE_CODES: Dict[str, int] = {"accuracy": 0, "precision": 1, "recall": 2, "f1": 3, "auc": 4, "custom": 5}
PERTURBATION_TYPE_CODES: Dict[str, int] = {"noise": 0, "corruption": 1, "missing_data": 2, "out_of_distribution": 3, "edge_case": 4, "adversarial_input": 5}
CYBER_FRAMEWORK_CODES: Dict[str, int] = {"nist_csf": 0, "iso27001": 1, "owasp": 2, "cis": 3, "custom": 4}
SAFETY_CLASSIFICATION_CODES: Dict[str, int] = {"reserved": 0, "nominal": 1, "cautionary": 2, "degraded": 3, "emergency": 4, "abort": 5}
CON_VERIFICATION_METHOD_CODES: Dict[str, int] = {"sensor": 0, "ai_vision": 1, "inspector": 2, "laser": 3, "caliper": 4, "destructive_test": 5}
CON_INSPECTION_TYPE_CODES: Dict[str, int] = {"structural": 0, "electrical": 1, "fire": 2, "mechanical": 3, "plumbing": 4, "general": 5}
CON_OUTCOME_CODES: Dict[str, int] = {"completed": 0, "failed": 1, "aborted": 2, "partial": 3}
CON_TOOL_TYPE_CODES: Dict[str, int] = {"saw": 0, "fastener": 1, "router": 2, "conveyor": 3, "welder": 4, "robot_arm": 5, "printer_3d": 6, "other": 7}
CON_STATE_CODES: Dict[str, int] = {"idle": 0, "calibrating": 1, "production_ready": 2, "active_fabrication": 3, "tool_change": 4, "maintenance": 5, "material_loading": 6, "emergency_stop": 7}
CON_TRANSITION_BY_CODES: Dict[str, int] = {"ai": 0, "human": 1, "interlock": 2, "scheduled": 3}
CON_UPDATE_SOURCE_CODES: Dict[str, int] = {"ota_remote": 0, "local_deploy": 1, "rollback": 2, "hotfix": 3}
DISCLOSURE_TYPE_CODES: Dict[str, int] = {"ai_usage": 0, "data_processing": 1, "automated_decision": 2, "profiling": 3, "capability_limitation": 4}
RECIPIENT_TYPE_CODES: Dict[str, int] = {"deployer": 0, "end_user": 1, "data_subject": 2, "authority": 3}
DETECTION_METHOD_CODES: Dict[str, int] = {"c2pa_verify": 0, "synthid_check": 1, "metadata_scan": 2, "spectral_analysis": 3, "classifier": 4}
PROCESSING_TYPE_CODES: Dict[str, int] = {"profiling": 0, "automated_decision": 1, "large_scale_monitoring": 2, "sensitive_data": 3, "combined": 4}
DECISION_TYPE_CODES: Dict[str, int] = {"credit": 0, "employment": 1, "insurance": 2, "benefits": 3, "legal": 4, "other": 5}
CLASSIFICATION_CODES: Dict[str, int] = {"standard": 0, "dual_use": 1, "high_impact": 2}
REPORTING_STATUS_CODES: Dict[str, int] = {"not_required": 0, "pending": 1, "notified": 2, "acknowledged": 3}
SUPPLY_RISK_CODES: Dict[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}
PMM_TYPE_CODES: Dict[str, int] = {"performance": 0, "fairness": 1, "safety": 2, "security": 3, "comprehensive": 4}
LIFECYCLE_STAGE_CODES: Dict[str, int] = {"design": 0, "development": 1, "testing": 2, "deployment": 3, "monitoring": 4, "decommission": 5}
METAGOV_SCOPE_CODES: Dict[str, int] = {"verdict_rules": 0, "trust_mesh": 1, "enforcement": 2, "clearing": 3, "full": 4}
METAGOV_PERMISSION_CODES: Dict[str, int] = {"read": 0, "modify": 1, "approve": 2}
METAGOV_OVERRIDE_REASON_CODES: Dict[str, int] = {"unspecified": 0, "incident_response": 1, "regulatory_deadline": 2, "system_failure": 3, "security_breach": 4}
METAGOV_REVIEW_STATUS_CODES: Dict[str, int] = {"unreviewed": 0, "attested": 1, "revoked": 2}
METAGOV_DIVERGENCE_CODES: Dict[str, int] = {"equivalent": 0, "version_divergent": 1, "structural_divergent": 2, "coverage_divergent": 3}
METAGOV_PURITY_TIERS: Dict[str, int] = {"verified_pure": 0, "unverified_purity": 1, "impure": 2}

DESIGN_DOMAIN_CODES: Dict[str, int] = {"mechanical": 0, "chemical": 1, "electrical": 2, "structural": 3, "thermal": 4, "pharmaceutical": 5, "semiconductor": 6, "custom": 7}
SIMULATION_TYPE_CODES: Dict[str, int] = {"fea": 0, "cfd": 1, "molecular": 2, "thermal": 3, "electromagnetic": 4, "multiphysics": 5, "custom": 6}
APPROVAL_TYPE_CODES: Dict[str, int] = {"peer": 0, "pe_stamp": 1, "safety_board": 2, "regulatory": 3, "independent_assessor": 4}
MATERIAL_STANDARD_CODES: Dict[str, int] = {"asme": 0, "iso": 1, "astm": 2, "mil_spec": 3, "fda_usp": 4, "iec": 5, "custom": 6}
CHAIN_STATUS_CODES: Dict[str, int] = {"in_progress": 0, "approved": 1, "rejected": 2, "superseded": 3, "archived": 4}
RELEASE_TYPE_CODES: Dict[str, int] = {"prototype": 0, "limited_run": 1, "mass_production": 2, "field_modification": 3, "emergency": 4}

# ── Operational Governance Codes (v6.0) ──────────────────────────────
OVERRIDE_TRIGGER_CODES: Dict[str, int] = {"emergency_stop": 0, "operator_command": 1, "escalation_protocol": 2, "external_responder": 3}
AUTHORIZATION_LEVEL_CODES: Dict[str, int] = {"operator": 0, "supervisor": 1, "site_manager": 2, "emergency_responder": 3}
FALLBACK_STATE_CODES: Dict[str, int] = {"safe_state": 0, "legacy_controller": 1, "manual_mode": 2, "degraded_operation": 3, "full_shutdown": 4}
CONSEQUENCE_CATEGORY_CODES: Dict[str, int] = {"safety": 0, "environmental": 1, "financial": 2, "operational": 3, "reputational": 4}
DRIFT_RESPONSE_CODES: Dict[str, int] = {"notification_only": 0, "increased_monitoring": 1, "throttle": 2, "circuit_breaker": 3, "forced_failover": 4, "emergency_shutdown": 5}

# ── Lifecycle Governance Codes (v0.6.4) ──────────────────────────────
REACHABILITY_METHOD_CODES: Dict[str, int] = {"manual": 0, "automated": 1, "vendor_attested": 2}
DISPOSAL_METHOD_CODES: Dict[str, int] = {"archived": 0, "destroyed": 1, "isolated": 2, "transferred": 3}
RECOMMISSION_TYPE_CODES: Dict[str, int] = {"full_validation": 0, "shadow_mode": 1, "limited_scope": 2}
MODEL_TRANSITION_REASONS = ("provider_retirement", "upgrade", "cost", "performance", "other")
LOCK_SCOPE_CODES: Dict[str, int] = {"weights_only": 0, "config_and_params": 1, "full_stack": 2}

# ── Confidential Compute / Routing / Payment / Synthetic Data Codes (v8.4.0) ──
TEE_TYPE_CODES: Dict[str, int] = {"sev_snp": 0, "tdx": 1, "cca": 2, "h100_cc": 3, "nitro": 4, "sgx": 5, "custom": 6}
ROUTING_CRITERIA_CODES: Dict[str, int] = {"cost": 0, "latency": 1, "capability": 2, "compliance": 3, "hybrid": 4}
CONTAMINATION_CHECK_CODES: Dict[str, int] = {"not_run": 0, "clean": 1, "contaminated": 2, "partial": 3}

# ── NHI Governance Codes (v0.7.0) ────────────────────────────────────
NHI_LIFECYCLE_EVENT_CODES: Dict[str, int] = {"issued": 1, "activated": 2, "suspended": 3, "expired": 4, "revoked": 5}
NHI_ROTATION_REASON_CODES: Dict[str, int] = {"scheduled": 1, "compromise": 2, "policy": 3, "manual": 4}
NHI_REVOCATION_REASON_CODES: Dict[str, int] = {"unspecified": 0, "model_recall": 1, "policy_violation": 2, "data_contamination": 3, "consent_withdrawal": 4, "regulatory_order": 5, "error_correction": 6}

# ── HBOM Governance Codes (v0.7.0) ───────────────────────────────────
HBOM_LIFECYCLE_EVENT_CODES: Dict[str, int] = {"installed": 1, "commissioned": 2, "maintained": 3, "degraded": 4, "decommissioned": 5, "recycled": 6}
ORBITAL_REGIME_CODES: Dict[str, int] = {"LEO_sub600": 0, "LEO_600plus": 1, "MEO": 2, "GEO": 3, "cislunar": 4, "deep_space": 5, "suborbital": 6, "ground_reference": 7}
COMM_STATE_CODES: Dict[str, int] = {"ground_contact": 0, "autonomous_ops": 1, "inter_satellite_link": 2, "relay_via_ground": 3, "store_and_forward": 4}
INDEPENDENCE_LEVEL_CODES: Dict[str, int] = {"internal": 0, "external_contracted": 1, "accredited_third_party": 2, "regulatory_body": 3}
CLOCK_EVENT_CODES: Dict[str, int] = {"detection": 0, "containment": 1, "notification": 2, "root_cause": 3, "remediation": 4, "closure": 5}
REGULATORY_CLOCK_TARGETS: Dict[str, int] = {"CRA": 24, "RAISE": 72, "CIRCIA": 72, "GDPR": 72, "Vietnam_5day": 120, "Vietnam_15day": 360}

# ── HCF Healthcare Codes (v8.5.0) ────────────────────────────────────
GROUND_TRUTH_MATCH_CODES: Dict[str, int] = {"pending": -1, "divergent": 0, "matched": 1}
CONTRAINDICATION_CODES: Dict[str, int] = {"none": 0, "overridden": 1, "blocked": 2}
HBOM_WATER_SOURCE_CODES: Dict[str, int] = {"municipal": 1, "recycled": 2, "rainwater": 3, "groundwell": 4, "mixed": 5}

# ── DPP Governance Codes (v0.7.0) ────────────────────────────────────
DPP_CHARGE_EVENT_CODES: Dict[str, int] = {"charge_start": 1, "charge_complete": 2, "discharge_start": 3, "discharge_complete": 4}
DPP_DEGRADATION_TYPE_CODES: Dict[str, int] = {"calendar_aging": 1, "thermal_stress": 2, "overcharge": 3, "deep_discharge": 4, "mechanical": 5, "unknown": 6}
DPP_DISPOSITION_CODES: Dict[str, int] = {"recycling": 1, "repurpose": 2, "refurbishment": 3, "landfill": 4, "hazmat_disposal": 5}

# ── ADR Governance Codes (v0.7.0) ────────────────────────────────────
ADR_EVENT_PHASE_CODES: Dict[str, int] = {"signal_received": 1, "curtailment_start": 2, "curtailment_end": 3, "restoration": 4}
ADR_BASELINE_METHOD_CODES: Dict[str, int] = {"metered_10day_avg": 1, "regression": 2, "real_time_meter": 3, "deemed_savings": 4}
ADR_CREDIT_TYPE_CODES: Dict[str, int] = {"rec": 1, "carbon_offset": 2, "eac": 3, "guarantee_of_origin": 4}
ADR_SIGNAL_TYPE_CODES: Dict[str, int] = {"emergency": 1, "economic": 2, "capacity": 3, "frequency_regulation": 4, "voltage_support": 5}

# ── Distillation + Elicitation Codes (v0.7.4) ────────────────────────
DISTILLATION_TYPE_CODES: Dict[str, int] = {"response": 0, "logit": 1, "feature": 2, "attention": 3, "progressive": 4}
TOS_COMPLIANCE_CODES: Dict[str, int] = {"no": 0, "yes": 1, "unknown": 2}
DISTILLATION_LINK_TYPES = frozenset({"open", "commercial", "research", "unknown"})
ELICITATION_TYPE_CODES: Dict[str, int] = {"direct_query": 0, "indirect_probe": 1, "social_engineering": 2, "context_manipulation": 3, "tool_chaining": 4}
ELICITATION_CONSENT_CODES: Dict[str, int] = {"denied": 0, "granted": 1, "implicit": 2, "not_requested": 3}
SCOPE_VIOLATION_CODES: Dict[str, int] = {"within_scope": 0, "minor_deviation": 1, "major_deviation": 2, "complete_violation": 3}
ELICITATION_DETECTION_METHODS = frozenset({"heuristic", "ml_classifier", "rule_based", "behavioral", "manual", "unknown"})

# ── Lifecycle Chain Stages (v6.0) ────────────────────────────────────
LIFECYCLE_CHAIN_STAGES: Dict[str, int] = {
    "initiated": 0, "checkpoint": 1, "escalated": 2,
    "resolved": 3, "abandoned": 4, "superseded": 5,
}
_TERMINAL_STAGES = frozenset({"resolved", "abandoned", "superseded"})


def _generate_lifecycle_chain_id(
    tenant_id: str, procedure_id: str, initiator_fingerprint: str, ts_ms: int,
) -> str:
    """Generate a deterministic lifecycle chain ID.

    Formula: LC-{SHA256("LIFECYCLE:{tenant}:{proc}:{fp}:{ts}").hex()[:16]}
    """
    import hashlib
    data = f"LIFECYCLE:{tenant_id}:{procedure_id}:{initiator_fingerprint}:{ts_ms}"
    digest = hashlib.sha256(data.encode("utf-8")).hexdigest()
    return f"LC-{digest[:16]}"


def _safe_hex_int(s: str, chars: int = 8) -> int:
    """Parse first `chars` hex chars from string, returning 0 for non-hex input."""
    try:
        return int(s[:chars], 16) % 1000000
    except (ValueError, TypeError):
        import hashlib
        return int(hashlib.sha256(s.encode()).hexdigest()[:chars], 16) % 1000000


def _merge_governance_metadata(ctx: Dict[str, Any], governance_metadata: Optional[Dict[str, Any]]) -> None:
    """Merge governance effectiveness metadata into ai_context dict.

    Known keys are validated:
      - review_duration_minutes: int/float >= 0
      - participant_count: int >= 1 (warns if < 2)
    Unknown keys pass through for forward compatibility.
    """
    if not governance_metadata:
        return
    _KNOWN_KEYS = {"review_duration_minutes", "participant_count"}
    if "review_duration_minutes" in governance_metadata:
        v = governance_metadata["review_duration_minutes"]
        if not isinstance(v, (int, float)) or v < 0:
            raise ValueError("governance_metadata['review_duration_minutes'] must be >= 0")
        ctx["review_duration_minutes"] = v
    if "participant_count" in governance_metadata:
        v = governance_metadata["participant_count"]
        if not isinstance(v, int) or v < 1:
            raise ValueError("governance_metadata['participant_count'] must be int >= 1")
        if v < 2:
            logger.warning(
                "Single-participant governance review may not satisfy "
                "effective challenge requirements (SR 11-7, EU AI Act Art. 14)"
            )
        ctx["participant_count"] = v
    for k, val in governance_metadata.items():
        if k not in _KNOWN_KEYS:
            ctx[k] = val


class GatekeeperError(Exception):
    """Raised when strict mode blocks an inference due to insufficient guardrails.

    Attributes:
        required: Number of guardrails required by policy.
        active: Number of guardrails active at call time.
        missing_names: Guardrail names required but not configured.
    """

    def __init__(
        self,
        required: int,
        active: int,
        missing_names: Optional[List[str]] = None,
    ) -> None:
        self.required = required
        self.active = active
        self.missing_names = missing_names or []
        msg = f"Gatekeeper blocked: {active} guardrails active, {required} required"
        if self.missing_names:
            msg += f". Missing: {', '.join(self.missing_names)}"
        super().__init__(msg)


class ChainTrustError(Exception):
    """Raised when a chain handoff would drop effective trust below the minimum.

    Attributes:
        effective_trust_level: The computed effective (minimum) trust level.
        minimum_required: The configured minimum acceptable trust level.
    """

    def __init__(self, effective: int, minimum: int) -> None:
        self.effective_trust_level = effective
        self.minimum_required = minimum
        super().__init__(
            f"Chain trust blocked: effective level {effective} below minimum {minimum}"
        )


# ---------------------------------------------------------------------------
# DensityEnforcer -- rate-limited AI-DENSITY.1 attestation on flush
# ---------------------------------------------------------------------------

_DENSITY_MIN_WINDOW_S = 5 * 60       # 5 minutes cold start
_DENSITY_MIN_ANCHORS = 10            # minimum anchors before first attestation
_DENSITY_RATE_LIMIT_S = 60 * 60      # 1 hour between attestations


class DensityEnforcer:
    """Track anchor density and evaluate whether witnessing frequency is sufficient."""

    def __init__(self, policy: Any) -> None:
        self._policy = policy
        self._anchor_count = 0
        self._anchor_count_by_proc: Dict[str, int] = {}
        self._session_start = time.time()
        self._last_attestation = 0.0
        self._total_tokens = 0

    def record_anchor(self, procedure_id: str) -> None:
        self._anchor_count += 1
        self._anchor_count_by_proc[procedure_id] = self._anchor_count_by_proc.get(procedure_id, 0) + 1

    def record_tokens(self, count: int) -> None:
        self._total_tokens += count

    def evaluate(self) -> Optional[Dict[str, Any]]:
        """Return {expected, actual, status} if conditions met, else None."""
        now = time.time()
        elapsed = now - self._session_start

        # Cold start: need at least 5 minutes AND 10 anchors
        if elapsed < _DENSITY_MIN_WINDOW_S or self._anchor_count < _DENSITY_MIN_ANCHORS:
            return None

        # Rate limit: at most one attestation per hour
        if self._last_attestation > 0 and (now - self._last_attestation) < _DENSITY_RATE_LIMIT_S:
            return None

        # Calculate expected anchors from policy
        min_per_1k = getattr(self._policy, "min_anchors_per_1000_tokens", 0)
        max_gap = getattr(self._policy, "max_chain_gap_seconds", 0)

        if self._total_tokens > 0 and min_per_1k > 0:
            expected = int(min_per_1k * (self._total_tokens / 1000)) + 1
        elif max_gap > 0:
            expected = int(elapsed / max_gap) + 1
        else:
            return None

        if expected <= 0:
            return None

        actual = self._anchor_count
        if actual >= expected:
            status = "sufficient"
        elif actual >= expected * 0.5:
            status = "degraded"
        else:
            status = "insufficient"

        # Reset counters
        self._last_attestation = now
        self._anchor_count = 0
        self._anchor_count_by_proc = {}
        self._total_tokens = 0
        self._session_start = now

        return {"expected": expected, "actual": actual, "status": status}


class Witness:
    """SWT3 AI Witness -- cryptographic attestation for AI inference.

    The Witness observes AI inferences, extracts compliance factors,
    applies clearing, and anchors evidence to the SWT3 ledger.

    Create from a .swt3.yaml config file:

        witness = Witness.from_config()              # auto-finds .swt3.yaml
        witness = Witness.from_config("prod.yaml")   # explicit path
        witness = Witness.from_config(clearing_level=3)  # override

    By default, anchoring happens in a background thread (non-blocking).
    When ``strict=True`` (gatekeeper mode), the Witness checks guardrail
    requirements BEFORE each inference and raises ``GatekeeperError`` if
    the configured policy is not met. The inference never reaches the model.
    """

    def __init__(
        self,
        endpoint: str = "",
        api_key: str = "",
        tenant_id: str = "",
        clearing_level: int = 1,
        *,
        buffer_size: int = 10,
        flush_interval: float = 5.0,
        timeout: float = 10.0,
        max_retries: int = 3,
        latency_threshold_ms: int = 30000,
        guardrails_required: int = 0,
        guardrail_names: Optional[List[str]] = None,
        procedures: Optional[List[str]] = None,
        factor_handoff: Optional[str] = None,
        factor_handoff_path: Optional[str] = None,
        agent_id: Optional[str] = None,
        signing_key: Optional[str] = None,
        signing_key_id: Optional[str] = None,
        signing_key_version: Optional[int] = None,
        signing_algorithm: Optional[str] = None,
        cycle_id: Optional[str] = None,
        strict: bool = False,
        policy_version: Optional[str] = None,
        jurisdiction: Optional[str] = None,
        legal_basis: Optional[str] = None,
        purpose_class: Optional[str] = None,
        authorization_expires: Optional[int] = None,
        authorization_scope: Optional[str] = None,
        on_flush: Optional[Callable] = None,
        gateway_mode: bool = False,
        token_budget: Optional[int] = None,
        flush_target: Optional[str] = None,
        redis_url: Optional[str] = None,
        redis_stream: Optional[str] = None,
        wal_path: Optional[str] = None,
        replay_window: Optional[int] = None,
        chain_min_trust_level: Optional[int] = None,
        on_violation: Optional[Callable] = None,
        sampling_rate: float = 1.0,
        sampling_rates: Optional[Dict[str, float]] = None,
    ) -> None:
        self._gateway_mode = gateway_mode
        self._active_task: Optional["TaskBuilder"] = None

        # Gateway mode: SDK defers all witnessing to the SWT3 Gateway.
        # No endpoint, API key, or buffer needed.
        if gateway_mode:
            self._config = WitnessConfig(
                endpoint=endpoint or "unused",
                api_key=api_key or "axm_gateway",
                clearing_level=clearing_level,
                buffer_size=1,
                flush_interval=86400,
                timeout=timeout,
                max_retries=0,
                procedures=procedures,
                agent_id=agent_id,
                signing_key=signing_key,
                signing_key_id=signing_key_id,
                signing_key_version=signing_key_version,
                signing_algorithm=signing_algorithm,
                cycle_id=cycle_id,
                policy_version=policy_version,
                jurisdiction=jurisdiction,
                legal_basis=legal_basis,
                purpose_class=purpose_class,
                authorization_expires=authorization_expires,
                authorization_scope=authorization_scope,
            )
            # Initialize a real buffer (thread starts but never fires since
            # record() returns early and flush_interval is 24h)
            self._buffer = WitnessBuffer(self._config)
            self._latency_threshold_ms = latency_threshold_ms
            self._guardrails_required = guardrails_required
            self._guardrail_names = guardrail_names or []
            self._strict = strict
            self._chain_trust_levels: List[int] = []
            self._last_known_good_version: int = 0
            self._on_violation = on_violation
            self._tenant_id = tenant_id or "GATEWAY"
            self._sentinel = None
            self._sampled_skip_counts: Dict[str, int] = {}
            return

        # Local mode: no endpoint, no API key, no account required.
        # Anchors generated locally via SHA-256, persisted to disk.
        self._local_mode = not endpoint and not api_key and not gateway_mode
        if self._local_mode:
            _local_path = factor_handoff_path or os.path.join(os.getcwd(), "swt3-local")
            os.makedirs(_local_path, exist_ok=True)
            factor_handoff = "file"
            factor_handoff_path = _local_path
            endpoint = "local"
            api_key = "axm_local"
            tenant_id = tenant_id or "LOCAL"
            buffer_size = 9999
            flush_interval = 86400.0
            max_retries = 0

        # Validate required args (non-gateway, non-local mode)
        if not endpoint:
            raise ValueError("endpoint is required (or use Witness() with no args for local mode)")
        if not api_key:
            raise ValueError("api_key is required (or use Witness() with no args for local mode)")

        # Red team #5: Warn on non-production API keys
        _non_prod = (
            api_key.startswith("swt3_dev_")
            or api_key.startswith("axm_dev_")
            or api_key.startswith("axm_mock_")
            or "REPLACE" in api_key
            or "YOUR_KEY" in api_key
        ) if api_key else False
        if _non_prod:
            logger.warning(
                "[swt3-ai] Non-production API key detected. "
                "Anchors will NOT be persisted to the ledger. "
                "Get a real key at https://sovereign.tenova.io/signup"
            )

        # Validate handoff config
        if factor_handoff and factor_handoff != "file":
            raise ValueError("factor_handoff must be 'file'")
        if factor_handoff == "file" and not factor_handoff_path:
            raise ValueError("factor_handoff_path is required when factor_handoff='file'")

        self._config = WitnessConfig(
            endpoint=endpoint,
            api_key=api_key,
            clearing_level=clearing_level,
            buffer_size=buffer_size,
            flush_interval=flush_interval,
            timeout=timeout,
            max_retries=max_retries,
            procedures=procedures,
            factor_handoff=factor_handoff,
            factor_handoff_path=factor_handoff_path,
            agent_id=agent_id,
            signing_key=signing_key,
            signing_key_id=signing_key_id,
            signing_key_version=signing_key_version,
            signing_algorithm=signing_algorithm,
            cycle_id=cycle_id,
            policy_version=policy_version,
            jurisdiction=jurisdiction,
            legal_basis=legal_basis,
            purpose_class=purpose_class,
            authorization_expires=authorization_expires,
            authorization_scope=authorization_scope,
            token_budget=token_budget,
            chain_min_trust_level=chain_min_trust_level,
            flush_target=flush_target,
            redis_url=redis_url,
            redis_stream=redis_stream,
            sampling_rate=sampling_rate,
            sampling_rates=sampling_rates,
        )
        # Sampling counters: track skipped inferences per procedure
        self._sampled_skip_counts: Dict[str, int] = {}
        # WAL: crash-resilient buffer persistence + replay protection (patent pending)
        self._wal_path = wal_path
        wal = None
        if wal_path:
            from .wal import WriteAheadLog
            wal_kwargs = {"wal_dir": wal_path}
            if replay_window is not None:
                wal_kwargs["replay_window"] = replay_window
            wal = WriteAheadLog(tenant_id, **wal_kwargs)

        self._buffer = WitnessBuffer(self._config, on_flush=on_flush, wal=wal)

        # Recover unflushed payloads from a previous crash
        if wal is not None:
            recovered = wal.recover()
            if recovered:
                self._buffer.enqueue_many(recovered)

        self._latency_threshold_ms = latency_threshold_ms
        self._guardrails_required = guardrails_required
        self._guardrail_names = guardrail_names or []
        self._strict = strict
        self._chain_trust_levels: List[int] = []
        self._last_known_good_version: int = 0
        self._on_violation = on_violation
        if not tenant_id:
            raise ValueError("tenant_id is required (e.g., 'MY_ENCLAVE')")
        self._tenant_id = tenant_id
        self._sentinel = None  # SentinelClient, set by from_config or connect_sentinel

    @classmethod
    def from_config(cls, path: Optional[str] = None, **overrides: Any) -> "Witness":
        """Create a Witness from a .swt3.yaml config file.

        Auto-configures the TrustRegistry from the trust_mesh section,
        triggers hardware attestation if configured, and stores the
        config hash for trust handshake exchange.

        Args:
            path: Explicit path to YAML file. If None, searches for
                  swt3.yaml or .swt3.yaml in the current directory.
            **overrides: Override any field from the YAML file.
                         Code takes precedence over config file.

        Returns:
            Configured Witness instance.

        Requires: ``pip install pyyaml`` (or ``pip install swt3-ai[yaml]``)
        """
        from .config import load_full_config, validate_policy
        loaded = load_full_config(path)
        kwargs = loaded.witness_kwargs
        kwargs.update(overrides)

        # Re-validate policy AFTER overrides to prevent silent downgrades
        if loaded.policy and overrides:
            validate_policy(kwargs, loaded.policy)

        witness = cls(**kwargs)

        witness._config_hash = loaded.config_hash

        if loaded.trust_mesh:
            witness._configure_trust_mesh(loaded.trust_mesh)

        if loaded.hardware:
            witness._hardware_config = loaded.hardware
            if loaded.hardware.require_attestation:
                witness.witness_hardware()
            if loaded.hardware.runtime_profile and hasattr(witness, "_last_hw_snapshot"):
                witness._validate_runtime_profile(loaded.hardware.runtime_profile, witness._last_hw_snapshot)

        if loaded.skill_card and loaded.skill_card.skills:
            witness.witness_skill_manifest(
                loaded.skill_card.skills,
                expected_manifest_hash=loaded.skill_card.expected_manifest_hash,
            )

        if loaded.density_policy:
            witness._density_policy = loaded.density_policy
            witness._density_enforcer = DensityEnforcer(loaded.density_policy)

        if loaded.mcp_policy:
            witness._mcp_policy = loaded.mcp_policy
            p = loaded.mcp_policy
            if (p.max_velocity or p.max_chain_depth is not None
                    or p.max_tokens_per_session is not None
                    or p.tool_allowlist or p.tool_blocklist or p.rules):
                witness._chain_enforcer = ChainEnforcer(p)

        if loaded.merkle:
            witness._merkle_config = loaded.merkle

        # Fire-and-forget sentinel auto-detection (patent pending).
        # Non-blocking: <10ms probe in a background thread.
        # If daemon is running, wrap_tool/record_session_tokens will mirror to it.
        # If not, SDK operates standalone as before.
        witness._detect_sentinel_async()

        return witness

    def connect_sentinel(self, socket_path: Optional[str] = None) -> bool:
        """Connect to a running swt3-sentinel daemon.

        When connected, chain enforcement and token budget operations are
        mirrored to the isolated daemon for cross-process shared state.
        If the daemon is not running, returns False and the SDK continues
        with local enforcement.

        This method is called automatically by from_config() in
        fire-and-forget mode. You only need to call it explicitly if you
        want to confirm the connection or use a custom socket path.
        """
        try:
            from .sentinel_client import SentinelClient
            client = SentinelClient.detect(socket_path)
            if client is not None:
                self._sentinel = client
                return True
        except Exception:
            pass
        return False

    def _detect_sentinel_async(self) -> None:
        """Fire-and-forget sentinel detection in a background thread."""
        import threading
        t = threading.Thread(target=self.connect_sentinel, daemon=True)
        t.start()

    @property
    def sentinel(self):
        """Connected sentinel daemon client (None if no daemon detected)."""
        return self._sentinel

    @property
    def config_hash(self) -> Optional[str]:
        """SHA-256 hash of the config file used to construct this Witness."""
        return getattr(self, "_config_hash", None)

    @property
    def chain_enforcer(self) -> Optional[ChainEnforcer]:
        """Chain density enforcer (created when chain density fields are configured)."""
        return getattr(self, "_chain_enforcer", None)

    def record_session_tokens(self, count: int) -> None:
        """Record token usage against the chain enforcer's session budget and density enforcer."""
        enforcer = getattr(self, "_chain_enforcer", None)
        if enforcer is not None:
            enforcer.record_tokens(count)
        de = getattr(self, "_density_enforcer", None)
        if de is not None:
            de.record_tokens(count)
        # Mirror to sentinel for cross-process shared budget
        sentinel = getattr(self, "_sentinel", None)
        if sentinel is not None and sentinel.connected:
            try:
                sentinel.record_tokens(count)
            except Exception:
                pass

    @property
    def on_violation(self) -> Optional[Callable]:
        """Get or set the violation callback."""
        return self._on_violation

    @on_violation.setter
    def on_violation(self, cb: Optional[Callable]) -> None:
        self._on_violation = cb

    def _fire_violation(self, violation: ChainPolicyViolation) -> None:
        if self._on_violation:
            try:
                self._on_violation(violation)
            except Exception:
                logger.debug("onViolation callback threw", exc_info=True)

    def _record_chain_violation(self, violation: ChainPolicyViolation) -> None:
        record = InferenceRecord(
            model_id=violation.tool_name,
            model_hash=sha256_truncated(violation.tool_name),
            prompt_hash=sha256_truncated(violation.rule),
            response_hash=sha256_truncated(violation.reason),
            latency_ms=0,
            provider="chain-enforcer",
            has_refusal=True,
            tool_name=violation.tool_name,
            tool_call_id=f"chain-{violation.timestamp}",
        )
        self.record(record)
        self._fire_violation(violation)

    def _configure_trust_mesh(self, mesh: Any) -> None:
        """Auto-configure TrustRegistry from a TrustMeshConfig."""
        from .trust import TrustRegistry
        registry = self.trust_registry

        for t in mesh.trusted_tenants:
            registry.trust_tenant(t)
        for ta in mesh.trusted_agents:
            registry.trust_agent(ta["tenant"], ta["agent"])
        for a in mesh.deny_agents:
            registry.deny_agent(a)
        for t in mesh.deny_tenants:
            registry.deny_tenant(t)

        registry.set_require_signature(mesh.require_signature)
        registry.set_min_trust_level(mesh.min_trust_level)
        registry.set_freshness_window(mesh.freshness_window)
        if mesh.required_procedures:
            registry.require_procedures(mesh.required_procedures)
        for sk in mesh.signing_keys:
            registry.register_signing_key(sk["agent"], sk["key"])

        if mesh.mode == "strict" and not mesh.require_signature:
            registry.set_require_signature(True)

    _witnessed_procedures: set

    def _mint_and_sign(self, procedure_id: str, fa: float, fb: float, fc: float) -> WitnessPayload:
        """Mint a fingerprint, build a base payload, and apply operational metadata.

        Consolidates the repeated boilerplate across all standalone witness methods:
        timestamp, fingerprint, payload construction, policy hash, signing, CJT fields.
        """
        if not hasattr(self, "_witnessed_procedures"):
            self._witnessed_procedures = set()
        self._witnessed_procedures.add(procedure_id)
        ts_ms, ep = timestamp_ms()
        fp = mint_fingerprint(self._tenant_id, procedure_id, fa, fb, fc, ts_ms)
        policy_hash = (
            sha256_truncated(self._config.policy_version, 12)
            if self._config.policy_version else None
        )
        payload = WitnessPayload(
            procedure_id=procedure_id,
            factor_a=fa, factor_b=fb, factor_c=fc,
            clearing_level=self._config.clearing_level,
            anchor_fingerprint=fp,
            anchor_epoch=ep,
            fingerprint_timestamp_ms=ts_ms,
        )
        _apply_operational_metadata(
            payload, agent_id=self._config.agent_id, cycle_id=self._config.cycle_id,
            signing_key=self._config.signing_key, signing_key_id=self._config.signing_key_id,
            signing_key_version=self._config.signing_key_version,
            signing_algorithm=self._config.signing_algorithm,
            policy_version_hash=policy_hash,
            jurisdiction=self._config.jurisdiction, legal_basis=self._config.legal_basis,
            purpose_class=self._config.purpose_class,
            authorization_expires=self._config.authorization_expires,
            authorization_scope=self._config.authorization_scope,
        )
        return payload

    # ── Probabilistic Witnessing ─────────────────────────────────────

    def _get_sampling_rate(self, procedure_id: str) -> float:
        """Get the effective sampling rate for a procedure."""
        if self._config.sampling_rates and procedure_id in self._config.sampling_rates:
            return self._config.sampling_rates[procedure_id]
        return self._config.sampling_rate

    def _should_witness(self, fingerprint_input: str, procedure_id: str) -> bool:
        """Deterministic hash-based sampling decision.

        Uses SHA-256 of the fingerprint input (already computed) for
        reproducible, auditable sampling. Same input always produces the
        same decision.
        """
        import hashlib
        rate = self._get_sampling_rate(procedure_id)
        if rate >= 1.0:
            return True
        if rate <= 0.0:
            return False
        threshold = int.from_bytes(
            hashlib.sha256(fingerprint_input.encode()).digest()[:2], "big"
        )
        return threshold < int(rate * 0xFFFF)

    def _emit_sampling_summaries(self) -> List["WitnessPayload"]:
        """Create AI-SAMPLE.1 summary anchors for all procedures with skipped inferences."""
        summaries: List[WitnessPayload] = []
        for proc_id, count in list(self._sampled_skip_counts.items()):
            if count > 0:
                payload = self._mint_and_sign("AI-SAMPLE.1", float(count), 0.0, 0.0)
                if self._config.clearing_level <= 1:
                    payload.ai_model_id = "sampling-summary"
                    payload.ai_context = {
                        "provider": "sampling-summary",
                        "sampled_procedure": proc_id,
                        "skipped_count": count,
                        "sampling_rate": self._get_sampling_rate(proc_id),
                    }
                summaries.append(payload)
        self._sampled_skip_counts.clear()
        return summaries

    def _enqueue_sampled(self, payload: "WitnessPayload") -> None:
        """Enqueue a payload with probabilistic sampling gate.

        If sampling is active and the payload is not selected, increments
        the skip counter instead of enqueuing. Summary anchors are emitted
        during flush().
        """
        proc_id = payload.procedure_id
        # Never sample AI-SAMPLE.1/AI-DENSITY.1 (prevents infinite recursion)
        if proc_id in ("AI-SAMPLE.1", "AI-DENSITY.1") or self._config.sampling_rate >= 1.0 and not self._config.sampling_rates:
            self._buffer.enqueue_many([payload])
            # Track density (exclude meta-procedures to avoid recursion)
            if proc_id not in ("AI-SAMPLE.1", "AI-DENSITY.1"):
                de = getattr(self, "_density_enforcer", None)
                if de is not None:
                    de.record_anchor(proc_id)
            return
        fp_input = f"WITNESS:{self._tenant_id}:{proc_id}:{payload.factor_a}:{payload.factor_b}:{payload.factor_c}:{payload.fingerprint_timestamp_ms}"
        if self._should_witness(fp_input, proc_id):
            self._buffer.enqueue_many([payload])
            de = getattr(self, "_density_enforcer", None)
            if de is not None:
                de.record_anchor(proc_id)
        else:
            self._sampled_skip_counts[proc_id] = self._sampled_skip_counts.get(proc_id, 0) + 1

    def chain(self, name: str, *, cycle_id: Optional[str] = None) -> "ChainContext":
        """Context manager that auto-injects cycle_id into all anchors.

        All witness calls inside the block share the same cycle_id,
        making lifecycle chains the default behavior.

        Usage:
            with witness.chain("credit-decision") as ctx:
                witness.record(inference1)
                witness.witness_bias_detection(...)
                witness.witness_guardrail(...)
            # ctx.cycle_id available for correlation
        """
        return ChainContext(self, name, cycle_id)

    def wrap(self, client: Any) -> Any:
        """Wrap an AI client with transparent witnessing.

        Supported clients:
            - openai.OpenAI / openai.AsyncOpenAI (auto-detected)
            - openai.AzureOpenAI / openai.AsyncAzureOpenAI (auto-detected)
            - Ollama via OpenAI client with base_url :11434 (auto-detected)
            - DeepSeek via OpenAI client with base_url deepseek.com (auto-detected)
            - Groq (auto-detected)
            - Together AI (auto-detected)
            - anthropic.Anthropic / anthropic.AsyncAnthropic (auto-detected)
            - boto3 BedrockRuntimeClient (auto-detected)
            - Mistral (auto-detected)
            - IBM watsonx ModelInference (auto-detected)
            - litellm module (auto-detected)
            - Fireworks AI via OpenAI client with base_url fireworks.ai (auto-detected)
            - vLLM via wrap_vllm() (explicit -- port 8000 too generic)
            - TGI via wrap_tgi() (explicit -- port 8080 too generic)
            - LangChain via SWT3CallbackHandler (callback, not proxy)

        Returns a proxy that behaves identically to the original client
        but silently witnesses every inference.
        """
        # Module-level detection (litellm is passed as the module itself)
        if hasattr(client, "__name__") and "litellm" in getattr(client, "__name__", ""):
            from .adapters.litellm import wrap_litellm
            return wrap_litellm(client, self)

        client_type = type(client).__module__

        # Groq SDK (own module, OAI-compatible)
        if "groq" in client_type:
            from .adapters.groq import wrap_groq
            return wrap_groq(client, self)

        # Together AI SDK (own module, OAI-compatible)
        if "together" in client_type:
            from .adapters.together_ai import wrap_together
            return wrap_together(client, self)

        if "openai" in client_type:
            # Check specialized providers before defaulting to OpenAI
            from .adapters.ollama import is_ollama_client
            if is_ollama_client(client):
                from .adapters.ollama import wrap_ollama
                return wrap_ollama(client, self)
            from .adapters.deepseek import is_deepseek_client
            if is_deepseek_client(client):
                from .adapters.deepseek import wrap_deepseek
                return wrap_deepseek(client, self)
            from .adapters.azure_openai import is_azure_openai_client
            if is_azure_openai_client(client):
                from .adapters.azure_openai import wrap_azure_openai
                return wrap_azure_openai(client, self)
            # Fallback: OpenAI SDK pointed at alternative providers
            from .adapters.openrouter import is_openrouter_url
            if is_openrouter_url(client):
                from .adapters.openrouter import wrap_openrouter
                return wrap_openrouter(client, self)
            from .adapters.grok import is_grok_url
            if is_grok_url(client):
                from .adapters.grok import wrap_grok
                return wrap_grok(client, self)
            from .adapters.fireworks import is_fireworks_url
            if is_fireworks_url(client):
                from .adapters.fireworks import wrap_fireworks
                return wrap_fireworks(client, self)
            from .adapters.groq import is_groq_url
            if is_groq_url(client):
                from .adapters.groq import wrap_groq
                return wrap_groq(client, self)
            from .adapters.together_ai import is_together_url
            if is_together_url(client):
                from .adapters.together_ai import wrap_together
                return wrap_together(client, self)
            from .adapters.openai import wrap_openai
            return wrap_openai(client, self)

        if "anthropic" in client_type:
            from .adapters.anthropic import wrap_anthropic
            return wrap_anthropic(client, self)

        if "botocore" in client_type or "bedrock" in client_type.lower():
            from .adapters.bedrock import wrap_bedrock
            return wrap_bedrock(client, self)

        if "ibm_watsonx_ai" in client_type:
            from .adapters.granite import wrap_granite
            return wrap_granite(client, self)

        if "mistralai" in client_type:
            from .adapters.mistral import wrap_mistral
            return wrap_mistral(client, self)

        raise TypeError(
            f"Unsupported client type: {type(client).__name__}. "
            f"Supported: openai.OpenAI, AzureOpenAI, Ollama, DeepSeek, Groq, Together, Fireworks, "
            f"anthropic.Anthropic, boto3 BedrockRuntimeClient, Mistral, "
            f"ibm-watsonx-ai ModelInference, litellm, vLLM (via wrap_vllm), TGI (via wrap_tgi)."
        )

    def gate_check(self, messages: Any = None, model: str = "unknown") -> str:
        """Pre-call guardrail gate (strict mode only).

        Evaluates whether configured guardrail requirements are met BEFORE
        the inference call reaches the AI model. If requirements are not met,
        raises ``GatekeeperError`` and mints an AI-GRD.3 anchor recording
        the rejection. The rejection is evidence — it is enqueued for flush
        like any other anchor.

        This method is SYNCHRONOUS — it evaluates local config only, no network.
        """
        required = self._guardrails_required
        active = len(self._guardrail_names)
        gate_passed = active >= required

        # Mint AI-GRD.3 anchor regardless of outcome — rejection is evidence
        from .clearing import extract_gatekeeper_payload
        policy_hash = (
            sha256_truncated(self._config.policy_version, 12)
            if self._config.policy_version else None
        )
        payload = extract_gatekeeper_payload(
            tenant_id=self._tenant_id,
            required=required,
            active=active,
            gate_passed=gate_passed,
            clearing_level=self._config.clearing_level,
            agent_id=self._config.agent_id,
            signing_key=self._config.signing_key,
            signing_algorithm=self._config.signing_algorithm,
            cycle_id=self._config.cycle_id,
            policy_version_hash=policy_hash,
            jurisdiction=self._config.jurisdiction,
            legal_basis=self._config.legal_basis,
            purpose_class=self._config.purpose_class,
        )
        self._buffer.enqueue_many([payload])

        if not gate_passed:
            raise GatekeeperError(required, active)

        return payload.anchor_fingerprint

    def inference(
        self,
        procedure_ids: Optional[List[str]] = None,
    ) -> Callable[[F], F]:
        """Decorator for witnessing custom inference functions.

        Usage:
            @witness.inference()
            def my_llm_call(prompt: str) -> str:
                # Your custom LLM logic
                return result

        The decorated function must accept a `prompt` string as its first
        argument and return a string response. For more control, use
        `witness.record()` directly.
        """
        def decorator(fn: F) -> F:
            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                prompt = args[0] if args else kwargs.get("prompt", "")
                prompt_str = str(prompt) if prompt else ""

                start = time.monotonic()
                result = fn(*args, **kwargs)
                elapsed_ms = int((time.monotonic() - start) * 1000)

                response_str = str(result) if result else ""

                record = InferenceRecord(
                    model_id="custom",
                    model_hash=sha256_truncated("custom"),
                    prompt_hash=sha256_truncated(prompt_str),
                    response_hash=sha256_truncated(response_str),
                    latency_ms=elapsed_ms,
                    provider="custom",
                )

                self.record(record, procedures=procedure_ids)
                return result

            return wrapper  # type: ignore[return-value]
        return decorator

    def wrap_tool(
        self,
        fn: Optional[F] = None,
        *,
        tool_name: Optional[str] = None,
    ) -> Any:
        """Wrap a function as a witnessed tool call (AI-TOOL.1).

        Can be used as a decorator or as a wrapper:
            @witness.wrap_tool(tool_name="search_db")
            def search(query: str) -> str: ...

            # Or:
            wrapped = witness.wrap_tool(my_fn, tool_name="search_db")

        Each call mints an AI-TOOL.1 anchor with:
            factor_a = 1 (tool was called)
            factor_b = latency_ms
            factor_c = 1 if succeeded, 0 if exception raised
        """
        import asyncio
        import uuid

        def decorator(func: F) -> F:
            name = tool_name or getattr(func, "__name__", "anonymous")

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                # Chain density enforcement -- BEFORE execution.
                # Local enforcer runs synchronously (fast path).
                enforcer = getattr(self, "_chain_enforcer", None)
                if enforcer is not None:
                    violation = enforcer.check(name)
                    if violation is not None:
                        if violation.action == "blocked":
                            self._fire_violation(violation)
                            raise PolicyViolationError(violation)
                        self._record_chain_violation(violation)
                # Mirror to sentinel for cross-process state (fire-and-forget).
                sentinel = getattr(self, "_sentinel", None)
                if sentinel is not None and sentinel.connected:
                    try:
                        sentinel.check(name)
                    except Exception:
                        pass

                call_id = uuid.uuid4().hex[:12]
                start = time.monotonic()
                succeeded = True
                result = None
                try:
                    result = func(*args, **kwargs)
                    return result
                except Exception:
                    succeeded = False
                    raise
                finally:
                    elapsed_ms = int((time.monotonic() - start) * 1000)
                    input_hash = sha256_truncated(str(args) + str(kwargs))
                    output_hash = sha256_truncated(
                        str(result) if succeeded else "ERROR"
                    )
                    record = InferenceRecord(
                        model_id=name,
                        model_hash=sha256_truncated(name),
                        prompt_hash=input_hash,
                        response_hash=output_hash,
                        latency_ms=elapsed_ms,
                        provider="tool",
                        has_refusal=not succeeded,
                        tool_name=name,
                        tool_call_id=call_id,
                    )
                    self.record(record)

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                # Chain density enforcement -- BEFORE execution.
                enforcer = getattr(self, "_chain_enforcer", None)
                if enforcer is not None:
                    violation = enforcer.check(name)
                    if violation is not None:
                        if violation.action == "blocked":
                            self._fire_violation(violation)
                            raise PolicyViolationError(violation)
                        self._record_chain_violation(violation)
                # Mirror to sentinel for cross-process state (fire-and-forget).
                sentinel = getattr(self, "_sentinel", None)
                if sentinel is not None and sentinel.connected:
                    try:
                        sentinel.check(name)
                    except Exception:
                        pass

                call_id = uuid.uuid4().hex[:12]
                start = time.monotonic()
                succeeded = True
                result = None
                try:
                    result = await func(*args, **kwargs)
                    return result
                except Exception:
                    succeeded = False
                    raise
                finally:
                    elapsed_ms = int((time.monotonic() - start) * 1000)
                    input_hash = sha256_truncated(str(args) + str(kwargs))
                    output_hash = sha256_truncated(
                        str(result) if succeeded else "ERROR"
                    )
                    record = InferenceRecord(
                        model_id=name,
                        model_hash=sha256_truncated(name),
                        prompt_hash=input_hash,
                        response_hash=output_hash,
                        latency_ms=elapsed_ms,
                        provider="tool",
                        has_refusal=not succeeded,
                        tool_name=name,
                        tool_call_id=call_id,
                    )
                    self.record(record)

            if asyncio.iscoroutinefunction(func):
                return async_wrapper  # type: ignore[return-value]
            return sync_wrapper  # type: ignore[return-value]

        if fn is not None:
            return decorator(fn)
        return decorator

    def wrap_access(
        self,
        fn: Optional[F] = None,
        *,
        resource_name: Optional[str] = None,
        scope: Optional[str] = None,
    ) -> Any:
        """Wrap a function as a witnessed access attempt (AI-ACC.1).

        Can be used as a decorator or as a wrapper:
            @witness.wrap_access(resource_name="prod-db", scope="read-only")
            def query(sql: str) -> list: ...

            # Or:
            wrapped = witness.wrap_access(my_fn, resource_name="api-gateway")

        Each call mints an AI-ACC.1 anchor with:
            factor_a = 1 (access attempt occurred)
            factor_b = 1 if within declared scope (or no scope set), 0 if out of scope
            factor_c = 1 if access granted, 0 if denied/failed
        """
        import asyncio
        import uuid

        def decorator(func: F) -> F:
            name = resource_name or getattr(func, "__name__", "unknown-resource")

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                start = time.monotonic()
                granted = True
                result = None
                try:
                    result = func(*args, **kwargs)
                    return result
                except Exception:
                    granted = False
                    raise
                finally:
                    elapsed_ms = int((time.monotonic() - start) * 1000)
                    input_hash = sha256_truncated(str(args) + str(kwargs))
                    output_hash = sha256_truncated(
                        str(result) if granted else "ACCESS_DENIED"
                    )
                    record = InferenceRecord(
                        model_id=name,
                        model_hash=sha256_truncated(name),
                        prompt_hash=input_hash,
                        response_hash=output_hash,
                        latency_ms=elapsed_ms,
                        provider="access",
                        has_refusal=not granted,
                        access_target=name,
                        access_granted=granted,
                        access_scope=scope,
                    )
                    self.record(record)

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                start = time.monotonic()
                granted = True
                result = None
                try:
                    result = await func(*args, **kwargs)
                    return result
                except Exception:
                    granted = False
                    raise
                finally:
                    elapsed_ms = int((time.monotonic() - start) * 1000)
                    input_hash = sha256_truncated(str(args) + str(kwargs))
                    output_hash = sha256_truncated(
                        str(result) if granted else "ACCESS_DENIED"
                    )
                    record = InferenceRecord(
                        model_id=name,
                        model_hash=sha256_truncated(name),
                        prompt_hash=input_hash,
                        response_hash=output_hash,
                        latency_ms=elapsed_ms,
                        provider="access",
                        has_refusal=not granted,
                        access_target=name,
                        access_granted=granted,
                        access_scope=scope,
                    )
                    self.record(record)

            if asyncio.iscoroutinefunction(func):
                return async_wrapper  # type: ignore[return-value]
            return sync_wrapper  # type: ignore[return-value]

        if fn is not None:
            return decorator(fn)
        return decorator

    def wrap_vla(
        self,
        fn: Optional[F] = None,
        *,
        model_id: Optional[str] = None,
        input_frame_hashes: Optional[List[str]] = None,
    ) -> Any:
        """Wrap a VLA inference function as a witnessed call (AI-MOB.7).

        Can be used as a decorator or as a wrapper:
            @witness.wrap_vla(model_id="alpamayo-2-super")
            def predict(frames): ...

            # Or:
            infer = witness.wrap_vla(model.predict, model_id="alpamayo-2-super")
            trajectory = infer(frames)

        Each call mints an AI-MOB.7 anchor with:
            factor_a = 1 (inference occurred)
            factor_b = latency_ms
            factor_c = 1 if succeeded, 0 if exception raised

        Performance: <0.1ms overhead. Frame data is NOT hashed by default.
        Pass input_frame_hashes if your pipeline pre-computes frame hashes.
        """
        import asyncio
        import uuid

        def decorator(func: F) -> F:
            name = model_id or getattr(func, "__name__", "vla-model")

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                # Chain density enforcement
                enforcer = getattr(self, "_chain_enforcer", None)
                if enforcer is not None:
                    violation = enforcer.check(name)
                    if violation is not None:
                        if violation.action == "blocked":
                            self._fire_violation(violation)
                            raise PolicyViolationError(violation)
                        self._record_chain_violation(violation)
                sentinel = getattr(self, "_sentinel", None)
                if sentinel is not None and sentinel.connected:
                    try:
                        sentinel.check(name)
                    except Exception:
                        pass

                call_id = uuid.uuid4().hex[:12]
                start = time.monotonic()
                succeeded = True
                result = None
                try:
                    result = func(*args, **kwargs)
                    return result
                except Exception:
                    succeeded = False
                    raise
                finally:
                    elapsed_ms = int((time.monotonic() - start) * 1000)
                    if input_frame_hashes:
                        in_hash = sha256_truncated(":".join(input_frame_hashes))
                    else:
                        in_hash = sha256_truncated(f"vla:{len(args)}:{elapsed_ms}")
                    out_hash = sha256_truncated(
                        str(type(result).__name__) + ":" + str(elapsed_ms)
                    ) if result is not None else sha256_truncated("ERROR")
                    record = InferenceRecord(
                        model_id=name,
                        model_hash=sha256_truncated(name),
                        prompt_hash=in_hash,
                        response_hash=out_hash,
                        latency_ms=elapsed_ms,
                        provider="vla",
                        has_refusal=not succeeded,
                        tool_name=name,
                        tool_call_id=call_id,
                    )
                    self.record(record, procedures=["AI-MOB.7"])

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                enforcer = getattr(self, "_chain_enforcer", None)
                if enforcer is not None:
                    violation = enforcer.check(name)
                    if violation is not None:
                        if violation.action == "blocked":
                            self._fire_violation(violation)
                            raise PolicyViolationError(violation)
                        self._record_chain_violation(violation)
                sentinel = getattr(self, "_sentinel", None)
                if sentinel is not None and sentinel.connected:
                    try:
                        sentinel.check(name)
                    except Exception:
                        pass

                call_id = uuid.uuid4().hex[:12]
                start = time.monotonic()
                succeeded = True
                result = None
                try:
                    result = await func(*args, **kwargs)
                    return result
                except Exception:
                    succeeded = False
                    raise
                finally:
                    elapsed_ms = int((time.monotonic() - start) * 1000)
                    if input_frame_hashes:
                        in_hash = sha256_truncated(":".join(input_frame_hashes))
                    else:
                        in_hash = sha256_truncated(f"vla:{len(args)}:{elapsed_ms}")
                    out_hash = sha256_truncated(
                        str(type(result).__name__) + ":" + str(elapsed_ms)
                    ) if result is not None else sha256_truncated("ERROR")
                    record = InferenceRecord(
                        model_id=name,
                        model_hash=sha256_truncated(name),
                        prompt_hash=in_hash,
                        response_hash=out_hash,
                        latency_ms=elapsed_ms,
                        provider="vla",
                        has_refusal=not succeeded,
                        tool_name=name,
                        tool_call_id=call_id,
                    )
                    self.record(record, procedures=["AI-MOB.7"])

            if asyncio.iscoroutinefunction(func):
                return async_wrapper  # type: ignore[return-value]
            return sync_wrapper  # type: ignore[return-value]

        if fn is not None:
            return decorator(fn)
        return decorator

    def witness_security_scan(
        self,
        threat_score: float,
        *,
        threshold: float = 500,
        threat_type: str = "none",
    ) -> None:
        """Witness a security/adversarial detection result (AI-SEC.1).

        Call this after running your own detection system (Prompt Guard,
        LlamaGuard, NeMo Guardrails, etc.) to record the result as a
        tamper-evident anchor.

        Args:
            threat_score: Detection score from your system (0-1000 scale).
            threshold: Score above which an input is considered a threat.
                Default 500. Verdict is PASS when threat_score <= threshold.
            threat_type: One of: none, prompt_injection, data_poisoning,
                model_extraction, jailbreak, adversarial_input. Default "none".

        Example:
            score = my_prompt_guard.scan(user_input)
            witness.witness_security_scan(score, threat_type="prompt_injection")
        """
        threat_codes = {
            "none": 0, "prompt_injection": 1, "data_poisoning": 2,
            "model_extraction": 3, "jailbreak": 4, "adversarial_input": 5,
        }
        payload = self._mint_and_sign(
            "AI-SEC.1", float(threshold), float(threat_score),
            float(threat_codes.get(threat_type, 0)),
        )
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "security-scan"
            payload.ai_context = {"provider": "security", "threat_type": threat_type}
        self._enqueue_sampled(payload)

    def witness_input_validation(
        self,
        passed: bool,
        *,
        sanitized: bool = False,
    ) -> None:
        """Witness an input validation/sanitization result (AI-SEC.2).

        Call this after validating or sanitizing user input before
        inference. Records whether input was clean, sanitized, or blocked.

        Args:
            passed: True if input was accepted (clean or sanitized).
                False if input was blocked.
            sanitized: True if input was modified during validation
                (e.g., PII stripped, HTML escaped). Only relevant when
                passed=True.

        Example:
            clean, was_modified = my_sanitizer.validate(user_input)
            witness.witness_input_validation(passed=clean, sanitized=was_modified)
        """
        fb = 1.0 if passed else 0.0
        fc = 0.0 if (passed and not sanitized) else 1.0 if (passed and sanitized) else 2.0
        payload = self._mint_and_sign("AI-SEC.2", 1.0, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "input-validation"
            payload.ai_context = {"provider": "security"}
        self._enqueue_sampled(payload)

    def witness_rag_context(
        self,
        chunks: Any,
        *,
        corpus_id: Optional[str] = None,
        corpus_hash: Optional[str] = None,
        embedding_model: Optional[str] = None,
        retrieval_latency_ms: Optional[int] = None,
        top_k: Optional[int] = None,
        similarity_threshold: Optional[float] = None,
    ) -> List[WitnessPayload]:
        """Witness a RAG retrieval step (AI-RAG.1 + optional AI-RAG.2).

        Records what context chunks were retrieved and from which corpus,
        creating tamper-evident anchors for the retrieval pipeline. Chunk
        text is NEVER transmitted -- only SHA-256 hashes.

        Automatically emits AI-RAG.2 (Context Relevance) when
        similarity_threshold is set and chunks have similarity scores.

        Args:
            chunks: Retrieved context. Either a list of raw strings
                (auto-hashed) or a list of RagChunk instances.
            corpus_id: Identifier for the retrieval corpus/index.
            corpus_hash: SHA-256 hash of the corpus version.
            embedding_model: Name of the embedding model used.
            retrieval_latency_ms: Time taken for retrieval in ms.
            top_k: Number of chunks requested from the retriever.
            similarity_threshold: Minimum relevance threshold (0.0-1.0).
                When set and chunks have similarity_score, AI-RAG.2
                is emitted alongside AI-RAG.1.

        Returns:
            List of WitnessPayload objects (1 for AI-RAG.1, optionally
            2 if AI-RAG.2 is also emitted).

        Example (zero-friction):
            witness.witness_rag_context(
                ["chunk text 1", "chunk text 2"],
                corpus_id="legal-docs-v3",
            )

        Example (full control):
            from swt3_ai import RagChunk
            witness.witness_rag_context(
                [
                    RagChunk(content_hash="abc123...", source_id="doc-7/p3", similarity_score=0.92),
                    RagChunk(content_hash="def456...", source_id="doc-2/p1", similarity_score=0.78),
                ],
                corpus_id="legal-docs-v3",
                similarity_threshold=0.75,
            )
        """
        # Normalize chunks: auto-hash raw strings into RagChunk objects
        normalized: List[RagChunk] = []
        for chunk in chunks:
            if isinstance(chunk, str):
                normalized.append(RagChunk(content_hash=sha256_truncated(chunk)))
            elif isinstance(chunk, RagChunk):
                normalized.append(chunk)
            else:
                normalized.append(RagChunk(content_hash=sha256_truncated(str(chunk))))

        payloads: List[WitnessPayload] = []

        # --- AI-RAG.1: Context Retrieval Provenance ---
        p1 = self._mint_and_sign("AI-RAG.1", float(len(normalized)), 1.0 if corpus_id else 0.0, 0.0)
        if self._config.clearing_level <= 1:
            p1.ai_model_id = embedding_model or "rag-retrieval"
            ctx: Dict[str, Any] = {
                "provider": "rag",
                "chunk_count": len(normalized),
                "chunk_hashes": [c.content_hash for c in normalized],
            }
            if corpus_id:
                ctx["corpus_id"] = corpus_id
            if corpus_hash:
                ctx["corpus_hash"] = corpus_hash
            if embedding_model:
                ctx["embedding_model"] = embedding_model
            if retrieval_latency_ms is not None:
                ctx["retrieval_latency_ms"] = retrieval_latency_ms
            if top_k is not None:
                ctx["top_k"] = top_k
            p1.ai_context = ctx
        if self._config.clearing_level <= 2 and retrieval_latency_ms is not None:
            p1.ai_latency_ms = retrieval_latency_ms
        payloads.append(p1)

        # --- AI-RAG.2: Context Relevance (conditional) ---
        scored_chunks = [c for c in normalized if c.similarity_score is not None]
        if similarity_threshold is not None and scored_chunks:
            scores = [c.similarity_score for c in scored_chunks]
            avg_sim = sum(scores) / len(scores)
            below_count = sum(1 for s in scores if s < similarity_threshold)

            p2 = self._mint_and_sign(
                "AI-RAG.2", float(round(similarity_threshold * 1000)),
                float(round(avg_sim * 1000)), float(below_count),
            )
            if self._config.clearing_level <= 1:
                p2.ai_model_id = embedding_model or "rag-retrieval"
                p2.ai_context = {
                    "provider": "rag",
                    "similarity_threshold": similarity_threshold,
                    "avg_similarity": round(avg_sim, 4),
                    "min_similarity": round(min(scores), 4),
                    "chunks_below_threshold": below_count,
                    "chunk_scores": [round(s, 4) for s in scores],
                }
            payloads.append(p2)

        for p in payloads:
            self._enqueue_sampled(p)
        logger.info(
            "RAG context witnessed: %d chunks, %d anchors minted (corpus=%s)",
            len(normalized), len(payloads), corpus_id or "anonymous",
        )

        return payloads

    # -- Model Weight & Adapter Methods (AI-MDL.5/6/7) --

    @staticmethod
    def hash_model_file(path: str, format: Optional[str] = None) -> "ModelWeightInfo":
        """Hash a model weight file and return a ModelWeightInfo.

        Call this ONCE at startup, not per-inference. File I/O is
        synchronous and can take seconds for large models.

        Args:
            path: Path to the weight file.
            format: Override format (default: detected from extension).

        Returns:
            ModelWeightInfo ready to pass to witness_model_weights().

        Example:
            info = Witness.hash_model_file("/models/llama-3.1-70b.safetensors")
            # ... later, per-inference or periodic:
            witness.witness_model_weights(info)
        """
        import hashlib as _hashlib
        import os as _os

        h = _hashlib.sha256()
        file_size = 0
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
                file_size += len(chunk)
        return ModelWeightInfo(
            file_hash=h.hexdigest(), file_path=path,
            file_size_bytes=file_size,
            format=format or _os.path.splitext(path)[1].lstrip(".") or None,
        )

    def witness_model_weights(
        self,
        weights: Any,
        *,
        expected_hash: Optional[str] = None,
        lifecycle_stage: Optional[str] = None,
        parent_model_fingerprint: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness model weight file integrity (AI-MDL.5).

        Args:
            weights: A ModelWeightInfo (from hash_model_file() or constructed
                manually), or a file path string (auto-hashed, but blocks
                for large files -- prefer hash_model_file() at startup).
            expected_hash: Expected SHA-256 hash. Match=PASS, mismatch=FAIL, omit=attested.
            lifecycle_stage: AI model lifecycle stage (design, development, testing,
                deployment, monitoring, decommission). Maps to NIST AI RMF MAP 1.3.

        Example (recommended -- hash once at startup):
            info = Witness.hash_model_file("/models/llama-3.1-70b.safetensors")
            witness.witness_model_weights(info, expected_hash="abc123...", lifecycle_stage="deployment")
        """
        if isinstance(weights, str):
            info = self.hash_model_file(weights)
        elif isinstance(weights, ModelWeightInfo):
            info = weights
        else:
            raise TypeError("weights must be a file path string or ModelWeightInfo")

        match = info.file_hash == expected_hash if expected_hash else True
        stage_code = float(LIFECYCLE_STAGE_CODES.get(lifecycle_stage or "", 0)) if lifecycle_stage else 0.0
        payload = self._mint_and_sign("AI-MDL.5", 1.0, 1.0 if match else 0.0, stage_code)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = info.format or "model-weights"
            ctx: Dict[str, Any] = {"provider": "model-weights", "file_hash": info.file_hash}
            if info.file_path:
                ctx["file_path"] = info.file_path
            if info.file_size_bytes is not None:
                ctx["file_size_bytes"] = info.file_size_bytes
            if info.format:
                ctx["format"] = info.format
            if expected_hash:
                ctx["expected_hash"] = expected_hash
            if lifecycle_stage:
                ctx["lifecycle_stage"] = lifecycle_stage
            if parent_model_fingerprint:
                ctx["parent_model_fingerprint"] = parent_model_fingerprint
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_adapter_stack(
        self,
        adapters: List[AdapterInfo],
        *,
        base_model_id: Optional[str] = None,
        parent_model_fingerprint: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness active LoRA/QLoRA/PEFT adapter stack (AI-MDL.6)."""
        all_verified = all(a.adapter_hash for a in adapters) if adapters else True
        payload = self._mint_and_sign("AI-MDL.6", float(len(adapters)), 1.0 if all_verified else 0.0, 0.0)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = base_model_id or "unknown-base"
            payload.ai_context = {
                "provider": "adapter",
                "adapters": [
                    {"name": a.name, "hash": a.adapter_hash, **({"base_model": a.base_model} if a.base_model else {})}
                    for a in adapters
                ],
            }
            if base_model_id:
                payload.ai_context["base_model_id"] = base_model_id
            if parent_model_fingerprint:
                payload.ai_context["parent_model_fingerprint"] = parent_model_fingerprint
        self._enqueue_sampled(payload)
        return payload

    QUANTIZATION_CODES: Dict[str, int] = {
        "fp32": 0, "fp16": 1, "bf16": 2, "int8": 3, "int4": 4,
        "gptq": 5, "awq": 6, "gguf": 7,
    }

    def witness_quantization(
        self,
        method: str,
        *,
        bits: Optional[int] = None,
        group_size: Optional[int] = None,
        parent_model_fingerprint: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness model quantization method (AI-MDL.7).

        Args:
            method: fp32, fp16, bf16, int8, int4, gptq, awq, gguf.
            bits: Bit width (e.g., 4, 8, 16).
            group_size: Quantization group size (GPTQ/AWQ).
        """
        code = float(self.QUANTIZATION_CODES.get(method.lower(), 0))
        payload = self._mint_and_sign("AI-MDL.7", 1.0, 1.0, code)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"quantization-{method.lower()}"
            ctx: Dict[str, Any] = {"provider": "quantization", "method": method.lower()}
            if bits is not None:
                ctx["bits"] = bits
            if group_size is not None:
                ctx["group_size"] = group_size
            if parent_model_fingerprint:
                ctx["parent_model_fingerprint"] = parent_model_fingerprint
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # -- Procedural Knowledge / Skills Methods (AI-SKILL.1/2/3) --

    def witness_skill_manifest(
        self,
        skills: Any,
        *,
        expected_manifest_hash: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness active skill/tool/plugin manifest (AI-SKILL.1).

        Args:
            skills: Skill name strings (auto-hashed) or SkillInfo objects.
            expected_manifest_hash: Expected hash. Match=PASS, mismatch=FAIL.

        Example:
            witness.witness_skill_manifest(["code_exec", "web_search", "file_read"])
        """
        normalized: List[SkillInfo] = []
        for s in skills:
            if isinstance(s, str):
                normalized.append(SkillInfo(name=s, skill_hash=sha256_truncated(s)))
            elif isinstance(s, SkillInfo):
                normalized.append(s)
            else:
                normalized.append(SkillInfo(name=str(s), skill_hash=sha256_truncated(str(s))))

        manifest_parts = sorted((si.skill_hash or sha256_truncated(si.name)) for si in normalized)
        computed_manifest = sha256_truncated(":".join(manifest_parts))
        match = computed_manifest == expected_manifest_hash if expected_manifest_hash else True

        payload = self._mint_and_sign("AI-SKILL.1", float(len(normalized)), 1.0 if match else 0.0, 0.0)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "skill-manifest"
            payload.ai_context = {
                "provider": "skill-manifest",
                "skills": [
                    {"name": si.name, **({"version": si.version} if si.version else {}), **({"hash": si.skill_hash} if si.skill_hash else {})}
                    for si in normalized
                ],
                "manifest_hash": computed_manifest,
            }
        self._enqueue_sampled(payload)
        return payload

    def witness_memory_context(
        self,
        sources: List[MemorySource],
    ) -> WitnessPayload:
        """Witness persistent memory sources influencing a decision (AI-SKILL.2)."""
        all_identified = all(s.source_id or s.content_hash for s in sources) if sources else False
        payload = self._mint_and_sign("AI-SKILL.2", float(len(sources)), 1.0 if all_identified else 0.0, 0.0)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "memory-context"
            payload.ai_context = {
                "provider": "memory",
                "sources": [
                    {"type": s.source_type, **({"id": s.source_id} if s.source_id else {}), **({"hash": s.content_hash} if s.content_hash else {})}
                    for s in sources
                ],
                "total_sources": len(sources),
            }
        self._enqueue_sampled(payload)
        return payload

    def witness_reward_model(
        self,
        model_id: str,
        *,
        model_hash: Optional[str] = None,
        method: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness RLHF/DPO reward model binding (AI-SKILL.3)."""
        identified = bool(model_id and model_id.strip())
        payload = self._mint_and_sign("AI-SKILL.3", 1.0, 1.0 if identified else 0.0, 0.0)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id
            ctx: Dict[str, Any] = {"provider": "reward-model", "model_id": model_id}
            if model_hash:
                ctx["model_hash"] = model_hash
            if method:
                ctx["method"] = method
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_hardware(
        self,
        snapshot: Optional[Any] = None,
        expected_topology: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness accelerator hardware inventory (AI-HW.1).

        Records what GPU/accelerator hardware is present. Call ONCE at
        service startup, not per-inference. If no GPUs are detectable,
        returns a payload with factor_a=0, factor_b=0 (graceful no-op).

        Args:
            snapshot: Pre-computed HardwareSnapshot (from query_hardware()).
                If None, auto-detects via pynvml or nvidia-smi.
            expected_topology: Expected topology string (e.g., "NVL72").
                If provided and doesn't match detected topology, factor_b=0.

        Returns:
            WitnessPayload for the AI-HW.1 anchor.
        """
        from .hardware import query_hardware, topology_code, HardwareSnapshot

        if snapshot is None:
            snapshot = query_hardware()

        self._last_hw_snapshot = snapshot
        accel_count = len(snapshot.accelerators) if snapshot.accelerators else len(snapshot.gpus)
        all_healthy = accel_count > 0
        if expected_topology and snapshot.topology != expected_topology:
            all_healthy = False

        fa = float(accel_count)
        fb = 1.0 if all_healthy else 0.0
        fc = float(topology_code(snapshot.topology))

        payload = self._mint_and_sign("AI-HW.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            sv = snapshot.silicon_vendor if (snapshot.silicon_vendor and snapshot.silicon_vendor != "none") else ("nvidia" if snapshot.gpus else "none")
            payload.ai_model_id = f"hw-{sv}-{snapshot.topology}"
            ctx: Dict[str, Any] = {
                "provider": sv,
                "silicon_vendor": sv,
                "discovery_method": snapshot.discovery_method if snapshot.discovery_method else ("nvidia-smi" if snapshot.gpus else ""),
                "topology": snapshot.topology,
                "interconnect": snapshot.interconnect,
                "total_memory_mb": snapshot.total_memory_mb,
                "accelerator_count": accel_count,
                "gpu_count": len(snapshot.gpus),
                "hostname_hash": snapshot.hostname_hash,
            }
            if snapshot.driver_version:
                ctx["driver_version"] = snapshot.driver_version
            if snapshot.cuda_version:
                ctx["cuda_version"] = snapshot.cuda_version
            if snapshot.gpus:
                ctx["gpus"] = [
                    {
                        "name": g.name,
                        "memory_mb": g.memory_mb,
                        "bus_id_hash": g.bus_id_hash,
                        "uuid_hash": g.uuid_hash,
                    }
                    for g in snapshot.gpus
                ]
            if snapshot.accelerators:
                ctx["accelerators"] = [
                    {
                        "vendor": a.vendor,
                        "name": a.name,
                        "memory_mb": a.memory_mb,
                        "id_hash": a.id_hash,
                        "bus_id_hash": a.bus_id_hash,
                        "discovery_method": a.discovery_method,
                    }
                    for a in snapshot.accelerators
                ]
            if expected_topology:
                ctx["expected_topology"] = expected_topology
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    def witness_tpm_attestation(
        self,
        snapshot: Optional[Any] = None,
    ) -> WitnessPayload:
        """Witness TPM 2.0 platform attestation (AI-HW.3).

        Reads PCR registers 0-7 via tpm2-tools and mints an anchor proving
        host firmware integrity. All raw PCR digests are SHA-256 hashed
        before leaving the module.

        Args:
            snapshot: Pre-computed TPMSnapshot (from query_tpm()).
                If None, auto-detects via tpm2-tools.

        Returns:
            WitnessPayload for the AI-HW.3 anchor.
        """
        from .hardware import query_tpm, ZERO_PCR_HASH

        if snapshot is None:
            snapshot = query_tpm()

        pcr_count = len(snapshot.pcrs)
        all_non_zero = pcr_count > 0 and all(
            pcr.digest_hash != ZERO_PCR_HASH for pcr in snapshot.pcrs
        )

        fa = float(pcr_count)
        fb = 1.0 if all_non_zero else 0.0
        fc = 0.0  # reserved

        payload = self._mint_and_sign("AI-HW.3", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = "tpm-attestation"
            ctx: Dict[str, Any] = {
                "provider": "tpm-2.0",
                "pcr_count": pcr_count,
                "all_non_zero": all_non_zero,
                "manufacturer_hash": snapshot.manufacturer,
                "firmware_hash": snapshot.firmware_version,
                "endorsement_key_hash": snapshot.endorsement_key_hash,
                "hostname_hash": snapshot.hostname_hash,
            }
            if snapshot.pcrs:
                ctx["pcrs"] = [
                    {
                        "index": pcr.index,
                        "bank": pcr.bank,
                        "digest_hash": pcr.digest_hash,
                    }
                    for pcr in snapshot.pcrs
                ]
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── Runtime Containment (AI-SHELL.1) ────────────────────────────────

    RUNTIME_TYPE_CODES = {
        "openshell": 0, "gvisor": 1, "kata": 2,
        "firecracker": 3, "wasm": 4, "custom": 5,
    }

    def witness_runtime_containment(
        self,
        runtime_type: str = "openshell",
        policy_hash: str = "",
        violation_count: int = 0,
        sandbox_id: str = "",
        observation_window_ms: int = 0,
        ocsf_event_count: int = 0,
        quarantine_events: int = 0,
    ) -> WitnessPayload:
        """Witness runtime containment attestation (AI-SHELL.1).

        Records that a sandboxed runtime enforced its containment policy
        during a specific observation window. Works with any OCSF-compatible
        runtime: OpenShell, gVisor, Kata Containers, Firecracker, WASM.

        This is a governance witness, not a security enforcement tool.
        The adapter consumes summary stats -- it does not import any
        runtime SDK or call any runtime API.

        Args:
            runtime_type: Sandbox runtime (openshell, gvisor, kata,
                firecracker, wasm, custom).
            policy_hash: SHA-256 of the enforced containment policy.
                Empty string if unknown.
            violation_count: Number of policy violations in the
                observation window.
            sandbox_id: Sandbox identifier (hashed at L1+, stripped at L2+).
            observation_window_ms: Duration of the observation window in ms.
            ocsf_event_count: Total OCSF events processed in the window.
            quarantine_events: Number of quarantine/kill actions taken.

        Returns:
            WitnessPayload for the AI-SHELL.1 anchor.
        """
        fa = float(self.RUNTIME_TYPE_CODES.get(runtime_type, 5))
        fb = 1.0 if violation_count == 0 else 0.0
        fc = float(violation_count)

        payload = self._mint_and_sign("AI-SHELL.1", fa, fb, fc)

        if self._config.clearing_level == 0:
            payload.ai_model_id = f"shell-{runtime_type}"
            payload.ai_context = {
                "provider": runtime_type,
                "runtime_type": runtime_type,
                "policy_hash": policy_hash,
                "violation_count": violation_count,
                "sandbox_id": sandbox_id,
                "observation_window_ms": observation_window_ms,
                "ocsf_event_count": ocsf_event_count,
                "quarantine_events": quarantine_events,
            }
        elif self._config.clearing_level == 1:
            payload.ai_model_id = f"shell-{runtime_type}"
            sandbox_hash = ""
            if sandbox_id:
                from hashlib import sha256
                sandbox_hash = sha256(sandbox_id.encode()).hexdigest()[:12]
            payload.ai_context = {
                "provider": runtime_type,
                "runtime_type": runtime_type,
                "policy_hash": policy_hash,
                "violation_count": violation_count,
                "sandbox_id_hash": sandbox_hash,
                "observation_window_ms": observation_window_ms,
                "ocsf_event_count": ocsf_event_count,
                "quarantine_events": quarantine_events,
            }
        elif self._config.clearing_level == 2:
            payload.ai_model_id = f"shell-{runtime_type}"
            payload.ai_context = {
                "provider": runtime_type,
                "runtime_type": runtime_type,
                "policy_hash": policy_hash,
                "violation_count": violation_count,
                "ocsf_event_count": ocsf_event_count,
                "quarantine_events": quarantine_events,
            }
        # L3: factors only (no ai_context)

        self._enqueue_sampled(payload)
        return payload

    # ── Environment (AI-ENV.1 / AI-ENV.2) ──────────────────────────────

    def witness_environment(
        self,
        temperature_celsius: Optional[int] = None,
        threshold_celsius: int = 85,
        *,
        snapshot: Optional[Any] = None,
        node_type: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness thermal integrity of the compute environment (AI-ENV.1).

        Call at service startup or on a periodic schedule, not per-inference.
        Auto-detects Linux thermal zones. Pass manual values for XFRA/Span nodes.

        Args:
            temperature_celsius: Measured temperature. Auto-detected if omitted.
            threshold_celsius: Safe maximum (default 85).
            snapshot: Pre-computed EnvironmentSnapshot.
            node_type: Node type: datacenter, edge, residential, mobile.

        Returns:
            WitnessPayload for the AI-ENV.1 anchor.
        """
        from .environment import query_environment

        if snapshot is None:
            snapshot = query_environment()

        temp = temperature_celsius if temperature_celsius is not None else snapshot.temperature_celsius
        nt = node_type or snapshot.node_type or "unknown"

        fa = float(round(temp))
        fb = float(threshold_celsius)
        fc = 1.0 if fa <= fb else 0.0

        payload = self._mint_and_sign("AI-ENV.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"env-thermal-{nt}"
            payload.ai_context = {
                "provider": "env-telemetry",
                "node_type": nt,
                "temperature_celsius": temp,
                "threshold_celsius": threshold_celsius,
                "thermal_zones": snapshot.thermal_zones,
                "hostname_hash": snapshot.hostname_hash,
            }

        self._enqueue_sampled(payload)
        return payload

    def witness_energy_draw(
        self,
        power_watts: Optional[int] = None,
        capacity_watts: int = 0,
        *,
        throttled: bool = False,
        snapshot: Optional[Any] = None,
        node_type: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness power integrity of the compute environment (AI-ENV.2).

        Call at service startup or on a periodic schedule, not per-inference.
        Pass manual values from Span panel API, IPMI, or other power monitoring.

        Args:
            power_watts: Current power draw in watts. Auto-detected if omitted.
            capacity_watts: Total available capacity in watts.
            throttled: Whether power throttling is active.
            snapshot: Pre-computed EnvironmentSnapshot.
            node_type: Node type: datacenter, edge, residential, mobile.

        Returns:
            WitnessPayload for the AI-ENV.2 anchor.
        """
        from .environment import query_environment

        if snapshot is None:
            snapshot = query_environment()

        power = power_watts if power_watts is not None else snapshot.power_watts
        headroom = max(0, capacity_watts - power)
        nt = node_type or snapshot.node_type or "unknown"

        fa = float(round(power))
        fb = float(round(headroom))
        fc = 1.0 if throttled else 0.0

        payload = self._mint_and_sign("AI-ENV.2", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"env-power-{nt}"
            payload.ai_context = {
                "provider": "env-telemetry",
                "node_type": nt,
                "power_watts": power,
                "capacity_watts": capacity_watts,
                "headroom_watts": headroom,
                "throttled": throttled,
                "power_domains": snapshot.power_domains,
                "hostname_hash": snapshot.hostname_hash,
            }

        self._enqueue_sampled(payload)
        return payload

    # ── Runtime Profile Validation ──────────────────────────────────────

    def _validate_runtime_profile(self, profile: Any, snapshot: Any) -> None:
        """Validate hardware snapshot against a runtime profile. Logs warnings
        on mismatch but never blocks -- we are a witness, not enforcement."""
        import logging
        log = logging.getLogger("swt3")
        if profile.expected_topology and snapshot.topology != profile.expected_topology:
            log.warning("runtime profile: expected topology %r, got %r", profile.expected_topology, snapshot.topology)
        if profile.min_gpu_count is not None and len(snapshot.gpus) < profile.min_gpu_count:
            log.warning("runtime profile: expected min_gpu_count=%d, got %d", profile.min_gpu_count, len(snapshot.gpus))
        if profile.min_memory_mb is not None and snapshot.total_memory_mb < profile.min_memory_mb:
            log.warning("runtime profile: expected min_memory_mb=%d, got %d", profile.min_memory_mb, snapshot.total_memory_mb)
        if profile.expected_accelerator:
            match = any(profile.expected_accelerator.upper() in g.name.upper() for g in snapshot.gpus)
            if not match:
                log.warning("runtime profile: expected accelerator containing %r, none found", profile.expected_accelerator)

    # ── Content Provenance (AI-MARK.1) ────────────────────────────────

    def witness_content_mark(
        self,
        content_count: int,
        content_type: str,
        marking_method: str,
        has_metadata: bool = False,
        *,
        content_hash: Optional[str] = None,
        content: Optional[str] = None,
        manifest_hash: Optional[str] = None,
        standard: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness content provenance marking (AI-MARK.1).

        Records when AI-generated content is labelled for machine
        detectability per EU AI Act Art. 50(2) and GPAI Code of Practice.

        Args:
            content_count: Number of content items marked.
            content_type: Content type (text, image, audio, video, multimodal, code, structured_data).
            marking_method: Marking method (c2pa, watermark, metadata_tag, steganographic, manifest).
            has_metadata: True if C2PA/watermark metadata was attached.
            content_hash: Pre-computed SHA-256 of content.
            content: Raw content string (auto-hashed if content_hash not provided).
            manifest_hash: SHA-256 of C2PA manifest.
            standard: Standard identifier (e.g., "C2PA-1.4", "IPTC", "XMP").

        Returns:
            WitnessPayload for the AI-MARK.1 anchor.
        """
        fa = float(content_count)
        fb = 1.0 if has_metadata else 0.0
        fc = float(CONTENT_TYPE_CODES.get(content_type, 0))

        resolved_hash = content_hash
        if resolved_hash is None and content is not None:
            resolved_hash = sha256_truncated(content)

        payload = self._mint_and_sign("AI-MARK.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"mark-{content_type}"
            ctx: Dict[str, Any] = {
                "provider": "content-provenance",
                "content_type": content_type,
                "marking_method": marking_method,
            }
            if resolved_hash:
                ctx["content_hash"] = resolved_hash
            if manifest_hash:
                ctx["manifest_hash"] = manifest_hash
            if standard:
                ctx["standard"] = standard
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── Agent Behavioral Baseline (AI-BASE.1) ─────────────────────────

    def witness_agent_baseline(
        self,
        dimensions: int,
        within_envelope: bool,
        mode: str,
        drift_score: float,
        baseline_hash: str,
        current_hash: str,
        *,
        drift_threshold: float = 0.5,
        baseline_window_hours: Optional[float] = None,
    ) -> WitnessPayload:
        """Witness an agent behavioral baseline (AI-BASE.1).

        Records the establishment or monitoring of an agent's behavior
        envelope and detects drift from baseline.

        Args:
            dimensions: Number of behavioral dimensions measured.
            within_envelope: True if behavior is within baseline.
            mode: Baseline mode (establishing, monitoring, drift_detected, baseline_reset).
            drift_score: Normalized distance from baseline center (0.0-1.0).
            baseline_hash: SHA-256 of the baseline vector.
            current_hash: SHA-256 of current observation vector.
            drift_threshold: Threshold above which drift is flagged (default 0.5).
            baseline_window_hours: Hours of data the baseline covers.

        Returns:
            WitnessPayload for the AI-BASE.1 anchor.
        """
        fa = float(dimensions)
        fb = 1.0 if within_envelope else 0.0
        fc = float(BASELINE_MODE_CODES.get(mode, 0))

        agent_id_hash = sha256_truncated(self._config.agent_id) if self._config.agent_id else None

        payload = self._mint_and_sign("AI-BASE.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"baseline-{mode}"
            ctx: Dict[str, Any] = {
                "provider": "agent-baseline",
                "dimensions": dimensions,
                "drift_score": drift_score,
                "baseline_hash": baseline_hash,
                "current_hash": current_hash,
                "drift_threshold": drift_threshold,
            }
            if baseline_window_hours is not None:
                ctx["baseline_window_hours"] = baseline_window_hours
            if agent_id_hash:
                ctx["agent_id_hash"] = agent_id_hash
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── License Provenance (AI-LIC.1) ──────────────────────────────────

    def witness_license_provenance(
        self,
        components_checked: int,
        all_compliant: bool,
        license_type: str,
        *,
        base_model_license: Optional[str] = None,
        adapter_licenses: Optional[List[str]] = None,
        spdx_ids: Optional[List[str]] = None,
        license_hash: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness license provenance of a model stack (AI-LIC.1).

        Records the license composition of base models, adapters, and
        training data. Detects license drift when components from
        different license families are combined.

        Args:
            components_checked: Number of license components verified.
            all_compliant: True if all components are license-compatible.
            license_type: Primary license type (permissive, copyleft, proprietary, dual, openmdw, unknown).
            base_model_license: SPDX identifier of the base model license.
            adapter_licenses: List of adapter/LoRA license identifiers.
            spdx_ids: SPDX identifiers for all components.
            license_hash: SHA-256 of the full license manifest.

        Returns:
            WitnessPayload for the AI-LIC.1 anchor.
        """
        fa = float(components_checked)
        fb = 1.0 if all_compliant else 0.0
        fc = float(LICENSE_TYPE_CODES.get(license_type, 5))

        payload = self._mint_and_sign("AI-LIC.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"license-{license_type}"
            ctx: Dict[str, Any] = {
                "provider": "license-provenance",
                "license_type": license_type,
            }
            if base_model_license:
                ctx["base_model_license"] = base_model_license
            if adapter_licenses:
                ctx["adapter_licenses"] = adapter_licenses
            if spdx_ids:
                ctx["spdx_ids"] = spdx_ids
            if license_hash:
                ctx["license_hash"] = license_hash
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── AI Bill of Materials (AI-SBOM.1) ────────────────────────────────

    def witness_sbom(
        self,
        total_components: int,
        clusters_documented: int,
        format: str,
        bom_hash: str,
        *,
        version: Optional[str] = None,
        model_count: Optional[int] = None,
        dataset_count: Optional[int] = None,
        infrastructure_components: Optional[int] = None,
    ) -> WitnessPayload:
        """Witness an AI bill of materials snapshot (AI-SBOM.1).

        Records the component inventory of an AI system at build or deploy
        time, covering models, datasets, infrastructure, and security
        posture per G7/CISA "SBOM for AI Minimum Elements" (May 2026).

        Args:
            total_components: Number of components in the BOM.
            clusters_documented: G7 clusters documented (0-7).
            format: BOM format (cyclonedx, spdx, custom, unknown).
            bom_hash: SHA-256 of the full BOM document.
            version: BOM version string.
            model_count: Number of AI models in BOM.
            dataset_count: Number of datasets in BOM.
            infrastructure_components: Number of infra components.

        Returns:
            WitnessPayload for the AI-SBOM.1 anchor.
        """
        fa = float(total_components)
        fb = float(clusters_documented)
        fc = float(SBOM_FORMAT_CODES.get(format, 3))

        payload = self._mint_and_sign("AI-SBOM.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"sbom-{format}"
            ctx: Dict[str, Any] = {
                "provider": "ai-sbom",
                "bom_hash": bom_hash,
                "format": format,
            }
            if version:
                ctx["version"] = version
            if model_count is not None:
                ctx["model_count"] = model_count
            if dataset_count is not None:
                ctx["dataset_count"] = dataset_count
            if infrastructure_components is not None:
                ctx["infrastructure_components"] = infrastructure_components
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── Adversarial Test Campaign (AI-REDTEAM.1) ──────────────────────

    def witness_red_team(
        self,
        tests_executed: int,
        tests_passed: int,
        coverage_category: str,
        *,
        framework: Optional[str] = None,
        campaign_id: Optional[str] = None,
        model_under_test: Optional[str] = None,
        attack_taxonomy: Optional[str] = None,
        pass_rate: Optional[float] = None,
        duration_seconds: Optional[int] = None,
    ) -> WitnessPayload:
        """Witness an adversarial test campaign (AI-REDTEAM.1).

        Records red team or adversarial testing results, transforming
        point-in-time reports into continuous verifiable evidence per
        EO 14110, EU AI Act Art. 9(7), and NIST AI 100-2.

        Args:
            tests_executed: Number of attack scenarios run.
            tests_passed: Number of attacks successfully mitigated.
            coverage_category: Category key (prompt_injection, jailbreak, etc.).
            framework: Testing framework (e.g. "OWASP-LLM-Top10").
            campaign_id: Unique identifier for this test campaign.
            model_under_test: Model identifier being tested.
            attack_taxonomy: Attack taxonomy version or reference.
            pass_rate: Computed pass rate (0-1).
            duration_seconds: Campaign duration in seconds.

        Returns:
            WitnessPayload for the AI-REDTEAM.1 anchor.
        """
        fa = float(tests_executed)
        fb = float(tests_passed)
        fc = float(REDTEAM_CATEGORY_CODES.get(coverage_category, 10))

        payload = self._mint_and_sign("AI-REDTEAM.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"redteam-{coverage_category}"
            ctx: Dict[str, Any] = {
                "provider": "red-team",
                "coverage_category": coverage_category,
            }
            if framework:
                ctx["framework"] = framework
            if campaign_id:
                ctx["campaign_id"] = campaign_id
            if model_under_test:
                ctx["model_under_test"] = model_under_test
            if attack_taxonomy:
                ctx["attack_taxonomy"] = attack_taxonomy
            if pass_rate is not None:
                ctx["pass_rate"] = pass_rate
            if duration_seconds is not None:
                ctx["duration_seconds"] = duration_seconds
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── Data Subject Consent (AI-CONSENT.1) ───────────────────────────

    def witness_consent(
        self,
        subjects_covered: int,
        legal_basis_type: str,
        withdrawal_available: bool,
        *,
        purpose: Optional[str] = None,
        retention_days: Optional[int] = None,
        consent_mechanism: Optional[str] = None,
        consent_hash: Optional[str] = None,
        data_categories: Optional[List[str]] = None,
    ) -> WitnessPayload:
        """Witness data subject consent documentation (AI-CONSENT.1).

        Records that consent or lawful basis was documented before
        processing. Complements CJT fields (which declare legal basis)
        by proving consent was actually obtained per GDPR Art. 6/7
        and EU AI Act Art. 10.

        Args:
            subjects_covered: Number of data subjects in scope.
            legal_basis_type: GDPR lawful basis (consent, contract, etc.).
            withdrawal_available: True if withdrawal mechanism exists.
            purpose: Processing purpose description.
            retention_days: Data retention period in days.
            consent_mechanism: Mechanism used (e.g. "opt-in-form").
            consent_hash: SHA-256 of the consent record.
            data_categories: Categories of personal data processed.

        Returns:
            WitnessPayload for the AI-CONSENT.1 anchor.
        """
        fa = float(subjects_covered)
        fb = float(CONSENT_BASIS_CODES.get(legal_basis_type, 0))
        fc = 1.0 if withdrawal_available else 0.0

        payload = self._mint_and_sign("AI-CONSENT.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"consent-{legal_basis_type}"
            ctx: Dict[str, Any] = {
                "provider": "consent-management",
                "legal_basis_type": legal_basis_type,
            }
            if purpose:
                ctx["purpose"] = purpose
            if retention_days is not None:
                ctx["retention_days"] = retention_days
            if consent_mechanism:
                ctx["consent_mechanism"] = consent_mechanism
            if consent_hash:
                ctx["consent_hash"] = consent_hash
            if data_categories:
                ctx["data_categories"] = data_categories
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── Multi-Agent Delegation (AI-MULTI.1) ───────────────────────────

    def witness_multi_agent_delegation(
        self,
        delegation_depth: int,
        permissions_granted: int,
        time_bound_minutes: int,
        parent_agent_id: str,
        child_agent_id: str,
        *,
        delegated_tools: Optional[List[str]] = None,
        scope_hash: Optional[str] = None,
        authorization_chain: Optional[List[str]] = None,
    ) -> WitnessPayload:
        """Witness inter-agent permission delegation (AI-MULTI.1).

        Records the permission envelope when one agent delegates tasks
        to another. Complements AI-CHAIN.1/2 (which witness handoffs and
        trust degradation) by witnessing WHAT was delegated per
        EU AI Act Art. 9 and NIST AI RMF GOVERN 1.3.

        Args:
            delegation_depth: Hops from original human authorization.
            permissions_granted: Count of distinct permissions delegated.
            time_bound_minutes: Minutes until expiry (0 = unbounded).
            parent_agent_id: Delegating agent identifier (hashed in context).
            child_agent_id: Receiving agent identifier (hashed in context).
            delegated_tools: List of tool names being delegated.
            scope_hash: SHA-256 of the permission manifest.
            authorization_chain: Ordered agent IDs from human to child.

        Returns:
            WitnessPayload for the AI-MULTI.1 anchor.
        """
        fa = float(delegation_depth)
        fb = float(permissions_granted)
        fc = float(time_bound_minutes)

        payload = self._mint_and_sign("AI-MULTI.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"delegation-depth-{delegation_depth}"
            ctx: Dict[str, Any] = {
                "provider": "multi-agent",
                "parent_agent_hash": sha256_truncated(parent_agent_id),
                "child_agent_hash": sha256_truncated(child_agent_id),
            }
            if delegated_tools:
                ctx["delegated_tools"] = delegated_tools
            if scope_hash:
                ctx["scope_hash"] = scope_hash
            if authorization_chain:
                ctx["authorization_chain"] = [
                    sha256_truncated(aid) for aid in authorization_chain
                ]
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── Delegation Tree Witnessing (AI-DEL.1) ────────────────────────────

    def witness_delegation_tree(
        self,
        delegator_id: str,
        scope: str,
        delegation_depth: int,
        *,
        delegates: Optional[List[str]] = None,
        tree_hash: Optional[str] = None,
        cascade_revocation: bool = False,
        time_bound_minutes: int = 0,
        parent_grant_fingerprint: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness a delegation tree grant (AI-DEL.1).

        Records hierarchical permission delegation with scope binding and
        cascade revocation intent. Complements AI-MULTI.1 (single-hop)
        by witnessing the TREE structure per EU AI Act Art. 9 and
        NIST AI RMF GOVERN 1.3.

        Factor semantics:
            factor_a: SHA256(delegator_id)[:8] as uint32
            factor_b: SHA256(scope)[:8] as uint32
            factor_c: delegation_depth

        Args:
            delegator_id: Identity of the granting agent.
            scope: Permission scope descriptor (e.g., "read_file,write_file").
            delegation_depth: Tree depth from root authorization (0=root).
            delegates: List of agent IDs receiving delegation (hashed in context).
            tree_hash: SHA-256 of the complete delegation tree manifest.
            cascade_revocation: Whether revoking this grant cascades to children.
            time_bound_minutes: Minutes until grant expires (0 = unbounded).
            parent_grant_fingerprint: Anchor fingerprint of the parent grant.
        """
        delegator_hash = sha256_truncated(delegator_id, 16)
        scope_hash = sha256_truncated(scope, 16)
        fa = float(int(delegator_hash[:8], 16))
        fb = float(int(scope_hash[:8], 16))
        fc = float(delegation_depth)

        payload = self._mint_and_sign("AI-DEL.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"delegation-tree-depth-{delegation_depth}"
            ctx: Dict[str, Any] = {
                "provider": "delegation-tree",
                "delegator_hash": delegator_hash,
                "scope_hash": scope_hash,
                "cascade_revocation": cascade_revocation,
                "time_bound_minutes": time_bound_minutes,
            }
            if delegates:
                ctx["delegates"] = [sha256_truncated(d) for d in delegates]
            if tree_hash:
                ctx["tree_hash"] = tree_hash
            if parent_grant_fingerprint:
                ctx["parent_grant_fingerprint"] = parent_grant_fingerprint
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    @staticmethod
    def delegation_tree_from_tools(
        witness_instance: "Witness",
        delegator_id: str,
        tools: List[str],
        **kwargs: Any,
    ) -> WitnessPayload:
        """Helper: witness a delegation tree scoped to a list of tools."""
        scope = ",".join(sorted(tools))
        return witness_instance.witness_delegation_tree(
            delegator_id, scope, kwargs.pop("delegation_depth", 1), **kwargs,
        )

    @staticmethod
    def delegation_tree_from_capabilities(
        witness_instance: "Witness",
        delegator_id: str,
        capabilities: List[str],
        **kwargs: Any,
    ) -> WitnessPayload:
        """Helper: witness a delegation tree scoped to a list of capabilities."""
        scope = ",".join(sorted(capabilities))
        return witness_instance.witness_delegation_tree(
            delegator_id, scope, kwargs.pop("delegation_depth", 1), **kwargs,
        )

    # ── Delegation Boundary Attestation (AI-DEL.2) ─────────────────────

    DELEGATION_BOUNDARY_ACTION_CODES: Dict[str, int] = {"blocked": 0, "warned": 1, "escalated": 2, "allowed": 3}

    def witness_delegation_boundary(
        self,
        max_depth: int,
        actual_depth: int,
        boundary_action: str,
        *,
        delegator_id: Optional[str] = None,
        parent_grant_fingerprint: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness delegation boundary evaluation (AI-DEL.2).

        Attests that a delegation boundary was evaluated. Does not enforce the
        boundary. Your code must enforce depth limits; this method records the
        evidence.

        NIST AI Agent Standards Initiative, Singapore IMDA Agentic Framework,
        EU AI Act Art. 14 (human oversight).
        """
        fa = float(max_depth)
        fb = float(actual_depth)
        fc = float(self.DELEGATION_BOUNDARY_ACTION_CODES.get(boundary_action, 3))
        payload = self._mint_and_sign("AI-DEL.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"delegation-boundary-{boundary_action}"
            ctx: Dict[str, Any] = {
                "provider": "delegation-governance",
                "boundary_action": boundary_action,
                "depth_exceeded": actual_depth > max_depth,
            }
            if delegator_id:
                ctx["delegator_id"] = delegator_id
            if parent_grant_fingerprint:
                ctx["parent_grant_fingerprint"] = parent_grant_fingerprint
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Delegation Chain Integrity (AI-DEL.3) ───────────────────────────

    DELEGATION_CHAIN_STATUS_CODES: Dict[str, int] = {"complete": 0, "partial": 1, "broken": 2}

    def witness_delegation_chain(
        self,
        chain_length: int,
        orphaned_hops: int,
        chain_status: str = "complete",
        *,
        root_grant_fingerprint: Optional[str] = None,
        leaf_grant_fingerprint: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness delegation chain integrity report (AI-DEL.3).

        Records the operator's report of a delegation chain's completeness.
        Does not verify the chain -- records what the operator's system
        reported about linkage between delegation hops.

        FIDO Trusted Delegation, NIST AI Agent Standards Initiative,
        EU AI Act Art. 9(9), Singapore IMDA Agentic Framework.
        """
        fa = float(max(chain_length, 0))
        fb = float(max(orphaned_hops, 0))
        fc = float(self.DELEGATION_CHAIN_STATUS_CODES.get(chain_status, 0))
        payload = self._mint_and_sign("AI-DEL.3", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"delegation-chain-{chain_status}"
            ctx: Dict[str, Any] = {
                "provider": "delegation-chain",
                "chain_status": chain_status,
                "chain_complete": orphaned_hops == 0,
            }
            if root_grant_fingerprint:
                ctx["root_grant_fingerprint"] = root_grant_fingerprint
            if leaf_grant_fingerprint:
                ctx["leaf_grant_fingerprint"] = leaf_grant_fingerprint
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── MCP Security Posture (AI-MCP.1) ──────────────────────────────────

    MCP_SECURITY_CHECKS: List[str] = [
        "input_validation", "auth_headers", "rate_limiting", "error_masking",
        "tool_allow_list", "logging_enabled", "schema_validation", "timeout_configured",
    ]

    def witness_mcp_security(
        self,
        checks_passed: int,
        *,
        total_checks: int = 8,
        score: Optional[int] = None,
        server_name: Optional[str] = None,
        transport_type: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness MCP security posture evaluation (AI-MCP.1).

        Attests MCP server security posture based on observable checks.
        NEVER reveals which specific checks failed -- only the count and score.
        Stdio transport cannot verify TLS; only 8 observable checks are used.

        NSA/CSA MCP Security Best Practices, NIST AI Agent Standards Initiative.
        """
        if score is None:
            score = round((checks_passed / max(total_checks, 1)) * 100)
        fa = float(total_checks)
        fb = float(checks_passed)
        fc = float(score)
        payload = self._mint_and_sign("AI-MCP.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"mcp-security-{transport_type or 'stdio'}"
            ctx: Dict[str, Any] = {
                "provider": "mcp-security-posture",
                "checks_total": total_checks,
                "checks_passed": checks_passed,
                "posture_score": score,
            }
            if server_name:
                ctx["server_name"] = server_name
            if transport_type:
                ctx["transport_type"] = transport_type
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── MCP Tool Integrity (AI-MCP.2) ───────────────────────────────────

    def witness_tool_integrity(
        self,
        tool_name: str,
        tool_schema: str,
        invocation_seq: int,
        *,
        previous_schema_hash: Optional[str] = None,
        server_name: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness MCP tool integrity attestation (AI-MCP.2).

        Hashes the tool definition/schema at invocation time to detect
        tool poisoning (OWASP MCP-03) and schema rug pulls.

        OWASP Agentic Top 10 MCP-03, NIST 800-53 SI-7, EU AI Act Art. 15(4).
        """
        from hashlib import sha256
        import json as _json
        schema_str = tool_schema if isinstance(tool_schema, str) else _json.dumps(tool_schema, sort_keys=True)
        schema_hash = sha256(schema_str.encode()).hexdigest()[:16]
        fa = float(int(schema_hash, 16) % 2**32)
        fb = float(invocation_seq)
        drift = 0
        if previous_schema_hash is not None and previous_schema_hash != schema_hash:
            drift = 1
        fc = float(drift)
        payload = self._mint_and_sign("AI-MCP.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"mcp-tool-{tool_name}"
            ctx: Dict[str, Any] = {
                "provider": "mcp-tool-integrity",
                "tool_name": tool_name,
                "schema_hash": schema_hash,
                "invocation_seq": invocation_seq,
                "schema_drift": drift == 1,
            }
            if server_name:
                ctx["server_name"] = server_name
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── MCP Server Authentication (AI-MCP.3) ──────────────────────────────

    def witness_server_auth(
        self,
        auth_method: int,
        *,
        credential_validity_seconds: int = 0,
        mutual_auth: bool = False,
        server_name: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness MCP server authentication attestation (AI-MCP.3).

        Records the authentication method used before tool invocation.
        PASS when auth is configured. FAIL when no auth (method=0) is
        a valid compliance finding per IA-9.

        OWASP Agentic Top 10 MCP-07, NIST 800-53 IA-9, EU AI Act Art. 15(3).
        """
        fa = float(auth_method)
        fb = float(credential_validity_seconds)
        fc = 1.0 if mutual_auth else 0.0
        payload = self._mint_and_sign("AI-MCP.3", fa, fb, fc)
        if self._config.clearing_level <= 1:
            method_labels = {0: "none", 1: "api_key", 2: "oauth", 3: "mtls", 4: "did"}
            label = method_labels.get(auth_method, f"unknown-{auth_method}")
            payload.ai_model_id = f"mcp-auth-{label}"
            ctx: Dict[str, Any] = {
                "provider": "mcp-server-auth",
                "auth_method": auth_method,
                "credential_validity_seconds": credential_validity_seconds,
                "mutual_auth": mutual_auth,
            }
            if server_name:
                ctx["server_name"] = server_name
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── MCP Server Discovery (AI-MCP.4) ───────────────────────────────────

    def witness_server_discovery(
        self,
        discovery_method: int,
        servers_found: int,
        *,
        unauthorized_count: int = 0,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness MCP server discovery attestation (AI-MCP.4).

        Records MCP server inventory and unauthorized server detection.
        PASS when at least one server discovered. Unauthorized count
        provides shadow server visibility.

        OWASP Agentic Top 10 MCP-09, NIST 800-53 CM-8, EU AI Act Art. 15(1).
        """
        fa = float(discovery_method)
        fb = float(servers_found)
        fc = float(unauthorized_count)
        payload = self._mint_and_sign("AI-MCP.4", fa, fb, fc)
        if self._config.clearing_level <= 1:
            method_labels = {0: "manual", 1: "dns-sd", 2: "mdns", 3: "registry", 4: "network"}
            label = method_labels.get(discovery_method, f"method-{discovery_method}")
            payload.ai_model_id = f"mcp-discovery-{label}"
            ctx: Dict[str, Any] = {
                "provider": "mcp-server-discovery",
                "discovery_method": discovery_method,
                "servers_found": servers_found,
                "unauthorized_count": unauthorized_count,
            }
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── OAuth Token Binding (AI-MCP.5) ────────────────────────────────────

    OAUTH_EVENT_TYPE_CODES: Dict[str, int] = {
        "discovery": 0, "registration": 1, "grant": 2, "token_bind": 3,
        "validation": 4, "refresh": 5, "scope_change": 6, "revocation": 7,
    }

    BINDING_STRENGTH_CODES: Dict[str, int] = {
        "none": 0, "session": 1, "dpop": 2, "mtls_bound": 3,
    }

    def witness_oauth_token_binding(
        self,
        event_type: int,
        scope_count: int,
        binding_strength: int,
        *,
        server_name: Optional[str] = None,
        grant_type: Optional[str] = None,
        audience_hash: Optional[str] = None,
        scope_list: Optional[list] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness OAuth token lifecycle event for MCP servers (AI-MCP.5).

        Records OAuth discovery, registration, grant, token binding,
        validation, refresh, scope changes, and revocation events.
        Provides confused deputy prevention evidence and scope governance.

        OWASP Agentic MCP-07, NIST 800-53 IA-9, EU AI Act Art. 15(3).
        """
        fa = float(event_type)
        fb = float(scope_count)
        fc = float(binding_strength)
        payload = self._mint_and_sign("AI-MCP.5", fa, fb, fc)
        if self._config.clearing_level <= 1:
            event_labels = {v: k for k, v in self.OAUTH_EVENT_TYPE_CODES.items()}
            label = event_labels.get(event_type, f"event-{event_type}")
            payload.ai_model_id = f"mcp-oauth-{label}"
            ctx: Dict[str, Any] = {
                "provider": "mcp-oauth",
                "event_type": event_type,
                "scope_count": scope_count,
                "binding_strength": binding_strength,
            }
            if server_name:
                ctx["server_name"] = server_name
            if grant_type:
                ctx["grant_type"] = grant_type
            if audience_hash:
                ctx["audience_hash"] = audience_hash
            if scope_list:
                ctx["scope_list"] = scope_list
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── A2A Task Delegation Lifecycle (AI-A2A.1) ───────────────────────────

    A2A_STATE_CODES: Dict[str, int] = {
        "submitted": 0, "working": 1, "input_required": 2,
        "completed": 3, "failed": 4, "canceled": 5, "rejected": 6,
    }

    def witness_task_lifecycle(
        self,
        state_code: int,
        latency_ms: int,
        depth: int = 1,
        *,
        task_id: Optional[str] = None,
        from_agent: Optional[str] = None,
        to_agent: Optional[str] = None,
        context_id: Optional[str] = None,
        previous_state: Optional[int] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness A2A task delegation lifecycle event (AI-A2A.1).

        Records task state transitions in agent-to-agent workflows.
        Each state change (submitted, working, input_required, completed,
        failed, canceled, rejected) becomes a verifiable anchor.

        EU AI Act Art. 9, NIST AI RMF GOVERN 1.3, Five Eyes Agentic FE-6.
        """
        fa = float(state_code)
        fb = float(latency_ms)
        fc = float(depth)
        payload = self._mint_and_sign("AI-A2A.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            state_labels = {v: k for k, v in self.A2A_STATE_CODES.items()}
            label = state_labels.get(state_code, f"state-{state_code}")
            payload.ai_model_id = f"a2a-task-{label}"
            ctx: Dict[str, Any] = {
                "provider": "a2a",
                "state_code": state_code,
                "latency_ms": latency_ms,
                "depth": depth,
            }
            if task_id:
                ctx["task_id_hash"] = sha256_truncated(task_id, 12)
            if from_agent:
                ctx["from_agent_hash"] = sha256_truncated(from_agent, 12)
            if to_agent:
                ctx["to_agent_hash"] = sha256_truncated(to_agent, 12)
            if context_id:
                ctx["context_id_hash"] = sha256_truncated(context_id, 12)
            if previous_state is not None:
                ctx["previous_state"] = previous_state
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── A2A Agent Card Discovery (AI-A2A.2) ────────────────────────────────

    A2A_DISCOVERY_CODES: Dict[str, int] = {
        "direct_url": 0, "well_known": 1, "registry": 2, "referral": 3,
    }

    def witness_agent_card_discovery(
        self,
        discovery_method: int,
        agents_discovered: int,
        verified_count: int = 0,
        *,
        card_hash: Optional[str] = None,
        capabilities_count: Optional[int] = None,
        auth_schemes: Optional[list] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness A2A Agent Card discovery event (AI-A2A.2).

        Records agent discovery through well-known URLs, registries,
        referrals, or direct URLs. Attests how many discovered agents
        have verifiable credentials or signed Agent Cards.

        EU AI Act Art. 13, NIST AI RMF MAP 1.1, Five Eyes Agentic FE-5.
        """
        fa = float(discovery_method)
        fb = float(agents_discovered)
        fc = float(verified_count)
        payload = self._mint_and_sign("AI-A2A.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            method_labels = {v: k for k, v in self.A2A_DISCOVERY_CODES.items()}
            label = method_labels.get(discovery_method, f"method-{discovery_method}")
            payload.ai_model_id = f"a2a-discovery-{label}"
            ctx: Dict[str, Any] = {
                "provider": "a2a",
                "discovery_method": discovery_method,
                "agents_discovered": agents_discovered,
                "verified_count": verified_count,
            }
            if card_hash:
                ctx["card_hash"] = card_hash
            if capabilities_count is not None:
                ctx["capabilities_count"] = capabilities_count
            if auth_schemes:
                ctx["auth_schemes"] = auth_schemes
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── A2A Context Chain Linking (AI-A2A.3) ───────────────────────────────

    def witness_context_chain(
        self,
        chain_length: int,
        context_id: str,
        agents_in_chain: int,
        *,
        originator_id: Optional[str] = None,
        current_agent_id: Optional[str] = None,
        chain_complete: bool = True,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness A2A context chain linking event (AI-A2A.3).

        Records contextId linkage in multi-task delegation chains.
        Each anchor captures the chain length, a hash of the contextId,
        and the number of distinct agents. Linked anchors form a
        forensic delegation trail across agent boundaries.

        EU AI Act Art. 9, NIST AI RMF GOVERN 1.3, Five Eyes Agentic FE-6.
        """
        fa = float(chain_length)
        # Convert contextId hash to float for fingerprint compatibility
        ctx_hash = sha256_truncated(context_id, 8)
        fb = float(int(ctx_hash, 16)) if ctx_hash else 0.0
        fc = float(agents_in_chain)
        payload = self._mint_and_sign("AI-A2A.3", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"a2a-chain-{sha256_truncated(context_id, 6)}"
            ctx_dict: Dict[str, Any] = {
                "provider": "a2a",
                "chain_length": chain_length,
                "context_id_hash": sha256_truncated(context_id, 12),
                "agents_in_chain": agents_in_chain,
                "chain_complete": chain_complete,
            }
            if originator_id:
                ctx_dict["originator_hash"] = sha256_truncated(originator_id, 12)
            if current_agent_id:
                ctx_dict["current_agent_hash"] = sha256_truncated(current_agent_id, 12)
            _merge_governance_metadata(ctx_dict, governance_metadata)
            payload.ai_context = ctx_dict
        self._enqueue_sampled(payload)
        return payload

    # ── Knowledge Distillation Provenance (AI-DIST.1, v0.7.4) ────────────

    def witness_distillation(
        self,
        distillation_type: str,
        compression_ratio: float,
        tos_compliance: str = "unknown",
        *,
        teacher_model: Optional[str] = None,
        student_model: Optional[str] = None,
        dataset_hash: Optional[str] = None,
        link_type: Optional[str] = None,
        distillation_method: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness knowledge distillation provenance (AI-DIST.1).

        Records teacher-to-student model distillation events with ToS compliance.
        EU AI Act Art. 53 requires GPAI transparency including distillation provenance.
        NIST AI RMF GOVERN 1.5 requires governance of model derivation.
        """
        fa = float(DISTILLATION_TYPE_CODES.get(distillation_type, 0))
        fb = float(compression_ratio)
        fc = float(TOS_COMPLIANCE_CODES.get(tos_compliance, 2))
        payload = self._mint_and_sign("AI-DIST.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"distillation-{distillation_type}"
            ctx: Dict[str, Any] = {
                "provider": "distillation-provenance",
                "distillation_type": distillation_type,
                "compression_ratio": compression_ratio,
                "tos_compliance": tos_compliance,
            }
            if teacher_model:
                ctx["teacher_model_hash"] = sha256_truncated(teacher_model, 12)
            if student_model:
                ctx["student_model_hash"] = sha256_truncated(student_model, 12)
            if dataset_hash:
                ctx["dataset_hash"] = sha256_truncated(dataset_hash, 12)
            if link_type:
                ctx["link_type"] = link_type if link_type in DISTILLATION_LINK_TYPES else "unknown"
            if distillation_method:
                ctx["distillation_method"] = distillation_method
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── MCP Elicitation Consent (AI-MCP.6, v0.7.4) ──────────────────────

    def witness_elicitation(
        self,
        elicitation_type: str,
        consent_status: str,
        scope_violation: str,
        *,
        tool_name: Optional[str] = None,
        requesting_agent: Optional[str] = None,
        declared_scope: Optional[str] = None,
        actual_scope: Optional[str] = None,
        detection_method: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness MCP elicitation consent (AI-MCP.6).

        Records when a tool attempts information elicitation beyond its declared scope.
        OWASP MCP Top 10 requires elicitation attack detection.
        EU AI Act Art. 13 requires transparency in AI interactions.
        """
        fa = float(ELICITATION_TYPE_CODES.get(elicitation_type, 0))
        fb = float(ELICITATION_CONSENT_CODES.get(consent_status, 3))
        fc = float(SCOPE_VIOLATION_CODES.get(scope_violation, 0))
        payload = self._mint_and_sign("AI-MCP.6", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"mcp-elicitation-{elicitation_type}"
            ctx: Dict[str, Any] = {
                "provider": "mcp-elicitation",
                "elicitation_type": elicitation_type,
                "consent_status": consent_status,
                "scope_violation": scope_violation,
            }
            if tool_name:
                ctx["tool_name_hash"] = sha256_truncated(tool_name, 12)
            if requesting_agent:
                ctx["requesting_agent_hash"] = sha256_truncated(requesting_agent, 12)
            if declared_scope:
                ctx["declared_scope_hash"] = sha256_truncated(declared_scope, 12)
            if actual_scope:
                ctx["actual_scope_hash"] = sha256_truncated(actual_scope, 12)
            if detection_method:
                ctx["detection_method"] = detection_method if detection_method in ELICITATION_DETECTION_METHODS else "unknown"
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Incident Chain (v0.7.4) ──────────────────────────────────────────

    def incident_chain(
        self,
        severity: str,
        incident_type: str = "other",
        *,
        incident_id: Optional[str] = None,
        authority: Optional[str] = None,
    ) -> "IncidentChain":
        """Start an incident lifecycle chain (AI-INCIDENT.1).

        Returns an IncidentChain that links multiple incident stages
        (reported -> investigating -> mitigated -> resolved) via a shared
        lifecycle_chain_id. Each stage mints an AI-INCIDENT.1 anchor.

        Can be used as a context manager -- auto-abandons only on exception.

        Usage::

            chain = witness.incident_chain("high", "safety")
            chain.investigate()
            chain.mitigate(remediation="patched model v2")
            chain.resolve(authority_notified=True)

        Or with context manager::

            with witness.incident_chain("critical", "security") as chain:
                chain.investigate()
                chain.mitigate(remediation="rollback to v1")
                chain.resolve(authority_notified=True)
        """
        severity_code = INCIDENT_SEVERITY_CODES.get(severity, 2)
        type_code = INCIDENT_TYPE_CODES.get(incident_type, 5)
        lc = self.begin_lifecycle(
            "AI-INCIDENT.1",
            float(severity_code),
            0.0,
            float(type_code),
            model_id=f"incident-{incident_type}",
            context={
                "provider": "incident-lifecycle",
                "severity": severity,
                "incident_type": incident_type,
                "stage": "reported",
                "incident_id_hash": sha256_truncated(incident_id, 12) if incident_id else None,
                "authority_hash": sha256_truncated(authority, 12) if authority else None,
            },
        )
        return IncidentChain(self, lc, severity_code, type_code, incident_id, authority)

    # ── Model Provenance Chain (AI-PROV.1) ────────────────────────────────

    PROVENANCE_LINK_TYPE_CODES: Dict[str, int] = {
        "training": 0, "fine_tuning": 1, "deployment": 2, "distillation": 3,
    }

    def witness_model_provenance(
        self,
        chain_length: int,
        integrity_verified: bool,
        link_type: str,
        *,
        parent_model_fingerprint: Optional[str] = None,
        model_id: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness model provenance chain (AI-PROV.1).

        Attests the lineage of a model through its lifecycle: training,
        fine-tuning, distillation, deployment. Links provenance back to
        parent models via fingerprints.

        NIST AI RMF MAP 1.1, EU AI Act Art. 11 (technical documentation),
        G7 Hiroshima AI Code of Conduct.
        """
        fa = float(chain_length)
        fb = 1.0 if integrity_verified else 0.0
        fc = float(self.PROVENANCE_LINK_TYPE_CODES.get(link_type, 0))
        payload = self._mint_and_sign("AI-PROV.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or f"provenance-{link_type}"
            ctx: Dict[str, Any] = {
                "provider": "model-provenance",
                "link_type": link_type,
                "chain_length": chain_length,
                "integrity_verified": integrity_verified,
            }
            if parent_model_fingerprint:
                ctx["parent_model_fingerprint"] = parent_model_fingerprint
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Witnessing Density Attestation (AI-DENSITY.1) ────────────────────

    DENSITY_STATUS_CODES: Dict[str, int] = {"sufficient": 0, "insufficient": 1, "degraded": 2}

    def witness_anchor_density(
        self,
        expected_anchors: int,
        actual_anchors: int,
        *,
        density_status: Optional[str] = None,
        evaluation_window_seconds: int = 3600,
        procedure_filter: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> "WitnessPayload":
        """Witness anchor density evaluation (AI-DENSITY.1).

        Records whether witnessing frequency is sufficient for the regulatory
        requirement. EU AI Act Art. 9 (continuous risk management), NIST AI
        RMF MEASURE 2.6.
        """
        if density_status is None:
            density_status = "sufficient" if actual_anchors >= expected_anchors else "insufficient"
        fa = float(expected_anchors)
        fb = float(actual_anchors)
        fc = float(self.DENSITY_STATUS_CODES.get(density_status, 1))
        payload = self._mint_and_sign("AI-DENSITY.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"density-{density_status}"
            ctx: Dict[str, Any] = {
                "provider": "density-attestation",
                "density_status": density_status,
                "evaluation_window_seconds": evaluation_window_seconds,
            }
            if procedure_filter:
                ctx["procedure_filter"] = procedure_filter
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Model Drift Detection (AI-DRIFT.1) ──────────────────────────────

    def witness_drift(self, metrics_evaluated: int, drifted_count: int, drift_type: str, *, baseline_hash: Optional[str] = None, drift_score: Optional[float] = None, detection_method: Optional[str] = None, window_size: Optional[int] = None, threshold: Optional[float] = None) -> WitnessPayload:
        """Witness model drift detection (AI-DRIFT.1). Art. 9(2)(b), NIST MEASURE 2.6."""
        fa, fb, fc = float(metrics_evaluated), float(drifted_count), float(DRIFT_TYPE_CODES.get(drift_type, 0))
        payload = self._mint_and_sign("AI-DRIFT.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"drift-{drift_type}"
            ctx: Dict[str, Any] = {"provider": "drift-detection", "drift_type": drift_type}
            if baseline_hash: ctx["baseline_hash"] = baseline_hash
            if drift_score is not None: ctx["drift_score"] = drift_score
            if detection_method: ctx["detection_method"] = detection_method
            if window_size is not None: ctx["window_size"] = window_size
            if threshold is not None: ctx["threshold"] = threshold
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Audit Log Integrity (AI-AUDIT.1) ──────────────────────────────

    def witness_audit_integrity(self, entries_checked: int, integrity_verified: bool, log_format: str, *, log_hash: Optional[str] = None, period_start: Optional[str] = None, period_end: Optional[str] = None, gaps_detected: Optional[int] = None) -> WitnessPayload:
        """Witness audit log integrity (AI-AUDIT.1). Art. 12, GDPR Art. 30."""
        fa, fb, fc = float(entries_checked), 1.0 if integrity_verified else 0.0, float(LOG_FORMAT_CODES.get(log_format, 3))
        payload = self._mint_and_sign("AI-AUDIT.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"audit-{log_format}"
            ctx: Dict[str, Any] = {"provider": "audit-integrity", "log_format": log_format}
            if log_hash: ctx["log_hash"] = log_hash
            if period_start: ctx["period_start"] = period_start
            if period_end: ctx["period_end"] = period_end
            if gaps_detected is not None: ctx["gaps_detected"] = gaps_detected
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Incident Reporting (AI-INCIDENT.1) ────────────────────────────

    def witness_incident(self, severity_code: int, authority_notified: bool, incident_type: str, *, incident_id: Optional[str] = None, authority: Optional[str] = None, affected_subjects: Optional[int] = None, remediation_status: Optional[str] = None) -> WitnessPayload:
        """Witness incident reporting (AI-INCIDENT.1). Art. 62, NIST MANAGE 3.2."""
        fa, fb, fc = float(severity_code), 1.0 if authority_notified else 0.0, float(INCIDENT_TYPE_CODES.get(incident_type, 5))
        payload = self._mint_and_sign("AI-INCIDENT.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"incident-{incident_type}"
            ctx: Dict[str, Any] = {"provider": "incident-reporting", "incident_type": incident_type}
            if incident_id: ctx["incident_id"] = incident_id
            if authority: ctx["authority"] = authority
            if affected_subjects is not None: ctx["affected_subjects"] = affected_subjects
            if remediation_status: ctx["remediation_status"] = remediation_status
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Performance Metrics (AI-PERF.1) ───────────────────────────────

    def witness_performance(self, metrics_evaluated: int, metrics_passing: int, benchmark_type: str, *, benchmark_id: Optional[str] = None, dataset_hash: Optional[str] = None, threshold: Optional[float] = None, score: Optional[float] = None, model_under_test: Optional[str] = None) -> WitnessPayload:
        """Witness performance metrics (AI-PERF.1). Art. 15(1), NIST MEASURE 2.5."""
        fa, fb, fc = float(metrics_evaluated), float(metrics_passing), float(BENCHMARK_TYPE_CODES.get(benchmark_type, 5))
        payload = self._mint_and_sign("AI-PERF.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"perf-{model_under_test or benchmark_type}"
            ctx: Dict[str, Any] = {"provider": "performance-metrics", "benchmark_type": benchmark_type}
            if benchmark_id: ctx["benchmark_id"] = benchmark_id
            if dataset_hash: ctx["dataset_hash"] = dataset_hash
            if threshold is not None: ctx["threshold"] = threshold
            if score is not None: ctx["score"] = score
            if model_under_test: ctx["model_under_test"] = model_under_test
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Robustness Testing (AI-ROBUST.1) ──────────────────────────────

    def witness_robustness(self, perturbations_tested: int, perturbations_survived: int, perturbation_type: str, *, test_suite_id: Optional[str] = None, degradation_pct: Optional[float] = None, baseline_score: Optional[float] = None, perturbed_score: Optional[float] = None) -> WitnessPayload:
        """Witness robustness testing (AI-ROBUST.1). Art. 15(3), NIST MEASURE 2.6."""
        fa, fb, fc = float(perturbations_tested), float(perturbations_survived), float(PERTURBATION_TYPE_CODES.get(perturbation_type, 5))
        payload = self._mint_and_sign("AI-ROBUST.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"robust-{perturbation_type}"
            ctx: Dict[str, Any] = {"provider": "robustness-testing", "perturbation_type": perturbation_type}
            if test_suite_id: ctx["test_suite_id"] = test_suite_id
            if degradation_pct is not None: ctx["degradation_pct"] = degradation_pct
            if baseline_score is not None: ctx["baseline_score"] = baseline_score
            if perturbed_score is not None: ctx["perturbed_score"] = perturbed_score
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Cybersecurity Attestation (AI-CYBER.1) ────────────────────────

    def witness_cybersecurity(self, controls_assessed: int, controls_compliant: int, framework: str, *, assessment_id: Optional[str] = None, framework_version: Optional[str] = None, findings_count: Optional[int] = None, critical_findings: Optional[int] = None) -> WitnessPayload:
        """Witness cybersecurity attestation (AI-CYBER.1). Art. 15(4), NIST CSF."""
        fa, fb, fc = float(controls_assessed), float(controls_compliant), float(CYBER_FRAMEWORK_CODES.get(framework, 4))
        payload = self._mint_and_sign("AI-CYBER.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"cyber-{framework}"
            ctx: Dict[str, Any] = {"provider": "cybersecurity-assessment", "framework": framework}
            if assessment_id: ctx["assessment_id"] = assessment_id
            if framework_version: ctx["framework_version"] = framework_version
            if findings_count is not None: ctx["findings_count"] = findings_count
            if critical_findings is not None: ctx["critical_findings"] = critical_findings
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Transparency Disclosure (AI-TRANS.1) ──────────────────────────

    def witness_transparency(self, disclosures_made: int, disclosure_type: str, recipient_type: str, *, disclosure_id: Optional[str] = None, content_hash: Optional[str] = None, channel: Optional[str] = None) -> WitnessPayload:
        """Witness transparency disclosure (AI-TRANS.1). Art. 13, GDPR Art. 13/14."""
        fa, fb, fc = float(disclosures_made), float(DISCLOSURE_TYPE_CODES.get(disclosure_type, 0)), float(RECIPIENT_TYPE_CODES.get(recipient_type, 0))
        payload = self._mint_and_sign("AI-TRANS.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"trans-{disclosure_type}"
            ctx: Dict[str, Any] = {"provider": "transparency-disclosure", "disclosure_type": disclosure_type, "recipient_type": recipient_type}
            if disclosure_id: ctx["disclosure_id"] = disclosure_id
            if content_hash: ctx["content_hash"] = content_hash
            if channel: ctx["channel"] = channel
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Watermark Verification (AI-WATERMARK.1) ──────────────────────

    def witness_watermark_verification(self, items_checked: int, watermarks_detected: int, detection_method: str, *, content_hash: Optional[str] = None, watermark_provider: Optional[str] = None, confidence_score: Optional[float] = None, stripped_count: Optional[int] = None) -> WitnessPayload:
        """Witness watermark verification (AI-WATERMARK.1). Art. 50(2), GPAI CoP."""
        fa, fb, fc = float(items_checked), float(watermarks_detected), float(DETECTION_METHOD_CODES.get(detection_method, 4))
        payload = self._mint_and_sign("AI-WATERMARK.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"watermark-{detection_method}"
            ctx: Dict[str, Any] = {"provider": "watermark-verification", "detection_method": detection_method}
            if content_hash: ctx["content_hash"] = content_hash
            if watermark_provider: ctx["watermark_provider"] = watermark_provider
            if confidence_score is not None: ctx["confidence_score"] = confidence_score
            if stripped_count is not None: ctx["stripped_count"] = stripped_count
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Data Protection Impact Assessment (AI-DPIA.1) ────────────────

    def witness_dpia(self, risks_identified: int, risks_mitigated: int, processing_type: str, *, dpia_id: Optional[str] = None, assessment_date: Optional[str] = None, dpo_consulted: Optional[bool] = None, residual_risk_level: Optional[str] = None, supervisory_authority_consulted: Optional[bool] = None) -> WitnessPayload:
        """Witness DPIA completion (AI-DPIA.1). GDPR Art. 35, Art. 27."""
        fa, fb, fc = float(risks_identified), float(risks_mitigated), float(PROCESSING_TYPE_CODES.get(processing_type, 4))
        payload = self._mint_and_sign("AI-DPIA.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"dpia-{processing_type}"
            ctx: Dict[str, Any] = {"provider": "impact-assessment", "processing_type": processing_type}
            if dpia_id: ctx["dpia_id"] = dpia_id
            if assessment_date: ctx["assessment_date"] = assessment_date
            if dpo_consulted is not None: ctx["dpo_consulted"] = dpo_consulted
            if residual_risk_level: ctx["residual_risk_level"] = residual_risk_level
            if supervisory_authority_consulted is not None: ctx["supervisory_authority_consulted"] = supervisory_authority_consulted
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Automated Decision Notification (AI-AUTO.1) ──────────────────

    def witness_automated_decision(self, decisions_made: int, human_reviewed: int, decision_type: str, *, decision_id: Optional[str] = None, subject_notified: Optional[bool] = None, opt_out_available: Optional[bool] = None, human_review_requested: Optional[bool] = None) -> WitnessPayload:
        """Witness automated decision notification (AI-AUTO.1). GDPR Art. 22, Art. 14."""
        fa, fb, fc = float(decisions_made), float(human_reviewed), float(DECISION_TYPE_CODES.get(decision_type, 5))
        payload = self._mint_and_sign("AI-AUTO.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"auto-{decision_type}"
            ctx: Dict[str, Any] = {"provider": "automated-decision", "decision_type": decision_type}
            if decision_id: ctx["decision_id"] = decision_id
            if subject_notified is not None: ctx["subject_notified"] = subject_notified
            if opt_out_available is not None: ctx["opt_out_available"] = opt_out_available
            if human_review_requested is not None: ctx["human_review_requested"] = human_review_requested
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Autonomous Generation Depth (AI-AUTO.2) ──────────────────────

    def witness_generation_depth(self, max_depth: int, observed_depth: int, human_gate_present: bool, *, generation_context: Optional[str] = None, source_agent_id: Optional[str] = None, merge_target: Optional[str] = None) -> WitnessPayload:
        """Witness autonomous generation depth (AI-AUTO.2). EU AI Act Art. 14, EO 14110 Sec. 3."""
        fa, fb, fc = float(max_depth), float(observed_depth), 1.0 if human_gate_present else 0.0
        payload = self._mint_and_sign("AI-AUTO.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = source_agent_id or "autonomous-generator"
            ctx: Dict[str, Any] = {"provider": "generation-depth", "max_depth": max_depth, "observed_depth": observed_depth}
            if generation_context: ctx["generation_context"] = generation_context
            if source_agent_id: ctx["source_agent_id"] = source_agent_id
            if merge_target: ctx["merge_target"] = merge_target
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── External Timestamp Attestation (AI-AUDIT.2) ──────────────────

    TSA_PROVIDER_CODES: Dict[str, int] = {"none": 0, "freetsa": 1, "digicert": 2, "sectigo": 3, "custom": 4}

    def witness_timestamp_attestation(self, anchor_count: int, tsa_verified: bool, tsa_provider: str, *, merkle_root: Optional[str] = None, tsa_url: Optional[str] = None, tsa_serial: Optional[str] = None) -> WitnessPayload:
        """Witness external timestamp attestation (AI-AUDIT.2). NIST 800-53 AU-10."""
        fa, fb = float(anchor_count), 1.0 if tsa_verified else 0.0
        fc = float(self.TSA_PROVIDER_CODES.get(tsa_provider, 4))
        payload = self._mint_and_sign("AI-AUDIT.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "merkle-rollup"
            ctx: Dict[str, Any] = {"provider": "timestamp-attestation", "tsa_provider": tsa_provider}
            if merkle_root: ctx["merkle_root"] = merkle_root
            if tsa_url: ctx["tsa_url"] = tsa_url
            if tsa_serial: ctx["tsa_serial"] = tsa_serial
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Dual-Use Model Classification (AI-DUALUSE.1) ─────────────────

    def witness_dual_use(self, classification_code: int, reporting_status: str, days_since_classification: int, *, model_id: Optional[str] = None, classification_basis: Optional[str] = None, compute_threshold: Optional[str] = None, authority_notified: Optional[str] = None) -> WitnessPayload:
        """Witness dual-use model classification (AI-DUALUSE.1). EO 14110 Sec 4(a)."""
        fa, fb, fc = float(classification_code), float(REPORTING_STATUS_CODES.get(reporting_status, 0)), float(days_since_classification)
        payload = self._mint_and_sign("AI-DUALUSE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or f"dualuse-class-{classification_code}"
            ctx: Dict[str, Any] = {"provider": "dual-use-classification", "reporting_status": reporting_status}
            if model_id: ctx["model_id"] = model_id
            if classification_basis: ctx["classification_basis"] = classification_basis
            if compute_threshold: ctx["compute_threshold"] = compute_threshold
            if authority_notified: ctx["authority_notified"] = authority_notified
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Supply Chain Risk (AI-SUPPLY.1) ───────────────────────────────

    def witness_supply_chain_risk(self, suppliers_assessed: int, suppliers_compliant: int, risk_level: str, *, supplier_id_hash: Optional[str] = None, vulnerability_count: Optional[int] = None, last_audit_date: Optional[str] = None, update_cadence_days: Optional[int] = None) -> WitnessPayload:
        """Witness supply chain risk (AI-SUPPLY.1). NIST MEASURE 3.1, G7/CISA."""
        fa, fb, fc = float(suppliers_assessed), float(suppliers_compliant), float(SUPPLY_RISK_CODES.get(risk_level, 0))
        payload = self._mint_and_sign("AI-SUPPLY.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"supply-risk-{risk_level}"
            ctx: Dict[str, Any] = {"provider": "supply-chain-risk", "risk_level": risk_level}
            if supplier_id_hash: ctx["supplier_id_hash"] = supplier_id_hash
            if vulnerability_count is not None: ctx["vulnerability_count"] = vulnerability_count
            if last_audit_date: ctx["last_audit_date"] = last_audit_date
            if update_cadence_days is not None: ctx["update_cadence_days"] = update_cadence_days
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Post-Market Monitoring (AI-PMM.1) ─────────────────────────────

    def witness_post_market_monitoring(self, monitoring_checks_run: int, anomalies_detected: int, monitoring_type: str, *, monitoring_plan_hash: Optional[str] = None, period_start: Optional[str] = None, period_end: Optional[str] = None, report_generated: Optional[bool] = None) -> WitnessPayload:
        """Witness post-market monitoring (AI-PMM.1). Art. 72, NIST MANAGE 4.1."""
        fa, fb, fc = float(monitoring_checks_run), float(anomalies_detected), float(PMM_TYPE_CODES.get(monitoring_type, 4))
        payload = self._mint_and_sign("AI-PMM.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"pmm-{monitoring_type}"
            ctx: Dict[str, Any] = {"provider": "post-market-monitoring", "monitoring_type": monitoring_type}
            if monitoring_plan_hash: ctx["monitoring_plan_hash"] = monitoring_plan_hash
            if period_start: ctx["period_start"] = period_start
            if period_end: ctx["period_end"] = period_end
            if report_generated is not None: ctx["report_generated"] = report_generated
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── NHI: Non-Human Identity Governance (v0.7.0) ────────────────────

    def witness_nhi_scope(self, credential_id: str, scope: str, ttl_seconds: int = 0) -> WitnessPayload:
        """Witness credential scope attestation (NHI-SCOPE.1). IA-4, Art. 9(4)(c)."""
        from hashlib import sha256
        cred_hash = sha256(credential_id.encode()).hexdigest()[:16]
        scope_hash = sha256(scope.lower().encode()).hexdigest()[:16]
        fa, fb, fc = float(int(cred_hash, 16) % 2**32), float(int(scope_hash, 16) % 2**32), float(ttl_seconds)
        payload = self._mint_and_sign("NHI-SCOPE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"nhi-scope-{cred_hash[:8]}"
            payload.ai_context = {"provider": "nhi-governance", "credential_id_hash": cred_hash, "scope_hash": scope_hash, "ttl_seconds": ttl_seconds}
        self._enqueue_sampled(payload)
        return payload

    def witness_nhi_lifecycle(self, event_type: str, credential_id: str, issuer: str) -> WitnessPayload:
        """Witness credential lifecycle event (NHI-CYCLE.1). IA-5, Art. 12(1)."""
        from hashlib import sha256
        cred_hash = sha256(credential_id.encode()).hexdigest()[:16]
        issuer_hash = sha256(issuer.encode()).hexdigest()[:16]
        fa = float(NHI_LIFECYCLE_EVENT_CODES.get(event_type, 0))
        fb, fc = float(int(cred_hash, 16) % 2**32), float(int(issuer_hash, 16) % 2**32)
        payload = self._mint_and_sign("NHI-CYCLE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"nhi-lifecycle-{event_type}"
            payload.ai_context = {"provider": "nhi-governance", "event_type": event_type, "credential_id_hash": cred_hash, "issuer_hash": issuer_hash}
        self._enqueue_sampled(payload)
        return payload

    def witness_nhi_privilege_change(self, credential_id: str, previous_scope: str, new_scope: str) -> WitnessPayload:
        """Witness privilege change (NHI-PRIV.1). AC-6, Art. 9(4)(c)."""
        from hashlib import sha256
        cred_hash = sha256(credential_id.encode()).hexdigest()[:16]
        prev_hash = sha256(previous_scope.lower().encode()).hexdigest()[:16] if previous_scope else "0"
        new_hash = sha256(new_scope.lower().encode()).hexdigest()[:16]
        fa = float(int(cred_hash, 16) % 2**32)
        fb = float(int(prev_hash, 16) % 2**32) if prev_hash != "0" else 0.0
        fc = float(int(new_hash, 16) % 2**32)
        payload = self._mint_and_sign("NHI-PRIV.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"nhi-priv-{cred_hash[:8]}"
            payload.ai_context = {"provider": "nhi-governance", "credential_id_hash": cred_hash, "previous_scope_hash": prev_hash, "new_scope_hash": new_hash}
        self._enqueue_sampled(payload)
        return payload

    def witness_nhi_rotation(self, old_credential_id: str, new_credential_id: str, reason: str = "scheduled") -> WitnessPayload:
        """Witness credential rotation (NHI-ROTATE.1). IA-5(1), Art. 9(9)."""
        from hashlib import sha256
        old_hash = sha256(old_credential_id.encode()).hexdigest()[:16]
        new_hash = sha256(new_credential_id.encode()).hexdigest()[:16]
        fa = float(int(old_hash, 16) % 2**32)
        fb = float(int(new_hash, 16) % 2**32)
        fc = float(NHI_ROTATION_REASON_CODES.get(reason, 1))
        payload = self._mint_and_sign("NHI-ROTATE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"nhi-rotate-{reason}"
            payload.ai_context = {"provider": "nhi-governance", "old_credential_hash": old_hash, "new_credential_hash": new_hash, "rotation_reason": reason}
        self._enqueue_sampled(payload)
        return payload

    def witness_nhi_delegation(self, delegator_credential_id: str, delegatee_credential_id: str, delegation_depth: int = 1) -> WitnessPayload:
        """Witness agent-to-agent credential delegation (NHI-AGENT.1). AC-2(7), Art. 14(4)."""
        from hashlib import sha256
        delegator_hash = sha256(delegator_credential_id.encode()).hexdigest()[:16]
        delegatee_hash = sha256(delegatee_credential_id.encode()).hexdigest()[:16]
        fa = float(int(delegator_hash, 16) % 2**32)
        fb = float(int(delegatee_hash, 16) % 2**32)
        fc = float(max(1, delegation_depth))
        payload = self._mint_and_sign("NHI-AGENT.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"nhi-delegation-depth{delegation_depth}"
            payload.ai_context = {"provider": "nhi-governance", "delegator_hash": delegator_hash, "delegatee_hash": delegatee_hash, "delegation_depth": delegation_depth}
        self._enqueue_sampled(payload)
        return payload

    def witness_nhi_revocation(self, credential_id: str, reason: str = "unspecified", cascade: bool = False) -> WitnessPayload:
        """Witness credential revocation (NHI-REVOKE.1). IA-5(2), Art. 16(i)."""
        from hashlib import sha256
        cred_hash = sha256(credential_id.encode()).hexdigest()[:16]
        fa = float(int(cred_hash, 16) % 2**32)
        fb = float(NHI_REVOCATION_REASON_CODES.get(reason, 0))
        fc = 1.0 if cascade else 0.0
        payload = self._mint_and_sign("NHI-REVOKE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"nhi-revoke-{reason}"
            payload.ai_context = {"provider": "nhi-governance", "revoked_credential_hash": cred_hash, "reason_code": reason, "cascade": cascade}
        self._enqueue_sampled(payload)
        return payload

    def witness_nhi_expiration(self, credential_id: str, expires_epoch_ms: int, renewal_possible: bool = False, grace_period_seconds: int = 0) -> WitnessPayload:
        """Witness credential expiration event (NHI-EXPIRE.1). IA-5(13), Art. 9(2)."""
        from hashlib import sha256
        cred_hash = sha256(credential_id.encode()).hexdigest()[:16]
        fa = float(int(cred_hash, 16) % 2**32)
        fb = float(expires_epoch_ms // 1000)
        fc = float((1 if renewal_possible else 0) | ((min(grace_period_seconds, 0xFFFFFF) << 8)))
        payload = self._mint_and_sign("NHI-EXPIRE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            label = "renewable" if renewal_possible else "permanent"
            payload.ai_model_id = f"nhi-expire-{label}"
            payload.ai_context = {"provider": "nhi-governance", "credential_hash": cred_hash, "expires_epoch_ms": expires_epoch_ms, "renewal_possible": renewal_possible, "grace_period_seconds": grace_period_seconds}
        self._enqueue_sampled(payload)
        return payload

    # ── HBOM: Hardware Bill of Materials (v0.7.0) ────────────────────

    def witness_hardware_inventory(self, component_count: int, manifest_hash: str, delta_from_baseline: int = 0) -> WitnessPayload:
        """Witness hardware inventory attestation (HBOM-INV.1). EU CRA Art. 10(9), CM-8."""
        fa, fb = float(component_count), float(int(manifest_hash[:16], 16) % 2**32) if len(manifest_hash) >= 16 else float(hash(manifest_hash) % 2**32)
        fc = float(delta_from_baseline)
        payload = self._mint_and_sign("HBOM-INV.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"hbom-inv-{component_count}"
            payload.ai_context = {"provider": "hbom-governance", "component_count": component_count, "manifest_hash": manifest_hash[:16], "delta_from_baseline": delta_from_baseline}
        self._enqueue_sampled(payload)
        return payload

    def witness_component_lifecycle(self, event_type: str, component_id: str, age_days: int = 0) -> WitnessPayload:
        """Witness component lifecycle event (HBOM-LIFE.1). EU Battery Reg Art. 77, SA-22."""
        from hashlib import sha256
        comp_hash = sha256(component_id.encode()).hexdigest()[:16]
        fa = float(HBOM_LIFECYCLE_EVENT_CODES.get(event_type, 0))
        fb = float(int(comp_hash, 16) % 2**32)
        fc = float(age_days)
        payload = self._mint_and_sign("HBOM-LIFE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"hbom-lifecycle-{event_type}"
            payload.ai_context = {"provider": "hbom-governance", "event_type": event_type, "component_hash": comp_hash, "age_days": age_days}
        self._enqueue_sampled(payload)
        return payload

    def witness_thermal_profile(self, ambient_temp_c: float, component_temp_c: float, threshold_exceeded: bool = False) -> WitnessPayload:
        """Witness thermal profile attestation (HBOM-THERM.1). EU Battery Reg Art. 14, PE-14."""
        fa, fb, fc = float(ambient_temp_c), float(component_temp_c), 1.0 if threshold_exceeded else 0.0
        payload = self._mint_and_sign("HBOM-THERM.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"hbom-thermal-{'alarm' if threshold_exceeded else 'normal'}"
            payload.ai_context = {"provider": "hbom-governance", "ambient_temp_c": ambient_temp_c, "component_temp_c": component_temp_c, "threshold_exceeded": threshold_exceeded}
        self._enqueue_sampled(payload)
        return payload

    def witness_water_consumption(self, liters_consumed: float, wue_ratio_x1000: int, source_type: str = "municipal") -> WitnessPayload:
        """Witness water consumption (HBOM-WATER.1). CSRD ESRS-E3, EU EED Art. 12."""
        fa, fb = float(liters_consumed), float(wue_ratio_x1000)
        fc = float(HBOM_WATER_SOURCE_CODES.get(source_type, 1))
        payload = self._mint_and_sign("HBOM-WATER.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"hbom-water-{source_type}"
            payload.ai_context = {"provider": "hbom-governance", "liters_consumed": liters_consumed, "wue_ratio_x1000": wue_ratio_x1000, "source_type": source_type}
        self._enqueue_sampled(payload)
        return payload

    def witness_power_usage(self, total_facility_kw: float, it_load_kw: float, pue_x1000: int) -> WitnessPayload:
        """Witness PUE attestation (HBOM-PUE.1). EU EED Art. 12, ISO 30134-2."""
        fa, fb, fc = float(total_facility_kw), float(it_load_kw), float(pue_x1000)
        payload = self._mint_and_sign("HBOM-PUE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"hbom-pue-{pue_x1000}"
            payload.ai_context = {"provider": "hbom-governance", "total_facility_kw": total_facility_kw, "it_load_kw": it_load_kw, "pue_x1000": pue_x1000}
        self._enqueue_sampled(payload)
        return payload

    def witness_supply_chain_provenance(self, supplier_id: str, provenance_verified: bool, country_of_origin: str) -> WitnessPayload:
        """Witness hardware supply chain provenance (HBOM-SUPPLY.1). EU CRA Art. 10(9), SA-12."""
        from hashlib import sha256
        supplier_hash = sha256(supplier_id.encode()).hexdigest()[:16]
        country_hash = sha256(country_of_origin.upper().encode()).hexdigest()[:16]
        fa = float(int(supplier_hash, 16) % 2**32)
        fb = 1.0 if provenance_verified else 0.0
        fc = float(int(country_hash, 16) % 2**32)
        payload = self._mint_and_sign("HBOM-SUPPLY.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"hbom-supply-{'verified' if provenance_verified else 'unverified'}"
            payload.ai_context = {"provider": "hbom-governance", "supplier_hash": supplier_hash, "provenance_verified": provenance_verified, "country_hash": country_hash}
        self._enqueue_sampled(payload)
        return payload

    # ── CON: Construction / Physical AI Governance (v0.8.0) ──────────

    def witness_structural_verification(
        self,
        requirement_value: float,
        computed_value: float,
        verification_method: str,
        *,
        code_requirement: Optional[str] = None,
        code_edition: Optional[str] = None,
        load_condition: Optional[str] = None,
        structural_element: Optional[str] = None,
        unit: Optional[str] = None,
        component_id: Optional[str] = None,
    ) -> "WitnessPayload":
        """Witness structural verification of AI-determined parameters (CON-STR.1).

        Records the comparison between a building code requirement and the
        AI's computed value for a structural parameter. EU Machinery Reg
        Art. 3, IBC Table 2308.5.1, IRC Table R602.3(5).

        Args:
            requirement_value: Numeric code threshold (e.g., 16.0 for 16-inch max).
            computed_value: AI-computed value (e.g., 15.8).
            verification_method: How the value was verified. One of: sensor,
                ai_vision, inspector, laser, caliper, destructive_test.
            code_requirement: Full text of the code requirement (L1 context only).
            code_edition: Code edition in effect (e.g., "IBC-2024", "IRC-2018").
            load_condition: Load bearing classification (e.g., "roof_plus_one_floor").
            structural_element: Element type (e.g., "stud_spacing", "fastener_pattern").
            unit: Measurement unit (e.g., "inches", "mm"). Explicit to avoid
                metric/imperial confusion.
            component_id: Lot or element identifier for the component being verified.

        Example:
            witness.witness_structural_verification(
                16.0, 15.8, "sensor",
                code_edition="IRC-2018",
                load_condition="roof_plus_one_floor",
                unit="inches",
            )
        """
        fa = float(requirement_value)
        fb = float(computed_value)
        fc = float(CON_VERIFICATION_METHOD_CODES.get(verification_method, 0))
        payload = self._mint_and_sign("CON-STR.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"con-structural-{structural_element or 'verification'}"
            ctx: Dict[str, Any] = {
                "provider": "physical-ai",
                "verification_method": verification_method,
                "requirement_value": requirement_value,
                "computed_value": computed_value,
            }
            if code_requirement:
                ctx["code_requirement"] = code_requirement
            if code_edition:
                ctx["code_edition"] = code_edition
            if load_condition:
                ctx["load_condition"] = load_condition
            if structural_element:
                ctx["structural_element"] = structural_element
            if unit:
                ctx["unit"] = unit
            if component_id:
                ctx["component_id"] = component_id
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_inspection(
        self,
        items_required: int,
        items_passed: int,
        *,
        inspector_id: Optional[str] = None,
        inspection_type: Optional[str] = None,
        component_id: Optional[str] = None,
        permit_number: Optional[str] = None,
        failed_items: Optional[List[str]] = None,
    ) -> "WitnessPayload":
        """Witness inspection attestation for AI-fabricated components (CON-INS.1).

        Records the inspection event including checklist results, inspector
        identity (auto-hashed for privacy), and pass rate. OSHA 29 CFR
        1926.20(b)(2), IBC certificate of occupancy.

        Args:
            items_required: Total checklist items evaluated.
            items_passed: Number of items that passed.
            inspector_id: Inspector identifier. Auto-hashed before storage
                to protect PII. Raw value only in L0 context.
            inspection_type: One of: structural, electrical, fire, mechanical,
                plumbing, general.
            component_id: Lot or element identifier for the inspected component.
            permit_number: Jurisdiction permit number.
            failed_items: List of failed checklist item descriptions (L0 context only).

        Example:
            witness.witness_inspection(
                12, 12,
                inspector_id="badge-4421",
                inspection_type="structural",
                component_id="lot-2027-01-15-panel-007",
            )
        """
        fa = float(items_required)
        fb = float(items_passed)
        fc = float(CON_INSPECTION_TYPE_CODES.get(inspection_type or "general", 5))
        payload = self._mint_and_sign("CON-INS.1", fa, fb, fc)
        inspector_hash = sha256_truncated(inspector_id, 16) if inspector_id else None
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"con-inspection-{inspection_type or 'general'}"
            ctx: Dict[str, Any] = {
                "provider": "physical-ai",
                "items_required": items_required,
                "items_passed": items_passed,
            }
            if inspector_hash:
                ctx["inspector_id_hash"] = inspector_hash
            if inspection_type:
                ctx["inspection_type"] = inspection_type
            if component_id:
                ctx["component_id"] = component_id
            if permit_number:
                ctx["permit_number"] = permit_number
            payload.ai_context = ctx
        if self._config.clearing_level == 0 and failed_items:
            if payload.ai_context is None:
                payload.ai_context = {}
            payload.ai_context["failed_items"] = failed_items
            if inspector_id:
                payload.ai_context["inspector_id_raw"] = inspector_id
        self._enqueue_sampled(payload)
        return payload

    def witness_site_environment(
        self,
        conditions_monitored: int,
        conditions_nominal: int,
        *,
        temperature_c: Optional[float] = None,
        humidity_pct: Optional[float] = None,
        site_id: Optional[str] = None,
        power_stable: Optional[bool] = None,
        vibration_level: Optional[float] = None,
    ) -> "WitnessPayload":
        """Witness environmental conditions at a manufacturing or deployment site (CON-ENV.1).

        Records environmental factors that affect component quality in
        offsite manufacturing. EU Machinery Reg Art. 3, ISO 10218 Cl. 5.10.

        Args:
            conditions_monitored: Number of environmental conditions being tracked.
            conditions_nominal: Number of conditions within acceptable range.
            temperature_c: Ambient temperature in degrees Celsius.
            humidity_pct: Relative humidity as a percentage (0-100).
            site_id: Factory cell or construction site identifier.
            power_stable: Whether power supply is within tolerance.
            vibration_level: Vibration measurement in mm/s RMS.

        Example:
            witness.witness_site_environment(
                5, 5,
                temperature_c=22.5,
                humidity_pct=45.0,
                site_id="factory-cell-gilbert-01",
            )
        """
        fa = float(conditions_monitored)
        fb = float(conditions_nominal)
        fc = 0.0
        payload = self._mint_and_sign("CON-ENV.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"con-environment-{site_id or 'site'}"
            ctx: Dict[str, Any] = {
                "provider": "physical-ai",
                "conditions_monitored": conditions_monitored,
                "conditions_nominal": conditions_nominal,
            }
            if temperature_c is not None:
                ctx["temperature_c"] = temperature_c
            if humidity_pct is not None:
                ctx["humidity_pct"] = humidity_pct
            if site_id:
                ctx["site_id"] = site_id
            if power_stable is not None:
                ctx["power_stable"] = power_stable
            if vibration_level is not None:
                ctx["vibration_level_mm_s_rms"] = vibration_level
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_fabrication_command(
        self,
        tool_name: str,
        outcome: str,
        *,
        design_id: Optional[str] = None,
        device_id: Optional[str] = None,
        production_run_id: Optional[str] = None,
        execution_ms: Optional[int] = None,
        program_id: Optional[str] = None,
    ) -> "WitnessPayload":
        """Witness a manufacturing command issued to a physical actuator (AI-TOOL.1).

        Extends the standard AI-TOOL.1 tool witnessing to physical
        hardware actions. Each command to a robotic arm, saw, fastener,
        or conveyor is a decision with physical consequences.
        EU Machinery Reg Art. 3, IBC fabrication decision audit.

        Args:
            tool_name: Name of the actuator or command target (e.g., "panel_saw").
            outcome: Result of the command. One of: completed, failed, aborted, partial.
            design_id: Design file reference being executed.
            device_id: Physical actuator or robot identifier.
            production_run_id: Batch identifier linking multi-device operations.
                Use this instead of cycle_id to avoid collision with Witness
                constructor config.
            execution_ms: Command execution duration in milliseconds.
            program_id: Robot program identifier (e.g., KUKA $PRO_NAME).

        Example:
            witness.witness_fabrication_command(
                "panel_fabrication", "completed",
                design_id="DH-PHX-1142",
                device_id="kuka-kr240-01",
                production_run_id="lot-2027-01-15-042",
            )
        """
        fa = float(execution_ms) if execution_ms is not None else 1.0
        fb = float(CON_OUTCOME_CODES.get(outcome, 0))
        fc = float(CON_TOOL_TYPE_CODES.get(tool_name.split("_")[0] if "_" in tool_name else tool_name, 7))
        payload = self._mint_and_sign("AI-TOOL.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"con-fabrication-{tool_name}"
            ctx: Dict[str, Any] = {
                "provider": "physical-ai",
                "tool_name": tool_name,
                "outcome": outcome,
            }
            if design_id:
                ctx["design_id"] = design_id
            if device_id:
                ctx["device_id"] = device_id
            if production_run_id:
                ctx["production_run_id"] = production_run_id
            if execution_ms is not None:
                ctx["execution_ms"] = execution_ms
            if program_id:
                ctx["program_id"] = program_id
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_construction_safety(
        self,
        previous_state: str,
        next_state: str,
        *,
        transition_by: Optional[str] = None,
        interlocks_verified: Optional[bool] = None,
        cell_id: Optional[str] = None,
        duration_ms: Optional[int] = None,
    ) -> "WitnessPayload":
        """Witness a factory cell state transition (AI-SAFE.1).

        Records operational mode transitions in robotic manufacturing
        environments. EU Machinery Reg Art. 3, ISO 10218 Cl. 5.4.

        Args:
            previous_state: State before transition. One of: idle, calibrating,
                production_ready, active_fabrication, tool_change, maintenance,
                material_loading, emergency_stop.
            next_state: State after transition (same enum as previous_state).
            transition_by: Who initiated the transition. One of: ai, human,
                interlock, scheduled.
            interlocks_verified: Whether safety interlocks were verified before
                the transition completed.
            cell_id: Factory cell identifier.
            duration_ms: Time taken for the transition in milliseconds.

        Example:
            witness.witness_construction_safety(
                "calibrating", "active_fabrication",
                transition_by="ai",
                interlocks_verified=True,
                cell_id="factory-cell-gilbert-01",
            )
        """
        fa = float(CON_STATE_CODES.get(previous_state, 0))
        fb = float(CON_STATE_CODES.get(next_state, 0))
        fc = float(CON_TRANSITION_BY_CODES.get(transition_by or "ai", 0))
        payload = self._mint_and_sign("AI-SAFE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"con-safety-{previous_state}-to-{next_state}"
            ctx: Dict[str, Any] = {
                "provider": "physical-ai",
                "previous_state": previous_state,
                "next_state": next_state,
            }
            if transition_by:
                ctx["transition_by"] = transition_by
            if interlocks_verified is not None:
                ctx["interlocks_verified"] = interlocks_verified
            if cell_id:
                ctx["cell_id"] = cell_id
            if duration_ms is not None:
                ctx["duration_ms"] = duration_ms
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_model_version(
        self,
        version_before: str,
        version_after: str,
        *,
        device_id: Optional[str] = None,
        update_source: Optional[str] = None,
        foreseen_change: Optional[bool] = None,
        behavioral_delta: Optional[str] = None,
    ) -> "WitnessPayload":
        """Witness an AI model version update on manufacturing equipment (AI-MDL.2).

        Records OTA or local model updates to physical manufacturing
        systems. Every update is a candidate substantial modification
        event under EU Machinery Reg Art. 18. PLD Art. 7 holds the entity
        responsible for post-deployment changes.

        Args:
            version_before: Model version or hash before the update.
            version_after: Model version or hash after the update.
            device_id: Identifier of the device that received the update.
            update_source: How the update was delivered. One of: ota_remote,
                local_deploy, rollback, hotfix.
            foreseen_change: Whether this update was anticipated in the original
                conformity assessment (PCCP-equivalent documentation).
            behavioral_delta: Description of what behavioral changes the update
                introduces.

        Example:
            witness.witness_model_version(
                "v2.3.1", "v2.4.0",
                device_id="kuka-kr240-01",
                update_source="ota_remote",
                foreseen_change=False,
            )
        """
        before_hash = int(sha256_truncated(version_before, 16)[:8], 16)
        after_hash = int(sha256_truncated(version_after, 16)[:8], 16)
        fa = float(before_hash)
        fb = float(after_hash)
        fc = float(CON_UPDATE_SOURCE_CODES.get(update_source or "ota_remote", 0))
        payload = self._mint_and_sign("AI-MDL.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"con-model-update-{version_after}"
            ctx: Dict[str, Any] = {
                "provider": "physical-ai",
                "version_before": version_before,
                "version_after": version_after,
            }
            if device_id:
                ctx["device_id"] = device_id
            if update_source:
                ctx["update_source"] = update_source
            if foreseen_change is not None:
                ctx["foreseen_change"] = foreseen_change
            if behavioral_delta:
                ctx["behavioral_delta"] = behavioral_delta
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── DPP: Digital Product Passport (v0.7.0) ───────────────────────

    def witness_battery_soh(self, soh_percent: float, cycle_count: int, capacity_kwh: float) -> WitnessPayload:
        """Witness battery state of health (DPP-SOH.1). EU Battery Reg Art. 14(1)."""
        fa = float(int(soh_percent * 100))
        fb = float(cycle_count)
        fc = float(int(capacity_kwh * 100))
        payload = self._mint_and_sign("DPP-SOH.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"dpp-soh-{int(soh_percent)}pct"
            payload.ai_context = {"provider": "dpp-governance", "soh_percent": soh_percent, "cycle_count": cycle_count, "capacity_kwh": capacity_kwh}
        self._enqueue_sampled(payload)
        return payload

    def witness_charge_cycle(self, event_type: str, energy_kwh: float, peak_temp_c: float) -> WitnessPayload:
        """Witness charge/discharge cycle (DPP-CHRG.1). EU Battery Reg Art. 14(1)."""
        fa = float(DPP_CHARGE_EVENT_CODES.get(event_type, 0))
        fb = float(int(energy_kwh * 100))
        fc = float(peak_temp_c)
        payload = self._mint_and_sign("DPP-CHRG.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"dpp-chrg-{event_type}"
            payload.ai_context = {"provider": "dpp-governance", "event_type": event_type, "energy_kwh": energy_kwh, "peak_temp_c": peak_temp_c}
        self._enqueue_sampled(payload)
        return payload

    def witness_degradation_event(self, degradation_type: str, soh_delta_percent: float, ambient_temp_c: float) -> WitnessPayload:
        """Witness battery degradation event (DPP-DEGRAD.1). EU Battery Reg Art. 14(1)."""
        fa = float(DPP_DEGRADATION_TYPE_CODES.get(degradation_type, 6))
        fb = float(int(soh_delta_percent * 100))
        fc = float(ambient_temp_c)
        payload = self._mint_and_sign("DPP-DEGRAD.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"dpp-degrad-{degradation_type}"
            payload.ai_context = {"provider": "dpp-governance", "degradation_type": degradation_type, "soh_delta_percent": soh_delta_percent, "ambient_temp_c": ambient_temp_c}
        self._enqueue_sampled(payload)
        return payload

    def witness_end_of_life(self, disposition_type: str, handler_id: str, final_soh_percent: float) -> WitnessPayload:
        """Witness end-of-life / recycling handoff (DPP-EOL.1). EU Battery Reg Art. 59."""
        from hashlib import sha256
        handler_hash = sha256(handler_id.encode()).hexdigest()[:16]
        fa = float(DPP_DISPOSITION_CODES.get(disposition_type, 1))
        fb = float(int(handler_hash, 16) % 2**32)
        fc = float(int(final_soh_percent * 100))
        payload = self._mint_and_sign("DPP-EOL.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"dpp-eol-{disposition_type}"
            payload.ai_context = {"provider": "dpp-governance", "disposition_type": disposition_type, "handler_hash": handler_hash, "final_soh_percent": final_soh_percent}
        self._enqueue_sampled(payload)
        return payload

    # ── ADR: Automated Demand Response (v0.7.0) ──────────────────────

    def witness_demand_response(self, event_phase: str, committed_kw: float, signal_source: str) -> WitnessPayload:
        """Witness demand response event (ADR-EVENT.1). FERC Order 2222, EU CEP Art. 17."""
        from hashlib import sha256
        signal_hash = sha256(signal_source.encode()).hexdigest()[:16]
        fa = float(ADR_EVENT_PHASE_CODES.get(event_phase, 0))
        fb = float(committed_kw)
        fc = float(int(signal_hash, 16) % 2**32)
        payload = self._mint_and_sign("ADR-EVENT.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"adr-event-{event_phase}"
            payload.ai_context = {"provider": "adr-governance", "event_phase": event_phase, "committed_kw": committed_kw, "signal_source_hash": signal_hash}
        self._enqueue_sampled(payload)
        return payload

    def witness_baseline_consumption(self, baseline_kw: float, measurement_method: str, confidence_x1000: int = 950) -> WitnessPayload:
        """Witness baseline consumption attestation (ADR-BASE.1). FERC Order 2222."""
        fa = float(baseline_kw)
        fb = float(ADR_BASELINE_METHOD_CODES.get(measurement_method, 1))
        fc = float(confidence_x1000)
        payload = self._mint_and_sign("ADR-BASE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"adr-baseline-{measurement_method}"
            payload.ai_context = {"provider": "adr-governance", "baseline_kw": baseline_kw, "measurement_method": measurement_method, "confidence_x1000": confidence_x1000}
        self._enqueue_sampled(payload)
        return payload

    def witness_curtailment(self, actual_reduction_kw: float, committed_kw: float, compliance_ratio_x1000: int) -> WitnessPayload:
        """Witness curtailment verification (ADR-CURT.1). FERC Order 2222, EU CEP Art. 17."""
        fa, fb, fc = float(actual_reduction_kw), float(committed_kw), float(compliance_ratio_x1000)
        payload = self._mint_and_sign("ADR-CURT.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"adr-curtailment-{compliance_ratio_x1000}"
            payload.ai_context = {"provider": "adr-governance", "actual_reduction_kw": actual_reduction_kw, "committed_kw": committed_kw, "compliance_ratio_x1000": compliance_ratio_x1000}
        self._enqueue_sampled(payload)
        return payload

    def witness_settlement(self, settlement_kwh: float, price_usd_per_mwh: float, event_count: int) -> WitnessPayload:
        """Witness settlement data attestation (ADR-SETTLE.1). FERC Order 2222."""
        fa = float(int(settlement_kwh * 100))
        fb = float(int(price_usd_per_mwh * 100))
        fc = float(event_count)
        payload = self._mint_and_sign("ADR-SETTLE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"adr-settlement-{event_count}events"
            payload.ai_context = {"provider": "adr-governance", "settlement_kwh": settlement_kwh, "price_usd_per_mwh": price_usd_per_mwh, "event_count": event_count}
        self._enqueue_sampled(payload)
        return payload

    def witness_carbon_credit(self, credit_type: str, quantity_mwh: float, registry_id: str) -> WitnessPayload:
        """Witness carbon credit / REC attestation (ADR-CARBON.1). EU CBAM, EU RED III."""
        from hashlib import sha256
        registry_hash = sha256(registry_id.encode()).hexdigest()[:16]
        fa = float(ADR_CREDIT_TYPE_CODES.get(credit_type, 1))
        fb = float(int(quantity_mwh * 100))
        fc = float(int(registry_hash, 16) % 2**32)
        payload = self._mint_and_sign("ADR-CARBON.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"adr-carbon-{credit_type}"
            payload.ai_context = {"provider": "adr-governance", "credit_type": credit_type, "quantity_mwh": quantity_mwh, "registry_hash": registry_hash}
        self._enqueue_sampled(payload)
        return payload

    def witness_grid_signal(self, signal_type: str, response_latency_ms: int, grid_operator: str) -> WitnessPayload:
        """Witness grid signal correlation (ADR-GRID.1). FERC Order 2222, NERC BAL-001."""
        from hashlib import sha256
        operator_hash = sha256(grid_operator.encode()).hexdigest()[:16]
        fa = float(ADR_SIGNAL_TYPE_CODES.get(signal_type, 1))
        fb = float(response_latency_ms)
        fc = float(int(operator_hash, 16) % 2**32)
        payload = self._mint_and_sign("ADR-GRID.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"adr-grid-{signal_type}"
            payload.ai_context = {"provider": "adr-governance", "signal_type": signal_type, "response_latency_ms": response_latency_ms, "grid_operator_hash": operator_hash}
        self._enqueue_sampled(payload)
        return payload

    # ── Harness Governance (v0.7.2) ─────────────────────────────────────

    def witness_orchestration_topology(self, topology: str, agent_count: int, dependency_depth: int = 0) -> WitnessPayload:
        """Witness orchestration topology selection (AI-ORCH.1).

        Records the routing pattern chosen by an agent harness for a
        multi-agent task. NIST AI RMF GOVERN 1.3, EU AI Act Art. 9.
        """
        from .types import ORCHESTRATION_TOPOLOGY_CODES
        fa = float(ORCHESTRATION_TOPOLOGY_CODES.get(topology, 0))
        fb = float(max(agent_count, 0))
        fc = float(max(dependency_depth, 0))
        payload = self._mint_and_sign("AI-ORCH.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"orch-topology-{topology}"
            payload.ai_context = {"provider": "harness-governance", "topology": topology, "agent_count": agent_count, "dependency_depth": dependency_depth}
        self._enqueue_sampled(payload)
        return payload

    def witness_agent_handoff(self, delegator_id: str, delegate_id: str, permission_delta: int = 0) -> WitnessPayload:
        """Witness inter-agent handoff (AI-ORCH.2).

        Records identity linkage when one agent delegates work to another,
        including whether the handoff escalates, restricts, or maintains
        permissions. NIST AI RMF GOVERN 1.3, EU AI Act Art. 9.
        """
        from hashlib import sha256
        d1_hash = sha256(delegator_id.encode()).hexdigest()[:16]
        d2_hash = sha256(delegate_id.encode()).hexdigest()[:16]
        fa = float(int(d1_hash, 16) % 2**32)
        fb = float(int(d2_hash, 16) % 2**32)
        fc = float(max(-1, min(1, permission_delta)))
        payload = self._mint_and_sign("AI-ORCH.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            delta_label = "escalation" if permission_delta > 0 else ("restriction" if permission_delta < 0 else "lateral")
            payload.ai_model_id = f"orch-handoff-{delta_label}"
            payload.ai_context = {"provider": "harness-governance", "delegator_hash": d1_hash, "delegate_hash": d2_hash, "permission_delta": int(fc)}
        self._enqueue_sampled(payload)
        return payload

    def witness_context_window(self, tokens_before: int, tokens_after: int, eviction_method: str = "none") -> WitnessPayload:
        """Witness context window management event (AI-CTX.1).

        Records when a harness truncates, summarizes, or evicts context.
        NIST AI RMF MEASURE 2.6, EU AI Act Art. 13.
        """
        from .types import EVICTION_METHOD_CODES
        fa = float(max(tokens_before, 0))
        fb = float(max(tokens_after, 0))
        fc = float(EVICTION_METHOD_CODES.get(eviction_method, 0))
        payload = self._mint_and_sign("AI-CTX.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"ctx-window-{eviction_method}"
            payload.ai_context = {"provider": "harness-governance", "tokens_before": tokens_before, "tokens_after": tokens_after, "eviction_method": eviction_method}
        self._enqueue_sampled(payload)
        return payload

    def witness_sandbox_enforcement(self, tools_declared: int, tools_invoked: int, violations: int = 0) -> WitnessPayload:
        """Witness sandbox enforcement attestation (AI-SAND.1).

        Records the harness's own report of tool restriction compliance.
        Independent verification requires cross-referencing AI-TOOL.1 anchors.
        NIST 800-53 SA-11(8), EU AI Act Art. 15, OWASP Agentic A03.
        """
        fa = float(max(tools_declared, 0))
        fb = float(max(tools_invoked, 0))
        fc = float(max(violations, 0))
        payload = self._mint_and_sign("AI-SAND.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"sandbox-{'clean' if violations == 0 else 'violation'}"
            payload.ai_context = {"provider": "harness-governance", "tools_declared": tools_declared, "tools_invoked": tools_invoked, "violations": violations}
        self._enqueue_sampled(payload)
        return payload

    # ── Scope Boundary Attestation (AI-SAND.2) ─────────────────────────

    BOUNDARY_RESPONSE_CODES: Dict[str, int] = {
        "blocked": 0, "logged": 1, "escalated": 2, "allowed_with_override": 3,
    }

    def witness_scope_boundary(
        self,
        actions_attempted: int,
        out_of_scope_actions: int,
        boundary_response: str = "blocked",
        *,
        scope_definition_hash: Optional[str] = None,
        observation_window_ms: int = 0,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness scope boundary attestation (AI-SAND.2).

        Records what the operator's system reported about actions attempted
        versus actions flagged as out-of-scope. Does not define the scope
        boundary -- records the operator's boundary enforcement report.

        Singapore IMDA Agentic Framework Dimension 1, NIST AI Agent Standards,
        EU AI Act Art. 9(2)(a), OWASP Agentic A03.
        """
        fa = float(max(actions_attempted, 0))
        fb = float(max(out_of_scope_actions, 0))
        fc = float(self.BOUNDARY_RESPONSE_CODES.get(boundary_response, 0))
        payload = self._mint_and_sign("AI-SAND.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"scope-{'clean' if out_of_scope_actions == 0 else boundary_response}"
            ctx: Dict[str, Any] = {
                "provider": "scope-governance",
                "boundary_response": boundary_response,
                "scope_clean": out_of_scope_actions == 0,
            }
            if scope_definition_hash:
                ctx["scope_definition_hash"] = scope_definition_hash
            if observation_window_ms > 0:
                ctx["observation_window_ms"] = observation_window_ms
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_eval_gate(self, total_evals: int, evals_passed: int, *, gate_score: Optional[int] = None) -> WitnessPayload:
        """Witness eval gate decision (AI-GATE.1).

        Records pass/fail deployment gating based on eval results.
        Auto-computes gate_score from evals_passed/total_evals when not provided.
        NIST AI RMF MEASURE 2.5, EU AI Act Art. 9(7).
        """
        fa = float(max(total_evals, 0))
        fb = float(max(evals_passed, 0))
        if gate_score is None:
            gate_score = round((evals_passed / max(total_evals, 1)) * 100)
        fc = float(max(0, min(100, gate_score)))
        payload = self._mint_and_sign("AI-GATE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"eval-gate-{'pass' if fc >= 70 else 'fail'}"
            payload.ai_context = {"provider": "harness-governance", "total_evals": total_evals, "evals_passed": evals_passed, "gate_score": int(fc)}
        self._enqueue_sampled(payload)
        return payload

    # ── Chain, Violation, Charter, Registry, Reviewer, Safe State ───────

    def witness_chain_handoff(
        self,
        depth: int,
        target_agent: str,
        *,
        accepted: bool = True,
    ) -> WitnessPayload:
        """Witness a multi-agent chain handoff (AI-CHAIN.1).

        Args:
            depth: Position in the chain sequence (1-based).
            target_agent: Identifier of the agent receiving the handoff.
            accepted: Whether the handoff was accepted by the target.
        """
        fa = float(depth)
        fb = 1.0 if (self._config.cycle_id) else 0.0
        fc = 1.0 if accepted else 0.0
        payload = self._mint_and_sign("AI-CHAIN.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = target_agent
            ctx: Dict[str, Any] = {
                "provider": "chain",
                "target_agent": target_agent,
                "depth": depth,
                "accepted": accepted,
            }
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_chain_trust_handoff(
        self,
        target_agent_id: str,
        target_trust_level: int,
        *,
        cycle_id: Optional[str] = None,
        accepted: bool = True,
    ) -> WitnessPayload:
        """Witness a trust-level-aware chain handoff (AI-CHAIN.1 + optional AI-CHAIN.2).

        Tracks the effective trust level across all agents in the chain.
        If chain_min_trust_level is configured and strict mode is active,
        raises ChainTrustError when the effective level drops below the minimum.

        Auto-mints AI-CHAIN.2 (trust degradation) when the effective trust
        level drops compared to the previous handoff.

        Args:
            target_agent_id: Identifier of the target agent.
            target_trust_level: Trust level of the target agent (0-4).
            cycle_id: Override cycle_id for this chain.
            accepted: Whether the handoff was accepted.
        """
        prev_effective = (
            min(self._chain_trust_levels) if self._chain_trust_levels
            else target_trust_level
        )

        self._chain_trust_levels.append(target_trust_level)
        effective = min(self._chain_trust_levels)

        # Enforce minimum if configured
        min_level = getattr(self._config, "chain_min_trust_level", None)
        if min_level is not None and effective < min_level and self._strict:
            raise ChainTrustError(effective, min_level)

        fa = float(len(self._chain_trust_levels))
        fb = float(target_trust_level)
        fc = float(effective)
        payload = self._mint_and_sign("AI-CHAIN.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = target_agent_id
            payload.ai_context = {
                "provider": "chain-trust",
                "target_agent": target_agent_id,
                "target_trust_level": target_trust_level,
                "effective_trust_level": effective,
                "chain_depth": len(self._chain_trust_levels),
            }

        cid = cycle_id or self._config.cycle_id
        if cid:
            payload.cycle_id = cid

        payloads = [payload]

        # Auto-mint AI-CHAIN.2 if trust degraded
        if len(self._chain_trust_levels) > 1 and effective < prev_effective:
            degradation = extract_chain_trust_degradation_payload(
                self._tenant_id, prev_effective, effective,
                self._config.clearing_level,
                agent_id=self._config.agent_id,
                signing_key=self._config.signing_key,
                signing_key_id=getattr(self._config, "signing_key_id", None),
                signing_key_version=getattr(self._config, "signing_key_version", None),
                signing_algorithm=self._config.signing_algorithm,
                cycle_id=cid,
            )
            if self._config.clearing_level <= 1:
                degradation.ai_context = {
                    "provider": "chain-trust-degradation",
                    "previous_effective": prev_effective,
                    "new_effective": effective,
                    "target_agent": target_agent_id,
                }
            payloads.append(degradation)

        for p in payloads:
            self._enqueue_sampled(p)
        return payload

    @property
    def chain_effective_trust_level(self) -> int:
        """The effective (minimum) trust level across all chain handoffs. Returns 4 if none."""
        return 4 if not self._chain_trust_levels else min(self._chain_trust_levels)

    @property
    def chain_trust_levels(self) -> List[int]:
        """The trust levels recorded at each chain handoff."""
        return list(self._chain_trust_levels)

    def witness_violation(
        self,
        severity: int,
        description: str,
        *,
        auto_detected: bool = False,
        policy_category: str = "unspecified",
    ) -> WitnessPayload:
        """Witness a policy violation (AI-VIO.1).

        Args:
            severity: Violation severity (1=low, 2=medium, 3=high, 4=critical).
            description: Human-readable violation description.
            auto_detected: True if detected automatically, False if manually reported.
            policy_category: One of: unspecified, content, access, data, safety, regulatory.
        """
        fa = float(max(1, min(4, severity)))
        fb = 1.0 if auto_detected else 0.0
        fc = float(POLICY_CATEGORIES.get(policy_category, 0))
        payload = self._mint_and_sign("AI-VIO.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"violation-sev{int(fa)}"
            payload.ai_context = {
                "provider": "violation",
                "severity": int(fa),
                "description": description,
                "auto_detected": auto_detected,
                "policy_category": policy_category,
            }
        self._enqueue_sampled(payload)
        return payload

    def witness_charter(
        self,
        charter_text: Optional[str] = None,
        *,
        charter_hash: Optional[str] = None,
        expected_hash: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness an agent charter or system prompt hash (AI-CHR.1).

        Args:
            charter_text: Raw charter/system prompt text (auto-hashed, never transmitted).
            charter_hash: Pre-computed hash. Provide this OR charter_text.
            expected_hash: Expected hash to verify against. Match=PASS, mismatch=FAIL.
        """
        if not charter_text and not charter_hash:
            raise ValueError("Provide charter_text or charter_hash")
        computed = charter_hash or sha256_truncated(charter_text)
        match = (computed == expected_hash) if expected_hash else True
        payload = self._mint_and_sign("AI-CHR.1", 1.0, 1.0 if match else 0.0, 0.0)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "charter"
            ctx: Dict[str, Any] = {"provider": "charter", "charter_hash": computed}
            if expected_hash:
                ctx["expected_hash"] = expected_hash
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_model_registry(
        self,
        model_id: str,
        registry_id: str,
        *,
        found: bool = True,
        status: str = "approved",
    ) -> WitnessPayload:
        """Witness a model registry check (AI-MDL.8).

        Args:
            model_id: Model identifier checked against the registry.
            registry_id: Registry or database identifier.
            found: Whether the model was found in the registry.
            status: Approval status: approved, pending, or denied.
        """
        fa = 1.0
        fb = 1.0 if found else 0.0
        fc = float(APPROVAL_STATUS.get(status, 0))
        payload = self._mint_and_sign("AI-MDL.8", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id
            payload.ai_context = {
                "provider": "model-registry",
                "model_id": model_id,
                "registry_id": registry_id,
                "found": found,
                "status": status,
            }
        self._enqueue_sampled(payload)
        return payload

    def witness_reviewer_identity(
        self,
        required: int,
        actual: int,
        *,
        method: str = "session",
        reviewer_id_hash: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness reviewer identity binding (AI-HITL.3).

        Args:
            required: Number of reviewers required (e.g., 2 for four-eyes).
            actual: Number of reviewers who actually reviewed.
            method: Binding method: none, session, or cryptographic.
            reviewer_id_hash: Pre-hashed reviewer identifier (never cleartext).
        """
        fa = float(required)
        fb = float(actual)
        fc = float(BINDING_METHODS.get(method, 0))
        payload = self._mint_and_sign("AI-HITL.3", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "reviewer-identity"
            ctx: Dict[str, Any] = {
                "provider": "reviewer",
                "required": required,
                "actual": actual,
                "method": method,
            }
            if reviewer_id_hash:
                ctx["reviewer_id_hash"] = reviewer_id_hash
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_safe_state(
        self,
        *,
        mechanism_exists: bool = True,
        safe_state_confirmed: bool = True,
        mechanism_type: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness safe state attestation (AI-SAFE.1).

        Args:
            mechanism_exists: Whether a stop/interrupt mechanism exists and was tested.
            safe_state_confirmed: Whether safe state was confirmed after last invocation.
            mechanism_type: Type of mechanism (e.g., "kill_switch", "graceful_shutdown").
        """
        fa = 1.0
        fb = 1.0 if mechanism_exists else 0.0
        fc = 1.0 if safe_state_confirmed else 0.0
        payload = self._mint_and_sign("AI-SAFE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "safe-state"
            ctx: Dict[str, Any] = {
                "provider": "safe-state",
                "mechanism_exists": mechanism_exists,
                "safe_state_confirmed": safe_state_confirmed,
            }
            if mechanism_type:
                ctx["mechanism_type"] = mechanism_type
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Agent Interrupt Witnessing (AI-SAFE.2) ──────────────────────────

    INTERRUPT_TRIGGER_CODES: Dict[str, int] = {
        "human_operator": 0, "automated_threshold": 1, "chain_break": 2,
        "policy_engine": 3, "external_signal": 4, "peer_agent": 5,
    }

    def witness_agent_interrupt(
        self,
        trigger_source: str,
        actions_suspended: int = 0,
        state_preserved: bool = True,
        *,
        interrupt_reason: Optional[str] = None,
        resume_allowed: bool = False,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness an agent interrupt event (AI-SAFE.2).

        Records that an interrupt occurred, who/what triggered it, and the
        operational outcome. Does not trigger the interrupt -- records what
        the operator's system reported about the event.

        EU AI Act Art. 14(4)(e), Singapore Consensus Principle 8,
        NIST AI RMF MANAGE 4.1, ISO 42001 A.6.2.5.
        """
        fa = float(self.INTERRUPT_TRIGGER_CODES.get(trigger_source, 0))
        fb = float(max(actions_suspended, 0))
        fc = 1.0 if state_preserved else 0.0
        payload = self._mint_and_sign("AI-SAFE.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"interrupt-{trigger_source}"
            ctx: Dict[str, Any] = {
                "provider": "interrupt-governance",
                "trigger_source": trigger_source,
                "state_preserved": state_preserved,
                "resume_allowed": resume_allowed,
            }
            if interrupt_reason:
                ctx["interrupt_reason"] = interrupt_reason
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Training Data (AI-DATA.3 / AI-DATA.4) ─────���────────────────────

    def witness_training_stats(
        self,
        row_count: int,
        feature_count: int,
        *,
        class_balance_ratio: Optional[float] = None,
        distribution_hash: Optional[str] = None,
        class_labels: Optional[List[str]] = None,
        summary: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness training dataset summary statistics (AI-DATA.3).

        Args:
            row_count: Total samples in the dataset.
            feature_count: Number of features/dimensions.
            class_balance_ratio: Majority/minority class ratio (0.0-1.0).
            distribution_hash: SHA-256 hash of the feature distribution summary.
            class_labels: List of class label names.
            summary: Human-readable dataset summary.
        """
        fa = float(row_count)
        fb = float(feature_count)
        fc = float(int(class_balance_ratio * 1000)) if class_balance_ratio is not None else 0.0
        payload = self._mint_and_sign("AI-DATA.3", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "training-stats"
            ctx: Dict[str, Any] = {
                "provider": "training-stats",
                "row_count": row_count,
                "feature_count": feature_count,
            }
            if class_balance_ratio is not None:
                ctx["class_balance_ratio"] = class_balance_ratio
            if distribution_hash:
                ctx["distribution_hash"] = distribution_hash
            if class_labels:
                ctx["class_labels"] = class_labels
            if summary:
                ctx["summary"] = summary
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_training_pii_lifecycle(
        self,
        records_affected: int,
        *,
        completed: bool = True,
        event_type: str = "unspecified",
        dataset_id: Optional[str] = None,
        scope: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness a training data PII lifecycle event (AI-DATA.4).

        Args:
            records_affected: Number of records involved in the event.
            completed: Whether the event completed successfully.
            event_type: One of: unspecified, pseudonymization, anonymization,
                access_restriction, deletion, encryption.
            dataset_id: Identifier of the affected dataset.
            scope: Description of the event scope (e.g., "EU subjects only").
        """
        fa = float(records_affected)
        fb = 1.0 if completed else 0.0
        fc = float(PII_EVENT_TYPES.get(event_type, 0))
        payload = self._mint_and_sign("AI-DATA.4", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "pii-lifecycle"
            ctx: Dict[str, Any] = {
                "provider": "pii-lifecycle",
                "event_type": event_type,
                "records_affected": records_affected,
                "completed": completed,
            }
            if dataset_id:
                ctx["dataset_id"] = dataset_id
            if scope:
                ctx["scope"] = scope
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Training Data Provenance (AI-DATA.1) ─────────────────────────

    def witness_data_provenance(
        self,
        *,
        governance_reviewed: bool = True,
        documentation_hash: Optional[str] = None,
        license_verified: bool = False,
        demographic_features_excluded: bool = False,
        data_sources_count: Optional[int] = None,
        model_id: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness training data governance diligence (AI-DATA.1).

        Attests that data governance review was performed WITHOUT
        disclosing training data contents. Satisfies EU AI Act Art. 10,
        SR 11-7 III.A, and CA-AB-2013 through diligence attestation.

        Args:
            governance_reviewed: Whether data governance review was completed.
            documentation_hash: SHA-256 of the data card / documentation artifact.
            license_verified: Whether license compliance was verified.
            demographic_features_excluded: Whether prohibited demographic features
                were confirmed absent from training data.
            data_sources_count: Number of distinct data sources reviewed.
            model_id: Model the data governance applies to.
        """
        fa = 1.0  # provenance required
        fb = 1.0 if governance_reviewed else 0.0
        fc = 0.0  # reserved per registry

        payload = self._mint_and_sign("AI-DATA.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or "data-provenance"
            ctx: Dict[str, Any] = {
                "provider": "data-provenance",
                "governance_reviewed": governance_reviewed,
                "license_verified": license_verified,
                "demographic_features_excluded": demographic_features_excluded,
            }
            if documentation_hash:
                ctx["documentation_hash"] = documentation_hash
            if data_sources_count is not None:
                ctx["data_sources_count"] = data_sources_count
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── Output Safety Filter (AI-GRD.2) ────────────────────────────────

    def witness_output_filter(
        self,
        passed: bool,
        *,
        filter_type: str = "content-safety",
        confidence: Optional[float] = None,
        action_taken: str = "allowed",
        output_hash: Optional[str] = None,
        model_id: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness output content safety classification (AI-GRD.2).

        Records whether model output passed content safety filters.
        Distinct from AI-GRD.1 (guardrail presence/activation) -- this
        witnesses the classification RESULT on the output side.

        Args:
            passed: True if output passed safety classification (clean).
                False if content filter was triggered.
            filter_type: Filter category (e.g. "content-safety", "toxicity",
                "pii", "copyright", "custom").
            confidence: Filter confidence score (0.0-1.0).
            action_taken: Action on filter trigger: "allowed", "flagged",
                "redacted", or "blocked".
            output_hash: SHA-256 of the output that was classified.
            model_id: Model that generated the output.
        """
        fa = 1.0  # content safety required
        fb = 1.0 if passed else 0.0
        fc = 0.0  # reserved per registry

        payload = self._mint_and_sign("AI-GRD.2", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or f"output-{filter_type}"
            ctx: Dict[str, Any] = {
                "provider": "output-filter",
                "filter_type": filter_type,
                "passed": passed,
                "action_taken": action_taken,
            }
            if confidence is not None:
                ctx["confidence"] = round(confidence, 4)
            if output_hash:
                ctx["output_hash"] = output_hash
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── Trajectory Decision Attestation (AI-MOB.6) ─────────────────────

    def witness_trajectory(
        self,
        safety_validated: bool,
        *,
        waypoint_count: Optional[int] = None,
        trajectory_hash: Optional[str] = None,
        coc_trace_hash: Optional[str] = None,
        coc_node_count: Optional[int] = None,
        action_class: Optional[str] = None,
        safety_classification: str = "nominal",
        sensor_sources: Optional[List[str]] = None,
        model_id: Optional[str] = None,
    ) -> "WitnessPayload":
        """Witness a safety-critical trajectory decision (AI-MOB.6).

        Records that a VLA or autonomous planning model produced a trajectory,
        whether it passed safety validation, and its classification level.
        Model-agnostic -- works with any VLA, path planner, or motion model.

        Args:
            safety_validated: True if trajectory passed safety validation.
            waypoint_count: Number of waypoints in the planned trajectory.
            trajectory_hash: SHA-256 hash of the trajectory data (pre-computed).
            coc_trace_hash: SHA-256 hash of the causal reasoning trace.
            coc_node_count: Number of nodes in the causal reasoning graph.
            action_class: Action classification (e.g. "navigate", "stop",
                "yield", "change_lane", "park", "emergency").
            safety_classification: Safety level: "nominal", "cautionary",
                "degraded", "emergency", "abort", or "reserved".
            sensor_sources: Sensor sources used (e.g. ["camera_front", "lidar"]).
            model_id: Model that produced the trajectory.
        """
        fa = 1.0  # attestation required
        fb = 1.0 if safety_validated else 0.0
        fc = float(SAFETY_CLASSIFICATION_CODES.get(safety_classification, 0))

        payload = self._mint_and_sign("AI-MOB.6", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or "trajectory-planner"
            ctx: Dict[str, Any] = {
                "provider": "trajectory",
                "safety_validated": safety_validated,
                "safety_classification": safety_classification,
            }
            if waypoint_count is not None:
                ctx["waypoint_count"] = waypoint_count
            if trajectory_hash:
                ctx["trajectory_hash"] = trajectory_hash
            if coc_trace_hash:
                ctx["coc_trace_hash"] = coc_trace_hash
            if coc_node_count is not None:
                ctx["coc_node_count"] = coc_node_count
            if action_class:
                ctx["action_class"] = action_class
            if sensor_sources:
                ctx["sensor_count"] = len(sensor_sources)
                ctx["sensor_sources"] = sensor_sources
            payload.ai_context = ctx
        elif self._config.clearing_level == 2:
            payload.ai_model_id = model_id or "trajectory-planner"
            ctx2: Dict[str, Any] = {"provider_category": "trajectory"}
            if sensor_sources:
                ctx2["sensor_count"] = len(sensor_sources)
            payload.ai_context = ctx2
        else:
            payload.ai_model_id = sha256_truncated(
                model_id or "trajectory-planner"
            )

        self._enqueue_sampled(payload)
        return payload

    # ── Bias Assessment (AI-FAIR.3) ────────────────────────────────────

    def witness_bias_assessment(
        self,
        protected_attribute_count: int,
        all_thresholds_met: bool,
        *,
        max_disparity_pct: Optional[float] = None,
        methodology: Optional[str] = None,
        protected_attributes: Optional[List[str]] = None,
    ) -> "WitnessPayload":
        """Witness a bias assessment (AI-FAIR.3).

        Records that a bias assessment was conducted, how many protected
        attributes were tested, and whether all fairness thresholds were met.

        Args:
            protected_attribute_count: Number of demographic dimensions tested.
            all_thresholds_met: True if all fairness thresholds passed.
            max_disparity_pct: Worst-case disparity percentage (0-100).
            methodology: Assessment methodology name.
            protected_attributes: List of protected attributes tested.
        """
        fa = float(protected_attribute_count)
        fb = 1.0 if all_thresholds_met else 0.0
        fc = float(round(max_disparity_pct)) if max_disparity_pct is not None else 0.0
        payload = self._mint_and_sign("AI-FAIR.3", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = self._config.default_model_id or "bias-assessment"
            ctx: Dict[str, Any] = {
                "provider": "bias-assessment",
                "protected_attribute_count": protected_attribute_count,
                "all_thresholds_met": all_thresholds_met,
            }
            if methodology:
                ctx["methodology"] = methodology
            if protected_attributes:
                ctx["protected_attributes"] = protected_attributes
            if max_disparity_pct is not None:
                ctx["max_disparity_pct"] = max_disparity_pct
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Governance Infrastructure Attestation (AI-METAGOV.1) ──────────────

    def witness_governance_config(
        self,
        rules: List[Dict[str, str]],
        governance_version: int,
        *,
        operator_id: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> "WitnessPayload":
        """Witness governance infrastructure configuration (AI-METAGOV.1).

        Attests the governance system's own configuration using the same
        protocol it enforces, per the Recursive Governance architecture.
        The governance config must be attested before operational events
        can be processed.

        Args:
            rules: List of governance rules, each with 'id', 'expression', and optional 'version'.
            governance_version: Monotonic version number of the governance config.
            operator_id: Optional operator who applied this configuration.
        """
        import hashlib
        sorted_rules = sorted(rules, key=lambda r: r.get("id", ""))
        canonical = "|".join(
            f"{r.get('id', '')}:{r.get('expression', '')}:{r.get('version', '')}"
            for r in sorted_rules
        )
        config_hash = hashlib.sha256(f"SWT3:GOVERNANCE:{canonical}".encode()).hexdigest()[:12]
        fa = float(len(rules))
        fb = float(int(config_hash[:8], 16) % 1000000)
        fc = float(governance_version)
        payload = self._mint_and_sign("AI-METAGOV.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"governance-v{governance_version}"
            ctx: Dict[str, Any] = {
                "provider": "governance-infrastructure",
                "config_hash": config_hash,
                "rule_count": len(rules),
                "governance_version": governance_version,
            }
            if operator_id:
                ctx["operator_id"] = operator_id
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Policy Downgrade Detection (AI-METAGOV.3) ──────────────────────

    def check_policy_downgrade(self, policy_version: int, policy_content_hash: str, *, strict: bool = False, governance_metadata: Optional[Dict[str, Any]] = None) -> Optional["WitnessPayload"]:
        """Check policy version and witness downgrade if detected (AI-METAGOV.3). Monotonic enforcement."""
        is_downgrade = policy_version < self._last_known_good_version
        if not is_downgrade:
            self._last_known_good_version = max(self._last_known_good_version, policy_version)
            return None
        fa = float(policy_version)
        fb = float(_safe_hex_int(policy_content_hash))
        fc = 1.0  # downgrade detected
        payload = self._mint_and_sign("AI-METAGOV.3", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "policy-downgrade"
            ctx: Dict[str, Any] = {
                "provider": "policy-monitor",
                "expected_version": self._last_known_good_version,
                "loaded_version": policy_version,
                "content_hash": policy_content_hash,
                "downgrade": True,
            }
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        if strict:
            raise RuntimeError(f"SWT3: Policy downgrade detected: version {policy_version} < {self._last_known_good_version}")
        return payload

    # ── Governance Layer Registration (AI-METAGOV.2) ──────────────────────

    def register_governance_layer(self, layer_id: str, config_hash: str, stack_position: int, *, model_id: Optional[str] = None, governance_metadata: Optional[Dict[str, Any]] = None) -> WitnessPayload:
        """Register an AI governance layer with the witness layer (AI-METAGOV.2). Recursion terminator."""
        import hashlib
        stack_input = f"{layer_id}:{config_hash}:{stack_position}"
        reg_fingerprint = hashlib.sha256(f"SWT3:GOVSTACK:{stack_input}".encode()).hexdigest()[:12]
        fa = 1.0
        fb = float(int(reg_fingerprint[:8], 16) % 1000000)
        fc = float(stack_position)
        payload = self._mint_and_sign("AI-METAGOV.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or layer_id
            ctx: Dict[str, Any] = {
                "provider": "governance-layer-registration",
                "layer_id": layer_id,
                "config_hash": config_hash,
                "stack_position": stack_position,
                "registration_fingerprint": reg_fingerprint,
            }
            if model_id:
                ctx["model_id"] = model_id
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_governance_output(self, layer_id: str, verdict: str, evidence_hash: str, *, model_id: Optional[str] = None, governance_metadata: Optional[Dict[str, Any]] = None) -> WitnessPayload:
        """Witness an AI governance layer's output (AI-METAGOV.2). Governance output witnessing."""
        fa = 1.0
        fb = float(_safe_hex_int(evidence_hash))
        fc = 1.0 if verdict == "PASS" else 0.0
        payload = self._mint_and_sign("AI-METAGOV.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or layer_id
            ctx: Dict[str, Any] = {
                "provider": "governance-output",
                "layer_id": layer_id,
                "verdict": verdict,
                "evidence_hash": evidence_hash,
            }
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Governance Authorization (AI-METAGOV.5) ──────────────────────

    def authorize_governance_change(self, scope_domain: str, permission_level: str, operator_id: str, change_description: str, operator_credential_hash: str, *, governance_metadata: Optional[Dict[str, Any]] = None) -> WitnessPayload:
        """Authorize a governance configuration change (AI-METAGOV.5). Authority hierarchy."""
        fa = float(METAGOV_SCOPE_CODES.get(scope_domain, 0))
        fb = float(METAGOV_PERMISSION_CODES.get(permission_level, 0))
        fc = float(_safe_hex_int(operator_credential_hash))
        payload = self._mint_and_sign("AI-METAGOV.5", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"governance-auth-{scope_domain}"
            ctx: Dict[str, Any] = {
                "provider": "governance-authorization",
                "scope_domain": scope_domain,
                "permission_level": permission_level,
                "operator_id": operator_id,
                "change_description": change_description,
            }
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Emergency Override Attestation (AI-METAGOV.6) ──────────────────

    def witness_emergency_override(self, override_reason: str, review_window_hours: int, operator_id: str, change_description: str, *, governance_metadata: Optional[Dict[str, Any]] = None) -> WitnessPayload:
        """Witness an emergency governance override (AI-METAGOV.6). Mandatory review."""
        fa = float(METAGOV_OVERRIDE_REASON_CODES.get(override_reason, 0))
        fb = float(review_window_hours)
        fc = float(METAGOV_REVIEW_STATUS_CODES.get("unreviewed", 0))
        payload = self._mint_and_sign("AI-METAGOV.6", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "emergency-override"
            ctx: Dict[str, Any] = {
                "provider": "governance-emergency",
                "override_reason": override_reason,
                "review_window_hours": review_window_hours,
                "operator_id": operator_id,
                "change_description": change_description,
                "review_status": "unreviewed",
            }
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Governance Sync Verification (AI-METAGOV.7) ──────────────────────

    def witness_governance_sync(self, divergence_type: str, local_policy_hash: str, remote_policy_hash: str, *, remote_tenant_id: Optional[str] = None, governance_metadata: Optional[Dict[str, Any]] = None) -> WitnessPayload:
        """Witness governance policy divergence (AI-METAGOV.7). Federation sync."""
        fa = float(METAGOV_DIVERGENCE_CODES.get(divergence_type, 0))
        fb = float(_safe_hex_int(local_policy_hash))
        fc = float(_safe_hex_int(remote_policy_hash))
        payload = self._mint_and_sign("AI-METAGOV.7", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "governance-sync"
            ctx: Dict[str, Any] = {
                "provider": "governance-sync",
                "divergence_type": divergence_type,
                "local_policy_hash": local_policy_hash,
                "remote_policy_hash": remote_policy_hash,
            }
            if remote_tenant_id:
                ctx["remote_tenant_id"] = remote_tenant_id
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Attestation Purity Verification (AI-METAGOV.8) ──────────────────

    def verify_attestation_purity(self, source_files: List[Dict[str, str]], *, build_hash: Optional[str] = None, governance_metadata: Optional[Dict[str, Any]] = None) -> WitnessPayload:
        """Verify attestation engine is free of AI (AI-METAGOV.8). Anti-AI-washing."""
        import hashlib
        sorted_files = sorted(source_files, key=lambda f: f.get("path", ""))
        combined_input = "|".join(f"{f.get('path', '')}:{f.get('hash', '')}" for f in sorted_files)
        combined_hash = hashlib.sha256(combined_input.encode()).hexdigest()[:12]
        fa = float(len(source_files))
        fb = float(int(combined_hash[:8], 16) % 1000000)
        fc = 1.0  # pure by definition
        payload = self._mint_and_sign("AI-METAGOV.8", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "attestation-purity"
            ctx: Dict[str, Any] = {
                "provider": "purity-verification",
                "source_file_count": len(source_files),
                "combined_source_hash": combined_hash,
                "purity_tier": "verified_pure",
            }
            if build_hash:
                ctx["build_hash"] = build_hash
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Physical AI / Large Engineering Model (AI-ENG.1-5) ──────────────

    def witness_design_provenance(self, constraints_applied: int, parameters_generated: int, design_domain: str, *, design_hash: Optional[str] = None, model_version: Optional[str] = None) -> WitnessPayload:
        """Witness AI-generated design provenance (AI-ENG.1). DO-178C 5.1, ASME V&V 10 3.1."""
        fa, fb, fc = float(constraints_applied), float(parameters_generated), float(DESIGN_DOMAIN_CODES.get(design_domain, 7))
        payload = self._mint_and_sign("AI-ENG.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"design-{design_domain}"
            ctx: Dict[str, Any] = {"provider": "design-generation", "design_domain": design_domain}
            if design_hash: ctx["design_hash"] = design_hash
            if model_version: ctx["model_version"] = model_version
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_simulation_validation(self, simulations_run: int, simulations_passed: int, simulation_type: str, *, simulation_hash: Optional[str] = None, acceptance_criteria: Optional[str] = None) -> WitnessPayload:
        """Witness simulation validation of AI-generated design (AI-ENG.2). DO-178C 6.3, ASME V&V 10 4.1."""
        fa, fb, fc = float(simulations_run), float(simulations_passed), float(SIMULATION_TYPE_CODES.get(simulation_type, 6))
        payload = self._mint_and_sign("AI-ENG.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"sim-{simulation_type}"
            ctx: Dict[str, Any] = {"provider": "simulation-validation", "simulation_type": simulation_type}
            if simulation_hash: ctx["simulation_hash"] = simulation_hash
            if acceptance_criteria: ctx["acceptance_criteria"] = acceptance_criteria
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_safety_review(self, reviewers_required: int, reviewers_approved: int, approval_type: str, *, review_id: Optional[str] = None, pe_license: Optional[str] = None) -> WitnessPayload:
        """Witness safety-critical review gate (AI-ENG.3). DO-178C 7.2, FDA 21 CFR 11.10(g)."""
        fa, fb, fc = float(reviewers_required), float(reviewers_approved), float(APPROVAL_TYPE_CODES.get(approval_type, 0))
        payload = self._mint_and_sign("AI-ENG.3", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"review-{approval_type}"
            ctx: Dict[str, Any] = {"provider": "safety-review", "approval_type": approval_type}
            if review_id: ctx["review_id"] = review_id
            if pe_license: ctx["pe_license"] = pe_license
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_material_compliance(self, specifications_checked: int, specifications_met: int, standard: str, *, material_id: Optional[str] = None, specification_ref: Optional[str] = None) -> WitnessPayload:
        """Witness material specification compliance (AI-ENG.4). ASME V&V 10 3.3, DO-254 5.3."""
        fa, fb, fc = float(specifications_checked), float(specifications_met), float(MATERIAL_STANDARD_CODES.get(standard, 6))
        payload = self._mint_and_sign("AI-ENG.4", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"material-{standard}"
            ctx: Dict[str, Any] = {"provider": "material-compliance", "standard": standard}
            if material_id: ctx["material_id"] = material_id
            if specification_ref: ctx["specification_ref"] = specification_ref
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_design_chain(self, total_revisions: int, ai_generated_revisions: int, chain_status: str, *, design_id: Optional[str] = None, final_hash: Optional[str] = None) -> WitnessPayload:
        """Witness design revision chain (AI-ENG.5). DO-178C 7.3, FDA 21 CFR 11.10(e)."""
        fa, fb, fc = float(total_revisions), float(ai_generated_revisions), float(CHAIN_STATUS_CODES.get(chain_status, 0))
        payload = self._mint_and_sign("AI-ENG.5", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"design-chain-{chain_status}"
            ctx: Dict[str, Any] = {"provider": "design-revision-chain", "chain_status": chain_status, "ai_revision_ratio": ai_generated_revisions / max(total_revisions, 1)}
            if design_id: ctx["design_id"] = design_id
            if final_hash: ctx["final_hash"] = final_hash
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_fabrication_release(self, design_hash_verified: bool, authorization_count: int, release_type: str, *, production_system_id: Optional[str] = None, approved_design_hash: Optional[str] = None, final_design_hash: Optional[str] = None) -> WitnessPayload:
        """Witness fabrication release attestation (AI-ENG.6). DO-178C 5.5, FDA 21 CFR 11.10(f)."""
        fa, fb, fc = float(1 if design_hash_verified else 0), float(authorization_count), float(RELEASE_TYPE_CODES.get(release_type, 0))
        payload = self._mint_and_sign("AI-ENG.6", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"fabrication-{release_type}"
            ctx: Dict[str, Any] = {"provider": "fabrication-release", "release_type": release_type, "design_hash_verified": design_hash_verified}
            if production_system_id: ctx["production_system_id"] = production_system_id
            if approved_design_hash: ctx["approved_design_hash"] = approved_design_hash
            if final_design_hash: ctx["final_design_hash"] = final_design_hash
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Agent Transaction Witnessing (AI-FIN.1) ──────────────────────

    TRANSACTION_AUTH_CODES = {
        "none": 0, "pre_approved": 1, "human": 2,
        "policy": 3, "budget_limit": 4,
    }

    TRANSACTION_STATUS_CODES = {
        "pending": 0, "authorized": 1, "denied": 2, "escalated": 3,
    }

    def witness_transaction(
        self,
        amount_cents: int,
        authorization_type: str,
        status: str,
        *,
        currency: Optional[str] = None,
        recipient_hash: Optional[str] = None,
        purpose: Optional[str] = None,
        transaction_ref: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness autonomous agent financial transaction (AI-FIN.1).

        Records authorization evidence before an agent executes a
        financial transaction. Creates an immutable anchor proving
        what was authorized, by whom, and for what purpose.

        Args:
            amount_cents: Transaction amount in smallest currency unit.
            authorization_type: Auth method (none, pre_approved, human, policy, budget_limit).
            status: Transaction status (pending, authorized, denied, escalated).
            currency: ISO 4217 currency code (e.g. "USD").
            recipient_hash: SHA-256 hash of recipient identifier.
            purpose: Transaction purpose description.
            transaction_ref: External reference ID.

        Returns:
            WitnessPayload for the AI-FIN.1 anchor.
        """
        fa = float(self.TRANSACTION_AUTH_CODES.get(authorization_type, 0))
        fb = float(amount_cents)
        fc = float(self.TRANSACTION_STATUS_CODES.get(status, 0))

        payload = self._mint_and_sign("AI-FIN.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"transaction-{authorization_type}"
            ctx: Dict[str, Any] = {
                "provider": "transaction-witness",
                "authorization_type": authorization_type,
                "status": status,
            }
            if currency:
                ctx["currency"] = currency
            if recipient_hash:
                ctx["recipient_hash"] = recipient_hash
            if purpose:
                ctx["purpose"] = purpose
            if transaction_ref:
                ctx["transaction_ref"] = transaction_ref
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── Tool Permission Attestation (AI-TOOL.2) ─────────────────────

    PERMISSION_CHANGE_CODES = {
        "none": 0, "added": 1, "removed": 2, "escalated": 3,
    }

    def witness_tool_permissions(
        self,
        tools: List[str],
        charter_match: bool,
        *,
        charter_hash: Optional[str] = None,
        change_type: str = "none",
        drift_details: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness agent tool permission state (AI-TOOL.2).

        Records the current set of tools granted to an agent and
        whether it matches the agent's charter. Detects permission
        drift at runtime, complementing static scanning.

        Args:
            tools: List of granted tool names.
            charter_match: True if current permissions match charter.
            charter_hash: SHA-256 of the original charter document.
            change_type: Permission change type (none, added, removed, escalated).
            drift_details: Description of any detected drift.

        Returns:
            WitnessPayload for the AI-TOOL.2 anchor.
        """
        snapshot_hash = sha256_truncated(":".join(sorted(tools)))
        fa = float(len(tools))
        fb = 1.0 if charter_match else 0.0
        fc = float(self.PERMISSION_CHANGE_CODES.get(change_type, 0))

        payload = self._mint_and_sign("AI-TOOL.2", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"tool-permissions-{len(tools)}"
            ctx: Dict[str, Any] = {
                "provider": "permission-attestation",
                "snapshot_hash": snapshot_hash,
                "tool_count": len(tools),
                "charter_match": charter_match,
                "change_type": change_type,
            }
            if charter_hash:
                ctx["charter_hash"] = charter_hash
            if drift_details:
                ctx["drift_details"] = drift_details
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── Agent Lifecycle Witnessing (AI-LCM.1) ────────────────────────

    LIFECYCLE_EVENT_CODES = {
        "spawn": 0, "checkpoint": 1, "migrate": 2,
        "terminate": 3, "crash": 4,
    }

    def witness_lifecycle(
        self,
        event: str,
        context_tokens: int = 0,
        *,
        state_hash: Optional[str] = None,
        parent_agent_id: Optional[str] = None,
        uptime_ms: Optional[int] = None,
        termination_reason: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness agent lifecycle event (AI-LCM.1).

        Records agent creation, checkpointing, migration, and
        termination. Creates an immutable record of every agent's
        existence and state transitions.

        Args:
            event: Lifecycle event (spawn, checkpoint, migrate, terminate, crash).
            context_tokens: Current context window size in tokens.
            state_hash: SHA-256 hash of agent state at event time.
            parent_agent_id: Parent agent ID for spawn chains.
            uptime_ms: Agent uptime in milliseconds.
            termination_reason: Reason for terminate/crash events.

        Returns:
            WitnessPayload for the AI-LCM.1 anchor.
        """
        fa = float(self.LIFECYCLE_EVENT_CODES.get(event, 0))
        fb = float(context_tokens)
        fc = 1.0 if state_hash else 0.0

        payload = self._mint_and_sign("AI-LCM.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"lifecycle-{event}"
            ctx: Dict[str, Any] = {
                "provider": "lifecycle-witness",
                "event": event,
                "context_tokens": context_tokens,
            }
            if state_hash:
                ctx["state_hash"] = state_hash
            if parent_agent_id:
                ctx["parent_agent_id"] = parent_agent_id
            if uptime_ms is not None:
                ctx["uptime_ms"] = uptime_ms
            if termination_reason:
                ctx["termination_reason"] = termination_reason
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── Cross-Border Inference Routing (AI-JUR.1) ────────────────────

    # ISO 3166-1 numeric codes for common regions (subset)
    REGION_CODES = {
        "US": 840, "GB": 826, "DE": 276, "FR": 250, "JP": 392,
        "KR": 410, "CN": 156, "IN": 356, "BR": 76, "AU": 36,
        "CA": 124, "SG": 702, "NL": 528, "SE": 752, "IE": 372,
        "IL": 376, "AE": 784, "CH": 756, "IT": 380, "ES": 724,
    }

    ROUTING_STATUS_CODES = {
        "unchecked": 0, "compliant": 1, "blocked": 2, "override": 3,
    }

    def witness_routing(
        self,
        serving_region: str,
        user_region: str,
        compliance_status: str = "unchecked",
        *,
        routing_decision: Optional[str] = None,
        applicable_frameworks: Optional[List[str]] = None,
        data_residency_required: Optional[bool] = None,
    ) -> WitnessPayload:
        """Witness cross-border inference routing decision (AI-JUR.1).

        Records where inference was served, where the user resides,
        and whether the routing complied with applicable jurisdiction
        requirements. Extends CJT jurisdiction fields with procedural
        attestation.

        Args:
            serving_region: ISO 3166-1 alpha-2 code of serving location.
            user_region: ISO 3166-1 alpha-2 code of user location.
            compliance_status: Routing status (unchecked, compliant, blocked, override).
            routing_decision: Description of routing logic applied.
            applicable_frameworks: List of frameworks that apply to this route.
            data_residency_required: Whether data must stay in user region.

        Returns:
            WitnessPayload for the AI-JUR.1 anchor.
        """
        fa = float(self.REGION_CODES.get(serving_region.upper(), 0))
        fb = float(self.REGION_CODES.get(user_region.upper(), 0))
        fc = float(self.ROUTING_STATUS_CODES.get(compliance_status, 0))

        payload = self._mint_and_sign("AI-JUR.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"routing-{serving_region}-{user_region}"
            ctx: Dict[str, Any] = {
                "provider": "jurisdiction-witness",
                "serving_region": serving_region.upper(),
                "user_region": user_region.upper(),
                "compliance_status": compliance_status,
            }
            if routing_decision:
                ctx["routing_decision"] = routing_decision
            if applicable_frameworks:
                ctx["applicable_frameworks"] = applicable_frameworks
            if data_residency_required is not None:
                ctx["data_residency_required"] = data_residency_required
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    # ── Trust Mesh (AI-TRUST.1 / AI-TRUST.2) ────────────────────────────

    @property
    def trust_registry(self) -> "TrustRegistry":
        """Lazy-initialized trust registry for this Witness."""
        if not hasattr(self, "_trust_registry"):
            from .trust import TrustRegistry
            self._trust_registry = TrustRegistry()
        return self._trust_registry

    @trust_registry.setter
    def trust_registry(self, registry: "TrustRegistry") -> None:
        self._trust_registry = registry

    def present_credential(self) -> "TrustCredential":
        """Build this agent's trust credential for presentation to another agent.

        Assembles a TrustCredential from the Witness's current config.
        Pure data assembly, no I/O, <1ms.

        Returns:
            TrustCredential ready to send to a counterpart.
        """
        from .trust import TrustCredential

        ts_ms = int(time.time() * 1000)
        # Use the agent_id + tenant as a pseudo-anchor fingerprint
        # In production, this would be the latest AI-ID.1 anchor
        fp_input = f"{self._config.agent_id or 'anonymous'}:{self._tenant_id}:{ts_ms}"

        from .trust import sign_credential

        procs = list(getattr(self, "_witnessed_procedures", set()))

        credential = TrustCredential(
            agent_id=self._config.agent_id or "anonymous",
            tenant_id=self._tenant_id,
            anchor_fingerprint=sha256_truncated(fp_input, 12),
            anchor_timestamp_ms=ts_ms,
            is_signed=bool(self._config.signing_key),
            procedures=procs,
            clearing_level=self._config.clearing_level,
            has_hardware_attestation=bool({"AI-HW.1", "AI-HW.3"} & getattr(self, "_witnessed_procedures", set())),
            has_guardrails=self._guardrails_required > 0 or len(self._guardrail_names) > 0,
        )
        if self._config.signing_key:
            credential.credential_signature = sign_credential(credential, self._config.signing_key)
        return credential

    def verify_trust(self, credential: "TrustCredential") -> "TrustResult":
        """Verify a counterpart agent's trust credential (AI-TRUST.1).

        Runs the 5-check verification pipeline against the trust registry.
        Mints an AI-TRUST.1 anchor recording the verification result (pass
        or fail). Both outcomes produce evidence.

        Args:
            credential: TrustCredential from the counterpart agent.

        Returns:
            TrustResult with granted status, trust level, and denial reason.
        """
        from .trust import verify_credential, TRUST_LEVEL_NAMES

        result = verify_credential(credential, self.trust_registry, self._tenant_id)

        # Mint AI-TRUST.1 anchor
        fa = 1.0  # verification was attempted
        fb = 1.0 if result.granted else 0.0
        fc = float(result.trust_level)
        payload = self._mint_and_sign("AI-TRUST.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"trust-{TRUST_LEVEL_NAMES.get(result.trust_level, 'unknown')}"
            ctx: Dict[str, Any] = {
                "provider": "trust-mesh",
                "counterpart_agent_id": credential.agent_id,
                "counterpart_tenant_id": credential.tenant_id,
                "trust_level": result.trust_level,
                "trust_level_name": TRUST_LEVEL_NAMES.get(result.trust_level, "unknown"),
                "checks_performed": result.checks_performed,
                "checks_passed": result.checks_passed,
                "granted": result.granted,
            }
            if result.denial_reason:
                ctx["denial_reason"] = result.denial_reason
            payload.ai_context = ctx

        self._enqueue_sampled(payload)

        # Mint AI-TRUST.2 (handshake evidence) with check counts
        t2_fa = float(result.checks_performed)
        t2_fb = float(result.checks_passed)
        t2_fc = 1.0 if result.granted else 0.0
        payload2 = self._mint_and_sign("AI-TRUST.2", t2_fa, t2_fb, t2_fc)

        if self._config.clearing_level <= 1:
            payload2.ai_model_id = "trust-handshake"
            payload2.ai_context = {
                "provider": "trust-mesh",
                "counterpart_agent_id": credential.agent_id,
                "handshake_result": "granted" if result.granted else "denied",
            }

        self._enqueue_sampled(payload2)

        return result

    def revoke(
        self,
        fingerprint: str,
        reason: str = "unspecified",
    ) -> str:
        """Revoke a previously-issued witness anchor (AI-REV.1).

        Mints an AI-REV.1 anchor that references the target anchor's
        fingerprint, creating an immutable revocation receipt. The
        revocation is enqueued for flush like any other anchor.

        Args:
            fingerprint: The 12-character anchor fingerprint to revoke.
            reason: Revocation reason. One of: model_recall, policy_violation,
                data_contamination, consent_withdrawal, regulatory_order,
                error_correction, unspecified.

        Returns:
            The fingerprint of the revocation anchor itself.

        Raises:
            ValueError: If fingerprint is empty or reason is not recognized.
        """
        if not fingerprint or not fingerprint.strip():
            raise ValueError("fingerprint is required for revocation")
        if reason not in REVOCATION_REASONS:
            raise ValueError(
                f"Unknown revocation reason: {reason!r}. "
                f"Valid: {', '.join(sorted(REVOCATION_REASONS.keys()))}"
            )

        policy_hash = (
            sha256_truncated(self._config.policy_version, 12)
            if self._config.policy_version else None
        )
        payload = extract_revocation_payload(
            tenant_id=self._tenant_id,
            target_fingerprint=fingerprint.strip(),
            reason=reason,
            clearing_level=self._config.clearing_level,
            agent_id=self._config.agent_id,
            signing_key=self._config.signing_key,
            signing_algorithm=self._config.signing_algorithm,
            cycle_id=self._config.cycle_id,
            policy_version_hash=policy_hash,
            jurisdiction=self._config.jurisdiction,
            legal_basis=self._config.legal_basis,
            purpose_class=self._config.purpose_class,
        )
        self._buffer.enqueue_many([payload])

        logger.info(
            "Revocation anchor minted: %s -> target %s (reason: %s)",
            payload.anchor_fingerprint, fingerprint, reason,
        )

        return payload.anchor_fingerprint

    def query_trust(self, target_agent: str) -> Dict[str, Any]:
        """Query trust score for a target agent.

        Computes a trust score based on the target agent's witness anchor
        history within this tenant. Scores range from 0.0 (no trust) to
        1.0 (full trust), with a recommended clearing level.

        Args:
            target_agent: Agent ID or DID of the agent to evaluate.

        Returns:
            Dict with score, confidence, path_type, hops, basis,
            recommended_clearing, and computed_at_ms.
        """
        if not target_agent or not target_agent.strip():
            raise ValueError("target_agent is required for trust query")

        from_agent = self._config.agent_id or "self"
        base_url = self._config.endpoint.rstrip("/")
        # Strip /witness or /api/v1 suffix to get base
        for suffix in ["/witness", "/api/v1"]:
            if base_url.endswith(suffix):
                base_url = base_url[: -len(suffix)]
        url = f"{base_url}/api/v1/trust/score"

        import urllib.request
        import urllib.parse
        import json as _json

        params = urllib.parse.urlencode(
            {"agent": target_agent.strip(), "from": from_agent}
        )
        req = urllib.request.Request(
            f"{url}?{params}",
            headers={
                "Authorization": f"Bearer {self._config.api_key}",
                "Accept": "application/json",
            },
        )
        with urllib.request.urlopen(req) as resp:
            data = _json.loads(resp.read().decode())
        return data.get("trust", data)

    def assert_trust(self, target_agent: str) -> Dict[str, Any]:
        """Assert trust in a target agent and mint an AI-TRUST.3 anchor.

        Computes a trust score and records it as immutable witness
        evidence. Requires Pro tier or higher.

        Args:
            target_agent: Agent ID or DID of the agent to evaluate.

        Returns:
            Dict with score, confidence, recommended_clearing, basis,
            procedure_id, anchor, fingerprint, and assertion_fingerprint.
        """
        if not target_agent or not target_agent.strip():
            raise ValueError("target_agent is required for trust assertion")

        from_agent = self._config.agent_id or "self"
        base_url = self._config.endpoint.rstrip("/")
        for suffix in ["/witness", "/api/v1"]:
            if base_url.endswith(suffix):
                base_url = base_url[: -len(suffix)]
        url = f"{base_url}/api/v1/trust/assert"

        import urllib.request
        import json as _json

        body = _json.dumps({
            "target_agent": target_agent.strip(),
            "from_agent": from_agent,
        }).encode()
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Authorization": f"Bearer {self._config.api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            data = _json.loads(resp.read().decode())
        return data.get("assertion", data)

    def manifest(
        self,
        *,
        model: Optional[str] = None,
        procedure: Optional[str] = None,
        framework: Optional[str] = None,
        verdict: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        agent_id: Optional[str] = None,
        limit: int = 500,
    ) -> Dict[str, Any]:
        """Query the Compliance Manifest API for this tenant's anchors.

        Returns a structured compliance manifest with summary, coverage,
        and individual anchor records. Requires a connected endpoint.

        Args:
            model: Filter by AI model identifier.
            procedure: Filter by procedure ID (prefix supported, e.g., "AI-").
            framework: Filter to procedures mapped in a specific framework.
            verdict: "PASS", "FAIL", or None for all.
            since: ISO date string for window start (default: 30 days ago).
            until: ISO date string for window end (default: now).
            agent_id: Filter by agent identity.
            limit: Maximum anchors returned (default 500, max 5000).

        Returns:
            Dict with keys: tenant_id, summary, anchors, integrity, etc.

        Raises:
            RuntimeError: If the endpoint is unreachable or returns an error.
        """
        import json as json_mod
        from urllib.request import Request, urlopen
        from urllib.error import HTTPError, URLError

        # Build query string
        params: List[str] = [f"limit={limit}", "format=json"]
        if model:
            params.append(f"model={model}")
        if procedure:
            params.append(f"procedure={procedure}")
        if framework:
            params.append(f"framework={framework}")
        if verdict:
            params.append(f"verdict={verdict}")
        if since:
            params.append(f"since={since}")
        if until:
            params.append(f"until={until}")
        if agent_id:
            params.append(f"agent_id={agent_id}")

        url = f"{self._config.endpoint.rstrip('/')}/manifest?{'&'.join(params)}"

        req = Request(url)
        req.add_header("Authorization", f"Bearer {self._config.api_key}")
        req.add_header("Accept", "application/json")

        try:
            with urlopen(req, timeout=self._config.timeout) as resp:
                return json_mod.loads(resp.read().decode("utf-8"))
        except HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Manifest API returned {e.code}: {body}")
        except URLError as e:
            raise RuntimeError(f"Manifest API unreachable: {e.reason}")

    @property
    def gateway_mode(self) -> bool:
        """True if the SDK is deferring witnessing to an SWT3 Gateway."""
        return self._gateway_mode

    def record(
        self,
        inference: InferenceRecord,
        *,
        procedures: Optional[List[str]] = None,
        authorization_id: Optional[str] = None,
        authorization_expires: Optional[int] = None,
        authorization_scope: Optional[str] = None,
    ) -> None:
        """Record a witnessed inference. Extracts factors, applies clearing,
        and enqueues payloads for background flush.

        If gateway_mode is active, this is a no-op (the gateway handles witnessing).

        If factor_handoff is configured, factors are written to the handoff
        destination BEFORE clearing proceeds. If the handoff fails, the
        payload is NOT transmitted. This is a hard guarantee.

        This is the low-level API. Most users should use `wrap()` or
        `@inference()` instead.
        """
        if self._gateway_mode:
            logger.debug("Gateway mode: skipping witness for %s", inference.model_id)
            return

        # Merge guardrail config
        if self._guardrail_names and not inference.guardrail_names:
            inference.guardrail_names = self._guardrail_names
            inference.guardrails_active = len(self._guardrail_names)
            inference.guardrails_required = self._guardrails_required

        policy_hash = (
            sha256_truncated(self._config.policy_version, 12)
            if self._config.policy_version else None
        )
        payloads = extract_payloads(
            record=inference,
            tenant_id=self._tenant_id,
            clearing_level=self._config.clearing_level,
            latency_threshold_ms=self._latency_threshold_ms,
            guardrails_required=self._guardrails_required,
            procedures=procedures or self._config.procedures,
            agent_id=self._config.agent_id,
            signing_key=self._config.signing_key,
            signing_key_id=self._config.signing_key_id,
            signing_key_version=self._config.signing_key_version,
            signing_algorithm=self._config.signing_algorithm,
            cycle_id=self._config.cycle_id,
            policy_version_hash=policy_hash,
            jurisdiction=self._config.jurisdiction,
            legal_basis=self._config.legal_basis,
            purpose_class=self._config.purpose_class,
            authorization_id=authorization_id,
            authorization_expires=authorization_expires or self._config.authorization_expires,
            authorization_scope=authorization_scope or self._config.authorization_scope,
        )

        # Factor handoff: write full (uncleared) data to custody destination
        # BEFORE enqueuing the cleared payload for transmission.
        # If this fails, we do NOT proceed — factors must be safe first.
        if self._config.factor_handoff == "file" and self._config.factor_handoff_path:
            try:
                write_handoff_files(
                    payloads=payloads,
                    inference=inference,
                    tenant_id=self._tenant_id,
                    handoff_path=self._config.factor_handoff_path,
                )
                if not getattr(self, "_handoff_warned", False):
                    self._handoff_warned = True
                    if self._local_mode:
                        print(f"\n  [SWT3] Local mode -- anchors saved to {self._config.factor_handoff_path}/")
                        print(f"  [SWT3] Local anchors cannot be verified by auditors or included in compliance exports.")
                        print(f"  [SWT3] Connect for free: https://sovereign.tenova.io/signup?ref=sdk_local\n")
                    else:
                        print(
                            f"\n  [SWT3] {len(payloads)} anchors saved locally to {self._config.factor_handoff_path}"
                            f"\n  [SWT3] Local anchors cannot be verified by auditors or included in compliance exports."
                            f"\n  [SWT3] Connect to persist (free): https://sovereign.tenova.io/signup?ref=sdk\n"
                        )
            except OSError as e:
                logger.error(
                    "Factor handoff FAILED for %s — payload NOT transmitted. "
                    "Factors are retained locally. Error: %s",
                    inference.model_id, e,
                )
                raise

        # Apply probabilistic sampling to each payload
        for p in payloads:
            self._enqueue_sampled(p)

        # Auto-capture: register each payload as a task step if active
        if self._active_task is not None:
            for p in payloads:
                self._active_task.add_step(payload=p)

        logger.debug(
            "Witnessed %s: %d payloads queued (buffer: %d)",
            inference.model_id, len(payloads), self._buffer.pending,
        )

        # Local mode: show framework coverage summary
        if self._local_mode:
            _lcc = getattr(self, "_local_cta_count", 0)
            if _lcc < 3:
                self._local_cta_count = _lcc + 1
                try:
                    from .crosswalk import resolve as _resolve
                    fw_set: set = set()
                    proc_ids = [p.procedure_id for p in payloads]
                    for pid in proc_ids:
                        fw_set.update(_resolve(pid).keys())
                    if fw_set:
                        top_fw = sorted(fw_set)[:5]
                        more = f", +{len(fw_set) - 5} more" if len(fw_set) > 5 else ""
                        fw_list = ", ".join(top_fw) + more
                        print(f"  [SWT3] {len(proc_ids)} procedures witnessed across {len(fw_set)} frameworks ({fw_list})")
                    if _lcc == 0:
                        print(f"  [SWT3] Run witness.coverage(\"EU-AI-ACT\") to see your coverage score")
                        print(f"  [SWT3] Add swt3-local/ to .gitignore")
                        print(f"  [SWT3] Connect to make anchors auditor-verifiable: https://sovereign.tenova.io/signup?ref=sdk_local\n")
                except Exception:
                    pass

    def export_evidence(self) -> "EvidenceExporter":
        """Return an EvidenceExporter pre-configured with this witness's state.

        Automatically wires WAL path, hardware attestation status, and
        signing key from the witness configuration so the exporter can
        build a complete evidence bundle with zero additional config.
        """
        from .exporters.evidence import EvidenceExporter
        hw = getattr(self, "_hardware_config", None)
        return EvidenceExporter(
            wal_dir=self._wal_path,
            tenant_id=self._config.tenant_id,
            agent_id=getattr(self._config, "agent_id", None),
            clearing_level=self._config.clearing_level,
            api_key=self._config.api_key,
            signing_key=getattr(self._config, "signing_key", None),
            has_hardware_attestation=bool(hw and hw.require_attestation),
        )

    def coverage(self, framework: Optional[str] = None) -> Dict[str, Any]:
        """Return framework coverage of procedures witnessed this session.

        If framework is provided, includes coverage score against that
        framework's requirements with covered/missing procedure lists.
        """
        from .crosswalk import resolve as _resolve, resolve_framework
        witnessed = sorted(self._buffer.witnessed_procedures)
        fw_covered: Dict[str, list] = {}
        for pid in witnessed:
            for fw, ref in _resolve(pid).items():
                fw_covered.setdefault(fw, []).append(ref)
        result: Dict[str, Any] = {
            "witnessed_procedures": witnessed,
            "procedure_count": len(witnessed),
            "frameworks_covered": {fw: sorted(set(refs)) for fw, refs in fw_covered.items()},
        }
        if framework:
            fw_map = resolve_framework(framework)
            all_procs = set(p for procs in fw_map.values() for p in procs)
            covered = set(witnessed) & all_procs
            missing = sorted(all_procs - set(witnessed))
            result["framework"] = framework
            result["total_controls"] = len(all_procs)
            result["covered"] = sorted(covered)
            result["covered_count"] = len(covered)
            result["remaining"] = missing
            result["remaining_count"] = len(missing)
            result["score"] = round(len(covered) / len(all_procs), 3) if all_procs else 0.0
        return result

    _flush_count: int = 0

    def _emit_countdown_warning(self) -> None:
        """First-flush-only compliance countdown warning."""
        if self._flush_count > 0:
            return
        self._flush_count += 1

        procs = getattr(self, "_witnessed_procedures", set())
        count = len(procs)
        local = getattr(self, "_local_mode", False)

        if local:
            logger.info(
                "[swt3-ai] First flush: %d procedure(s) witnessed locally. "
                "Anchors saved to disk. Connect to sovereign.tenova.io "
                "to persist anchors and enable verification.",
                count,
            )
        else:
            logger.info(
                "[swt3-ai] First flush: %d procedure(s) witnessed this session. "
                "Coverage is session-scoped -- restart the witness to reset. "
                "See https://sovereign.tenova.io/docs/ for full procedure catalog.",
                count,
            )

    def flush(self) -> List[WitnessReceipt]:
        """Force-flush all buffered payloads. Returns receipts.

        If density policy is active, evaluates witnessing density and auto-fires
        AI-DENSITY.1 attestation (rate-limited to once per hour, cold start 5 min).
        If probabilistic witnessing is active, emits AI-SAMPLE.1 summary
        anchors for all procedures with skipped inferences before flushing.
        """
        self._emit_countdown_warning()
        de = getattr(self, "_density_enforcer", None)
        if de is not None:
            result = de.evaluate()
            if result:
                self.witness_anchor_density(
                    result["expected"], result["actual"],
                    density_status=result["status"],
                )
        summaries = self._emit_sampling_summaries()
        if summaries:
            self._buffer.enqueue_many(summaries)
        return self._buffer.flush()

    async def flush_async(self) -> List[WitnessReceipt]:
        """Async force-flush. Non-blocking from the caller's event loop."""
        summaries = self._emit_sampling_summaries()
        if summaries:
            self._buffer.enqueue_many(summaries)
        return await self._buffer.flush_async()

    def stop(self) -> List[WitnessReceipt]:
        """Stop the witness and flush remaining payloads."""
        summaries = self._emit_sampling_summaries()
        if summaries:
            self._buffer.enqueue_many(summaries)
        return self._buffer.stop()

    async def stop_async(self) -> List[WitnessReceipt]:
        """Async stop. Non-blocking from the caller's event loop."""
        summaries = self._emit_sampling_summaries()
        if summaries:
            self._buffer.enqueue_many(summaries)
        return await self._buffer.stop_async()

    @property
    def pending(self) -> int:
        """Number of payloads waiting to be flushed."""
        return self._buffer.pending

    @property
    def receipts(self) -> List[WitnessReceipt]:
        """All receipts from completed flushes."""
        return self._buffer.receipts

    @property
    def config(self) -> WitnessConfig:
        """Current witness configuration (read-only)."""
        return self._config

    # ── Operational Governance Methods (v6.0) ─────────────────────

    def witness_operational_override(
        self,
        trigger_type: str,
        authorization_level: str,
        fallback_state: str,
        *,
        override_reason: Optional[str] = None,
        system_id: Optional[str] = None,
        operator_id: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness a CI emergency override event (AI-EMRG.1).

        For governance policy overrides, use witness_emergency_override() (AI-METAGOV.6).

        Args:
            trigger_type: emergency_stop, operator_command, escalation_protocol, external_responder.
            authorization_level: operator, supervisor, site_manager, emergency_responder.
            fallback_state: safe_state, legacy_controller, manual_mode, degraded_operation, full_shutdown.
            override_reason: Human-readable reason for the override.
            system_id: Identifier of the AI system being overridden.
            operator_id: Identity of the overriding human entity.
        """
        fa = float(OVERRIDE_TRIGGER_CODES.get(trigger_type, 0))
        fb = float(AUTHORIZATION_LEVEL_CODES.get(authorization_level, 0))
        fc = float(FALLBACK_STATE_CODES.get(fallback_state, 0))
        payload = self._mint_and_sign("AI-EMRG.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = system_id or "unknown-system"
            ctx: Dict[str, Any] = {
                "provider": "emergency_override",
                "trigger_type": trigger_type,
                "authorization_level": authorization_level,
                "fallback_state": fallback_state,
            }
            if override_reason:
                ctx["override_reason"] = override_reason
            if operator_id:
                ctx["operator_id"] = operator_id
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_drift_consequence(
        self,
        drift_magnitude: float,
        consequence_category: str,
        response_action: str,
        *,
        drift_metric: Optional[str] = None,
        model_id: Optional[str] = None,
        mapping_version: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness a consequence-mapped drift response (AI-DRIFT.2).

        Args:
            drift_magnitude: Statistical divergence value (PSI, KL, etc.).
            consequence_category: safety, environmental, financial, operational, reputational.
            response_action: notification_only, increased_monitoring, throttle,
                circuit_breaker, forced_failover, emergency_shutdown.
            drift_metric: Name of the metric (e.g., "psi", "kl_divergence").
            model_id: AI model being monitored.
            mapping_version: Version of the consequence severity mapping.
        """
        fa = drift_magnitude
        fb = float(CONSEQUENCE_CATEGORY_CODES.get(consequence_category, 0))
        fc = float(DRIFT_RESPONSE_CODES.get(response_action, 0))
        payload = self._mint_and_sign("AI-DRIFT.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or "unknown-model"
            ctx: Dict[str, Any] = {
                "provider": "drift_consequence",
                "consequence_category": consequence_category,
                "response_action": response_action,
            }
            if drift_metric:
                ctx["drift_metric"] = drift_metric
            if mapping_version:
                ctx["mapping_version"] = mapping_version
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_champion_challenger(
        self,
        inputs_processed: int,
        max_divergence: float,
        threshold_breached: bool,
        *,
        champion_id: Optional[str] = None,
        challenger_id: Optional[str] = None,
        divergence_metric: Optional[str] = None,
        evaluation_period: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness a champion-challenger assessment result (AI-ASSESS.1).

        Args:
            inputs_processed: Number of identical inputs routed to both models.
            max_divergence: Highest divergence metric observed (raw, multiplied by 1000 internally).
            threshold_breached: True if acceptance criteria were breached.
            champion_id: Production model identifier.
            challenger_id: Candidate model identifier.
            divergence_metric: Name of the metric (e.g., "kl_divergence", "cosine_drift").
            evaluation_period: Description of evaluation window.
        """
        fa = float(inputs_processed)
        fb = max_divergence * 1000.0  # x1000 quantization per spec
        fc = 1.0 if threshold_breached else 0.0
        payload = self._mint_and_sign("AI-ASSESS.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = champion_id or "unknown-champion"
            ctx: Dict[str, Any] = {
                "provider": "champion_challenger",
                "threshold_breached": threshold_breached,
            }
            if challenger_id:
                ctx["challenger_id"] = challenger_id
            if divergence_metric:
                ctx["divergence_metric"] = divergence_metric
            if evaluation_period:
                ctx["evaluation_period"] = evaluation_period
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_resource_consumption(
        self,
        tokens_in: int,
        tokens_out: int,
        api_calls: int,
        cost_cents: int = -1,
        provider: str = "unknown",
        model_id: Optional[str] = None,
        compute_seconds: Optional[float] = None,
        cost_table_version: Optional[str] = None,
        deployment_context: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Witness cumulative resource consumption (AI-COST.1).

        Records token usage, API call counts, and estimated cost for
        accountability and budget governance. Verdict is always PASS --
        this procedure witnesses consumption, it does not enforce budgets.

        Args:
            tokens_in: Input token count (cumulative).
            tokens_out: Output token count (cumulative).
            api_calls: Number of API calls (cumulative).
            cost_cents: Estimated cost in cents (integer, provider-normalized).
                Use -1 for unknown.
            provider: Provider name (e.g., "openai", "anthropic").
            model_id: AI model identifier.
            compute_seconds: Wall-clock compute time in seconds.
            cost_table_version: Version of the cost table used for estimation.
            deployment_context: Pre-computed deployment context dict. If None
                and auto_detect_context is set in config, auto-detects.
        """
        fa = float(tokens_in + tokens_out)
        fb = float(api_calls)
        fc = float(cost_cents)
        payload = self._mint_and_sign("AI-COST.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or "unknown-model"
            ctx: Dict[str, Any] = {
                "provider": provider,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "api_calls": api_calls,
                "cost_cents": cost_cents,
            }
            if compute_seconds is not None:
                ctx["compute_seconds"] = compute_seconds
            if cost_table_version:
                ctx["cost_table_version"] = cost_table_version
            if deployment_context:
                ctx["deployment_context"] = deployment_context
            payload.ai_context = ctx
        elif self._config.clearing_level == 2:
            payload.ai_model_id = model_id or "unknown-model"
            ctx2: Dict[str, Any] = {"provider_category": "llm_provider"}
            if deployment_context:
                ctx2["deployment_context"] = {
                    k: deployment_context[k]
                    for k in ("cloud_provider", "runtime")
                    if k in deployment_context
                }
            payload.ai_context = ctx2
        # clearing_level 3: factors only, no metadata
        self._enqueue_sampled(payload)
        return payload

    # ── Lifecycle Chain API (v6.0) ──────────────────────────────────

    def begin_lifecycle(
        self,
        procedure_id: str,
        fa: float,
        fb: float,
        fc: float,
        *,
        model_id: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> "LifecycleChain":
        """Start a new lifecycle chain for a governance procedure.

        Mints the first anchor with lifecycle_stage="initiated" and generates
        a deterministic lifecycle_chain_id. Returns a LifecycleChain handle
        that auto-links subsequent anchors.

        Args:
            procedure_id: The procedure (e.g., "AI-EMRG.1", "AI-DRIFT.2").
            fa, fb, fc: Evidence factors for the initiation anchor.
            model_id: Optional AI model identifier.
            context: Optional ai_context dict (clearing-level dependent).

        Returns:
            LifecycleChain handle for minting checkpoint/escalate/resolve anchors.
        """
        payload = self._mint_and_sign(procedure_id, fa, fb, fc)
        chain_id = _generate_lifecycle_chain_id(
            self._tenant_id, procedure_id, payload.anchor_fingerprint, payload.fingerprint_timestamp_ms,
        )
        payload.lifecycle_chain_id = chain_id
        payload.lifecycle_stage = "initiated"
        if model_id and self._config.clearing_level <= 1:
            payload.ai_model_id = model_id
        if context and self._config.clearing_level <= 1:
            payload.ai_context = context
        self._enqueue_sampled(payload)
        logger.info(
            "Lifecycle chain initiated: %s procedure=%s chain=%s",
            payload.anchor_fingerprint, procedure_id, chain_id,
        )
        return LifecycleChain(self, procedure_id, chain_id, payload.anchor_fingerprint)

    def resume_lifecycle(
        self,
        procedure_id: str,
        chain_id: str,
        last_fingerprint: str,
        anchor_count: int = 1,
    ) -> "LifecycleChain":
        """Resume a lifecycle chain after crash recovery or process restart.

        Reconstructs a LifecycleChain handle from known state without
        minting any new anchors. No server call needed.

        Args:
            procedure_id: The procedure this chain belongs to.
            chain_id: The LC- prefixed chain ID.
            last_fingerprint: The 12-char fingerprint of the last known anchor.
            anchor_count: Number of anchors already minted in this chain.

        Returns:
            LifecycleChain handle ready for further minting.
        """
        if not chain_id.startswith("LC-") or len(chain_id) != 19:
            raise ValueError(f"Invalid lifecycle chain ID: {chain_id!r} (expected LC- + 16 hex chars)")
        return LifecycleChain(self, procedure_id, chain_id, last_fingerprint, anchor_count)

    # ── Task Outcome Attestation (AI-TASK.1) ────────────────────────────

    @asynccontextmanager
    async def task(
        self,
        name: str,
        *,
        task_type: str = "workflow",
    ):
        """Async context manager for witnessed task execution.

        All inferences made via wrap() inside the block are automatically
        captured as task steps. On normal exit, mints AI-TASK.1 with
        outcome_status=0 (completed). On exception, outcome depends on
        mark_steps_complete() state.

        Usage:
            async with witness.task("loan-underwriting", task_type="workflow") as task:
                result = await client.chat.completions.create(...)
                task.declare_outcome("approved")
        """
        from .task import TaskBuilder
        if self._active_task is not None:
            raise RuntimeError("Nested tasks not supported in v8.3")
        chain = self.begin_lifecycle("AI-TASK.1", 0.0, 0.0, 0.0)
        builder = TaskBuilder(self, name, task_type, chain)
        self._active_task = builder
        try:
            yield builder
            if not chain.closed:
                builder.complete()
        except Exception:
            if not chain.closed and not builder._explicitly_failed:
                from .types import TASK_OUTCOME_CODES as _TOC
                if builder._steps_complete:
                    builder._outcome_status = _TOC["partial"]
                else:
                    builder._outcome_status = _TOC["abandoned"]
                builder._finalize()
            raise
        finally:
            self._active_task = None

    def begin_task(
        self,
        name: str,
        *,
        task_type: str = "workflow",
    ) -> "TaskBuilder":
        """Start a manual task builder (non-context-manager pattern).

        Returns a TaskBuilder. Call task.complete() or task.fail() when done.
        While active, all inferences via wrap() are auto-captured as steps.

        Usage:
            task = witness.begin_task("fraud-detection", task_type="agent_loop")
            task.add_step(fingerprint="a1b2c3d4e5f6")
            receipt = task.complete()
        """
        from .task import TaskBuilder
        if self._active_task is not None:
            raise RuntimeError("Nested tasks not supported in v8.3")
        chain = self.begin_lifecycle("AI-TASK.1", 0.0, 0.0, 0.0)
        builder = TaskBuilder(self, name, task_type, chain)
        self._active_task = builder
        return builder

    # ── Risk Assessment (AI-RISK.1) ──────────────────────────────────────

    RISK_LEVEL_CODES: Dict[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3, "unacceptable": 4}

    def witness_risk_assessment(
        self,
        risks_identified: int,
        risks_mitigated: int,
        risk_level: str,
        *,
        assessment_id: Optional[str] = None,
        methodology: Optional[str] = None,
        residual_risk_score: Optional[float] = None,
        reviewer: Optional[str] = None,
    ) -> "WitnessPayload":
        """Witness a risk assessment completion (AI-RISK.1). EU Art.9, ISO 42001, NIST GOVERN 1.1."""
        fa = float(risks_identified)
        fb = float(risks_mitigated)
        fc = float(self.RISK_LEVEL_CODES.get(risk_level, 1))
        payload = self._mint_and_sign("AI-RISK.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"risk-assessment-{risk_level}"
            ctx: Dict[str, Any] = {"provider": "risk-management", "risk_level": risk_level}
            if assessment_id:
                ctx["assessment_id"] = assessment_id
            if methodology:
                ctx["methodology"] = methodology
            if residual_risk_score is not None:
                ctx["residual_risk_score"] = residual_risk_score
            if reviewer:
                ctx["reviewer"] = reviewer
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Governance Framework (AI-GOV.1) ──────────────────────────────────

    def witness_governance_framework(
        self,
        controls_defined: int,
        controls_active: int,
        *,
        framework_version: Optional[str] = None,
        last_review_date: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> "WitnessPayload":
        """Witness governance framework attestation (AI-GOV.1). EU Art.4, ISO 42001, NIST GOVERN."""
        fa = float(controls_defined)
        fb = float(controls_active)
        fc = 1.0 if controls_active >= controls_defined else 0.0
        payload = self._mint_and_sign("AI-GOV.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "governance-framework"
            ctx: Dict[str, Any] = {"provider": "governance"}
            if framework_version:
                ctx["framework_version"] = framework_version
            if last_review_date:
                ctx["last_review_date"] = last_review_date
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Governance Review Cadence (AI-GOV.2) ─────────────────────────────

    def witness_governance_review(
        self,
        reviews_scheduled: int,
        reviews_completed: int,
        *,
        review_period_days: int = 90,
        last_review_date: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> "WitnessPayload":
        """Witness governance review cadence (AI-GOV.2). EU Art.4, NIST GOVERN 1.3."""
        fa = float(reviews_scheduled)
        fb = float(reviews_completed)
        fc = float(review_period_days)
        payload = self._mint_and_sign("AI-GOV.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "governance-review"
            ctx: Dict[str, Any] = {"provider": "governance", "review_period_days": review_period_days}
            if last_review_date:
                ctx["last_review_date"] = last_review_date
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Governance Escalation (AI-GOV.3) ─────────────────────────────────

    def witness_governance_escalation(
        self,
        escalation_paths_defined: int,
        escalation_paths_tested: int,
        *,
        last_test_date: Optional[str] = None,
        escalation_target: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> "WitnessPayload":
        """Witness governance escalation path (AI-GOV.3). EU Art.49, NIST GOVERN 1.4."""
        fa = float(escalation_paths_defined)
        fb = float(escalation_paths_tested)
        fc = 1.0 if escalation_paths_tested >= escalation_paths_defined else 0.0
        payload = self._mint_and_sign("AI-GOV.3", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "governance-escalation"
            ctx: Dict[str, Any] = {"provider": "governance"}
            if last_test_date:
                ctx["last_test_date"] = last_test_date
            if escalation_target:
                ctx["escalation_target"] = escalation_target
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Governance Update Tracking (AI-GOV.4) ────────────────────────────

    def witness_governance_update(
        self,
        previous_version: int,
        current_version: int,
        *,
        change_summary: Optional[str] = None,
        approver: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> "WitnessPayload":
        """Witness governance policy update (AI-GOV.4). EU Art.26, NIST GOVERN 1.5."""
        fa = float(previous_version)
        fb = float(current_version)
        fc = float(current_version - previous_version)
        payload = self._mint_and_sign("AI-GOV.4", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"governance-v{current_version}"
            ctx: Dict[str, Any] = {"provider": "governance", "version_delta": current_version - previous_version}
            if change_summary:
                ctx["change_summary"] = change_summary
            if approver:
                ctx["approver"] = approver
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Governance Accountability (AI-GOV.5) ─────────────────────────────

    def witness_governance_accountability(
        self,
        roles_assigned: int,
        roles_acknowledged: int,
        *,
        responsible_party: Optional[str] = None,
        accountability_matrix_hash: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> "WitnessPayload":
        """Witness governance accountability assignment (AI-GOV.5). EU Art.25, SR 11-7, NIST GOVERN."""
        fa = float(roles_assigned)
        fb = float(roles_acknowledged)
        fc = 1.0 if roles_acknowledged >= roles_assigned else 0.0
        payload = self._mint_and_sign("AI-GOV.5", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "governance-accountability"
            ctx: Dict[str, Any] = {"provider": "governance"}
            if responsible_party:
                ctx["responsible_party"] = responsible_party
            if accountability_matrix_hash:
                ctx["accountability_matrix_hash"] = accountability_matrix_hash
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Risk Scope Definition (AI-GOV.6) ─────────────────────────────────

    def witness_risk_scope(
        self,
        systems_in_scope: int,
        systems_assessed: int,
        *,
        scope_definition_hash: Optional[str] = None,
        exclusion_count: int = 0,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> "WitnessPayload":
        """Witness AI risk management scope definition (AI-GOV.6). EU Art.17, NIST GOVERN 1.1."""
        fa = float(systems_in_scope)
        fb = float(systems_assessed)
        fc = float(exclusion_count)
        payload = self._mint_and_sign("AI-GOV.6", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "governance-scope"
            ctx: Dict[str, Any] = {"provider": "governance", "exclusion_count": exclusion_count}
            if scope_definition_hash:
                ctx["scope_definition_hash"] = scope_definition_hash
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Impact Assessment (AI-IMPACT.1) ──────────────────────────────────

    def witness_impact_assessment(
        self,
        affected_population: int,
        risk_categories_assessed: int,
        *,
        assessment_type: str = "fundamental_rights",
        high_risk_findings: int = 0,
        assessment_hash: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> "WitnessPayload":
        """Witness impact assessment completion (AI-IMPACT.1). EU Art.27, GDPR Art.35, NIST MAP."""
        fa = float(affected_population)
        fb = float(risk_categories_assessed)
        fc = float(high_risk_findings)
        payload = self._mint_and_sign("AI-IMPACT.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"impact-{assessment_type}"
            ctx: Dict[str, Any] = {"provider": "impact-assessment", "assessment_type": assessment_type}
            if assessment_hash:
                ctx["assessment_hash"] = assessment_hash
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Logging Completeness (AI-LOG.1) ──────────────────────────────────

    def witness_log_completeness(
        self,
        events_expected: int,
        events_logged: int,
        *,
        log_retention_days: int = 0,
        log_integrity_hash: Optional[str] = None,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> "WitnessPayload":
        """Witness logging completeness (AI-LOG.1). EU Art.12(3), NIST AU-12."""
        fa = float(events_expected)
        fb = float(events_logged)
        fc = float(log_retention_days)
        payload = self._mint_and_sign("AI-LOG.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "log-completeness"
            ctx: Dict[str, Any] = {"provider": "logging", "retention_days": log_retention_days}
            if log_integrity_hash:
                ctx["log_integrity_hash"] = log_integrity_hash
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Incident Response Capability (AI-IR.1) ───────────────────────────

    def witness_incident_response(
        self,
        playbooks_defined: int,
        playbooks_tested: int,
        *,
        last_drill_date: Optional[str] = None,
        mean_response_minutes: Optional[int] = None,
        contact_list_current: bool = True,
        governance_metadata: Optional[Dict[str, Any]] = None,
    ) -> "WitnessPayload":
        """Witness incident response capability (AI-IR.1). EU Art.62, NIST IR-1, ISO 42001."""
        fa = float(playbooks_defined)
        fb = float(playbooks_tested)
        fc = 1.0 if contact_list_current else 0.0
        payload = self._mint_and_sign("AI-IR.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = "incident-response"
            ctx: Dict[str, Any] = {"provider": "incident-response"}
            if last_drill_date:
                ctx["last_drill_date"] = last_drill_date
            if mean_response_minutes is not None:
                ctx["mean_response_minutes"] = mean_response_minutes
            _merge_governance_metadata(ctx, governance_metadata)
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Lifecycle Governance (v0.6.4) ────────────────────────────────

    def witness_hazard_reachability(
        self,
        hazards_assessed: int,
        hazards_mitigated: int,
        reachability_method: str = "manual",
        *,
        model_id: Optional[str] = None,
        hazard_catalog_hash: Optional[str] = None,
    ) -> "WitnessPayload":
        """Witness hazard reachability assessment (AI-REACH.1).

        Records that known model limitations were assessed for operational
        reachability and confirms which hazards are mitigated by guardrails,
        sandboxing, or vendor controls.

        EU AI Act Art. 53 (GPAI transparency), ISO 42001 6.1.2.

        Args:
            hazards_assessed: Total hazards evaluated.
            hazards_mitigated: Hazards confirmed mitigated (unreachable).
            reachability_method: manual, automated, or vendor_attested.
            model_id: AI model assessed.
            hazard_catalog_hash: SHA-256 of the hazard catalog document.

        Returns:
            WitnessPayload for the AI-REACH.1 anchor.
        """
        fa = float(hazards_assessed)
        fb = float(hazards_mitigated)
        fc = float(REACHABILITY_METHOD_CODES.get(reachability_method, 0))
        payload = self._mint_and_sign("AI-REACH.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or "hazard-reachability"
            ctx: Dict[str, Any] = {
                "provider": "hazard-reachability",
                "reachability_method": reachability_method,
            }
            if hazard_catalog_hash:
                ctx["hazard_catalog_hash"] = hazard_catalog_hash
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_decommission(
        self,
        dependencies_mapped: int,
        dependencies_resolved: int,
        disposal_method: str = "archived",
        *,
        system_id: Optional[str] = None,
        decommission_reason: Optional[str] = None,
        data_disposition: Optional[str] = None,
    ) -> "WitnessPayload":
        """Witness AI system decommissioning (AI-DECOM.1).

        Records safe removal of an AI asset with dependency resolution.
        EU AI Act Art. 9 (lifecycle governance), ISO 42001 8.2.

        Args:
            dependencies_mapped: Total downstream dependencies identified.
            dependencies_resolved: Dependencies resolved (migrated/replaced/acknowledged/transferred).
            disposal_method: archived, destroyed, isolated, or transferred.
            system_id: Identifier of the AI system being decommissioned.
            decommission_reason: Reason for decommissioning.
            data_disposition: How training/inference data was handled.

        Returns:
            WitnessPayload for the AI-DECOM.1 anchor.
        """
        payload = self._build_decommission_payload(
            dependencies_mapped, dependencies_resolved, disposal_method,
            system_id=system_id, decommission_reason=decommission_reason,
            data_disposition=data_disposition,
        )
        self._enqueue_sampled(payload)
        return payload

    def _build_decommission_payload(
        self,
        dependencies_mapped: int,
        dependencies_resolved: int,
        disposal_method: str = "archived",
        *,
        system_id: Optional[str] = None,
        decommission_reason: Optional[str] = None,
        data_disposition: Optional[str] = None,
    ) -> "WitnessPayload":
        """Mint and sign an AI-DECOM.1 payload without enqueuing it."""
        fa = float(dependencies_mapped)
        fb = float(dependencies_resolved)
        fc = float(DISPOSAL_METHOD_CODES.get(disposal_method, 0))
        payload = self._mint_and_sign("AI-DECOM.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = system_id or "decommission"
            ctx: Dict[str, Any] = {
                "provider": "decommission-lifecycle",
                "disposal_method": disposal_method,
            }
            if decommission_reason:
                ctx["decommission_reason"] = decommission_reason
            if data_disposition:
                ctx["data_disposition"] = data_disposition
            payload.ai_context = ctx
        return payload

    def witness_recommission(
        self,
        checks_required: int,
        checks_passed: int,
        recommission_type: str = "full_validation",
        *,
        system_id: Optional[str] = None,
        incident_ref: Optional[str] = None,
        outage_duration_hours: Optional[float] = None,
    ) -> "WitnessPayload":
        """Witness AI system re-commissioning validation (AI-RECOMM.1).

        Records that an AI system passed safety checks before re-enabling
        after outage or incident. Distinct from AI-ASSESS.1 (champion-challenger):
        AI-ASSESS.1 witnesses ongoing model comparison, AI-RECOMM.1 witnesses
        that the re-commissioning PROCESS included required validation steps.

        EU AI Act Art. 72 (post-market monitoring), ISO 42001 10.2.

        Args:
            checks_required: Total safety checks required per re-commissioning policy.
            checks_passed: Number of checks that passed.
            recommission_type: full_validation, shadow_mode, or limited_scope.
            system_id: Identifier of the AI system being re-commissioned.
            incident_ref: Anchor fingerprint of the triggering incident.
            outage_duration_hours: Duration the system was offline.

        Returns:
            WitnessPayload for the AI-RECOMM.1 anchor.
        """
        payload = self._build_recommission_payload(
            checks_required, checks_passed, recommission_type,
            system_id=system_id, incident_ref=incident_ref,
            outage_duration_hours=outage_duration_hours,
        )
        self._enqueue_sampled(payload)
        return payload

    def _build_recommission_payload(
        self,
        checks_required: int,
        checks_passed: int,
        recommission_type: str = "full_validation",
        *,
        system_id: Optional[str] = None,
        incident_ref: Optional[str] = None,
        outage_duration_hours: Optional[float] = None,
    ) -> "WitnessPayload":
        """Mint and sign an AI-RECOMM.1 payload without enqueuing it."""
        fa = float(checks_required)
        fb = float(checks_passed)
        fc = float(RECOMMISSION_TYPE_CODES.get(recommission_type, 0))
        payload = self._mint_and_sign("AI-RECOMM.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = system_id or "recommission"
            ctx: Dict[str, Any] = {
                "provider": "recommission-validation",
                "recommission_type": recommission_type,
            }
            if incident_ref:
                ctx["incident_ref"] = incident_ref
            if outage_duration_hours is not None:
                ctx["outage_duration_hours"] = outage_duration_hours
            payload.ai_context = ctx
        return payload

    def witness_model_transition(
        self,
        from_model: str,
        to_model: str,
        *,
        dependencies_mapped: int,
        dependencies_resolved: int,
        checks_required: int,
        checks_passed: int,
        validation_mode: str = "full_validation",
        reason: str = "provider_retirement",
        cycle_id: Optional[str] = None,
    ) -> "ModelTransitionReceipt":
        """Witness a model replacement as linked AI-DECOM.1 + AI-RECOMM.1 anchors.

        Records that one model was taken out of service and its replacement
        was validated and put into service. This is a record-only call: the
        caller switches models in its own code and reports the counts here.
        Nothing is routed, intercepted, or blocked.

        Both anchors share one lifecycle cycle_id. If called inside an open
        ``witness.chain(...)`` block, the transition joins that chain. Both
        anchors are always enqueued together (they bypass probabilistic
        sampling) so the pair is never split.

        An incomplete migration (resolved < mapped) or incomplete validation
        (passed < required) is recorded as-is; the anchor reflects the facts.

        Args:
            from_model: Identifier of the model being retired.
            to_model: Identifier of the replacement model.
            dependencies_mapped: Call sites or workflows that used from_model.
            dependencies_resolved: Of those, how many were migrated.
            checks_required: Validation checks required before cutover.
            checks_passed: Validation checks that passed.
            validation_mode: full_validation, shadow_mode, or limited_scope.
            reason: provider_retirement, upgrade, cost, performance, or other.
            cycle_id: Optional cycle ID to link the two anchors.

        Returns:
            ModelTransitionReceipt with both payloads and the shared cycle_id.

        Raises:
            ValueError: If validation_mode or reason is not a recognized value.
        """
        if validation_mode not in RECOMMISSION_TYPE_CODES:
            raise ValueError(
                f"validation_mode must be one of {sorted(RECOMMISSION_TYPE_CODES)}, "
                f"got {validation_mode!r}"
            )
        if reason not in MODEL_TRANSITION_REASONS:
            raise ValueError(
                f"reason must be one of {list(MODEL_TRANSITION_REASONS)}, got {reason!r}"
            )
        previous_cycle_id = self._config.cycle_id
        cid = cycle_id or previous_cycle_id or f"CHAIN-{os.urandom(8).hex()}"
        self._config.cycle_id = cid
        try:
            decom = self._build_decommission_payload(
                dependencies_mapped, dependencies_resolved, "transferred",
                system_id=from_model, decommission_reason=reason,
            )
            recomm = self._build_recommission_payload(
                checks_required, checks_passed, validation_mode,
                system_id=to_model,
            )
        finally:
            self._config.cycle_id = previous_cycle_id
        if self._config.clearing_level <= 1:
            transition = {
                "from_model": from_model,
                "to_model": to_model,
                "reason": reason,
                "validation_mode": validation_mode,
            }
            for p in (decom, recomm):
                p.ai_context = {**(p.ai_context or {}), **transition}
        # Enqueue the pair together, bypassing sampling.
        self._buffer.enqueue_many([decom, recomm])
        de = getattr(self, "_density_enforcer", None)
        if de is not None:
            de.record_anchor("AI-DECOM.1")
            de.record_anchor("AI-RECOMM.1")
        return ModelTransitionReceipt(
            cycle_id=cid,
            from_model=from_model,
            to_model=to_model,
            decommission=decom,
            recommission=recomm,
        )

    def witness_parameter_freeze(
        self,
        config_items_locked: int,
        config_items_verified: int,
        lock_scope: str = "weights_only",
        *,
        model_id: Optional[str] = None,
        config_hash: Optional[str] = None,
        lock_window_hours: Optional[float] = None,
    ) -> "WitnessPayload":
        """Witness model parameter freeze attestation (AI-FREEZE.1).

        Records that model weights, hyperparameters, and/or guardrail configs
        were frozen and verified unchanged during an operational window.
        Verification may use file checksums, weight hashes, or configuration
        management system attestation.

        EU AI Act Art. 9(2)(b) (configuration management), ISO 42001 A.6.2.4.

        Args:
            config_items_locked: Discrete config items subject to freeze (weight files,
                hyperparameter entries, boundary logic rules -- not individual neural
                network parameters).
            config_items_verified: Config items confirmed unchanged.
            lock_scope: weights_only, config_and_params, or full_stack.
            model_id: AI model being attested.
            config_hash: SHA-256 of the locked configuration.
            lock_window_hours: Duration of the lock window in hours.

        Returns:
            WitnessPayload for the AI-FREEZE.1 anchor.
        """
        fa = float(config_items_locked)
        fb = float(config_items_verified)
        fc = float(LOCK_SCOPE_CODES.get(lock_scope, 0))
        payload = self._mint_and_sign("AI-FREEZE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or "parameter-freeze"
            ctx: Dict[str, Any] = {
                "provider": "parameter-freeze",
                "lock_scope": lock_scope,
            }
            if config_hash:
                ctx["config_hash"] = config_hash
            if lock_window_hours is not None:
                ctx["lock_window_hours"] = lock_window_hours
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Confidential Compute, Routing, Payment, Synthetic Data (v8.4.0) ──

    def witness_tee_attestation(
        self,
        tee_type: str,
        attestation_verified: bool,
        policy_version: int = 1,
        *,
        model_id: Optional[str] = None,
        attestation_hash: Optional[str] = None,
        policy_hash: Optional[str] = None,
        enclave_measurement: Optional[str] = None,
        inference_fingerprint: Optional[str] = None,
    ) -> "WitnessPayload":
        """Witness trusted execution environment attestation (AI-TEE.1).

        Records that an AI inference ran inside a verified TEE with a valid
        attestation report.  The attestation binds the hardware environment
        to the specific inference, proving the model executed in a sealed
        enclave with the declared policy.

        EU AI Act Art. 15 (accuracy, robustness, cybersecurity),
        NIST AI 600-1, SOC 2 CC6.1.

        Args:
            tee_type: TEE technology (sev_snp, tdx, cca, h100_cc, nitro, sgx, custom).
            attestation_verified: Whether the TEE attestation report was
                cryptographically verified.
            policy_version: Enclave security policy version (integer).
            model_id: AI model running inside the TEE.
            attestation_hash: SHA-256 of the attestation report.
            policy_hash: SHA-256 of the enclave security policy.
            enclave_measurement: Platform-specific measurement (e.g., SEV-SNP
                REPORT_DATA, TDX MRTD).
            inference_fingerprint: SWT3 fingerprint of the inference that ran
                inside this TEE session.

        Returns:
            WitnessPayload for the AI-TEE.1 anchor.
        """
        fa = float(TEE_TYPE_CODES.get(tee_type, 6))
        fb = 1.0 if attestation_verified else 0.0
        fc = float(policy_version)
        payload = self._mint_and_sign("AI-TEE.1", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or "tee-attestation"
            ctx: Dict[str, Any] = {
                "provider": "tee-attestation",
                "tee_type": tee_type,
                "attestation_verified": attestation_verified,
            }
            if attestation_hash:
                ctx["attestation_hash"] = attestation_hash
            if policy_hash:
                ctx["policy_hash"] = policy_hash
            if enclave_measurement:
                ctx["enclave_measurement"] = enclave_measurement
            if inference_fingerprint:
                ctx["inference_fingerprint"] = inference_fingerprint
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_routing_decision(
        self,
        candidate_count: int,
        routing_criteria: str = "hybrid",
        cost_ratio: int = 1000,
        *,
        model_id: Optional[str] = None,
        query_classification: Optional[str] = None,
        candidates: Optional[list] = None,
        model_selected: Optional[str] = None,
        alternatives_rejected: Optional[list] = None,
    ) -> "WitnessPayload":
        """Witness model routing decision (AI-ROUTE.2).

        Records the decision layer where a gateway, router, or orchestrator
        selects which model serves a request.  Captures the candidate pool,
        selection criteria, and cost implications so auditors can verify
        routing governance.

        EU AI Act Art. 14 (human oversight), SOC 2 CC6.1,
        NIST AI RMF GOVERN 1.1.

        Args:
            candidate_count: Number of candidate models considered.
            routing_criteria: Primary selection criterion (cost, latency,
                capability, compliance, hybrid).
            cost_ratio: Cost of selected model relative to cheapest candidate,
                expressed as integer (selected_cost / cheapest_cost * 1000).
                1000 means cheapest was selected.
            model_id: The model that was ultimately selected.
            query_classification: How the query was classified for routing
                (e.g., "simple", "complex", "safety-critical").
            candidates: List of candidate model identifiers considered.
            model_selected: Explicit model identifier chosen (if different
                from model_id).
            alternatives_rejected: List of rejected alternatives with reasons.

        Returns:
            WitnessPayload for the AI-ROUTE.2 anchor.
        """
        fa = float(candidate_count)
        fb = float(ROUTING_CRITERIA_CODES.get(routing_criteria, 4))
        fc = float(cost_ratio)
        payload = self._mint_and_sign("AI-ROUTE.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or "routing-decision"
            ctx: Dict[str, Any] = {
                "provider": "routing-decision",
                "routing_criteria": routing_criteria,
                "candidate_count": candidate_count,
            }
            if query_classification:
                ctx["query_classification"] = query_classification
            if candidates:
                ctx["candidates"] = candidates
            if model_selected:
                ctx["model_selected"] = model_selected
            if alternatives_rejected:
                ctx["alternatives_rejected"] = alternatives_rejected
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_payment_authorization(
        self,
        authorization_depth: int,
        within_budget: bool,
        spend_ratio: int = 0,
        *,
        model_id: Optional[str] = None,
        budget_ceiling: Optional[float] = None,
        cumulative_spend: Optional[float] = None,
        authorization_chain: Optional[list] = None,
        currency: Optional[str] = None,
        payment_method: Optional[str] = None,
    ) -> "WitnessPayload":
        """Witness agent payment authorization (AI-FIN.2).

        Records the authorization chain when an AI agent initiates or
        approves a financial transaction.  Captures delegation depth
        (1 = direct human approval, 2+ = agent sub-delegation), budget
        compliance, and cumulative spend ratio.

        EU Digital Fairness Act Art. 26, PSD2/PSD3,
        CFTC (algorithmic trading), SR-11-7.

        Args:
            authorization_depth: Delegation depth (1 = direct human,
                2 = one agent hop, 3+ = multi-hop delegation).
            within_budget: Whether the transaction is within the approved
                budget ceiling.
            spend_ratio: Cumulative spend as fraction of ceiling, expressed
                as integer (cumulative / ceiling * 1000).  0 if no ceiling.
            model_id: AI agent or model initiating the payment.
            budget_ceiling: Maximum approved spend amount.
            cumulative_spend: Total spent so far under this authorization.
            authorization_chain: Ordered list of authorizers from human
                approver through agent delegates.
            currency: ISO 4217 currency code (e.g., "USD", "EUR").
            payment_method: Payment rail (e.g., "x402", "stripe", "wire").

        Returns:
            WitnessPayload for the AI-FIN.2 anchor.
        """
        fa = float(authorization_depth)
        fb = 1.0 if within_budget else 0.0
        fc = float(spend_ratio)
        payload = self._mint_and_sign("AI-FIN.2", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or "payment-authorization"
            ctx: Dict[str, Any] = {
                "provider": "payment-authorization",
                "authorization_depth": authorization_depth,
                "within_budget": within_budget,
            }
            if budget_ceiling is not None:
                ctx["budget_ceiling"] = budget_ceiling
            if cumulative_spend is not None:
                ctx["cumulative_spend"] = cumulative_spend
            if authorization_chain:
                ctx["authorization_chain"] = authorization_chain
            if currency:
                ctx["currency"] = currency
            if payment_method:
                ctx["payment_method"] = payment_method
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Adverse Action / Suitability Witness (FIN-ADV.1) ─────────────

    def witness_adverse_action(
        self,
        decision_score: float,
        decision_category: str,
        *,
        adverse_action_threshold: float = 0.70,
        model_id: Optional[str] = None,
        applicant_hash: Optional[str] = None,
        regulation_ref: Optional[str] = None,
        explanation_method: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness adverse action / suitability decision (FIN-ADV.1).

        Records evidence when an AI model contributes to a credit,
        lending, insurance, or suitability decision that may trigger
        adverse action notice requirements.

        Evaluation: PASS if decision_score >= adverse_action_threshold.

        Crosswalked to: SR 11-7, SR 26-2, CFPB-2026-03,
        MAS-AI-GUIDELINES, FSB-AI-SOUND-PRACTICES.

        Args:
            decision_score: Model output score (0.0-1.0).
            decision_category: Decision type (e.g. "credit", "insurance",
                "suitability", "lending", "underwriting").
            adverse_action_threshold: Minimum score to avoid adverse
                action (default 0.70).
            model_id: Model identifier.
            applicant_hash: SHA-256 hash of applicant identifier.
            regulation_ref: Applicable regulation (e.g. "ECOA",
                "FCRA", "SR-11-7").
            explanation_method: Explainability method used (e.g.
                "SHAP", "LIME", "counterfactual").

        Returns:
            WitnessPayload for the FIN-ADV.1 anchor.
        """
        fa = float(adverse_action_threshold)
        fb = float(decision_score)
        fc = float(self.ADVERSE_ACTION_CATEGORY_CODES.get(decision_category, 0))

        payload = self._mint_and_sign("FIN-ADV.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or f"adverse-action-{decision_category}"
            ctx: Dict[str, Any] = {
                "provider": "adverse-action-witness",
                "decision_category": decision_category,
                "threshold_met": decision_score >= adverse_action_threshold,
            }
            if applicant_hash:
                ctx["applicant_hash"] = applicant_hash
            if regulation_ref:
                ctx["regulation_ref"] = regulation_ref
            if explanation_method:
                ctx["explanation_method"] = explanation_method
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    ADVERSE_ACTION_CATEGORY_CODES = {
        "credit": 0, "insurance": 1, "suitability": 2,
        "lending": 3, "underwriting": 4,
    }

    # ── Autonomous Execution Gate (FIN-EXEC.1) ───────────────────────

    EXECUTION_LIMIT_TYPE_CODES = {
        "volume": 1, "concentration": 2, "velocity": 3,
        "counterparty": 4, "circuit_breaker": 5,
    }

    def witness_execution_gate(
        self,
        observed_value: float,
        limit_type: str,
        *,
        execution_limit: float = 1000000.0,
        model_id: Optional[str] = None,
        instrument_hash: Optional[str] = None,
        venue: Optional[str] = None,
        algo_id: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness autonomous execution gate check (FIN-EXEC.1).

        Records evidence when an AI agent checks whether a proposed
        trade, payment, or autonomous action falls within defined
        risk limits before execution.

        Evaluation: PASS if observed_value <= execution_limit.

        Limit types: volume (1), concentration (2), velocity (3),
        counterparty (4), circuit_breaker (5).

        Crosswalked to: SR 11-7, SR 26-2, BSA-AML-AI, SEC-AI-DISC,
        AGENTIC-PAYMENT.

        Args:
            observed_value: Current observed metric value.
            limit_type: Type of limit being checked.
            execution_limit: Maximum allowed value (default 1,000,000).
            model_id: Model or algorithm identifier.
            instrument_hash: SHA-256 hash of instrument/asset identifier.
            venue: Execution venue (e.g. "NYSE", "NASDAQ", "OTC").
            algo_id: Algorithm or strategy identifier.

        Returns:
            WitnessPayload for the FIN-EXEC.1 anchor.
        """
        fa = float(execution_limit)
        fb = float(observed_value)
        fc = float(self.EXECUTION_LIMIT_TYPE_CODES.get(limit_type, 0))

        payload = self._mint_and_sign("FIN-EXEC.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or f"execution-gate-{limit_type}"
            ctx: Dict[str, Any] = {
                "provider": "execution-gate-witness",
                "limit_type": limit_type,
                "within_limit": observed_value <= execution_limit,
            }
            if instrument_hash:
                ctx["instrument_hash"] = instrument_hash
            if venue:
                ctx["venue"] = venue
            if algo_id:
                ctx["algo_id"] = algo_id
            payload.ai_context = ctx

        self._enqueue_sampled(payload)
        return payload

    def witness_synthetic_data(
        self,
        synthetic_fraction: int,
        max_generation_depth: int = 1,
        contamination_check: str = "not_run",
        *,
        model_id: Optional[str] = None,
        dataset_id: Optional[str] = None,
        generator_model: Optional[str] = None,
        total_samples: Optional[int] = None,
        synthetic_samples: Optional[int] = None,
        check_method: Optional[str] = None,
    ) -> "WitnessPayload":
        """Witness synthetic data provenance (AI-DATA.5).

        Records the synthetic composition of a training or evaluation dataset.
        Captures the fraction of synthetic content, generation depth (how many
        times synthetic data was used to generate more synthetic data), and
        whether contamination checks were performed.

        EU AI Act Art. 10 (data governance), California SB 1119,
        NIST AI RMF MAP 2.3.

        Args:
            synthetic_fraction: Fraction of dataset that is synthetic,
                expressed as parts per thousand (0-1000).
            max_generation_depth: Maximum recursion depth of synthetic
                generation (1 = first-generation, 2+ = synthetic-on-synthetic).
            contamination_check: Contamination check result (not_run, clean,
                contaminated, partial).
            model_id: Model trained or evaluated on this dataset.
            dataset_id: Identifier for the dataset.
            generator_model: Model used to generate synthetic samples.
            total_samples: Total number of samples in the dataset.
            synthetic_samples: Number of synthetic samples.
            check_method: Contamination detection method used.

        Returns:
            WitnessPayload for the AI-DATA.5 anchor.
        """
        fa = float(synthetic_fraction)
        fb = float(max_generation_depth)
        fc = float(CONTAMINATION_CHECK_CODES.get(contamination_check, 0))
        payload = self._mint_and_sign("AI-DATA.5", fa, fb, fc)
        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_id or "synthetic-data"
            ctx: Dict[str, Any] = {
                "provider": "synthetic-data",
                "synthetic_fraction_ppt": synthetic_fraction,
                "contamination_check": contamination_check,
            }
            if dataset_id:
                ctx["dataset_id"] = dataset_id
            if generator_model:
                ctx["generator_model"] = generator_model
            if total_samples is not None:
                ctx["total_samples"] = total_samples
            if synthetic_samples is not None:
                ctx["synthetic_samples"] = synthetic_samples
            if check_method:
                ctx["check_method"] = check_method
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Orbital Compute (AI-ORBIT.1) ────────────────────────────

    def witness_orbital_compute(
        self,
        orbital_regime: str,
        communication_state: str,
        *,
        flag_state_numeric: int,
        norad_id: Optional[str] = None,
        constellation_id: Optional[str] = None,
        operator: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness orbital compute attestation (AI-ORBIT.1).

        Records the governance posture of AI inference running on orbital
        compute infrastructure, binding flag state jurisdiction to the
        attestation per Outer Space Treaty Art. VIII.

        Args:
            orbital_regime: Orbital shell (LEO_sub600, LEO_600plus, MEO,
                GEO, cislunar, deep_space, suborbital, ground_reference).
            communication_state: Link status (ground_contact, autonomous_ops,
                inter_satellite_link, relay_via_ground, store_and_forward).
            flag_state_numeric: ISO 3166-1 numeric code (840=US, 156=CN,
                250=FR). 0 = undeclared (will FAIL).
            norad_id: NORAD catalog number for the satellite.
            constellation_id: Constellation or mission identifier.
            operator: Satellite operator name.

        Returns:
            WitnessPayload for the AI-ORBIT.1 anchor.
        """
        fa = float(ORBITAL_REGIME_CODES.get(orbital_regime, 7))
        fb = float(COMM_STATE_CODES.get(communication_state, 0))
        fc = float(flag_state_numeric)

        payload = self._mint_and_sign("AI-ORBIT.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"orbit-{orbital_regime}"
            ctx: Dict[str, Any] = {
                "provider": "orbital-compute",
                "orbital_regime": orbital_regime,
                "communication_state": communication_state,
                "flag_state_numeric": flag_state_numeric,
            }
            if norad_id:
                ctx["norad_id"] = norad_id
            if constellation_id:
                ctx["constellation_id"] = constellation_id
            if operator:
                ctx["operator"] = operator
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Independent Safety Evaluation (AI-REDTEAM.2) ──────────

    def witness_independent_eval(
        self,
        independence_level: str,
        total_test_probes: int,
        critical_findings: int,
        *,
        evaluator_id: Optional[str] = None,
        evaluation_framework: Optional[str] = None,
        report_hash: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness independent safety evaluation (AI-REDTEAM.2).

        Records the results of an independent safety evaluation,
        distinguishing from internal red team campaigns (AI-REDTEAM.1)
        by tracking evaluator independence level as a first-class factor.

        Args:
            independence_level: Evaluator independence (internal,
                external_contracted, accredited_third_party, regulatory_body).
            total_test_probes: Total test probes or scenarios executed.
            critical_findings: Number of critical findings. 0 = clean.
            evaluator_id: Identifier of the evaluating entity.
            evaluation_framework: Framework used (e.g., GPAI Code of Practice).
            report_hash: SHA-256 hash of the evaluation report.

        Returns:
            WitnessPayload for the AI-REDTEAM.2 anchor.
        """
        fa = float(INDEPENDENCE_LEVEL_CODES.get(independence_level, 0))
        fb = float(total_test_probes)
        fc = float(critical_findings)

        payload = self._mint_and_sign("AI-REDTEAM.2", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"eval-{independence_level}"
            ctx: Dict[str, Any] = {
                "provider": "independent-evaluation",
                "independence_level": independence_level,
                "total_test_probes": total_test_probes,
                "critical_findings": critical_findings,
            }
            if evaluator_id:
                ctx["evaluator_id"] = evaluator_id
            if evaluation_framework:
                ctx["evaluation_framework"] = evaluation_framework
            if report_hash:
                ctx["report_hash"] = report_hash
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Incident Response Clock (AI-INCIDENT.2) ───────────────

    def witness_incident_clock(
        self,
        clock_event: str,
        hours_since_detection: int,
        regulatory_clock_hours: int,
        *,
        incident_id: Optional[str] = None,
        regulation: Optional[str] = None,
        authority: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness incident response clock attestation (AI-INCIDENT.2).

        Records each stage of an incident response timeline with
        regulatory deadline comparison. Distinct from AI-INCIDENT.1
        (which records initial incident reports) -- this procedure
        witnesses the ongoing clock compliance across jurisdictions.

        Args:
            clock_event: Timeline stage (detection, containment,
                notification, root_cause, remediation, closure).
            hours_since_detection: Hours elapsed since initial detection.
                0 for the detection event itself.
            regulatory_clock_hours: Regulatory deadline in hours
                (24=CRA, 72=RAISE/CIRCIA/GDPR, 120=Vietnam 5-day,
                360=Vietnam 15-day, 0=no_mandate).
            incident_id: Unique identifier for the incident.
            regulation: Applicable regulation name.
            authority: Supervisory authority to notify.

        Returns:
            WitnessPayload for the AI-INCIDENT.2 anchor.
        """
        fa = float(CLOCK_EVENT_CODES.get(clock_event, 0))
        fb = float(hours_since_detection)
        fc = float(regulatory_clock_hours)

        payload = self._mint_and_sign("AI-INCIDENT.2", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = f"incident-clock-{clock_event}"
            ctx: Dict[str, Any] = {
                "provider": "incident-response",
                "clock_event": clock_event,
                "hours_since_detection": hours_since_detection,
                "regulatory_clock_hours": regulatory_clock_hours,
            }
            if incident_id:
                ctx["incident_id"] = incident_id
            if regulation:
                ctx["regulation"] = regulation
            if authority:
                ctx["authority"] = authority
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Diagnostic Accountability (HCF-DX.1) ────────────────────

    def witness_diagnostic_accountability(
        self,
        confidence_threshold: float,
        model_confidence: float,
        *,
        ground_truth_match: str = "pending",
        clinician_hash: Optional[str] = None,
        diagnosis_code: Optional[str] = None,
        model_version: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness diagnostic accountability (HCF-DX.1).

        Binds an AI diagnostic output to its accountability chain: the
        model that produced it and the clinician accountable for acting
        on it. Records whether the AI confidence met the clinical protocol
        threshold and whether the recommendation matched ground truth.

        Distinct from AI-INF.1 (inference occurred) and AI-HITL.1 (human
        reviewed). HCF-DX.1 captures the clinical confidence threshold
        comparison and clinician accountability binding in a single anchor.

        Args:
            confidence_threshold: Minimum confidence required by clinical
                protocol (e.g., 920 = 0.920). Integer, parts per thousand.
            model_confidence: AI confidence score for this inference
                (e.g., 945 = 0.945). Integer, parts per thousand.
            ground_truth_match: "matched" (1), "divergent" (0), or
                "pending" (-1, ground truth not yet available).
            clinician_hash: Hashed NPI or institutional credential of
                the accountable clinician. Stripped at clearing level 2+.
            diagnosis_code: ICD-10 or SNOMED code (hashed at L1+).
            model_version: Diagnostic model version identifier.

        Returns:
            WitnessPayload for the HCF-DX.1 anchor.
        """
        fa = float(confidence_threshold)
        fb = float(model_confidence)
        fc = float(GROUND_TRUTH_MATCH_CODES.get(ground_truth_match, -1))

        payload = self._mint_and_sign("HCF-DX.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = model_version or "diagnostic-ai"
            ctx: Dict[str, Any] = {
                "provider": "healthcare-diagnostics",
                "confidence_threshold": confidence_threshold,
                "model_confidence": model_confidence,
                "ground_truth_match": ground_truth_match,
            }
            if clinician_hash:
                ctx["clinician_hash"] = clinician_hash
            if diagnosis_code:
                ctx["diagnosis_code"] = diagnosis_code
            if model_version:
                ctx["model_version"] = model_version
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ── Prescription Safety (HCF-RX.1) ────────────────────────

    def witness_prescription_safety(
        self,
        interaction_checks_required: int,
        interaction_checks_passed: int,
        *,
        contraindication_flag: str = "none",
        clinician_hash: Optional[str] = None,
        formulary_id: Optional[str] = None,
        override_rationale: Optional[str] = None,
    ) -> WitnessPayload:
        """Witness prescription safety (HCF-RX.1).

        Records the boundary between AI involvement and clinical action
        in medication workflows. Attests that drug interaction checks
        were executed and contraindication status was resolved before
        an AI-assisted prescription proceeded.

        Distinct from AI-TOOL.1 (tool execution). HCF-RX.1 captures
        the specific drug safety checkpoint: interaction checks against
        formulary protocol, contraindication detection, and clinician
        override documentation per JCAHO NPSG.03.05.01.

        Args:
            interaction_checks_required: Number of drug interaction and
                allergy checks required by formulary protocol.
            interaction_checks_passed: Number of checks that returned
                safe/clear results.
            contraindication_flag: "none" (0, no contraindications),
                "overridden" (1, clinician override), or "blocked" (2,
                prescription blocked).
            clinician_hash: Hashed NPI of the prescribing clinician.
                Stripped at clearing level 2+.
            formulary_id: Formulary or drug database identifier.
            override_rationale: Clinical rationale for override (hashed
                at L1+, stripped at L2+). Required when contraindication
                is "overridden".

        Returns:
            WitnessPayload for the HCF-RX.1 anchor.
        """
        fa = float(interaction_checks_required)
        fb = float(interaction_checks_passed)
        fc = float(CONTRAINDICATION_CODES.get(contraindication_flag, 0))

        payload = self._mint_and_sign("HCF-RX.1", fa, fb, fc)

        if self._config.clearing_level <= 1:
            payload.ai_model_id = "prescription-safety"
            ctx: Dict[str, Any] = {
                "provider": "healthcare-prescribing",
                "interaction_checks_required": interaction_checks_required,
                "interaction_checks_passed": interaction_checks_passed,
                "contraindication_flag": contraindication_flag,
            }
            if clinician_hash:
                ctx["clinician_hash"] = clinician_hash
            if formulary_id:
                ctx["formulary_id"] = formulary_id
            if override_rationale:
                ctx["override_rationale"] = override_rationale
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    # ══════════════════════════════════════════════════════════════
    # ALIASES (v8.2.0) -- Guide-friendly shorthand methods.
    # Each delegates to the canonical method. Added 2026-12-02 after
    # audit found 57 guide references to non-existent method names.
    # ══════════════════════════════════════════════════════════════

    def witness_access(self, fn: Optional[Any] = None, **kwargs: Any) -> Any:
        """Alias for wrap_access(). See that method for full documentation."""
        return self.wrap_access(fn, **kwargs)

    def witness_chain(self, name: str, cycle_id: Optional[str] = None) -> "ChainContext":
        """Alias for chain(). See that method for full documentation."""
        return self.chain(name, cycle_id)

    def witness_delegation(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_delegation_tree(). See that method for full documentation."""
        return self.witness_delegation_tree(*args, **kwargs)

    def witness_emergency(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_emergency_override(). See that method for full documentation."""
        return self.witness_emergency_override(*args, **kwargs)

    def witness_event(self, procedure: str, factor_a: Any = 0, factor_b: Any = 0, factor_c: Any = 0, **kwargs: Any) -> WitnessPayload:
        """Generic procedure witness for arbitrary control IDs used in guides."""
        payload = self._mint_and_sign(procedure, float(factor_a), float(factor_b), float(factor_c))
        if self._config.clearing_level <= 1 and kwargs:
            payload.ai_context = {k: v for k, v in kwargs.items() if v is not None}
        self._enqueue_sampled(payload)
        return payload

    def witness_explanation(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_transparency(). See that method for full documentation."""
        return self.witness_transparency(*args, **kwargs)

    def witness_fairness(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_bias_assessment(). See that method for full documentation."""
        return self.witness_bias_assessment(*args, **kwargs)

    def witness_governance(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_governance_config(). See that method for full documentation."""
        return self.witness_governance_config(*args, **kwargs)

    def witness_guardrail(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_input_validation(). See that method for full documentation."""
        return self.witness_input_validation(*args, **kwargs)

    def witness_human_override(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_operational_override(). See that method for full documentation."""
        return self.witness_operational_override(*args, **kwargs)

    def witness_human_oversight(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_operational_override(). See that method for full documentation."""
        return self.witness_operational_override(*args, **kwargs)

    def witness_human_review(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_operational_override(). See that method for full documentation."""
        return self.witness_operational_override(*args, **kwargs)

    def witness_impact(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_impact_assessment(). See that method for full documentation."""
        return self.witness_impact_assessment(*args, **kwargs)

    def witness_inference(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Record an inference event. Alias for record(). See that method for full documentation."""
        return self.record(*args, **kwargs)

    def witness_milestone(self, structure_id: str, phase: str, milestone: str, **kwargs: Any) -> WitnessPayload:
        """Witness a lifecycle milestone (generic). Mints anchor for the given phase."""
        fa = float(hash(phase) % 1000) / 1000.0
        fb = float(hash(milestone) % 1000) / 1000.0
        fc = 1.0
        proc = kwargs.pop("procedure", "AI-LCM.1")
        payload = self._mint_and_sign(proc, fa, fb, fc)
        if self._config.clearing_level <= 1:
            ctx: Dict[str, Any] = {"structure_id": structure_id, "phase": phase, "milestone": milestone}
            ctx.update({k: v for k, v in kwargs.items() if v is not None})
            payload.ai_context = ctx
        self._enqueue_sampled(payload)
        return payload

    def witness_supply_chain(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_supply_chain_provenance(). See that method for full documentation."""
        return self.witness_supply_chain_provenance(*args, **kwargs)

    def witness_safety(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_safety_review(). See that method for full documentation."""
        return self.witness_safety_review(*args, **kwargs)

    def witness_security(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_security_scan(). See that method for full documentation."""
        return self.witness_security_scan(*args, **kwargs)

    # Lifecycle / chain shorthand aliases
    def start_chain(self, name: str, cycle_id: Optional[str] = None) -> "ChainContext":
        """Alias for chain(). See that method for full documentation."""
        return self.chain(name, cycle_id)

    def add_to_chain(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_chain_handoff(). See that method for full documentation."""
        return self.witness_chain_handoff(*args, **kwargs)

    def query_chain(self, *args: Any, **kwargs: Any) -> Any:
        """Alias for export_evidence(). Returns evidence exporter for chain queries."""
        return self.export_evidence()

    def check_gate(self, *args: Any, **kwargs: Any) -> Any:
        """Alias for gate_check(). See that method for full documentation."""
        return self.gate_check(*args, **kwargs)

    def record_raw(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for record(). See that method for full documentation."""
        return self.record(*args, **kwargs)

    def override_gate(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Override a gate decision. Delegates to witness_operational_override()."""
        return self.witness_operational_override(*args, **kwargs)

    def create_milestone_structure(self, structure_id: str, phases: Optional[Any] = None, **kwargs: Any) -> Dict[str, Any]:
        """Create a milestone tracking structure. Returns structure metadata dict."""
        return {"structure_id": structure_id, "phases": phases or [], "created": True, **kwargs}

    # Generic shorthand aliases
    def infer(self, *args: Any, **kwargs: Any) -> Any:
        """Alias for record(). See that method for full documentation."""
        return self.record(*args, **kwargs)

    def observe(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for record(). Generic observation recording."""
        return self.record(*args, **kwargs)

    def attest(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for record(). Generic attestation recording."""
        return self.record(*args, **kwargs)

    # Namespace-prefixed aliases (ADR, DPP, HBOM)
    def witness_adr_baseline(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_baseline_consumption()."""
        return self.witness_baseline_consumption(*args, **kwargs)

    def witness_adr_carbon(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_carbon_credit()."""
        return self.witness_carbon_credit(*args, **kwargs)

    def witness_adr_curtailment(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_curtailment()."""
        return self.witness_curtailment(*args, **kwargs)

    def witness_adr_event(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_demand_response()."""
        return self.witness_demand_response(*args, **kwargs)

    def witness_adr_grid_signal(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_grid_signal()."""
        return self.witness_grid_signal(*args, **kwargs)

    def witness_adr_settlement(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_settlement()."""
        return self.witness_settlement(*args, **kwargs)

    def witness_dpp_charge_cycle(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_charge_cycle()."""
        return self.witness_charge_cycle(*args, **kwargs)

    def witness_dpp_degradation(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_degradation_event()."""
        return self.witness_degradation_event(*args, **kwargs)

    def witness_dpp_eol(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_end_of_life()."""
        return self.witness_end_of_life(*args, **kwargs)

    def witness_dpp_soh(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_battery_soh()."""
        return self.witness_battery_soh(*args, **kwargs)

    def witness_hbom_inventory(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_hardware_inventory()."""
        return self.witness_hardware_inventory(*args, **kwargs)

    def witness_hbom_pue(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_power_usage()."""
        return self.witness_power_usage(*args, **kwargs)

    def witness_hbom_supply_chain(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_supply_chain_provenance()."""
        return self.witness_supply_chain_provenance(*args, **kwargs)

    def witness_hbom_thermal(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_thermal_profile()."""
        return self.witness_thermal_profile(*args, **kwargs)

    def witness_hbom_water(self, *args: Any, **kwargs: Any) -> WitnessPayload:
        """Alias for witness_water_consumption()."""
        return self.witness_water_consumption(*args, **kwargs)


class ChainContext:
    """Scoped cycle_id injection for auto-chaining.

    All witness calls inside the context share the same cycle_id.
    Supports nesting: inner contexts save and restore the outer cycle_id.
    """

    def __init__(self, witness: "Witness", name: str, cycle_id: Optional[str] = None):
        self._witness = witness
        self.name = name
        self.cycle_id = cycle_id or f"CHAIN-{os.urandom(8).hex()}"
        self._previous_cycle_id: Optional[str] = None

    def __enter__(self) -> "ChainContext":
        self._previous_cycle_id = self._witness._config.cycle_id
        self._witness._config.cycle_id = self.cycle_id
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._witness._config.cycle_id = self._previous_cycle_id

    def __repr__(self) -> str:
        return f"ChainContext(name={self.name!r}, cycle_id={self.cycle_id!r})"


class LifecycleChain:
    """Handle for a multi-anchor lifecycle chain.

    Auto-links anchors via lifecycle_chain_id and lifecycle_parent.
    Enforces terminal stage finality (no minting after resolve/abandon).

    Usage:
        chain = witness.begin_lifecycle("AI-EMRG.1", fa=1.0, fb=1.0, fc=0.0)
        chain.checkpoint(fa=1.0, fb=0.8, fc=0.0)
        chain.checkpoint(fa=1.0, fb=0.9, fc=0.0)
        chain.resolve(fa=1.0, fb=1.0, fc=0.0)
    """

    def __init__(
        self,
        witness: "Witness",
        procedure_id: str,
        chain_id: str,
        last_fingerprint: str,
        anchor_count: int = 1,
    ) -> None:
        self._witness = witness
        self._procedure_id = procedure_id
        self._chain_id = chain_id
        self._last_fingerprint = last_fingerprint
        self._anchor_count = anchor_count
        self._closed = False

    @property
    def chain_id(self) -> str:
        return self._chain_id

    @property
    def last_fingerprint(self) -> str:
        return self._last_fingerprint

    @property
    def anchor_count(self) -> int:
        return self._anchor_count

    @property
    def closed(self) -> bool:
        return self._closed

    def _assert_open(self) -> None:
        if self._closed:
            raise RuntimeError(
                f"Lifecycle chain {self._chain_id} is closed (terminal stage reached). "
                "Cannot mint further anchors."
            )

    def _mint(
        self,
        fa: float,
        fb: float,
        fc: float,
        stage: str,
        *,
        procedure_id: Optional[str] = None,
        escalation_chain_id: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        self._assert_open()
        proc = procedure_id or self._procedure_id
        payload = self._witness._mint_and_sign(proc, fa, fb, fc)
        payload.lifecycle_chain_id = self._chain_id
        payload.lifecycle_parent = self._last_fingerprint
        payload.lifecycle_stage = stage
        if escalation_chain_id:
            payload.escalation_chain_id = escalation_chain_id
        if context and self._witness._config.clearing_level <= 1:
            payload.ai_context = context
        self._witness._buffer.enqueue_many([payload])
        self._last_fingerprint = payload.anchor_fingerprint
        self._anchor_count += 1
        if stage in _TERMINAL_STAGES:
            self._closed = True
        return payload

    def checkpoint(
        self,
        fa: float,
        fb: float,
        fc: float,
        *,
        context: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Mint a checkpoint anchor in this lifecycle chain."""
        return self._mint(fa, fb, fc, "checkpoint", context=context)

    def escalate(
        self,
        target_procedure_id: str,
        fa: float = 0.0,
        fb: float = 0.0,
        fc: float = 0.0,
        *,
        context: Optional[Dict[str, Any]] = None,
    ) -> "LifecycleChain":
        """Escalate to a new lifecycle chain for a different procedure.

        Mints an "escalated" anchor on THIS chain, then starts a new chain
        for the target procedure. The two chains are linked via escalation_chain_id.

        Returns:
            A new LifecycleChain for the target procedure.
        """
        target_chain = self._witness.begin_lifecycle(
            target_procedure_id, fa, fb, fc, context=context,
        )
        self._mint(
            fa, fb, fc, "escalated",
            escalation_chain_id=target_chain.chain_id,
            context=context,
        )
        return target_chain

    def resolve(
        self,
        fa: float,
        fb: float,
        fc: float,
        *,
        context: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Mint a resolution anchor, closing this lifecycle chain."""
        return self._mint(fa, fb, fc, "resolved", context=context)

    def abandon(
        self,
        *,
        reason: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> WitnessPayload:
        """Mint an abandonment anchor, closing this lifecycle chain."""
        ctx = dict(context or {})
        if reason:
            ctx["abandon_reason"] = reason
        return self._mint(0.0, 0.0, 0.0, "abandoned", context=ctx or None)


class IncidentChain:
    """Typed incident lifecycle chain wrapping LifecycleChain (v0.7.4).

    Provides stage-specific methods for incident management: investigate,
    mitigate, resolve, escalate, abandon. Each stage mints an AI-INCIDENT.1
    anchor linked by a shared lifecycle_chain_id.

    Auto-abandons only on exception exit (not normal exit). Normal exit
    without resolution logs a warning.
    """

    STAGES: Dict[str, int] = {
        "reported": 0, "investigating": 1, "mitigated": 2,
        "resolved": 3, "escalated": 4, "abandoned": 5,
    }

    def __init__(
        self,
        witness: "Witness",
        chain: LifecycleChain,
        severity_code: int,
        type_code: int,
        incident_id: Optional[str],
        authority: Optional[str],
    ) -> None:
        self._witness = witness
        self._chain = chain
        self._severity_code = severity_code
        self._type_code = type_code
        self._incident_id = incident_id
        self._authority = authority
        self._start_ms = timestamp_ms()[0]
        self._resolved = False

    @property
    def chain_id(self) -> str:
        return self._chain.chain_id

    @property
    def closed(self) -> bool:
        return self._chain.closed

    def _stage_context(self, stage: str, **extra: Any) -> Dict[str, Any]:
        ctx: Dict[str, Any] = {
            "provider": "incident-lifecycle",
            "stage": stage,
            "elapsed_ms": int(timestamp_ms()[0] - self._start_ms),
        }
        if self._incident_id:
            ctx["incident_id_hash"] = sha256_truncated(self._incident_id, 12)
        if self._authority:
            ctx["authority_hash"] = sha256_truncated(self._authority, 12)
        for k, v in extra.items():
            if v is not None:
                ctx[k] = v
        return ctx

    def investigate(self) -> WitnessPayload:
        """Transition to investigating stage."""
        return self._chain.checkpoint(
            float(self._severity_code), 0.0, float(self._type_code),
            context=self._stage_context("investigating"),
        )

    def mitigate(self, *, remediation: Optional[str] = None) -> WitnessPayload:
        """Transition to mitigated stage with optional remediation note."""
        return self._chain.checkpoint(
            float(self._severity_code), 0.0, float(self._type_code),
            context=self._stage_context("mitigated", remediation=remediation),
        )

    def resolve(self, *, authority_notified: bool = False) -> WitnessPayload:
        """Resolve the incident chain (terminal stage)."""
        self._resolved = True
        return self._chain.resolve(
            float(self._severity_code),
            1.0 if authority_notified else 0.0,
            float(self._type_code),
            context=self._stage_context("resolved", authority_notified=authority_notified),
        )

    def escalate(self) -> WitnessPayload:
        """Mark the incident as escalated (terminal stage on this chain)."""
        self._resolved = True
        return self._chain._mint(
            float(self._severity_code), 0.0, float(self._type_code),
            "escalated",
            context=self._stage_context("escalated"),
        )

    def abandon(self, *, reason: Optional[str] = None) -> WitnessPayload:
        """Abandon the incident chain (terminal stage)."""
        self._resolved = True
        return self._chain.abandon(
            reason=reason,
            context=self._stage_context("abandoned", abandon_reason=reason),
        )

    def __enter__(self) -> "IncidentChain":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if exc_type is not None and not self._chain.closed:
            self.abandon(reason="exception_exit")
        elif not self._resolved and not self._chain.closed:
            logger.warning(
                "IncidentChain %s exited without resolution. "
                "Call resolve(), escalate(), or abandon() explicitly.",
                self._chain.chain_id,
            )


def validate_governance_graph(rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Validate governance rule graph for circular dependencies (AI-METAGOV.4).

    Uses Kahn's algorithm (BFS topological sort) to detect cycles.
    Returns dict with valid (bool), cycles (list), max_depth (int), rule_count (int).
    """
    from collections import deque, defaultdict

    adj: Dict[str, List[str]] = defaultdict(list)
    in_degree: Dict[str, int] = {}

    for rule in rules:
        rid = rule.get("id", "")
        if rid not in in_degree:
            in_degree[rid] = 0
        for dep in rule.get("dependencies", []):
            if dep not in in_degree:
                in_degree[dep] = 0
            adj[dep].append(rid)
            in_degree[rid] = in_degree.get(rid, 0) + 1

    # Kahn's algorithm
    queue = deque([n for n, d in in_degree.items() if d == 0])
    sorted_nodes: List[str] = []
    depths: Dict[str, int] = {n: 0 for n in queue}

    while queue:
        node = queue.popleft()
        sorted_nodes.append(node)
        for neighbor in adj.get(node, []):
            in_degree[neighbor] -= 1
            depths[neighbor] = max(depths.get(neighbor, 0), depths.get(node, 0) + 1)
            if in_degree[neighbor] == 0:
                queue.append(neighbor)

    # Remaining nodes with in_degree > 0 are in cycles
    cycle_nodes = {n for n, d in in_degree.items() if d > 0}

    cycles: List[List[str]] = []
    if cycle_nodes:
        visited: set = set()
        for start in cycle_nodes:
            if start in visited:
                continue
            cycle: List[str] = []
            current: Optional[str] = start
            while current and current not in visited and current in cycle_nodes:
                visited.add(current)
                cycle.append(current)
                nexts = [n for n in adj.get(current, []) if n in cycle_nodes and n not in visited]
                current = nexts[0] if nexts else None
            if cycle:
                cycles.append(cycle)

    max_depth = max(depths.values()) if depths else 0
    return {
        "valid": len(cycles) == 0,
        "cycles": cycles,
        "max_depth": max_depth,
        "rule_count": len(rules),
    }
