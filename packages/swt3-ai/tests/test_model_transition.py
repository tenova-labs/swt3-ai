"""Tests for witness_model_transition() (AI-DECOM.1 + AI-RECOMM.1, v8.7)."""

import hashlib
import json
import os
from unittest.mock import MagicMock, patch

import pytest

from swt3_ai import ModelTransitionReceipt, MODEL_TRANSITION_REASONS
from swt3_ai.witness import Witness, DISPOSAL_METHOD_CODES, RECOMMISSION_TYPE_CODES

VECTORS_PATH = os.path.join(os.path.dirname(__file__), "..", "test-vectors.json")


def _w(clearing_level=1, tenant_id="TEST", **kwargs) -> Witness:
    w = Witness(
        endpoint="https://test.example.com",
        api_key="axm_test_key",
        tenant_id=tenant_id,
        clearing_level=clearing_level,
        **kwargs,
    )
    w._buffer = MagicMock()
    return w


def _transition(w, **overrides):
    args = dict(
        dependencies_mapped=12,
        dependencies_resolved=12,
        checks_required=8,
        checks_passed=8,
    )
    args.update(overrides)
    return w.witness_model_transition("model-a-2025", "model-b-2026", **args)


class TestAnchors:
    def test_returns_receipt_with_two_anchors_in_order(self):
        r = _transition(_w())
        assert isinstance(r, ModelTransitionReceipt)
        assert r.decommission.procedure_id == "AI-DECOM.1"
        assert r.recommission.procedure_id == "AI-RECOMM.1"
        assert r.from_model == "model-a-2025"
        assert r.to_model == "model-b-2026"

    def test_enqueued_together_in_order(self):
        w = _w()
        r = _transition(w)
        w._buffer.enqueue_many.assert_called_once()
        (batch,), _ = w._buffer.enqueue_many.call_args
        assert batch == [r.decommission, r.recommission]

    def test_factors_match_mapping(self):
        r = _transition(_w(), validation_mode="shadow_mode")
        d, c = r.decommission, r.recommission
        assert (d.factor_a, d.factor_b, d.factor_c) == (12, 12, DISPOSAL_METHOD_CODES["transferred"])
        assert DISPOSAL_METHOD_CODES["transferred"] == 3
        assert (c.factor_a, c.factor_b, c.factor_c) == (8, 8, RECOMMISSION_TYPE_CODES["shadow_mode"])

    @pytest.mark.parametrize("mode,code", [("full_validation", 0), ("shadow_mode", 1), ("limited_scope", 2)])
    def test_validation_mode_codes(self, mode, code):
        r = _transition(_w(), validation_mode=mode)
        assert r.recommission.factor_c == code

    def test_incomplete_migration_records_fail_shape_without_raising(self):
        r = _transition(_w(), dependencies_resolved=9, checks_passed=5)
        assert r.decommission.factor_b < r.decommission.factor_a
        assert r.recommission.factor_b < r.recommission.factor_a


class TestCycleId:
    def test_both_anchors_share_generated_cycle_id(self):
        r = _transition(_w())
        assert r.cycle_id.startswith("CHAIN-")
        assert len(r.cycle_id) == len("CHAIN-") + 16
        assert r.decommission.cycle_id == r.cycle_id
        assert r.recommission.cycle_id == r.cycle_id

    def test_explicit_cycle_id_is_honored(self):
        r = _transition(_w(), cycle_id="CYCLE-MIGRATION-42")
        assert r.cycle_id == "CYCLE-MIGRATION-42"
        assert r.decommission.cycle_id == "CYCLE-MIGRATION-42"
        assert r.recommission.cycle_id == "CYCLE-MIGRATION-42"

    def test_joins_open_chain(self):
        w = _w()
        with w.chain("quarterly-model-refresh") as ctx:
            r = _transition(w)
        assert r.cycle_id == ctx.cycle_id
        assert r.decommission.cycle_id == ctx.cycle_id

    def test_previous_cycle_id_restored(self):
        w = _w()
        assert w._config.cycle_id is None
        _transition(w, cycle_id="CYCLE-X")
        assert w._config.cycle_id is None
        with w.chain("outer", cycle_id="OUTER") as _:
            _transition(w, cycle_id="INNER")
            assert w._config.cycle_id == "OUTER"

    def test_distinct_calls_get_distinct_cycle_ids(self):
        w = _w()
        assert _transition(w).cycle_id != _transition(w).cycle_id


class TestValidation:
    def test_invalid_validation_mode_raises(self):
        w = _w()
        with pytest.raises(ValueError, match="validation_mode"):
            _transition(w, validation_mode="yolo")
        w._buffer.enqueue_many.assert_not_called()

    def test_invalid_reason_raises(self):
        w = _w()
        with pytest.raises(ValueError, match="reason"):
            _transition(w, reason="vibes")
        w._buffer.enqueue_many.assert_not_called()

    def test_all_reasons_accepted(self):
        assert MODEL_TRANSITION_REASONS == ("provider_retirement", "upgrade", "cost", "performance", "other")
        w = _w()
        for reason in MODEL_TRANSITION_REASONS:
            r = _transition(w, reason=reason)
            assert r.decommission.ai_context["decommission_reason"] == reason


class TestClearing:
    @pytest.mark.parametrize("level", [0, 1])
    def test_context_present_at_levels_0_and_1(self, level):
        r = _transition(_w(clearing_level=level), reason="upgrade", validation_mode="limited_scope")
        for p in (r.decommission, r.recommission):
            assert p.ai_context["from_model"] == "model-a-2025"
            assert p.ai_context["to_model"] == "model-b-2026"
            assert p.ai_context["reason"] == "upgrade"
            assert p.ai_context["validation_mode"] == "limited_scope"
        assert r.decommission.ai_model_id == "model-a-2025"
        assert r.recommission.ai_model_id == "model-b-2026"
        assert r.decommission.ai_context["disposal_method"] == "transferred"
        assert r.recommission.ai_context["recommission_type"] == "limited_scope"

    @pytest.mark.parametrize("level", [2, 3])
    def test_context_stripped_at_levels_2_and_3(self, level):
        r = _transition(_w(clearing_level=level))
        for p in (r.decommission, r.recommission):
            assert p.ai_context is None
            assert p.ai_model_id is None


class TestSampling:
    def test_pair_never_split_by_sampling(self):
        w = _w(sampling_rate=0.01)
        for _ in range(50):
            _transition(w)
        assert w._buffer.enqueue_many.call_count == 50
        for (batch,), _ in w._buffer.enqueue_many.call_args_list:
            assert [p.procedure_id for p in batch] == ["AI-DECOM.1", "AI-RECOMM.1"]


class TestExistingMethodsUnchanged:
    def test_witness_decommission_still_enqueues_single_payload(self):
        w = _w()
        p = w.witness_decommission(3, 2, "archived", system_id="legacy")
        assert p.procedure_id == "AI-DECOM.1"
        assert (p.factor_a, p.factor_b, p.factor_c) == (3, 2, 0)
        assert p.ai_context == {"provider": "decommission-lifecycle", "disposal_method": "archived"}
        w._buffer.enqueue_many.assert_called_once_with([p])

    def test_witness_recommission_still_enqueues_single_payload(self):
        w = _w()
        p = w.witness_recommission(4, 4, "shadow_mode", outage_duration_hours=1.5)
        assert (p.factor_a, p.factor_b, p.factor_c) == (4, 4, 1)
        assert p.ai_context["outage_duration_hours"] == 1.5
        w._buffer.enqueue_many.assert_called_once_with([p])


class TestCrossLanguageVectors:
    def _vectors(self):
        with open(VECTORS_PATH) as f:
            tv = json.load(f)
        return [v for v in tv["fingerprint_vectors"] if 95 <= v["id"] <= 98]

    def test_vectors_present(self):
        vs = self._vectors()
        assert [v["procedure_id"] for v in vs] == ["AI-DECOM.1", "AI-DECOM.1", "AI-RECOMM.1", "AI-RECOMM.1"]

    def test_vectors_match_formula(self):
        for v in self._vectors():
            raw = f"WITNESS:{v['tenant_id']}:{v['procedure_id']}:{v['factor_a']}:{v['factor_b']}:{v['factor_c']}:{v['fingerprint_timestamp_ms']}"
            assert hashlib.sha256(raw.encode()).hexdigest()[:12] == v["expected_fingerprint"]

    def test_sdk_reproduces_vectors(self):
        vs = {v["id"]: v for v in self._vectors()}
        cases = [
            # (decom vector, recomm vector, kwargs)
            (95, 97, dict(dependencies_resolved=12, checks_passed=8, validation_mode="shadow_mode")),
            (96, 98, dict(dependencies_resolved=9, checks_passed=5, validation_mode="limited_scope")),
        ]
        for d_id, r_id, kw in cases:
            d, r = vs[d_id], vs[r_id]
            ts = iter([(d["fingerprint_timestamp_ms"], d["fingerprint_timestamp_ms"] // 1000),
                       (r["fingerprint_timestamp_ms"], r["fingerprint_timestamp_ms"] // 1000)])
            w = _w(tenant_id="ENCLAVE_PROD")
            with patch("swt3_ai.witness.timestamp_ms", side_effect=lambda: next(ts)):
                receipt = _transition(w, **kw)
            assert receipt.decommission.anchor_fingerprint == d["expected_fingerprint"]
            assert receipt.recommission.anchor_fingerprint == r["expected_fingerprint"]
