/**
 * Tests for witnessModelTransition() (AI-DECOM.1 + AI-RECOMM.1, v8.7).
 */
import { describe, it, expect, vi } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Witness, DISPOSAL_METHOD_CODES, RECOMMISSION_TYPE_CODES, MODEL_TRANSITION_REASONS } from "../src/witness.js";
import { mintFingerprint } from "../src/fingerprint.js";
import type { WitnessPayload } from "../src/types.js";

function w(opts: Record<string, unknown> = {}) {
  const witness = new Witness({
    endpoint: "https://test.example.com",
    apiKey: "axm_test_key",
    tenantId: "TEST",
    clearingLevel: 1,
    disableFlush: true,
    ...opts,
  });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const enqueue = vi.spyOn((witness as any).buffer, "enqueueMany").mockImplementation(() => {});
  return { witness, enqueue };
}

function transition(witness: Witness, overrides: Record<string, unknown> = {}) {
  return witness.witnessModelTransition({
    fromModel: "model-a-2025",
    toModel: "model-b-2026",
    dependenciesMapped: 12,
    dependenciesResolved: 12,
    checksRequired: 8,
    checksPassed: 8,
    ...overrides,
  });
}

describe("witnessModelTransition: anchors", () => {
  it("returns a receipt with AI-DECOM.1 then AI-RECOMM.1", () => {
    const r = transition(w().witness);
    expect(r.decommission.procedure_id).toBe("AI-DECOM.1");
    expect(r.recommission.procedure_id).toBe("AI-RECOMM.1");
    expect(r.fromModel).toBe("model-a-2025");
    expect(r.toModel).toBe("model-b-2026");
  });

  it("enqueues both anchors together, in order", () => {
    const { witness, enqueue } = w();
    const r = transition(witness);
    expect(enqueue).toHaveBeenCalledTimes(1);
    expect(enqueue.mock.calls[0][0]).toEqual([r.decommission, r.recommission]);
  });

  it("records factors per the mapping", () => {
    const r = transition(w().witness, { validationMode: "shadow_mode" });
    expect(DISPOSAL_METHOD_CODES.transferred).toBe(3);
    expect([r.decommission.factor_a, r.decommission.factor_b, r.decommission.factor_c]).toEqual([12, 12, 3]);
    expect([r.recommission.factor_a, r.recommission.factor_b, r.recommission.factor_c])
      .toEqual([8, 8, RECOMMISSION_TYPE_CODES.shadow_mode]);
  });

  it.each([["full_validation", 0], ["shadow_mode", 1], ["limited_scope", 2]])(
    "maps validationMode %s to %i", (mode, code) => {
      expect(transition(w().witness, { validationMode: mode }).recommission.factor_c).toBe(code);
    },
  );

  it("records an incomplete migration without throwing", () => {
    const r = transition(w().witness, { dependenciesResolved: 9, checksPassed: 5 });
    expect(r.decommission.factor_b).toBeLessThan(r.decommission.factor_a);
    expect(r.recommission.factor_b).toBeLessThan(r.recommission.factor_a);
  });
});

describe("witnessModelTransition: cycle ID", () => {
  it("shares a generated cycle ID across both anchors", () => {
    const r = transition(w().witness);
    expect(r.cycleId).toMatch(/^CHAIN-[0-9a-f]{16}$/);
    expect(r.decommission.cycle_id).toBe(r.cycleId);
    expect(r.recommission.cycle_id).toBe(r.cycleId);
  });

  it("honors an explicit cycle ID", () => {
    const r = transition(w().witness, { cycleId: "CYCLE-MIGRATION-42" });
    expect(r.cycleId).toBe("CYCLE-MIGRATION-42");
    expect(r.decommission.cycle_id).toBe("CYCLE-MIGRATION-42");
    expect(r.recommission.cycle_id).toBe("CYCLE-MIGRATION-42");
  });

  it("joins an open chain", async () => {
    const { witness } = w();
    let chainId = "";
    const r = await witness.chain("quarterly-model-refresh", async (ctx) => {
      chainId = ctx.cycleId;
      return transition(witness);
    });
    expect(r.cycleId).toBe(chainId);
    expect(r.decommission.cycle_id).toBe(chainId);
  });

  it("restores the previous cycle ID", async () => {
    const { witness } = w();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const cfg = (witness as any).config;
    expect(cfg.cycleId).toBeUndefined();
    transition(witness, { cycleId: "CYCLE-X" });
    expect(cfg.cycleId).toBeUndefined();
    await witness.chain("outer", async () => {
      transition(witness, { cycleId: "INNER" });
      expect(cfg.cycleId).toBe("OUTER");
    }, { cycleId: "OUTER" });
  });

  it("gives distinct calls distinct cycle IDs", () => {
    const { witness } = w();
    expect(transition(witness).cycleId).not.toBe(transition(witness).cycleId);
  });
});

describe("witnessModelTransition: validation", () => {
  it("rejects an unknown validationMode", () => {
    const { witness, enqueue } = w();
    expect(() => transition(witness, { validationMode: "yolo" })).toThrow(/validationMode/);
    expect(enqueue).not.toHaveBeenCalled();
  });

  it("rejects an unknown reason", () => {
    const { witness, enqueue } = w();
    expect(() => transition(witness, { reason: "vibes" })).toThrow(/reason/);
    expect(enqueue).not.toHaveBeenCalled();
  });

  it("accepts every documented reason", () => {
    expect([...MODEL_TRANSITION_REASONS]).toEqual(["provider_retirement", "upgrade", "cost", "performance", "other"]);
    const { witness } = w();
    for (const reason of MODEL_TRANSITION_REASONS) {
      expect(transition(witness, { reason }).decommission.ai_context!.decommission_reason).toBe(reason);
    }
  });
});

describe("witnessModelTransition: clearing", () => {
  it.each([0, 1])("includes transition context at level %i", (level) => {
    const r = transition(w({ clearingLevel: level }).witness, { reason: "upgrade", validationMode: "limited_scope" });
    for (const p of [r.decommission, r.recommission]) {
      expect(p.ai_context).toMatchObject({
        from_model: "model-a-2025",
        to_model: "model-b-2026",
        reason: "upgrade",
        validation_mode: "limited_scope",
      });
    }
    expect(r.decommission.ai_model_id).toBe("model-a-2025");
    expect(r.recommission.ai_model_id).toBe("model-b-2026");
    expect(r.decommission.ai_context!.disposal_method).toBe("transferred");
    expect(r.recommission.ai_context!.recommission_type).toBe("limited_scope");
  });

  it.each([2, 3])("strips context at level %i", (level) => {
    const r = transition(w({ clearingLevel: level }).witness);
    for (const p of [r.decommission, r.recommission]) {
      expect(p.ai_context).toBeUndefined();
      expect(p.ai_model_id).toBeUndefined();
    }
  });
});

describe("witnessModelTransition: sampling", () => {
  it("never splits the pair under sampling", () => {
    const { witness, enqueue } = w({ samplingRate: 0.01 });
    for (let i = 0; i < 50; i++) transition(witness);
    expect(enqueue).toHaveBeenCalledTimes(50);
    for (const [batch] of enqueue.mock.calls) {
      expect((batch as WitnessPayload[]).map((p) => p.procedure_id)).toEqual(["AI-DECOM.1", "AI-RECOMM.1"]);
    }
  });
});

describe("existing decommission/recommission methods unchanged", () => {
  it("witnessDecommission enqueues a single payload", () => {
    const { witness, enqueue } = w();
    const p = witness.witnessDecommission({ dependenciesMapped: 3, dependenciesResolved: 2, systemId: "legacy" });
    expect([p.factor_a, p.factor_b, p.factor_c]).toEqual([3, 2, 0]);
    expect(p.ai_context).toEqual({ provider: "decommission-lifecycle", disposal_method: "archived" });
    expect(enqueue).toHaveBeenCalledWith([p]);
  });

  it("witnessRecommission enqueues a single payload", () => {
    const { witness, enqueue } = w();
    const p = witness.witnessRecommission({ checksRequired: 4, checksPassed: 4, recommissionType: "shadow_mode", outageDurationHours: 1.5 });
    expect([p.factor_a, p.factor_b, p.factor_c]).toEqual([4, 4, 1]);
    expect(p.ai_context!.outage_duration_hours).toBe(1.5);
    expect(enqueue).toHaveBeenCalledWith([p]);
  });
});

describe("witnessModelTransition: cross-language vectors", () => {
  // Canonical vector file shared with the Python SDK.
  const vectorsPath = join(__dirname, "..", "..", "swt3-ai", "test-vectors.json");
  const data = JSON.parse(readFileSync(vectorsPath, "utf-8"));
  const vectors = data.fingerprint_vectors.filter((v: { id: number }) => v.id >= 95 && v.id <= 98);

  it("has the four model-transition vectors", () => {
    expect(vectors.map((v: { procedure_id: string }) => v.procedure_id))
      .toEqual(["AI-DECOM.1", "AI-DECOM.1", "AI-RECOMM.1", "AI-RECOMM.1"]);
  });

  it("TS mintFingerprint reproduces every vector", () => {
    for (const v of vectors) {
      expect(mintFingerprint(v.tenant_id, v.procedure_id, v.factor_a, v.factor_b, v.factor_c, v.fingerprint_timestamp_ms))
        .toBe(v.expected_fingerprint);
    }
  });

  it("SDK anchors are minted with the same formula", () => {
    const r = transition(w({ tenantId: "ENCLAVE_PROD" }).witness, { dependenciesResolved: 9, checksPassed: 5, validationMode: "limited_scope" });
    for (const p of [r.decommission, r.recommission]) {
      expect(p.anchor_fingerprint).toBe(
        mintFingerprint("ENCLAVE_PROD", p.procedure_id, p.factor_a, p.factor_b, p.factor_c, p.fingerprint_timestamp_ms),
      );
    }
  });
});
