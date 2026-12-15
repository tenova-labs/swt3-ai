/**
 * SWT3 AI Witness SDK -- Fireworks AI Adapter.
 *
 * Thin wrapper around the OpenAI adapter that tags records with
 * provider="fireworks". Fireworks exposes an OpenAI-compatible API
 * (chat.completions.create).
 *
 * Auto-detected by witness.wrap() when the baseURL contains
 * "fireworks.ai".
 *
 * Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
 */

import { wrapOpenAI } from "./openai.js";
import type { Witness } from "../witness.js";

/**
 * Wrap an OpenAI client pointed at Fireworks AI with transparent witnessing.
 *
 * Identical to the OpenAI adapter but tags all InferenceRecords with
 * provider="fireworks" for accurate lineage tracking.
 */
export function wrapFireworks(client: unknown, witness: Witness): unknown {
  return wrapOpenAI(client, witness, "fireworks");
}

export function isFireworksURL(client: unknown): boolean {
  return getBaseURL(client).includes("fireworks.ai");
}

function getBaseURL(client: unknown): string {
  if (client === null || client === undefined) return "";
  const obj = client as Record<string, unknown>;
  const url = obj.baseURL ?? obj.base_url ?? "";
  return String(url);
}
