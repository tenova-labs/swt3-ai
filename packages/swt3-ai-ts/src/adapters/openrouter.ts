/**
 * SWT3 AI Witness SDK -- OpenRouter Adapter.
 *
 * Thin wrapper around the OpenAI adapter that tags records with
 * provider="openrouter". OpenRouter uses an OpenAI-compatible API
 * (chat.completions.create).
 *
 * Auto-detected by witness.wrap() when the baseURL contains
 * "api.openrouter.ai".
 *
 * Limitation: OpenRouter routing metadata (x-model, x-provider
 * response headers) is NOT auto-extracted.  The OpenAI SDK does
 * not expose HTTP response headers.  Users who need AI-ROUTE.2
 * witnessing should call witness.witnessRoutingDecision() manually.
 *
 * Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
 */

import { wrapOpenAI } from "./openai.js";
import type { Witness } from "../witness.js";

/**
 * Wrap an OpenAI client pointed at OpenRouter with transparent witnessing.
 *
 * Identical to the OpenAI adapter but tags all InferenceRecords with
 * provider="openrouter" for accurate lineage tracking.
 */
export function wrapOpenRouter(client: unknown, witness: Witness): unknown {
  return wrapOpenAI(client, witness, "openrouter");
}

export function isOpenRouterURL(client: unknown): boolean {
  return getBaseURL(client).includes("://api.openrouter.ai");
}

function getBaseURL(client: unknown): string {
  if (client === null || client === undefined) return "";
  const obj = client as Record<string, unknown>;
  const url = obj.baseURL ?? obj.base_url ?? "";
  return String(url);
}
