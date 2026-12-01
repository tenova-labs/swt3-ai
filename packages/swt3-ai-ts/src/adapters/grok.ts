/**
 * SWT3 AI Witness SDK -- xAI Grok Adapter.
 *
 * Thin wrapper around the OpenAI adapter that tags records with
 * provider="xai". xAI exposes an OpenAI-compatible API
 * (chat.completions.create).
 *
 * Auto-detected by witness.wrap() when the baseURL hostname is
 * "api.x.ai".  Uses strict hostname matching to avoid false positives
 * with other .ai domains (context.ai, matrix.ai, etc.).
 *
 * Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
 */

import { wrapOpenAI } from "./openai.js";
import type { Witness } from "../witness.js";

/**
 * Wrap an OpenAI client pointed at xAI with transparent witnessing.
 *
 * Identical to the OpenAI adapter but tags all InferenceRecords with
 * provider="xai" for accurate lineage tracking.
 */
export function wrapGrok(client: unknown, witness: Witness): unknown {
  return wrapOpenAI(client, witness, "xai");
}

export function isGrokURL(client: unknown): boolean {
  return getBaseURL(client).includes("://api.x.ai");
}

function getBaseURL(client: unknown): string {
  if (client === null || client === undefined) return "";
  const obj = client as Record<string, unknown>;
  const url = obj.baseURL ?? obj.base_url ?? "";
  return String(url);
}
