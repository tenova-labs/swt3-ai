/**
 * SWT3 AI Witness SDK -- HuggingFace TGI Adapter.
 *
 * Thin wrapper around the OpenAI adapter that tags records with
 * provider="tgi". TGI uses an OpenAI-compatible API at
 * http://localhost:8080/v1.
 *
 * NOT auto-detected by witness.wrap() (port 8080 too generic).
 * Use wrapTgi() explicitly.
 *
 * Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
 */

import { wrapOpenAI } from "./openai.js";
import type { Witness } from "../witness.js";

export function wrapTgi(client: unknown, witness: Witness): unknown {
  return wrapOpenAI(client, witness, "tgi");
}
