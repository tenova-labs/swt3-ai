/**
 * SWT3 AI Witness SDK -- LiteLLM Proxy Adapter.
 *
 * Thin wrapper around the OpenAI adapter for developers pointing an
 * OpenAI client at a LiteLLM Proxy instance. Tags records with
 * provider="litellm_proxy" for accurate lineage tracking.
 *
 * NOT auto-detected by witness.wrap() (LiteLLM's default port 4000
 * is too generic). Use wrapLiteLLMProxy() explicitly.
 *
 * Usage:
 *   import OpenAI from "openai";
 *   import { Witness } from "@tenova/swt3-ai";
 *
 *   const witness = new Witness({ ... });
 *   const client = new OpenAI({
 *     baseURL: "http://localhost:4000/v1",
 *     apiKey: "sk-...",
 *   });
 *   const witnessed = witness.wrapLiteLLMProxy(client);
 *
 * Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
 */

import { wrapOpenAI } from "./openai.js";
import type { Witness } from "../witness.js";

export function wrapLiteLLMProxy(client: unknown, witness: Witness): unknown {
  return wrapOpenAI(client, witness, "litellm_proxy");
}
