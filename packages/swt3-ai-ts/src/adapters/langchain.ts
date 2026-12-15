/**
 * SWT3 AI Witness SDK -- LangChain.js Callback Handler.
 *
 * Integrates with LangChain.js's callback system to transparently witness
 * every LLM call in a LangChain pipeline. Works with any LangChain.js LLM
 * or ChatModel (OpenAI, Anthropic, Ollama, HuggingFace, etc.).
 *
 * Usage:
 *
 * 1. Global callback (witnesses all LLM calls):
 *    import { createLangChainHandler } from "@tenova/swt3-ai";
 *    import { ChatOpenAI } from "@langchain/openai";
 *
 *    const handler = createLangChainHandler(witness);
 *    const llm = new ChatOpenAI({ model: "gpt-4o", callbacks: [handler] });
 *    const response = await llm.invoke("Hello");
 *
 * 2. Per-call callback:
 *    await llm.invoke("Hello", { callbacks: [handler] });
 *
 * No LangChain import required -- duck-typed against the
 * BaseCallbackHandler interface.
 *
 * Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
 */

import { sha256Truncated } from "../fingerprint.js";
import type { Witness } from "../witness.js";
import type { InferenceRecord, RagChunk } from "../types.js";

/** Internal state tracked per LLM run. */
interface RunState {
  start: number;
  promptHash: string;
  systemPromptHash: string | undefined;
  model: string;
  isChat: boolean;
  isRetriever?: boolean;
  queryHash?: string;
}

/**
 * LangChain.js callback handler that witnesses LLM calls.
 *
 * Implements the LangChain BaseCallbackHandler interface via duck typing
 * (no @langchain/core import required). Captures prompt, response, latency,
 * and token usage from every LLM call for compliance anchoring.
 *
 * Thread-safe: each run_id gets its own state entry.
 */
export class SWT3CallbackHandler {
  private _witness: Witness;
  private _runs: Map<string, RunState> = new Map();

  constructor(witness: Witness) {
    this._witness = witness;
  }

  // -- LangChain callback interface properties --

  get name(): string { return "SWT3CallbackHandler"; }
  get ignoreChain(): boolean { return true; }
  get ignoreAgent(): boolean { return true; }
  get ignoreRetriever(): boolean { return false; }
  get ignoreLLM(): boolean { return false; }

  // -- LLM lifecycle callbacks --

  onLLMStart(
    serialized: Record<string, unknown>,
    prompts: string[],
    runId?: string,
    _parentRunId?: string,
    _tags?: string[],
    _metadata?: Record<string, unknown>,
    _kwargs?: Record<string, unknown>,
  ): void {
    const rid = runId ?? crypto.randomUUID();
    const promptText = prompts.join("\n");
    const modelName = extractModelName(serialized, _kwargs);

    this._runs.set(rid, {
      start: performance.now(),
      promptHash: sha256Truncated(promptText),
      systemPromptHash: undefined,
      model: modelName,
      isChat: false,
    });
  }

  onChatModelStart(
    serialized: Record<string, unknown>,
    messages: unknown[][],
    runId?: string,
    _parentRunId?: string,
    _tags?: string[],
    _metadata?: Record<string, unknown>,
    _kwargs?: Record<string, unknown>,
  ): void {
    const rid = runId ?? crypto.randomUUID();
    const modelName = extractModelName(serialized, _kwargs);
    const [promptText, systemText] = extractChatTexts(messages);

    this._runs.set(rid, {
      start: performance.now(),
      promptHash: sha256Truncated(promptText),
      systemPromptHash: systemText ? sha256Truncated(systemText) : undefined,
      model: modelName,
      isChat: true,
    });
  }

  onLLMEnd(
    response: unknown,
    runId?: string,
  ): void {
    const rid = runId ?? "";
    const state = this._runs.get(rid);
    if (!state) return;
    this._runs.delete(rid);

    const elapsedMs = Math.round(performance.now() - state.start);
    const [responseText, inputTokens, outputTokens] = extractLLMResult(response);
    const responseHash = sha256Truncated(responseText);
    const modelHash = sha256Truncated(state.model);

    const record: InferenceRecord = {
      modelId: state.model,
      modelHash,
      promptHash: state.promptHash,
      responseHash,
      latencyMs: elapsedMs,
      inputTokens,
      outputTokens,
      guardrailsActive: 0,
      guardrailsRequired: 0,
      guardrailPassed: true,
      hasRefusal: false,
      provider: "langchain",
      systemPromptHash: state.systemPromptHash,
      guardrailNames: [],
    };

    this._witness.record(record);
  }

  onLLMError(
    _error: Error,
    runId?: string,
  ): void {
    const rid = runId ?? "";
    this._runs.delete(rid);
  }

  // -- Retriever lifecycle callbacks (auto-witness RAG context) --

  onRetrieverStart(
    _serialized: Record<string, unknown>,
    query: string,
    runId?: string,
  ): void {
    const rid = runId ?? crypto.randomUUID();
    this._runs.set(rid, {
      start: performance.now(),
      promptHash: "",
      systemPromptHash: undefined,
      model: "",
      isChat: false,
      isRetriever: true,
      queryHash: sha256Truncated(query),
    });
  }

  onRetrieverEnd(
    documents: unknown[],
    runId?: string,
  ): void {
    const rid = runId ?? "";
    const state = this._runs.get(rid);
    if (!state || !state.isRetriever) return;
    this._runs.delete(rid);

    const elapsedMs = Math.round(performance.now() - state.start);

    const chunks: RagChunk[] = [];
    for (const doc of documents) {
      const d = doc as Record<string, unknown>;
      const content = (d.pageContent as string) ?? String(doc);
      let sourceId: string | undefined;
      let score: number | undefined;

      const meta = d.metadata as Record<string, unknown> | undefined;
      if (meta) {
        const rawSource = meta.source ?? meta.id;
        if (rawSource !== undefined && rawSource !== null) {
          sourceId = String(rawSource);
        }
        const rawScore = meta.score ?? meta.similarity_score;
        if (rawScore !== undefined && rawScore !== null) {
          const parsed = Number(rawScore);
          if (!Number.isNaN(parsed)) score = parsed;
        }
      }

      chunks.push({
        contentHash: sha256Truncated(content),
        sourceId,
        similarityScore: score,
      });
    }

    this._witness.witnessRagContext({ chunks, retrievalLatencyMs: elapsedMs });
  }

  onRetrieverError(
    _error: Error,
    runId?: string,
  ): void {
    const rid = runId ?? "";
    this._runs.delete(rid);
  }

  // -- No-op callbacks for interface completeness --

  onLLMNewToken(_token: string): void { /* no-op */ }
  onChainStart(): void { /* no-op */ }
  onChainEnd(): void { /* no-op */ }
  onChainError(): void { /* no-op */ }
  onToolStart(): void { /* no-op */ }
  onToolEnd(): void { /* no-op */ }
  onToolError(): void { /* no-op */ }
  onText(): void { /* no-op */ }
  onRetry(): void { /* no-op */ }
}

// -- Extraction helpers --

function extractModelName(
  serialized: Record<string, unknown>,
  kwargs?: Record<string, unknown>,
): string {
  // Try invocation_params first (most reliable)
  const invocation = kwargs?.invocation_params as Record<string, unknown> | undefined;
  if (invocation) {
    const model = invocation.model_name ?? invocation.model;
    if (model) return String(model);
  }

  // Try serialized kwargs
  const serKwargs = serialized.kwargs as Record<string, unknown> | undefined;
  if (serKwargs) {
    const model = serKwargs.model_name ?? serKwargs.model;
    if (model) return String(model);
  }

  // Try serialized id (e.g., ["langchain_openai", "ChatOpenAI"])
  const serId = serialized.id as unknown[];
  if (Array.isArray(serId) && serId.length > 0) {
    return String(serId[serId.length - 1]);
  }

  return "unknown";
}

function extractChatTexts(
  messageBatches: unknown[][],
): [string, string | null] {
  const promptParts: string[] = [];
  const systemParts: string[] = [];

  for (const batch of messageBatches) {
    if (!Array.isArray(batch)) continue;
    for (const msg of batch) {
      let content = "";
      let msgType = "";

      if (msg && typeof msg === "object") {
        const m = msg as Record<string, unknown>;
        if (m.content !== undefined) {
          const raw = m.content;
          if (typeof raw === "string") {
            content = raw;
          } else if (Array.isArray(raw)) {
            content = raw
              .map((p: unknown) =>
                typeof p === "object" && p !== null ? (p as Record<string, unknown>).text ?? "" : String(p),
              )
              .join(" ");
          } else {
            content = raw ? String(raw) : "";
          }
        }
        msgType = String(m.type ?? m.role ?? "");
      }

      if (msgType === "system") {
        systemParts.push(content);
      } else {
        promptParts.push(content);
      }
    }
  }

  const promptText = promptParts.join("\n");
  const systemText = systemParts.length > 0 ? systemParts.join("\n") : null;
  return [promptText, systemText];
}

function extractLLMResult(
  response: unknown,
): [string, number | undefined, number | undefined] {
  let text = "";
  let inputTokens: number | undefined;
  let outputTokens: number | undefined;

  try {
    const r = response as Record<string, unknown>;
    const generations = r.generations as unknown[][] | undefined;
    if (generations && Array.isArray(generations) && generations.length > 0) {
      const firstBatch = generations[0];
      if (Array.isArray(firstBatch) && firstBatch.length > 0) {
        const gen = firstBatch[0] as Record<string, unknown>;
        const message = gen.message as Record<string, unknown> | undefined;
        if (message) {
          text = String(message.content ?? "");
        } else {
          text = String(gen.text ?? "");
        }
      }
    }
  } catch {
    // ignore extraction errors
  }

  try {
    const r = response as Record<string, unknown>;
    const llmOutput = r.llm_output as Record<string, unknown> | undefined;
    if (llmOutput) {
      const usage = llmOutput.token_usage as Record<string, unknown> | undefined;
      if (usage) {
        inputTokens = usage.prompt_tokens as number | undefined;
        outputTokens = usage.completion_tokens as number | undefined;
      }
    }
  } catch {
    // ignore extraction errors
  }

  return [text, inputTokens, outputTokens];
}

/**
 * Factory function: create a LangChain.js callback handler.
 *
 * Usage:
 *   const handler = createLangChainHandler(witness);
 *   const llm = new ChatOpenAI({ callbacks: [handler] });
 */
export function createLangChainHandler(witness: Witness): SWT3CallbackHandler {
  return new SWT3CallbackHandler(witness);
}
