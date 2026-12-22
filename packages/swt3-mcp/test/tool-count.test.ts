/**
 * The HTTP /health endpoint reported a hardcoded tool count (82) that drifted
 * from the tools the server actually registers.
 */
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { countTools } from "../src/tool-count.js";
import { loadConfig } from "../src/config.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

describe("countTools", () => {
  it("matches the number of registerTool calls in server.ts", async () => {
    const src = readFileSync(`${ROOT}src/server.ts`, "utf-8");
    const registered = new Set([...src.matchAll(/registerTool\(\s*"([a-z0-9_]+)"/g)].map((m) => m[1]));
    const bundle = loadConfig();
    expect(await countTools(bundle.config, bundle)).toBe(registered.size);
  });

  it("the HTTP entry point has no hardcoded tool count", () => {
    const src = readFileSync(`${ROOT}src/bin/swt3-mcp-http.ts`, "utf-8");
    expect(src).not.toMatch(/tools:\s*\d+/);
  });
});
