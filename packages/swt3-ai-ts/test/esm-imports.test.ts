/**
 * ESM import guard.
 *
 * Vitest resolves extensionless relative imports and supplies a global
 * `require`, so the rest of the suite can pass while the published package
 * fails in plain Node.js. Both shipped in 8.3.0-8.6.0:
 *   - src/task.ts imported "./fingerprint" instead of "./fingerprint.js",
 *     so `import "@tenova/swt3-ai"` threw ERR_MODULE_NOT_FOUND;
 *   - src/witness.ts, gate.ts and exporters/otel.ts called `require()`,
 *     which does not exist in an ES module, so local mode, beginTask(),
 *     hashModelFile() and others threw ReferenceError.
 *
 * These tests check the package the way a user loads it:
 *   1. Static rules over src/.
 *   2. Compile src/ with tsc into a scratch folder inside the package, then
 *      drive it from a separate plain `node` process (no Vitest resolver,
 *      no injected require).
 */

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const PKG_ROOT = fileURLToPath(new URL("..", import.meta.url));
const SRC = join(PKG_ROOT, "src");
const REQUIRE_SHIM = /const require = createRequire\(import\.meta\.url\)/;

function tsFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return name === "data" ? [] : tsFiles(p);
    return p.endsWith(".ts") && !p.endsWith(".d.ts") ? [p] : [];
  });
}

/** Source lines with comments stripped well enough for these rules. */
function codeLines(file: string): string[] {
  return readFileSync(file, "utf-8")
    .replace(/\/\*[\s\S]*?\*\//g, (block) => block.replace(/[^\n]/g, " "))
    .split("\n")
    .map((line) => line.replace(/(^|[^:"'`])\/\/.*$/, "$1"));
}

describe("ESM import guard: static rules", () => {
  it("every relative import in src/ has an explicit .js or .json extension", () => {
    // import ... from "./x" | export ... from "./x" | import("./x") | import "./x"
    const spec = /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+)["'](\.{1,2}\/[^"']+)["']/g;
    const offenders: string[] = [];
    for (const file of tsFiles(SRC)) {
      codeLines(file).forEach((line, i) => {
        for (const m of line.matchAll(spec)) {
          if (!/\.(js|json)$/.test(m[1])) offenders.push(`${relative(PKG_ROOT, file)}:${i + 1}  ${m[1]}`);
        }
      });
    }
    expect(offenders, `Relative imports missing .js:\n${offenders.join("\n")}`).toEqual([]);
  });

  it("require() is only used in files that define it with createRequire, and never for relative paths", () => {
    const offenders: string[] = [];
    for (const file of tsFiles(SRC)) {
      const lines = codeLines(file);
      const hasShim = REQUIRE_SHIM.test(lines.join("\n"));
      lines.forEach((line, i) => {
        for (const m of line.matchAll(/(?<![\w.$])require\(\s*["']([^"']+)["']/g)) {
          const where = `${relative(PKG_ROOT, file)}:${i + 1}  require("${m[1]}")`;
          if (m[1].startsWith(".")) offenders.push(`${where}  (relative: use a static import)`);
          else if (!hasShim) offenders.push(`${where}  (file has no createRequire shim)`);
        }
      });
    }
    expect(offenders, `Unsafe require() calls:\n${offenders.join("\n")}`).toEqual([]);
  });
});

describe("ESM import guard: compiled package in plain Node.js", () => {
  let outDir = "";
  let results: Record<string, string> = {};

  beforeAll(() => {
    // Inside the package so bare imports resolve through its node_modules.
    outDir = mkdtempSync(join(PKG_ROOT, ".esm-check-"));
    execFileSync(join(PKG_ROOT, "node_modules", ".bin", "tsc"), ["--outDir", outDir], {
      cwd: PKG_ROOT,
      stdio: "pipe",
    });
    cpSync(join(SRC, "data"), join(outDir, "data"), { recursive: true });
    writeFileSync(join(outDir, "package.json"), JSON.stringify({ type: "module" }));
    const workDir = mkdtempSync(join(outDir, "work-"));
    writeFileSync(join(workDir, "model.bin"), "weights");
    writeFileSync(join(workDir, "swt3-gate.yml"), "version: 1\nname: esm-check\n");

    // Each scenario reports "ok" or the error it threw. Remote calls use an
    // unroutable endpoint; nothing here needs the network to succeed.
    const script = `
      const m = await import(${JSON.stringify(join(outDir, "index.js"))});
      const out = {};
      const remote = () => new m.Witness({ endpoint: "http://127.0.0.1:9", apiKey: "axm_esm_check", tenantId: "ESM" });
      const run = async (name, fn) => {
        try { await fn(); out[name] = "ok"; }
        catch (e) { out[name] = (e && e.constructor ? e.constructor.name : "Error") + ": " + (e && e.message); }
      };
      await run("import", async () => { if (typeof m.Witness !== "function") throw new Error("no Witness export"); });
      await run("crosswalk data", async () => { const fw = m.crosswalkFrameworks(); if (!fw || Object.keys(fw).length === 0) throw new Error("empty"); });
      await run("local mode constructor", async () => { new m.Witness({}); });
      await run("hashModelFile", async () => { m.Witness.hashModelFile(${JSON.stringify(join(workDir, "model.bin"))}); });
      await run("beginTask", async () => { remote().beginTask("esm-check"); });
      await run("task", async () => { await remote().task("esm-check", {}, async () => {}); });
      await run("sampling below 1.0", async () => {
        const w = new m.Witness({ endpoint: "http://127.0.0.1:9", apiKey: "axm_esm_check", tenantId: "ESM", samplingRate: 0.5 });
        w._shouldWitness("esm-check-input", "AI-INF.1");
      });
      await run("loadGateConfig yaml", async () => {
        try { m.loadGateConfig(${JSON.stringify(join(workDir, "swt3-gate.yml"))}); }
        catch (e) { if (/YAML parser required/.test(e.message)) throw e; }
      });
      await run("witnessOrchestrationTopology", async () => { remote().witnessOrchestrationTopology({ topology: "hierarchical", agentCount: 3 }); });
      await run("witnessContextWindow", async () => { remote().witnessContextWindow({ tokensBefore: 1000, tokensAfter: 800 }); });
      await run("exportEvidence", async () => { remote().exportEvidence(); });
      console.log("ESM_RESULTS " + JSON.stringify(out));
    `;
    const stdout = execFileSync(process.execPath, ["--input-type=module", "-e", script], {
      cwd: workDir,
      encoding: "utf-8",
    });
    const line = stdout.split("\n").find((l) => l.startsWith("ESM_RESULTS "));
    results = JSON.parse(line!.slice("ESM_RESULTS ".length));
  }, 180_000);

  afterAll(() => {
    if (outDir) rmSync(outDir, { recursive: true, force: true });
  });

  const scenarios = [
    "import",
    "crosswalk data",
    "local mode constructor",
    "hashModelFile",
    "beginTask",
    "task",
    "sampling below 1.0",
    "loadGateConfig yaml",
    "witnessOrchestrationTopology",
    "witnessContextWindow",
    "exportEvidence",
  ];
  for (const name of scenarios) {
    it(`${name} works without Vitest's resolver or require`, () => {
      expect(results[name]).toBe("ok");
    });
  }
});
