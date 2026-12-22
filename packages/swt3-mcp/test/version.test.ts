/**
 * Version strings must come from package.json, never a literal. Hardcoded
 * versions drifted for many releases (banners, MCP serverInfo, and evidence
 * metadata reported 0.5.2, 0.6.1 and 0.7.9 while the package was 8.x).
 */
import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { PACKAGE_VERSION } from "../src/version.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const pkgVersion = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf-8")).version;

function tsFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) return n === "data" ? [] : tsFiles(p);
    return p.endsWith(".ts") && !p.endsWith(".d.ts") ? [p] : [];
  });
}

describe("package version", () => {
  it("PACKAGE_VERSION matches package.json", () => {
    expect(PACKAGE_VERSION).toBe(pkgVersion);
  });

  it("no hardcoded version literal is assigned to a version field in src/", () => {
    // VERSION = "1.2.3" | version: "1.2.3" | sdkVersion: "1.2.3" (protocolVersion etc. excluded)
    const pattern = /\b(VERSION\s*=|version\s*:|sdkVersion\s*:)\s*["'`]\d+\.\d+\.\d+["'`]/;
    const offenders: string[] = [];
    for (const file of tsFiles(join(ROOT, "src"))) {
      readFileSync(file, "utf-8").split("\n").forEach((line, i) => {
        if (pattern.test(line)) offenders.push(`${relative(ROOT, file)}:${i + 1}  ${line.trim()}`);
      });
    }
    expect(offenders, `Hardcoded versions:\n${offenders.join("\n")}`).toEqual([]);
  });
});
