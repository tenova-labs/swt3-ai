/**
 * Published dependencies must be registry versions. 0.6.0-8.6.0 shipped
 * "@tenova/swt3-ai": "file:../swt3-ai-ts", which only resolves inside this
 * repo; every clean install (including `npx @tenova/swt3-mcp`) crashed at
 * startup with "Cannot find package '@tenova/swt3-ai'".
 */
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf-8"));

describe("published dependencies", () => {
  it("uses no local path specs (file:, link:, workspace:, portal:)", () => {
    const deps = { ...pkg.dependencies, ...pkg.optionalDependencies, ...pkg.peerDependencies };
    const local = Object.entries(deps).filter(([, v]) => /^(file|link|workspace|portal):/.test(String(v)));
    expect(local).toEqual([]);
  });

  it("depends on a caret range of the SDK in its own major line", () => {
    const spec: string = pkg.dependencies["@tenova/swt3-ai"];
    expect(spec).toMatch(/^\^\d+\.\d+\.\d+$/);
    expect(spec.slice(1).split(".")[0]).toBe(pkg.version.split(".")[0]);
  });

  it("guards npm publish against local dependency specs", () => {
    expect(pkg.scripts.prepublishOnly).toMatch(/Refusing to publish/);
  });
});
