/**
 * Parity checks between the SDK procedure lists and the UCT registry.
 *
 * Runs only in a source checkout where packages/libswt3/uct-registry.json
 * is present; skipped in installed-package contexts.
 */

import { describe, it, expect } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PROCEDURE_CATALOG } from "../src/procedures.js";
import { AI_PROCEDURES } from "../src/types.js";

const REGISTRY_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "libswt3",
  "uct-registry.json",
);

// Infrastructure (INF) procedures are evaluated server-side and are not part
// of the SDK catalog.
const SDK_NAMESPACES = new Set(["AI", "A2A", "FIN", "CON", "HCF", "NHI", "HBOM", "DPP", "ADR"]);

// Retired procedures stay in the registry and AI_PROCEDURES so existing
// anchors remain verifiable, but are not offered in the catalog.
const RETIRED = new Set(["HCF-PRIV.1"]);

// Catalog labels pending alignment with registry titles.
const TITLE_ALIGNMENT_PENDING = new Set([
  "AI-ACC.1", "AI-CHR.1", "AI-ENV.1", "AI-ENV.2", "AI-FAIR.3",
  "AI-GOV.1", "AI-GOV.2", "AI-GOV.3", "AI-GOV.4", "AI-GOV.5",
  "AI-HW.1", "AI-HW.3", "AI-IMPACT.1", "AI-LOG.1", "AI-SAFE.1",
  "AI-SEC.1", "AI-SEC.2", "AI-TRUST.1", "AI-VIO.1",
]);

interface RegistryProcedure {
  title: string;
  namespace: string;
}

const hasRegistry = existsSync(REGISTRY_PATH);
const registry: Record<string, RegistryProcedure> = hasRegistry
  ? JSON.parse(readFileSync(REGISTRY_PATH, "utf-8")).procedures
  : {};

const shortTitle = (title: string): string => title.split(/ \u2014 | - /)[0].trim();

const sdkRegistryIds = new Set(
  Object.entries(registry)
    .filter(([, p]) => SDK_NAMESPACES.has(p.namespace))
    .map(([id]) => id),
);

const missingFrom = (a: Set<string>, b: Set<string>): string[] =>
  [...a].filter((id) => !b.has(id)).sort();

describe.skipIf(!hasRegistry)("catalog / registry parity", () => {
  it("catalog IDs match the registry", () => {
    const catalogIds = new Set(PROCEDURE_CATALOG.map((e) => e.id));
    const offered = new Set([...sdkRegistryIds].filter((id) => !RETIRED.has(id)));
    expect(missingFrom(offered, catalogIds)).toEqual([]);
    expect(missingFrom(catalogIds, offered)).toEqual([]);
  });

  it("retired procedures remain in the registry", () => {
    expect([...RETIRED].filter((id) => !registry[id])).toEqual([]);
  });

  it("catalog has no duplicate IDs", () => {
    const ids = PROCEDURE_CATALOG.map((e) => e.id);
    expect(ids.length).toBe(new Set(ids).size);
  });

  it("AI_PROCEDURES matches the registry", () => {
    const setIds = new Set<string>(AI_PROCEDURES);
    expect(missingFrom(sdkRegistryIds, setIds)).toEqual([]);
    expect(missingFrom(setIds, sdkRegistryIds)).toEqual([]);
  });

  it("catalog names match registry titles", () => {
    const mismatched = PROCEDURE_CATALOG.filter(
      (e) =>
        registry[e.id] &&
        !TITLE_ALIGNMENT_PENDING.has(e.id) &&
        e.name !== shortTitle(registry[e.id].title),
    ).map((e) => [e.id, e.name, shortTitle(registry[e.id].title)]);
    expect(mismatched).toEqual([]);
  });
});
