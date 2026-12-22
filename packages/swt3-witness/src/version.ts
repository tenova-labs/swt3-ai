/**
 * Agent version, read from package.json at runtime so the version the
 * agent reports can never drift from the version it was built and
 * published as. The container image ships package.json at /app, next to
 * dist/, so "../package.json" resolves from both dist/ and src/.
 *
 * Returns "unknown" rather than throwing: a missing or malformed
 * package.json should not crash-loop the DaemonSet, and "unknown" is
 * honest where a stale hardcoded value would not be.
 */

import { readFileSync } from "node:fs";

export function readPackageVersion(
  pkgUrl: URL = new URL("../package.json", import.meta.url),
): string {
  try {
    const pkg = JSON.parse(readFileSync(pkgUrl, "utf-8")) as { version?: unknown };
    return typeof pkg.version === "string" && pkg.version !== "" ? pkg.version : "unknown";
  } catch {
    return "unknown";
  }
}
