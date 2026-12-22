/**
 * Package version, read from package.json at runtime so banners, server
 * metadata, and evidence exports always report the version that is actually
 * installed. A hardcoded string here drifted for many releases (it said 0.6.1
 * and 0.7.9 while the package was 8.x). package.json is always shipped with
 * the package, one level above dist/ (and above src/ during tests).
 */

import { readFileSync } from "node:fs";

function readVersion(): string {
  try {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf-8")) as { version?: unknown };
    return typeof pkg.version === "string" && pkg.version !== "" ? pkg.version : "unknown";
  } catch {
    return "unknown";
  }
}

export const PACKAGE_VERSION: string = readVersion();
