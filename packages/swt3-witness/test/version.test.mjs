import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { readPackageVersion } from "../dist/version.js";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf-8"));

test("reports the package.json version by default", () => {
  assert.equal(readPackageVersion(), pkg.version);
});

test("returns 'unknown' when package.json is missing", () => {
  const dir = mkdtempSync(join(tmpdir(), "swt3-witness-version-"));
  assert.equal(readPackageVersion(pathToFileURL(join(dir, "package.json"))), "unknown");
});

test("returns 'unknown' when version is absent or malformed", () => {
  const dir = mkdtempSync(join(tmpdir(), "swt3-witness-version-"));
  const file = join(dir, "package.json");
  writeFileSync(file, JSON.stringify({ name: "x" }));
  assert.equal(readPackageVersion(pathToFileURL(file)), "unknown");
  writeFileSync(file, "{not json");
  assert.equal(readPackageVersion(pathToFileURL(file)), "unknown");
});
