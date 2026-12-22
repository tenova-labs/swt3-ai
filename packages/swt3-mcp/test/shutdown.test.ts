/**
 * The stdio server ignored SIGTERM and SIGINT up to 8.6.0, because
 * createServer() registered signal listeners that never exited.
 */
import { describe, it, expect, afterEach } from "vitest";
import { installShutdownHandlers } from "../src/shutdown.js";
import { createServer } from "../src/server.js";
import { loadConfig } from "../src/config.js";

const tick = () => new Promise((r) => setTimeout(r, 20));
let uninstall: (() => void) | undefined;

afterEach(() => { uninstall?.(); uninstall = undefined; });

describe("installShutdownHandlers", () => {
  for (const signal of ["SIGTERM", "SIGINT"] as const) {
    it(`${signal} closes then exits 0`, async () => {
      const calls: string[] = [];
      uninstall = installShutdownHandlers({
        close: () => { calls.push("close"); },
        exit: (code) => calls.push(`exit:${code}`),
      });
      process.emit(signal);
      await tick();
      expect(calls).toEqual(["close", "exit:0"]);
    });
  }

  it("a second signal during shutdown forces exit 1", async () => {
    const codes: number[] = [];
    uninstall = installShutdownHandlers({
      close: () => new Promise<void>(() => { /* never resolves */ }),
      exit: (code) => codes.push(code),
    });
    process.emit("SIGTERM");
    process.emit("SIGTERM");
    expect(codes).toEqual([1]);
  });

  it("exits 1 when close exceeds the timeout", async () => {
    const codes: number[] = [];
    uninstall = installShutdownHandlers({
      close: () => new Promise<void>(() => { /* never resolves */ }),
      timeoutMs: 10,
      exit: (code) => codes.push(code),
    });
    process.emit("SIGTERM");
    await new Promise((r) => setTimeout(r, 60));
    expect(codes).toEqual([1]);
  });

  it("exits 1 when close throws", async () => {
    const codes: number[] = [];
    uninstall = installShutdownHandlers({
      close: () => { throw new Error("boom"); },
      exit: (code) => codes.push(code),
    });
    process.emit("SIGINT");
    await tick();
    expect(codes).toEqual([1]);
  });
});

describe("createServer", () => {
  it("registers no signal listeners (it runs once per request in HTTP mode)", () => {
    const before = [process.listenerCount("SIGTERM"), process.listenerCount("SIGINT")];
    const bundle = loadConfig();
    for (let i = 0; i < 3; i++) createServer(bundle.config, bundle);
    expect([process.listenerCount("SIGTERM"), process.listenerCount("SIGINT")]).toEqual(before);
  });
});
