/**
 * Process shutdown for the CLI entry points.
 *
 * Signal handlers belong to the entry points, never to createServer():
 * registering a SIGTERM/SIGINT listener replaces Node's default exit, so a
 * listener that does not exit leaves the process running. Up to 8.6.0,
 * createServer() registered such listeners, so the stdio server ignored
 * SIGTERM and Ctrl+C, and the HTTP server added two listeners per request.
 */
import { stopRedisReader } from "./redis-reader.js";

export interface ShutdownOptions {
  /** Close the transport or listening server. Runs after the Redis reader stops. */
  close?: () => Promise<void> | void;
  /** Written to stderr when shutdown starts. */
  message?: string;
  /** Force exit with code 1 if shutdown takes longer than this. Default 5000. */
  timeoutMs?: number;
  /** Injected for tests. Default process.exit. */
  exit?: (code: number) => void;
}

const SIGNALS = ["SIGTERM", "SIGINT"] as const;

/**
 * Install SIGTERM and SIGINT handlers that stop background work and exit.
 * A second signal during shutdown forces an immediate exit.
 * Returns a function that removes the handlers.
 */
export function installShutdownHandlers(opts: ShutdownOptions = {}): () => void {
  const exit = opts.exit ?? ((code: number) => process.exit(code));
  const timeoutMs = opts.timeoutMs ?? 5000;
  let shuttingDown = false;

  const handler = (): void => {
    if (shuttingDown) {
      exit(1);
      return;
    }
    shuttingDown = true;
    if (opts.message) process.stderr.write(opts.message);

    const timer = setTimeout(() => exit(1), timeoutMs);
    timer.unref();

    (async () => {
      await stopRedisReader();
      await opts.close?.();
    })().then(
      () => { clearTimeout(timer); exit(0); },
      () => { clearTimeout(timer); exit(1); },
    );
  };

  for (const s of SIGNALS) process.on(s, handler);
  return () => { for (const s of SIGNALS) process.off(s, handler); };
}
