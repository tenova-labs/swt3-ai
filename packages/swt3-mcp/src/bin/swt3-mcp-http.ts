#!/usr/bin/env node
/**
 * SWT3 MCP Server -- Streamable HTTP entry point.
 *
 * Serves the full SWT3 MCP server over HTTP for remote MCP clients
 * (Meta Muse, Claude Desktop, custom integrations).
 *
 * Stateless mode: each POST creates a fresh server+transport pair.
 * No session state to hijack. No in-memory state between requests.
 *
 * Zero-config start (demo mode):
 *   npx @tenova/swt3-mcp-http
 *
 * With API key:
 *   SWT3_API_KEY=axm_live_... npx @tenova/swt3-mcp-http
 *
 * Custom port:
 *   SWT3_MCP_PORT=3200 npx @tenova/swt3-mcp-http
 *
 * Bearer token auth (recommended):
 *   SWT3_MCP_TOKEN=mysecret npx @tenova/swt3-mcp-http
 *   curl -H "Authorization: Bearer mysecret" http://127.0.0.1:3100/mcp
 *
 * Browser CORS (opt-in, off by default):
 *   SWT3_MCP_CORS_ORIGIN=http://localhost:5173 npx @tenova/swt3-mcp-http
 *
 * Copyright (c) 2026 Tenable Nova LLC. Apache 2.0. Patent pending.
 */

import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { loadConfig } from "../config.js";
import { createServer } from "../server.js";
import { installShutdownHandlers } from "../shutdown.js";
import { countTools } from "../tool-count.js";

const PORT = parseInt(process.env.SWT3_MCP_PORT || "3100", 10);
const HOST = "127.0.0.1";
const ALLOWED_ORIGIN = process.env.SWT3_MCP_CORS_ORIGIN || null;
const AUTH_TOKEN = process.env.SWT3_MCP_TOKEN || null;

const bundle = loadConfig();
const mcpConfig = bundle.config;

// Tool count for /health, computed once from the server itself (null if counting fails).
let toolCount: Promise<number | null> | undefined;

function setCorsHeaders(res: ServerResponse): void {
  if (!ALLOWED_ORIGIN) return;
  res.setHeader("Access-Control-Allow-Origin", ALLOWED_ORIGIN);
  res.setHeader("Access-Control-Expose-Headers", "mcp-session-id");
}

function checkAuth(req: IncomingMessage, res: ServerResponse): boolean {
  if (!AUTH_TOKEN) return true;
  const header = req.headers.authorization;
  if (header === `Bearer ${AUTH_TOKEN}`) return true;
  res.writeHead(401, { "Content-Type": "application/json" });
  res.end(JSON.stringify({
    jsonrpc: "2.0",
    error: { code: -32000, message: "Unauthorized" },
    id: null,
  }));
  return false;
}

if (mcpConfig.demo) {
  process.stderr.write(
    "swt3-mcp-http: running in demo mode (local-only anchors)\n" +
    "swt3-mcp-http: set SWT3_API_KEY to connect to the ledger\n",
  );
}

const httpServer = createHttpServer(async (req, res) => {
  // CORS preflight (only when an explicit origin is configured)
  if (req.method === "OPTIONS") {
    const headers: Record<string, string> = {
      "Access-Control-Allow-Methods": "POST, GET, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, mcp-session-id",
      "Access-Control-Max-Age": "86400",
    };
    if (ALLOWED_ORIGIN) headers["Access-Control-Allow-Origin"] = ALLOWED_ORIGIN;
    res.writeHead(204, headers);
    res.end();
    return;
  }

  // Health check (no auth required -- status only, no data)
  if (req.method === "GET" && req.url === "/health") {
    toolCount ??= countTools(mcpConfig, bundle).catch(() => null);
    const tools = await toolCount;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ status: "ok", transport: "streamable-http", tools }));
    return;
  }

  // Auth gate for all remaining endpoints
  if (!checkAuth(req, res)) return;

  // MCP endpoint: POST /mcp
  if (req.method === "POST" && (req.url === "/mcp" || req.url === "/")) {
    setCorsHeaders(res);

    const server = createServer(mcpConfig, bundle);

    try {
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined, // stateless
      });

      await server.connect(transport);

      // Parse body
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
      }
      const body = JSON.parse(Buffer.concat(chunks).toString("utf-8"));

      await transport.handleRequest(req, res, body);

      res.on("close", () => {
        transport.close().catch(() => {});
        server.close().catch(() => {});
      });
    } catch (err) {
      if (!res.headersSent) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
          jsonrpc: "2.0",
          error: { code: -32603, message: "Internal server error" },
          id: null,
        }));
      }
      server.close().catch(() => {});
    }
    return;
  }

  // GET /mcp and DELETE /mcp -- method not allowed (stateless mode)
  if ((req.method === "GET" || req.method === "DELETE") && (req.url === "/mcp" || req.url === "/")) {
    res.writeHead(405, { "Content-Type": "application/json" });
    res.end(JSON.stringify({
      jsonrpc: "2.0",
      error: { code: -32000, message: "Method not allowed." },
      id: null,
    }));
    return;
  }

  // 404 for everything else
  res.writeHead(404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: "Not found" }));
});

httpServer.listen(PORT, HOST, () => {
  const cors = ALLOWED_ORIGIN ? `origin=${ALLOWED_ORIGIN}` : "disabled";
  const auth = AUTH_TOKEN ? "bearer token" : "none (set SWT3_MCP_TOKEN)";
  process.stderr.write(
    `swt3-mcp-http: listening on http://${HOST}:${PORT}/mcp\n` +
    `swt3-mcp-http: health check at http://${HOST}:${PORT}/health\n` +
    `swt3-mcp-http: cors=${cors}, auth=${auth}\n`,
  );
});

// Graceful shutdown: stop the Redis reader, then stop accepting connections.
installShutdownHandlers({
  message: "swt3-mcp-http: shutting down...\n",
  close: () => new Promise<void>((resolve) => httpServer.close(() => resolve())),
});
