/**
 * Count the tools a server built from this config actually exposes, by asking
 * it over an in-memory MCP connection (tools/list). The HTTP /health endpoint
 * reported a hardcoded count that drifted from the real one.
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { McpConfig, McpConfigBundle } from "./config.js";
import { createServer } from "./server.js";
import { PACKAGE_VERSION } from "./version.js";

export async function countTools(config: McpConfig, bundle?: McpConfigBundle): Promise<number> {
  const server = createServer(config, bundle);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "swt3-mcp-tool-count", version: PACKAGE_VERSION });
  try {
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    let count = 0;
    let cursor: string | undefined;
    do {
      const page = await client.listTools(cursor ? { cursor } : undefined);
      count += page.tools.length;
      cursor = page.nextCursor;
    } while (cursor);
    return count;
  } finally {
    await client.close();
    await server.close();
  }
}
