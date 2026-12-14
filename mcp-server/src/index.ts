#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ApiError, LjClient } from "./client.js";
import { createServer } from "./server.js";

async function main(): Promise<void> {
  const lj = new LjClient({ apiKey: process.env.LJ_API_KEY ?? "", baseUrl: process.env.LJ_BASE_URL });
  const readOnly = ["1", "true", "yes"].includes((process.env.LJ_MCP_READ_ONLY ?? "").toLowerCase());
  await createServer(lj, { readOnly }).connect(new StdioServerTransport());
  // stdout carries the protocol; log only to stderr and never include the key.
  console.error(`linearjeph MCP server ready${readOnly ? " (read-only)" : ""}`);
}

main().catch((e) => {
  console.error(e instanceof ApiError ? e.message : `Failed to start: ${(e as Error).message}`);
  process.exit(1);
});
