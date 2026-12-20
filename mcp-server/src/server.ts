import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { LjClient } from "./client.js";
import { registerTools, type ToolOptions } from "./tools.js";

export const VERSION = "0.3.0";

export function createServer(lj: LjClient, opts: ToolOptions = {}): McpServer {
  const server = new McpServer({ name: "linearjeph", version: VERSION });
  registerTools(server, lj, opts);
  return server;
}
