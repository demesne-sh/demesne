#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "./server.js";

try {
  await createServer().connect(new StdioServerTransport());
} catch (error) {
  process.stderr.write(`demesne-mcp: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
}
