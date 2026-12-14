import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { afterEach } from "vitest";
import { type ServerOptions, createServer } from "../src/server.js";

export const FIXTURES = new URL("./fixtures/", import.meta.url);

export function fixture(path: string): { path: string; text: string } {
  return { path, text: readFileSync(new URL(path, FIXTURES), "utf8") };
}

const open: Client[] = [];

afterEach(async () => {
  await Promise.all(open.splice(0).map((client) => client.close()));
});

export async function connect(options: ServerOptions = {}): Promise<Client> {
  const server = createServer({ env: offline(), docsDir: fileURLToPath(new URL("./fixtures/docs/", import.meta.url)), ...options });
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "demesne-mcp-test", version: "0.0.0" });
  await Promise.all([server.connect(serverSide), client.connect(clientSide)]);
  open.push(client);
  return client;
}

export async function call(client: Client, name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  return (await client.callTool({ name, arguments: args })) as CallToolResult;
}

export function text(result: CallToolResult): string {
  const first = result.content[0];
  return first !== undefined && first.type === "text" ? first.text : "";
}

export function offline(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  delete env["DEMESNE_DATABASE_URL"];
  return env;
}
