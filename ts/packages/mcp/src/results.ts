import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

export function success(text: string, structured: Record<string, unknown>): CallToolResult {
  return { content: [{ type: "text", text }], structuredContent: structured };
}

export function failure(text: string): CallToolResult {
  return { content: [{ type: "text", text }], isError: true };
}

export function lines(text: string): string[] {
  return text.split("\n").filter((line) => line.trim() !== "");
}

export function stripPrefix(line: string): string {
  return line.startsWith("demesne: ") ? line.slice("demesne: ".length) : line;
}

export function warningsOf(stderr: string): string[] {
  return lines(stderr)
    .filter((line) => line.startsWith("warning: "))
    .map((line) => line.slice("warning: ".length));
}

export function errorsOf(stderr: string): string {
  return stderr
    .split("\n")
    .filter((line) => !line.startsWith("warning: "))
    .map(stripPrefix)
    .join("\n")
    .trim();
}
