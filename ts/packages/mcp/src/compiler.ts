import { createRequire } from "node:module";

export interface SpecFile {
  readonly path: string;
  readonly text: string;
}

export interface RunOutput {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

export interface Diagnostic {
  readonly severity: "error" | "warning";
  readonly file: string | null;
  readonly line: number | null;
  readonly message: string;
}

interface WasmRun {
  readonly code: number;
  readonly stdout: Uint8Array;
  readonly stderr: Uint8Array;
  free(): void;
}

interface WasmCompiler {
  run(args: string[], paths: string[], blob: Uint8Array, lengths: Uint32Array): WasmRun;
  diagnostics_files(names: string[], sources: string[]): string;
  version(): string;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let loaded: WasmCompiler | undefined;

function compiler(): WasmCompiler {
  if (loaded === undefined) {
    try {
      loaded = createRequire(import.meta.url)("../wasm/demesne_wasm.js") as WasmCompiler;
    } catch (error) {
      throw new Error(`the WebAssembly compiler is missing: run \`pnpm build:wasm\` in ts/packages/mcp (${String(error)})`);
    }
  }
  return loaded;
}

export function run(args: readonly string[], files: readonly SpecFile[]): RunOutput {
  const chunks = files.map((file) => encoder.encode(file.text));
  const lengths = Uint32Array.from(chunks, (chunk) => chunk.length);
  const blob = new Uint8Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) {
    blob.set(chunk, offset);
    offset += chunk.length;
  }
  const result = compiler().run([...args], files.map((file) => file.path), blob, lengths);
  try {
    return { code: result.code, stdout: decoder.decode(result.stdout), stderr: decoder.decode(result.stderr) };
  } finally {
    result.free();
  }
}

export function diagnostics(files: readonly SpecFile[]): Diagnostic[] {
  const found = JSON.parse(compiler().diagnostics_files(files.map((file) => file.path), files.map((file) => file.text))) as Diagnostic[];
  return found.map((d) => ({ severity: d.severity, file: d.file ?? null, line: d.line ?? null, message: d.message }));
}

export function version(): string {
  return compiler().version();
}
