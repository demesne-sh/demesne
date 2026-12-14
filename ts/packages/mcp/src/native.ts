import { spawn } from "node:child_process";
import { accessSync, constants } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve as resolvePath } from "node:path";
import type { SpecFile } from "./compiler.js";

export const CLI_VARIABLE = "DEMESNE_CLI";
export const CLI_PACKAGE = "@demesne-sh/cli";

export type CliSource = "DEMESNE_CLI" | "@demesne-sh/cli" | "PATH";

export interface ResolvedCli {
  readonly path: string;
  readonly source: CliSource;
}

export interface NativeRequest {
  readonly cli: string;
  readonly args: readonly string[];
  readonly files: readonly SpecFile[];
  readonly attachments?: readonly { readonly flag: string; readonly name: string; readonly text: string }[];
  readonly env: NodeJS.ProcessEnv;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
  readonly signal?: AbortSignal;
}

export interface NativeResult {
  readonly code: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly failure: string | null;
}

const PLATFORM_PACKAGES: Readonly<Record<string, string>> = {
  "darwin-arm64": "@demesne-sh/cli-darwin-arm64",
  "darwin-x64": "@demesne-sh/cli-darwin-x64",
  "linux-arm64": "@demesne-sh/cli-linux-arm64",
  "linux-x64": "@demesne-sh/cli-linux-x64",
  "win32-x64": "@demesne-sh/cli-win32-x64",
};

function executable(path: string): boolean {
  try {
    accessSync(path, process.platform === "win32" ? constants.F_OK : constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function binaryName(): string {
  return process.platform === "win32" ? "demesne.exe" : "demesne";
}

function fromPackage(from: string): string | undefined {
  try {
    const manifest = createRequire(from).resolve(`${CLI_PACKAGE}/package.json`);
    const platform = PLATFORM_PACKAGES[`${process.platform}-${process.arch}`];
    if (platform === undefined) {
      return undefined;
    }
    const native = createRequire(manifest).resolve(`${platform}/package.json`);
    const path = join(dirname(native), "bin", binaryName());
    return executable(path) ? path : undefined;
  } catch {
    return undefined;
  }
}

function fromPath(env: NodeJS.ProcessEnv): string | undefined {
  const dirs = (env["PATH"] ?? "").split(delimiter).filter((dir) => dir !== "");
  for (const dir of dirs) {
    const path = join(dir, binaryName());
    if (executable(path)) {
      return path;
    }
  }
  return undefined;
}

export function resolveCli(env: NodeJS.ProcessEnv, from: string = import.meta.url): ResolvedCli | undefined {
  const explicit = env[CLI_VARIABLE];
  if (explicit !== undefined && explicit !== "") {
    return { path: /[/\\]/.test(explicit) ? resolvePath(explicit) : explicit, source: "DEMESNE_CLI" };
  }
  const packaged = fromPackage(from);
  if (packaged !== undefined) {
    return { path: packaged, source: "@demesne-sh/cli" };
  }
  const found = fromPath(env);
  return found === undefined ? undefined : { path: found, source: "PATH" };
}

export const CLI_MISSING = `the native demesne CLI was not found: set ${CLI_VARIABLE} to its path, install ${CLI_PACKAGE} beside @demesne-sh/mcp, or put demesne on PATH`;

class Capped {
  private readonly chunks: Buffer[] = [];
  size = 0;

  push(chunk: Buffer): void {
    this.chunks.push(chunk);
    this.size += chunk.length;
  }

  text(): string {
    return Buffer.concat(this.chunks).toString("utf8");
  }
}

export async function runNative(request: NativeRequest): Promise<NativeResult> {
  const root = await mkdtemp(join(tmpdir(), "demesne-mcp-"));
  try {
    const specDir = join(root, "spec");
    await mkdir(specDir);
    for (const file of request.files) {
      const target = join(specDir, ...file.path.split("/"));
      await mkdir(dirname(target), { recursive: true });
      await writeFile(target, file.text);
    }
    const flags: string[] = [];
    for (const attachment of request.attachments ?? []) {
      const target = join(root, attachment.name);
      await writeFile(target, attachment.text);
      flags.push(`--${attachment.flag}=${target}`);
    }
    return await spawnCli(request.cli, [...request.args, ...flags], specDir, request);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

function spawnCli(cli: string, args: readonly string[], cwd: string, request: NativeRequest): Promise<NativeResult> {
  return new Promise((resolve) => {
    const stdout = new Capped();
    const stderr = new Capped();
    let failure: string | null = null;
    const group = process.platform !== "win32";
    const child = spawn(cli, args, { cwd, env: request.env, stdio: ["ignore", "pipe", "pipe"], shell: false, windowsHide: true, detached: group });
    const stop = (why: string) => {
      if (failure !== null) {
        return;
      }
      failure = why;
      try {
        if (group && child.pid !== undefined) {
          process.kill(-child.pid, "SIGKILL");
        } else {
          child.kill("SIGKILL");
        }
      } catch {
        child.kill("SIGKILL");
      }
      child.stdout.destroy();
      child.stderr.destroy();
    };
    const timer = setTimeout(() => stop(`the demesne CLI did not finish within ${request.timeoutMs} ms and was stopped`), request.timeoutMs);
    const collect = (into: Capped) => (chunk: Buffer) => {
      if (failure !== null) {
        return;
      }
      into.push(chunk);
      if (stdout.size + stderr.size > request.maxOutputBytes) {
        stop(`the demesne CLI wrote more than ${request.maxOutputBytes} bytes and was stopped`);
      }
    };
    const cancel = () => stop("the request was cancelled, and the demesne CLI was stopped");
    request.signal?.addEventListener("abort", cancel, { once: true });
    if (request.signal?.aborted === true) {
      cancel();
    }
    child.stdout.on("data", collect(stdout));
    child.stderr.on("data", collect(stderr));
    child.on("error", (error) => {
      clearTimeout(timer);
      request.signal?.removeEventListener("abort", cancel);
      resolve({ code: null, stdout: "", stderr: "", failure: `the demesne CLI at ${cli} could not start: ${error.message}` });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      request.signal?.removeEventListener("abort", cancel);
      resolve({ code, stdout: stdout.text(), stderr: stderr.text(), failure });
    });
  });
}
