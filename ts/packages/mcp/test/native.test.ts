import { chmodSync, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { resolveCli, runNative } from "../src/native.js";

const unix = process.platform !== "win32";
const base = realpathSync(mkdtempSync(join(tmpdir(), "demesne-mcp-native-")));

afterAll(() => rmSync(base, { recursive: true, force: true }));

function script(name: string, body: string): string {
  const path = join(base, name);
  mkdirSync(join(path, ".."), { recursive: true });
  writeFileSync(path, `#!/bin/sh\n${body}\n`);
  chmodSync(path, 0o755);
  return path;
}

function project(): string {
  const root = join(base, "project");
  const platform = `@demesne-sh/cli-${process.platform}-${process.arch}`;
  mkdirSync(join(root, "node_modules/@demesne-sh/cli"), { recursive: true });
  writeFileSync(join(root, "node_modules/@demesne-sh/cli/package.json"), JSON.stringify({ name: "@demesne-sh/cli", version: "0.0.0" }));
  mkdirSync(join(root, "node_modules", platform), { recursive: true });
  writeFileSync(join(root, "node_modules", platform, "package.json"), JSON.stringify({ name: platform, version: "0.0.0" }));
  script(`project/node_modules/${platform}/bin/demesne`, "echo packaged");
  writeFileSync(join(root, "server.js"), "");
  return pathToFileURL(join(root, "server.js")).href;
}

describe.skipIf(!unix)("resolveCli", () => {
  const from = project();
  const onPath = script("path/demesne", "echo on-path");

  it("takes DEMESNE_CLI first, then @demesne-sh/cli's platform binary, then PATH", () => {
    const PATH = join(base, "path");
    expect(resolveCli({ DEMESNE_CLI: "/opt/demesne", PATH }, from)).toEqual({ path: "/opt/demesne", source: "DEMESNE_CLI" });
    expect(resolveCli({ PATH }, from)).toEqual({ path: join(base, `project/node_modules/@demesne-sh/cli-${process.platform}-${process.arch}/bin/demesne`), source: "@demesne-sh/cli" });
    expect(resolveCli({ PATH }, pathToFileURL(join(base, "elsewhere.js")).href)).toEqual({ path: onPath, source: "PATH" });
    expect(resolveCli({ PATH: join(base, "empty") }, pathToFileURL(join(base, "elsewhere.js")).href)).toBeUndefined();
  });

  it("makes a relative DEMESNE_CLI absolute, so the spec directory as cwd cannot change it", () => {
    expect(resolveCli({ DEMESNE_CLI: "./bin/demesne" }, from)?.path).toBe(join(process.cwd(), "bin/demesne"));
    expect(resolveCli({ DEMESNE_CLI: "demesne" }, from)?.path).toBe("demesne");
  });
});

describe.skipIf(!unix)("runNative", () => {
  const request = { env: { PATH: process.env["PATH"] ?? "" }, timeoutMs: 10_000, maxOutputBytes: 1_000_000 };

  it("writes the spec files under their own paths, passes attachments by flag, and removes them after", async () => {
    const cli = script("show.sh", 'pwd; cat nested/a.demesne; for a in "$@"; do echo "arg $a"; done; cat "${2#--claims=}"');
    const out = await runNative({ ...request, cli, args: ["explain"], files: [{ path: "nested/a.demesne", text: "spec text\n" }], attachments: [{ flag: "claims", name: "claims.json", text: '{"sub":"x"}' }] });
    expect(out.code).toBe(0);
    const [cwd, ...rest] = out.stdout.trim().split("\n");
    expect(rest[0]).toBe("spec text");
    expect(rest[1]).toBe("arg explain");
    expect(rest[2]).toMatch(/^arg --claims=.*claims\.json$/);
    expect(rest[3]).toBe('{"sub":"x"}');
    expect(existsSync(cwd ?? "")).toBe(false);
  });

  it("passes arguments without a shell", async () => {
    const cli = script("args.sh", 'for a in "$@"; do echo "[$a]"; done');
    const out = await runNative({ ...request, cli, args: ["$(touch pwned)", "a b", "; echo hi"], files: [] });
    expect(out.stdout).toBe("[$(touch pwned)]\n[a b]\n[; echo hi]\n");
  });

  it("stops a CLI that runs past the timeout", async () => {
    const cli = script("slow.sh", "sleep 5");
    const started = Date.now();
    const out = await runNative({ ...request, cli, args: [], files: [], timeoutMs: 200 });
    expect(Date.now() - started).toBeLessThan(4000);
    expect(out.failure).toBe("the demesne CLI did not finish within 200 ms and was stopped");
  });

  it("stops a CLI when the request is cancelled", async () => {
    const cli = script("cancelled.sh", "sleep 5");
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 100);
    const started = Date.now();
    const out = await runNative({ ...request, cli, args: [], files: [], signal: controller.signal });
    expect(Date.now() - started).toBeLessThan(4000);
    expect(out.failure).toBe("the request was cancelled, and the demesne CLI was stopped");
  });

  it("stops a CLI that writes past the output cap", async () => {
    const cli = script("loud.sh", "while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done");
    const out = await runNative({ ...request, cli, args: [], files: [], maxOutputBytes: 10_000 });
    expect(out.failure).toBe("the demesne CLI wrote more than 10000 bytes and was stopped");
    expect(out.stdout.length).toBeLessThan(200_000);
  });

  it("reports a CLI that cannot start", async () => {
    const out = await runNative({ ...request, cli: join(base, "absent"), args: [], files: [] });
    expect(out.code).toBeNull();
    expect(out.failure).toContain("could not start");
  });
});
