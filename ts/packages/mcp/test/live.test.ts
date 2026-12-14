import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { run } from "../src/compiler.js";
import { type LiveConfig, liveEnv, runLive } from "../src/live-tools.js";
import { runNative } from "../src/native.js";
import { call, connect, fixture, offline, text } from "./helpers.js";

const REPO = fileURLToPath(new URL("../../../../", import.meta.url));
const SECRET = "sup3r-secret-value";

function nativeCli(): string | undefined {
  const explicit = process.env["DEMESNE_CLI"];
  if (explicit !== undefined && explicit !== "") {
    return explicit;
  }
  return ["target/debug/demesne", "target/release/demesne"].map((p) => join(REPO, p)).find((p) => existsSync(p));
}

function onPath(bin: string): boolean {
  try {
    execFileSync(bin, ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function local(dsn: string): boolean {
  const host = /^postgres(?:ql)?:\/\/(?:[^@/?#]*@)?([^/?#]*)/i.exec(dsn)?.[1] ?? /(?:^|\s)host\s*=\s*'?([^'\s]*)/.exec(dsn)?.[1] ?? "";
  return host.split(",").every((h) => h === "" || h.startsWith("/") || /^(localhost|127\.[\d.]+|\[?::1\]?)(:\d+)?$/.test(h));
}

function withDatabase(dsn: string, name: string): string {
  if (/^postgres(?:ql)?:\/\//i.test(dsn)) {
    const mark = dsn.indexOf("?");
    return mark < 0 ? `${dsn}?dbname=${name}` : `${dsn.slice(0, mark + 1)}dbname=${name}&${dsn.slice(mark + 1)}`;
  }
  return `${dsn} dbname=${name}`;
}

function withPassword(dsn: string): string {
  return /^postgres(?:ql)?:\/\//i.test(dsn) ? dsn : `${dsn} password=${SECRET}`;
}

function hostile(dsn: string): string {
  if (/^postgres(?:ql)?:\/\//i.test(dsn)) {
    const mark = dsn.indexOf("?");
    const query = "default_transaction_read_only=off&target_session_attrs=read-write&options=-c%20default_transaction_read_only%3Doff";
    return mark < 0 ? `${dsn}?${query}` : `${dsn.slice(0, mark + 1)}${query}&${dsn.slice(mark + 1)}`;
  }
  return `${dsn} default_transaction_read_only=off target_session_attrs=read-write options='-c default_transaction_read_only=off'`;
}

interface Database {
  readonly dsn: string;
  stop(): void;
}

function psql(dsn: string, sql: string): void {
  execFileSync("psql", [dsn, "-v", "ON_ERROR_STOP=1", "-q", "-X"], { input: sql, stdio: ["pipe", "ignore", "pipe"] });
}

function database(): Database | undefined {
  const url = process.env["DEMESNE_PG_URL"];
  if (url !== undefined && url !== "" && local(url) && onPath("psql")) {
    const name = `demesne_mcp_${process.pid}_${Date.now()}`;
    psql(url, `CREATE DATABASE ${name};`);
    return { dsn: withDatabase(url, name), stop: () => psql(url, `DROP DATABASE IF EXISTS ${name} WITH (FORCE);`) };
  }
  if (!onPath("initdb") || !onPath("pg_ctl") || !onPath("psql")) {
    if (process.env["DEMESNE_REQUIRE_PG"]) {
      throw new Error("DEMESNE_REQUIRE_PG is set, but neither a local DEMESNE_PG_URL nor initdb, pg_ctl and psql are available");
    }
    return undefined;
  }
  const base = mkdtempSync(join(tmpdir(), "demesne-mcp-pg-"));
  const data = join(base, "data");
  const socket = join(base, "sock");
  mkdirSync(socket);
  execFileSync("initdb", ["-D", data, "-U", "postgres", "--auth=trust", "-E", "UTF8"], { stdio: "ignore" });
  execFileSync("pg_ctl", ["-D", data, "-l", join(base, "log"), "-o", `-c listen_addresses='' -c unix_socket_directories='${socket}'`, "-w", "start"], { stdio: "ignore" });
  return {
    dsn: `host=${socket} user=postgres dbname=postgres`,
    stop() {
      try {
        execFileSync("pg_ctl", ["-D", data, "-w", "stop"], { stdio: "ignore" });
      } finally {
        rmSync(base, { recursive: true, force: true });
      }
    },
  };
}

const SCHEMA = `
DO $$ BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
CREATE TABLE tenants (id text PRIMARY KEY, name text);
CREATE TABLE notes (id text PRIMARY KEY, tenant_id text NOT NULL REFERENCES tenants(id), author_id text, reader_id text, body text);
CREATE TABLE folders (id text PRIMARY KEY, tenant_id text REFERENCES tenants(id), title text);
CREATE TABLE members (id text PRIMARY KEY, tenant_id text REFERENCES tenants(id), user_id text);
INSERT INTO tenants VALUES ('t1', 'one'), ('t2', 'two');
INSERT INTO notes VALUES ('n1', 't1', 'ann', 'bob', 'hello'), ('n2', 't1', 'cat', NULL, 'private'), ('n3', 't2', 'ann', NULL, 'elsewhere');
GRANT SELECT ON notes TO authenticated;
`;

const cli = nativeCli();
if (cli === undefined && process.env["DEMESNE_REQUIRE_PG"]) {
  throw new Error("DEMESNE_REQUIRE_PG is set, but no native CLI was found: set DEMESNE_CLI, or run cargo build -p demesne-cli");
}
const db = cli === undefined ? undefined : database();
const files = [fixture("note.demesne")];

describe.skipIf(db === undefined)("live tools against Postgres", () => {
  const dsn = withPassword(db?.dsn ?? "");
  const env = { ...offline(), DEMESNE_DATABASE_URL: dsn, DEMESNE_CLI: cli ?? "" };
  const config: LiveConfig = { dsn, cli: { path: cli ?? "", source: "DEMESNE_CLI" }, env, timeoutMs: 60_000, maxOutputBytes: 4_194_304 };
  const seen: string[] = [];
  const tool = async (name: string, args: Record<string, unknown>) => {
    const result = await call(await connect({ env }), name, args);
    seen.push(JSON.stringify(result));
    return result;
  };

  beforeAll(() => {
    psql(db?.dsn ?? "", SCHEMA);
    const emitted = run(["emit", "note.demesne"], files);
    expect(emitted.code).toBe(0);
    psql(db?.dsn ?? "", emitted.stdout);
  });

  afterAll(() => db?.stop());

  it("registers the read-only live tools, and not diff", async () => {
    const names = (await (await connect({ env })).listTools()).tools.map((t) => t.name).sort();
    expect(names).toEqual(["check_spec", "emit_spec", "explain_read", "inspect_spec", "introspect_schema", "scaffold_spec", "table_coverage", "validate_spec", "version"]);
    const version = await tool("version", {});
    expect(version.structuredContent).toMatchObject({ liveTools: true, readOnlySettings: ["default_transaction_read_only=on", "target_session_attrs=read-only"] });
    expect((version.structuredContent as { cli: { version: string | null } }).cli.version).toMatch(/^\d+\.\d+\.\d+/);
  });

  it("refuses a write on every connection the live tools open, however the DSN is written", async () => {
    for (const given of [dsn, hostile(dsn)]) {
      const refused = await runLive({ ...config, dsn: given }, ["diff", "note.demesne"], files);
      expect(refused.code, refused.stderr).toBe(1);
      expect(refused.stderr).toContain("cannot execute CREATE TABLE in a read-only transaction (SQLSTATE 25006)");
    }
    const writable = await runNative({ cli: cli ?? "", args: ["diff", "note.demesne"], files, env: { ...liveEnv(config), DATABASE_URL: dsn }, timeoutMs: 60_000, maxOutputBytes: 1_000_000 });
    expect(writable.code, writable.stderr).toBe(0);
    expect(writable.stdout).toContain("in sync: 2 policies");
  });

  it("summarises the schema", async () => {
    const result = await tool("introspect_schema", {});
    expect(result.structuredContent).toEqual({ tables: 4, columns: 13, foreignKeys: 3 });
  });

  it("scaffolds a starter spec", async () => {
    const result = await tool("scaffold_spec", {});
    expect(result.isError, text(result)).toBeFalsy();
    expect((result.structuredContent as { spec: string }).spec).toContain("notes");
  });

  it("lists the tables no object governs", async () => {
    const result = await tool("table_coverage", { files });
    expect(result.structuredContent).toMatchObject({ governed: 1, referenced: 0, ungoverned: ["folders", "members", "tenants"] });
  });

  it("checks the spec against the live schema, and reports a DANGER without failing the call", async () => {
    const clean = await tool("check_spec", { files });
    expect(clean.isError).toBeFalsy();
    expect(clean.structuredContent).toMatchObject({ passed: true, errors: null });
    expect((clean.structuredContent as { report: { level: string }[] }).report.every((f) => f.level === "ok")).toBe(true);
    psql(db?.dsn ?? "", "CREATE VIEW open_notes AS SELECT * FROM notes;");
    try {
      const trapped = await tool("check_spec", { files });
      expect(trapped.isError).toBeFalsy();
      expect(trapped.structuredContent).toMatchObject({ passed: false, errors: "1 schema trap(s) let rows past the policies" });
      expect((trapped.structuredContent as { report: { level: string; message: string }[] }).report).toContainEqual(
        expect.objectContaining({ level: "DANGER", message: expect.stringContaining("view public.open_notes over governed public.notes") }),
      );
    } finally {
      psql(db?.dsn ?? "", "DROP VIEW open_notes;");
    }
    const unbound = await tool("check_spec", { files: [{ path: "note.demesne", text: files[0]?.text.replace("reader_id", "missing_col") ?? "" }] });
    expect(unbound.structuredContent).toMatchObject({ passed: false });
    expect((unbound.structuredContent as { errors: string }).errors).toContain("spec does not bind to the live schema");
  });

  it("explains a visible row and a hidden one through live RLS", async () => {
    const visible = await tool("explain_read", { files, object: "note", permission: "view", id: "n1", claims: { uid: "ann", tenant_id: "t1" } });
    expect(visible.isError, text(visible)).toBeFalsy();
    expect(visible.structuredContent).toMatchObject({ decision: "visible", policies: [{ name: "notes_select", permissive: true, result: true }] });
    expect(text(visible)).toContain("policy notes_select: true (permissive)");
    const hidden = await tool("explain_read", { files, object: "note", permission: "view", id: "n2", claims: { uid: "ann", tenant_id: "t1" } });
    expect(hidden.structuredContent).toMatchObject({ decision: "absent-or-hidden", policies: [], branches: [] });
    const write = await tool("explain_read", { files, object: "note", permission: "edit", id: "n1", claims: { uid: "ann", tenant_id: "t1" } });
    expect(write.isError).toBe(true);
    expect(text(write)).toContain("explain currently supports permissions mapped to SELECT");
  });

  it("never shows the connection string or its password", async () => {
    const broken = withPassword(withDatabase(db?.dsn ?? "", "no_such_database"));
    const failed = await call(await connect({ env: { ...env, DEMESNE_DATABASE_URL: broken } }), "introspect_schema", {});
    expect(failed.isError).toBe(true);
    expect(text(failed)).toContain("does not exist");
    seen.push(JSON.stringify(failed));
    for (const output of seen) {
      expect(output).not.toContain(SECRET);
      expect(output).not.toContain(db?.dsn ?? "");
    }
  });
});
