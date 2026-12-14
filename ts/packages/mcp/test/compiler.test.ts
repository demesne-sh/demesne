import { describe, expect, it } from "vitest";
import { call, connect, fixture, text } from "./helpers.js";

const note = [fixture("note.demesne")];

describe("validate_spec", () => {
  it("summarises a valid spec", async () => {
    const result = await call(await connect(), "validate_spec", { files: note });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toMatchObject({ valid: true, summary: "ok: 1 objects, 1 levels, 2 policies, 0 reachability grants", diagnostics: [] });
    expect(text(result)).toBe("ok: 1 objects, 1 levels, 2 policies, 0 reachability grants");
  });

  it("places each error in its file and line, across files", async () => {
    const files = [fixture("base.demesne"), fixture("board.demesne"), fixture("broken.demesne")];
    const result = await call(await connect(), "validate_spec", { files });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toMatchObject({ valid: false, summary: null });
    const found = (result.structuredContent as { diagnostics: { severity: string; file: string | null; line: number | null; message: string }[] }).diagnostics;
    expect(found[0]).toEqual({ severity: "error", file: "broken.demesne", line: 5, message: 'permission card.view references unknown relation "stranger" (V3)' });
    expect(text(result)).toContain('error: broken.demesne:5: permission card.view references unknown relation "stranger" (V3)');
  });

  it("reports a parse error with its line", async () => {
    const result = await call(await connect(), "validate_spec", { files: [{ path: "bad.demesne", text: "topology { level tenant }\nobject x { tabel y }\n" }] });
    expect(result.structuredContent).toMatchObject({ valid: false, diagnostics: [{ severity: "error", file: "bad.demesne", line: 2 }] });
  });

  it("keeps the warnings a carried claim does not silence", async () => {
    const client = await connect();
    const files = [fixture("ticket.demesne")];
    const warnings = async (carries?: string[]) => {
      const result = await call(client, "validate_spec", carries === undefined ? { files } : { files, carries });
      expect(result.structuredContent).toMatchObject({ valid: true });
      return (result.structuredContent as { diagnostics: { severity: string; message: string; line: number }[] }).diagnostics;
    };
    expect((await warnings()).map((d) => [d.severity, d.line])).toEqual([
      ["warning", 11],
      ["warning", 11],
    ]);
    const one = await warnings(["acting_for"]);
    expect(one).toHaveLength(1);
    expect(one[0]?.message).toContain('no "plan" claim');
    expect(await warnings(["acting_for", "plan"])).toEqual([]);
  });

  it("refuses a path that could leave the spec's directory or pose as a flag", async () => {
    const client = await connect();
    for (const path of ["../escape.demesne", "/abs.demesne", "dir/../x.demesne", "--target=go.demesne", "note.txt", ".hidden.demesne"]) {
      const result = await call(client, "validate_spec", { files: [{ path, text: "" }] });
      expect(result.isError, path).toBe(true);
      expect(text(result), path).toContain("Input validation error");
    }
    const twice = await call(client, "validate_spec", { files: [fixture("note.demesne"), fixture("note.demesne")] });
    expect(text(twice)).toContain("given more than once");
  });
});

describe("inspect_spec", () => {
  it("returns the model with policies and source lines", async () => {
    const result = await call(await connect(), "inspect_spec", { files: note });
    expect(result.isError).toBeFalsy();
    const model = result.structuredContent as { compilerVersion: string; objects: { name: string; permissions: { name: string; source: { line: number } }[]; policies: { name: string }[] }[] };
    expect(model.objects.map((o) => o.name)).toEqual(["note"]);
    expect(model.objects[0]?.permissions.map((p) => [p.name, p.source.line])).toEqual([
      ["view", 10],
      ["edit", 11],
    ]);
    expect(model.objects[0]?.policies.map((p) => p.name)).toEqual(["notes_select", "notes_update"]);
    expect(text(result)).toContain("permission view = author + reader  [maps select; @rls]  (note.demesne:10)");
    expect(text(result)).toContain("policy notes_select: SELECT permissive");
  });

  it("fails with the compiler's message for an invalid spec", async () => {
    const result = await call(await connect(), "inspect_spec", { files: [fixture("broken.demesne")] });
    expect(result.isError).toBe(true);
    expect(text(result)).toBe("broken.demesne: topology: no levels declared");
  });
});

describe("emit_spec", () => {
  it("emits SQL byte for byte", async () => {
    const result = await call(await connect(), "emit_spec", { files: note, kind: "rls" });
    const output = (result.structuredContent as { output: string }).output;
    expect(output).toContain("CREATE POLICY notes_select ON public.notes FOR SELECT TO authenticated");
    expect(text(result)).toBe(output);
  });

  it("writes a migration from a previous manifest", async () => {
    const client = await connect();
    const manifest = (await call(client, "emit_spec", { files: note, kind: "manifest" })).structuredContent as { output: string };
    expect(JSON.parse(manifest.output)).toMatchObject({ manifest: 1 });
    const smaller = [{ path: "note.demesne", text: fixture("note.demesne").text.replace("  permission edit = author @rls maps update\n", "") }];
    const migrate = await call(client, "emit_spec", { files: smaller, kind: "migrate", previousManifest: manifest.output, noTransaction: true });
    expect(migrate.isError).toBeFalsy();
    const sql = (migrate.structuredContent as { output: string }).output;
    expect(sql).toContain("DROP POLICY IF EXISTS notes_update ON public.notes");
    expect(sql).not.toContain("BEGIN;");
  });

  it("emits TypeScript and Go", async () => {
    const client = await connect();
    const ts = await call(client, "emit_spec", { files: note, target: "ts", kind: "claims" });
    expect((ts.structuredContent as { output: string }).output).toContain('export const ClaimsContract: string[] = ["tenant_id","uid"];');
    const go = await call(client, "emit_spec", { files: note, target: "go", kind: "claims", goPackage: "policy" });
    expect((go.structuredContent as { output: string }).output).toContain("package policy");
  });

  it("emits one file's share of a spec in several files", async () => {
    const files = [fixture("base.demesne"), fixture("board.demesne")];
    const result = await call(await connect(), "emit_spec", { files, file: "board.demesne" });
    expect((result.structuredContent as { output: string }).output).toContain("ALTER TABLE public.boards ENABLE ROW LEVEL SECURITY;");
  });

  it("passes the compiler's refusals through", async () => {
    const client = await connect();
    const framework = await call(client, "emit_spec", { files: note, kind: "framework" });
    expect(framework.isError).toBe(true);
    expect(text(framework)).toBe('emit kind "framework" is generated code: give --target ts or --target go');
    const stray = await call(client, "emit_spec", { files: note, kind: "all", previousManifest: "{}" });
    expect(text(stray)).toBe("previousManifest applies only to kind migrate");
  });

  it("carries warnings beside the output", async () => {
    const result = await call(await connect(), "emit_spec", { files: [fixture("ticket.demesne")], kind: "rls", carries: ["acting_for"] });
    const { warnings, output } = result.structuredContent as { warnings: string[]; output: string };
    expect(warnings).toHaveLength(1);
    expect(text(result)).toBe(`warning: ${warnings[0]}\n\n${output}`);
  });
});

describe("without a database", () => {
  it("registers only the offline tools and says why", async () => {
    const client = await connect();
    const names = (await client.listTools()).tools.map((t) => t.name).sort();
    expect(names).toEqual(["emit_spec", "inspect_spec", "validate_spec", "version"]);
    const version = await call(client, "version", {});
    expect(version.structuredContent).toMatchObject({ liveTools: false, cli: null, readOnlySettings: [] });
    expect(text(version)).toContain("DEMESNE_DATABASE_URL is not set");
  });

  it("marks every tool read-only", async () => {
    const tools = (await (await connect()).listTools()).tools;
    expect(tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations.destructiveHint === false)).toBe(true);
  });
});
