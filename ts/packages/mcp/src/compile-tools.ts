import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { type Diagnostic, type SpecFile, diagnostics, run, version } from "./compiler.js";
import { carries, carriesArgs, specFiles, specPath } from "./files.js";
import { errorsOf, failure, success, warningsOf } from "./results.js";

const PREVIOUS_MANIFEST = "previous-manifest.json";

const diagnostic = z.object({
  severity: z.enum(["error", "warning"]),
  file: z.string().nullable(),
  line: z.number().int().nullable(),
  message: z.string(),
});

const location = z.object({ file: z.string().nullable(), line: z.number().int().nullable() }).loose();

const OFFLINE = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } as const;

function place(d: Diagnostic): string {
  if (d.file !== null && d.line !== null) {
    return `${d.file}:${d.line}: `;
  }
  if (d.file !== null) {
    return `${d.file}: `;
  }
  return d.line !== null ? `line ${d.line}: ` : "";
}

function renderDiagnostics(found: readonly Diagnostic[]): string {
  return found.map((d) => `${d.severity}: ${place(d)}${d.message}`).join("\n");
}

function kept(found: readonly Diagnostic[], stderr: string): Diagnostic[] {
  const reported = warningsOf(stderr);
  return found.filter((d) => d.severity === "error" || reported.some((line) => line.endsWith(d.message)));
}

interface Expression {
  readonly text: string;
}

interface Located {
  readonly source?: { readonly file: string | null; readonly line: number | null };
}

interface Model {
  readonly compilerVersion: string;
  readonly files: readonly string[];
  readonly levels: readonly ({ readonly name: string; readonly parents: readonly string[]; readonly virtual: boolean } & Located)[];
  readonly subjects: readonly ({ readonly name: string; readonly anchor: string; readonly identifies: string } & Located)[];
  readonly roleStores: readonly ({ readonly name: string } & Located)[];
  readonly objects: readonly ({
    readonly name: string;
    readonly table: string;
    readonly scoped: readonly string[];
    readonly template: string | null;
    readonly relations: readonly ({ readonly name: string; readonly subjects: readonly string[]; readonly via: string } & Located)[];
    readonly permissions: readonly ({
      readonly name: string;
      readonly maps: string;
      readonly layers: readonly string[];
      readonly predicateOnly: boolean;
      readonly guard: string | null;
      readonly expression: Expression;
    } & Located)[];
    readonly requires: readonly ({ readonly verb: string; readonly expression: Expression } & Located)[];
    readonly admissions: readonly ({ readonly operations: readonly string[]; readonly level?: string; readonly expression: Expression } & Located)[];
    readonly policies: readonly { readonly name: string; readonly operation: string; readonly restrictive: boolean; readonly using: string; readonly check: string }[];
  } & Located)[];
  readonly warnings: readonly string[];
}

function at(item: Located): string {
  const source = item.source;
  if (source === undefined || source.line === null) {
    return "";
  }
  return `  (${source.file === null ? "" : `${source.file}:`}${source.line})`;
}

function renderModel(model: Model): string {
  const out: string[] = [`Demesne ${model.compilerVersion} model of ${model.files.join(", ")}`];
  out.push(
    `levels: ${model.levels.map((l) => `${l.name}${l.virtual ? " (virtual)" : ""}${l.parents.length > 0 ? ` < ${l.parents.join(", ")}` : ""}`).join("; ") || "none"}`,
  );
  out.push(`subjects: ${model.subjects.map((s) => `${s.name} (anchor ${s.anchor}, identifies ${s.identifies})`).join("; ") || "none"}`);
  out.push(`role stores: ${model.roleStores.map((r) => r.name).join(", ") || "none"}`);
  for (const o of model.objects) {
    out.push("");
    out.push(`object ${o.name}: table ${o.table}, scoped ${o.scoped.join(" > ") || "nowhere"}${o.template === null ? "" : `, uses ${o.template}`}${at(o)}`);
    for (const r of o.relations) {
      out.push(`  relation ${r.name}: ${r.subjects.join(" | ")} via ${r.via}${at(r)}`);
    }
    for (const p of o.permissions) {
      const marks = [p.maps === "" ? "" : `maps ${p.maps}`, p.layers.length > 0 ? `@${p.layers.join(",")}` : "", p.predicateOnly ? "predicate" : "", p.guard ?? ""]
        .filter((m) => m !== "")
        .join("; ");
      out.push(`  permission ${p.name} = ${p.expression.text}${marks === "" ? "" : `  [${marks}]`}${at(p)}`);
    }
    for (const r of o.requires) {
      out.push(`  require ${r.verb} = ${r.expression.text}${at(r)}`);
    }
    for (const a of o.admissions) {
      out.push(`  admit ${a.operations.join(", ")}${a.level === undefined ? "" : ` at ${a.level}`} = ${a.expression.text}${at(a)}`);
    }
    for (const p of o.policies) {
      out.push(`  policy ${p.name}: ${p.operation} ${p.restrictive ? "restrictive" : "permissive"}`);
      if (p.using !== "") {
        out.push(`    USING ${p.using}`);
      }
      if (p.check !== "") {
        out.push(`    WITH CHECK ${p.check}`);
      }
    }
  }
  if (model.warnings.length > 0) {
    out.push("", "warnings:", ...model.warnings.map((w) => `  ${w}`));
  }
  return out.join("\n");
}

const EMIT_KINDS = ["all", "rls", "policies", "definers", "enablement", "triggers", "pdp", "manifest", "migrate", "claims", "projections", "framework"] as const;

export function registerCompilerTools(server: McpServer): void {
  server.registerTool(
    "validate_spec",
    {
      title: "Validate a Demesne spec",
      description:
        "Parse and validate a .demesne spec with the Demesne compiler (no database). Returns every error with its file and line, or for a valid spec the warnings it still earns and a one-line summary (objects, levels, policies, reachability grants). Run it after every edit.",
      inputSchema: { files: specFiles, carries },
      outputSchema: {
        valid: z.boolean(),
        compilerVersion: z.string(),
        summary: z.string().nullable().describe("The CLI's summary line for a valid spec, such as `ok: 2 objects, 1 levels, 3 policies, 0 reachability grants`."),
        diagnostics: z.array(diagnostic),
      },
      annotations: OFFLINE,
    },
    ({ files, carries: carried }) => {
      const found = diagnostics(files);
      const compilerVersion = version();
      if (found.some((d) => d.severity === "error")) {
        return success(`invalid:\n${renderDiagnostics(found)}`, { valid: false, compilerVersion, summary: null, diagnostics: found });
      }
      const checked = run(["validate", ...files.map((f) => f.path), ...carriesArgs(carried)], files);
      if (checked.code !== 0) {
        const error: Diagnostic = { severity: "error", file: null, line: null, message: errorsOf(checked.stderr) };
        const all = [...kept(found, checked.stderr), error];
        return success(`invalid:\n${renderDiagnostics(all)}`, { valid: false, compilerVersion, summary: null, diagnostics: all });
      }
      const warnings = kept(found, checked.stderr);
      const summary = checked.stdout.trim();
      const text = warnings.length > 0 ? `${summary}\n${renderDiagnostics(warnings)}` : summary;
      return success(text, { valid: true, compilerVersion, summary, diagnostics: warnings });
    },
  );

  server.registerTool(
    "inspect_spec",
    {
      title: "Inspect a Demesne spec's model",
      description:
        "Compile a valid .demesne spec (no database) and return its model: levels, subjects, role stores, and for each object its relations, permissions with their expression trees, requires, admissions and the RLS policies they compile to (USING and WITH CHECK SQL), each with its source file and line. Use it to understand what a spec means before changing it.",
      inputSchema: { files: specFiles },
      outputSchema: {
        schemaVersion: z.number().int(),
        compilerVersion: z.string(),
        files: z.array(z.string()),
        levels: z.array(z.object({ name: z.string(), parents: z.array(z.string()), virtual: z.boolean(), source: location }).loose()),
        subjects: z.array(z.object({ name: z.string(), anchor: z.string(), identifies: z.string(), source: location }).loose()),
        roleStores: z.array(z.object({ name: z.string(), source: location }).loose()),
        objects: z.array(
          z
            .object({
              name: z.string(),
              table: z.string(),
              scoped: z.array(z.string()),
              template: z.string().nullable(),
              relations: z.array(z.record(z.string(), z.unknown())),
              permissions: z.array(z.record(z.string(), z.unknown())),
              requires: z.array(z.record(z.string(), z.unknown())),
              admissions: z.array(z.record(z.string(), z.unknown())),
              policies: z.array(z.record(z.string(), z.unknown())),
            })
            .loose(),
        ),
        warnings: z.array(z.string()),
      },
      annotations: OFFLINE,
    },
    ({ files }) => {
      const out = run(["inspect", ...files.map((f) => f.path), "--format", "json"], files);
      if (out.code !== 0) {
        return failure(errorsOf(out.stderr));
      }
      const model = JSON.parse(out.stdout) as Model & Record<string, unknown>;
      return success(renderModel(model), model);
    },
  );

  server.registerTool(
    "emit_spec",
    {
      title: "Emit what a Demesne spec compiles to",
      description: [
        "Generate code from a valid .demesne spec (no database), exactly as `demesne emit` prints it.",
        "target sql (default) takes kind all (default: policies, definers, enablement and triggers in one script), rls (alias policies), definers, enablement, triggers, pdp (a report of the PDP tables), manifest (JSON record of every object the SQL creates) or migrate (all, then exact drops of what previousManifest had and this spec no longer emits).",
        "target ts and target go take kind claims, pdp, projections, framework or all; goPackage names the Go package (default authz).",
        "profile supabase emits the Supabase deployment profile instead. file emits one file's share of a spec in several files (kind all, manifest or migrate).",
      ].join(" "),
      inputSchema: {
        files: specFiles,
        target: z.enum(["sql", "ts", "go"]).default("sql").describe("sql (Postgres), ts (TypeScript for @demesne-sh/runtime) or go (demesne.sh/go)."),
        kind: z.enum(EMIT_KINDS).default("all").describe("What to emit; which kinds a target takes is in the tool description."),
        goPackage: z.string().regex(/^[a-z_][a-z0-9_]*$/).optional().describe("The Go package name, for target go."),
        profile: z.enum(["supabase"]).optional().describe("Emit a deployment profile in place of the kind."),
        file: specPath.optional().describe("One of the spec's files: emit only its share (kind all, manifest or migrate)."),
        previousManifest: z.string().max(4_194_304).optional().describe("For kind migrate: the manifest JSON the last migration was emitted with."),
        noTransaction: z.boolean().optional().describe("For kind migrate: leave out BEGIN and COMMIT, for a runner that wraps each migration itself."),
        carries,
      },
      outputSchema: {
        target: z.string(),
        kind: z.string(),
        output: z.string().describe("The emitted text, byte for byte."),
        warnings: z.array(z.string()),
      },
      annotations: OFFLINE,
    },
    ({ files, target, kind, goPackage, profile, file, previousManifest, noTransaction, carries: carried }) => {
      if (goPackage !== undefined && target !== "go") {
        return failure("goPackage applies only to target go");
      }
      if (previousManifest !== undefined && kind !== "migrate") {
        return failure("previousManifest applies only to kind migrate");
      }
      if (file !== undefined && !files.some((f) => f.path === file)) {
        return failure(`file ${file} is none of the spec's files`);
      }
      const inputs: SpecFile[] = [...files];
      const args = ["emit", ...files.map((f) => f.path), kind];
      if (kind === "migrate" && previousManifest !== undefined) {
        inputs.push({ path: PREVIOUS_MANIFEST, text: previousManifest });
        args.push(PREVIOUS_MANIFEST);
      }
      if (target === "go" && goPackage !== undefined) {
        args.push(goPackage);
      }
      if (target !== "sql") {
        args.push(`--target=${target}`);
      }
      if (profile !== undefined) {
        args.push(`--profile=${profile}`);
      }
      if (file !== undefined) {
        args.push(`--file=${file}`);
      }
      if (noTransaction === true) {
        args.push("--no-transaction");
      }
      args.push(...carriesArgs(carried));
      const out = run(args, inputs);
      if (out.code !== 0) {
        return failure(errorsOf(out.stderr));
      }
      const warnings = warningsOf(out.stderr);
      const text = warnings.length > 0 ? `${warnings.map((w) => `warning: ${w}`).join("\n")}\n\n${out.stdout}` : out.stdout;
      return success(text, { target: profile === undefined ? target : `profile ${profile}`, kind: profile === undefined ? kind : profile, output: out.stdout, warnings });
    },
  );
}
