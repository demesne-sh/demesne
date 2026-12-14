import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import type { SpecFile } from "./compiler.js";
import { readOnlyDsn, redactor } from "./dsn.js";
import { carries, carriesArgs, identifier, specFiles } from "./files.js";
import { CLI_MISSING, type NativeResult, type ResolvedCli, runNative } from "./native.js";
import { errorsOf, failure, lines, success, warningsOf } from "./results.js";

export interface LiveConfig {
  readonly dsn: string;
  readonly cli: ResolvedCli | undefined;
  readonly env: NodeJS.ProcessEnv;
  readonly timeoutMs: number;
  readonly maxOutputBytes: number;
}

const LIVE = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;

type Attachment = { readonly flag: string; readonly name: string; readonly text: string };

export function liveEnv(config: Pick<LiveConfig, "dsn" | "env">): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...config.env, DATABASE_URL: readOnlyDsn(config.dsn) };
  delete env["DEMESNE_DATABASE_URL"];
  return env;
}

export async function runLive(
  config: LiveConfig,
  args: readonly string[],
  files: readonly SpecFile[],
  attachments: readonly Attachment[] = [],
  signal?: AbortSignal,
): Promise<NativeResult> {
  if (config.cli === undefined) {
    throw new Error(CLI_MISSING);
  }
  const redact = redactor(config.dsn, config.env);
  const result = await runNative({
    cli: config.cli.path,
    args,
    files,
    attachments,
    env: liveEnv(config),
    timeoutMs: config.timeoutMs,
    maxOutputBytes: config.maxOutputBytes,
    ...(signal === undefined ? {} : { signal }),
  });
  return { code: result.code, stdout: redact(result.stdout), stderr: redact(result.stderr), failure: result.failure === null ? null : redact(result.failure) };
}

type Outcome = { readonly result: NativeResult } | { readonly error: CallToolResult };

async function attempt(config: LiveConfig, signal: AbortSignal, args: readonly string[], files: readonly SpecFile[], attachments: readonly Attachment[] = []): Promise<Outcome> {
  if (config.cli === undefined) {
    return { error: failure(CLI_MISSING) };
  }
  const result = await runLive(config, args, files, attachments, signal);
  if (result.failure !== null) {
    return { error: failure([result.failure, result.stderr.trim()].filter((s) => s !== "").join("\n")) };
  }
  return { result };
}

async function completed(config: LiveConfig, signal: AbortSignal, args: readonly string[], files: readonly SpecFile[], attachments: readonly Attachment[] = []): Promise<Outcome> {
  const outcome = await attempt(config, signal, args, files, attachments);
  if ("result" in outcome && outcome.result.code !== 0) {
    return { error: failure(errorsOf(outcome.result.stderr) || `the demesne CLI exited with code ${String(outcome.result.code)}`) };
  }
  return outcome;
}

const finding = z.object({ level: z.string(), message: z.string() });

function reportOf(stdout: string): { level: string; message: string }[] {
  const out: { level: string; message: string }[] = [];
  for (const line of stdout.split("\n")) {
    if (line.trim() === "") {
      continue;
    }
    const last = out.at(-1);
    if (/^\s/.test(line) && last !== undefined) {
      last.message = `${last.message}\n${line.trim()}`;
      continue;
    }
    const match = /^(ok|warning|note|DANGER): (.*)$/.exec(line);
    out.push(match?.[1] !== undefined && match[2] !== undefined ? { level: match[1], message: match[2] } : { level: "info", message: line });
  }
  return out;
}

interface Explanation {
  readonly decision: string;
  readonly basis: string;
  readonly snapshot: string;
  readonly truncated: boolean;
  readonly policies: readonly { readonly name: string; readonly permissive: boolean; readonly expression: string; readonly result: boolean | null }[];
  readonly branches: readonly { readonly path: readonly string[]; readonly rule: string; readonly expression: string | null; readonly result: boolean | null; readonly unavailable: string | null }[];
  readonly relationships: readonly { readonly name: string; readonly records: readonly string[]; readonly truncated: boolean; readonly unavailable: string | null }[];
}

function truth(value: boolean | null): string {
  return value === null ? "NULL" : String(value);
}

function renderExplanation(e: Explanation): string {
  const out = [
    e.decision === "visible" ? "visible: the live SELECT policies admit this row" : "absent-or-hidden: no row is visible; policy evidence is unavailable",
    `basis: ${e.basis}`,
    `snapshot: ${e.snapshot}`,
  ];
  for (const p of e.policies) {
    out.push(`policy ${p.name}: ${truth(p.result)} (${p.permissive ? "permissive" : "restrictive"})`, `  ${p.expression}`);
  }
  for (const b of e.branches) {
    out.push(`branch ${b.path.join(".") || "root"} ${b.rule}: ${b.unavailable ?? truth(b.result)}`);
  }
  for (const r of e.relationships) {
    out.push(`relationship ${r.name}: ${r.records.length} visible record(s)${r.truncated ? " (truncated)" : ""}`);
    if (r.unavailable !== null) {
      out.push(`  unavailable: ${r.unavailable}`);
    }
    out.push(...r.records.map((record) => `  ${record}`));
  }
  if (e.truncated) {
    out.push("the branch plan was truncated");
  }
  return out.join("\n");
}

export function registerLiveTools(server: McpServer, config: LiveConfig): void {
  const paths = (files: readonly SpecFile[]) => files.map((f) => f.path);

  server.registerTool(
    "explain_read",
    {
      title: "Explain a read through live RLS",
      description:
        "Ask the live database whether a caller with the given JWT claims can read one row of an object, and why: the live SELECT policies that apply and each one's result on the row, the spec's compiled branches evaluated on it, and the visible records of its relationships. Runs `demesne explain` in one read-only, repeatable-read transaction under the spec's RLS role, always rolled back. The permission must map to select and the object must have a single-column primary key. A row that is absent and a row that is hidden look the same.",
      inputSchema: {
        files: specFiles,
        object: identifier.describe("The spec object, such as document."),
        permission: identifier.describe("The object's permission to explain; it must map to select, such as view."),
        id: z.string().min(1).max(1024).describe("The row's primary key value, compared as text."),
        claims: z.record(z.string(), z.unknown()).describe("The caller's JWT claims as a JSON object, such as {\"sub\": \"u1\", \"tenant_id\": \"t1\"}."),
      },
      outputSchema: {
        schemaVersion: z.number().int(),
        decision: z.enum(["visible", "absent-or-hidden"]),
        basis: z.string(),
        snapshot: z.string(),
        truncated: z.boolean(),
        branches: z.array(z.object({ path: z.array(z.string()), rule: z.string(), expression: z.string().nullable(), result: z.boolean().nullable(), unavailable: z.string().nullable() })),
        relationships: z.array(z.object({ name: z.string(), records: z.array(z.string()), truncated: z.boolean(), unavailable: z.string().nullable() })),
        policies: z.array(z.object({ name: z.string(), permissive: z.boolean(), expression: z.string(), result: z.boolean().nullable() })),
      },
      annotations: LIVE,
    },
    async ({ files, object, permission, id, claims }, { signal }) => {
      const run = await completed(config, signal, ["explain", ...paths(files), object, permission, `--id=${id}`, "--format=json"], files, [
        { flag: "claims", name: "claims.json", text: JSON.stringify(claims) },
      ]);
      if ("error" in run) {
        return run.error;
      }
      const explanation = JSON.parse(run.result.stdout) as Explanation & Record<string, unknown>;
      return success(renderExplanation(explanation), explanation);
    },
  );

  server.registerTool(
    "check_spec",
    {
      title: "Check a spec against the live database",
      description:
        "Run `demesne check`: validate the spec, bind it to the live schema (every table and column it names exists), check the spec's RLS role exists and is not BYPASSRLS, audit role assignments left at the global scope, and look for schema traps (views that read governed tables as their owner, unique indexes blind to NULL scope rows, policy comparisons that cannot use an index). passed is false when a DANGER is found or the spec does not bind.",
      inputSchema: { files: specFiles, carries },
      outputSchema: {
        passed: z.boolean(),
        report: z.array(finding).describe("Each line of the report: level ok, warning, note, DANGER or info."),
        errors: z.string().nullable().describe("Why the check failed, when it did, a failed connection included."),
        warnings: z.array(z.string()).describe("Warnings the spec itself earns."),
      },
      annotations: LIVE,
    },
    async ({ files, carries: carried }, { signal }) => {
      const run = await attempt(config, signal, ["check", ...paths(files), ...carriesArgs(carried)], files);
      if ("error" in run) {
        return run.error;
      }
      const report = reportOf(run.result.stdout);
      const errors = run.result.code === 0 ? null : errorsOf(run.result.stderr) || `the demesne CLI exited with code ${String(run.result.code)}`;
      const warnings = warningsOf(run.result.stderr);
      const text = [
        ...warnings.map((w) => `spec warning: ${w}`),
        run.result.stdout.trim(),
        errors === null ? "passed" : `failed: ${errors}`,
      ]
        .filter((s) => s !== "")
        .join("\n");
      return success(text, { passed: run.result.code === 0, report, errors, warnings });
    },
  );

  server.registerTool(
    "table_coverage",
    {
      title: "Find the live tables no spec object governs",
      description:
        "Run `demesne coverage`: compare the live `public` schema's tables with the spec and list the tables no object governs, so no RLS policy of the spec's protects them. Governed tables have an object; referenced tables are the spec's policy-free stores (role stores, edges, closures).",
      inputSchema: { files: specFiles, carries },
      outputSchema: {
        governed: z.number().int(),
        referenced: z.number().int(),
        ungoverned: z.array(z.string()),
        warnings: z.array(z.string()),
      },
      annotations: LIVE,
    },
    async ({ files, carries: carried }, { signal }) => {
      const run = await completed(config, signal, ["coverage", ...paths(files), ...carriesArgs(carried)], files);
      if ("error" in run) {
        return run.error;
      }
      const summary = /^(\d+) governed \(RLS\), (\d+) referenced \(policy-free stores\), (\d+) UNGOVERNED$/m.exec(run.result.stdout);
      if (summary?.[1] === undefined || summary[2] === undefined) {
        return failure(`unexpected output from demesne coverage:\n${run.result.stdout}`);
      }
      const ungoverned = lines(run.result.stdout).flatMap((line) => {
        const match = /^UNGOVERNED\s+(\S+)/.exec(line);
        return match?.[1] === undefined ? [] : [match[1]];
      });
      const warnings = warningsOf(run.result.stderr);
      return success(run.result.stdout.trim(), { governed: Number(summary[1]), referenced: Number(summary[2]), ungoverned, warnings });
    },
  );

  server.registerTool(
    "introspect_schema",
    {
      title: "Summarise the live schema",
      description: "Run `demesne introspect`: count the tables, columns and foreign keys in the live database's `public` schema. A quick check that the database is reachable read-only.",
      inputSchema: {},
      outputSchema: { tables: z.number().int(), columns: z.number().int(), foreignKeys: z.number().int() },
      annotations: LIVE,
    },
    async (_args, { signal }) => {
      const run = await completed(config, signal, ["introspect"], []);
      if ("error" in run) {
        return run.error;
      }
      const match = /^schema: (\d+) tables, (\d+) columns, (\d+) foreign keys$/m.exec(run.result.stdout);
      if (match?.[1] === undefined || match[2] === undefined || match[3] === undefined) {
        return failure(`unexpected output from demesne introspect:\n${run.result.stdout}`);
      }
      return success(run.result.stdout.trim(), { tables: Number(match[1]), columns: Number(match[2]), foreignKeys: Number(match[3]) });
    },
  );

  server.registerTool(
    "scaffold_spec",
    {
      title: "Scaffold a starter spec from the live schema",
      description:
        "Run `demesne scaffold` (not interactive): read the live `public` schema's tables, columns and foreign keys and print a STARTER .demesne spec to edit, with a guess at each table's object. Validate and refine it before use.",
      inputSchema: {},
      outputSchema: { spec: z.string() },
      annotations: LIVE,
    },
    async (_args, { signal }) => {
      const run = await completed(config, signal, ["scaffold"], []);
      if ("error" in run) {
        return run.error;
      }
      return success(run.result.stdout, { spec: run.result.stdout });
    },
  );
}
