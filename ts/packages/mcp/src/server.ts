import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { registerCompilerTools } from "./compile-tools.js";
import { version } from "./compiler.js";
import { loadDocs } from "./docs.js";
import { DATABASE_URL_VARIABLE, READ_ONLY_SETTINGS } from "./dsn.js";
import { type LiveConfig, liveEnv, registerLiveTools } from "./live-tools.js";
import { CLI_MISSING, type ResolvedCli, resolveCli, runNative } from "./native.js";
import { success } from "./results.js";

export const DEFAULT_TIMEOUT_MS = 60_000;
export const DEFAULT_MAX_OUTPUT_BYTES = 4_194_304;

export interface ServerOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly docsDir?: string;
  readonly timeoutMs?: number;
  readonly maxOutputBytes?: number;
}

const INSTRUCTIONS = `Demesne compiles one .demesne authorization spec into Postgres row-level security plus typed application checks.
Pass a spec to every tool as files: [{path, text}] in order; nothing is read from disk. Run validate_spec after each edit, inspect_spec to see what a spec means and the policies it compiles to, and emit_spec for the SQL, TypeScript or Go it generates.
The guide is available as resources under demesne://docs/; start with demesne://docs/index, and demesne://docs/spec-language for the language.
When the server is given a database, explain_read, check_spec, table_coverage, introspect_schema and scaffold_spec run the native demesne CLI against it over connections Postgres holds read-only.`;

function packageVersion(): string {
  return (JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string }).version;
}

async function cliVersion(cli: ResolvedCli, env: NodeJS.ProcessEnv): Promise<string | null> {
  const out = await runNative({ cli: cli.path, args: ["version"], files: [], env, timeoutMs: 10_000, maxOutputBytes: 65_536 });
  return out.code === 0 ? out.stdout.trim() : null;
}

export function createServer(options: ServerOptions = {}): McpServer {
  const env = options.env ?? process.env;
  const server = new McpServer({ name: "demesne", title: "Demesne", version: packageVersion() }, { instructions: INSTRUCTIONS });
  registerCompilerTools(server);

  const dsn = env[DATABASE_URL_VARIABLE];
  const live: LiveConfig | undefined =
    dsn === undefined || dsn.trim() === ""
      ? undefined
      : {
          dsn,
          cli: resolveCli(env),
          env,
          timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
          maxOutputBytes: options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES,
        };
  if (live !== undefined) {
    registerLiveTools(server, live);
  }

  server.registerTool(
    "version",
    {
      title: "Demesne versions and live-tool status",
      description:
        "Report the version of the Demesne compiler the offline tools run, whether the live database tools are enabled, and the native CLI they run with its version. Compare the versions before trusting a live result against an offline one.",
      inputSchema: {},
      outputSchema: {
        compiler: z.string(),
        server: z.string(),
        liveTools: z.boolean(),
        liveToolsReason: z.string(),
        cli: z.object({ path: z.string(), source: z.string(), version: z.string().nullable() }).nullable(),
        readOnlySettings: z.array(z.string()),
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async () => {
      const compiler = version();
      const cli = live?.cli === undefined ? null : { path: live.cli.path, source: live.cli.source, version: await cliVersion(live.cli, liveEnv(live)) };
      const reason =
        live === undefined
          ? `${DATABASE_URL_VARIABLE} is not set, so the live tools are not registered`
          : live.cli === undefined
            ? `${DATABASE_URL_VARIABLE} is set, but ${CLI_MISSING}`
            : `${DATABASE_URL_VARIABLE} is set; the live tools run ${live.cli.path}`;
      const settings = READ_ONLY_SETTINGS.map(([key, value]) => `${key}=${value}`);
      const text = [
        `compiler ${compiler}`,
        cli === null ? "native CLI: none" : `native CLI ${cli.version ?? "(version unknown)"} at ${cli.path} (from ${cli.source})`,
        reason,
        cli?.version !== undefined && cli.version !== null && cli.version !== compiler ? `the native CLI (${cli.version}) and the compiler (${compiler}) differ` : "",
        live === undefined ? "" : `every live connection runs with ${settings.join(" and ")}`,
      ]
        .filter((s) => s !== "")
        .join("\n");
      return success(text, { compiler, server: packageVersion(), liveTools: live !== undefined, liveToolsReason: reason, cli, readOnlySettings: live === undefined ? [] : settings });
    },
  );

  const docsDir = options.docsDir ?? fileURLToPath(new URL("../docs/", import.meta.url));
  for (const page of loadDocs(docsDir)) {
    server.registerResource(
      `docs/${page.slug}`,
      page.uri,
      { title: page.title, ...(page.description === null ? {} : { description: page.description }), mimeType: "text/markdown" },
      (uri) => ({ contents: [{ uri: uri.href, mimeType: "text/markdown", text: page.text }] }),
    );
  }
  return server;
}
