# @demesne-sh/mcp

A [Model Context Protocol](https://modelcontextprotocol.io) server for
[Demesne](https://github.com/demesne-sh/demesne). It gives an agent the Demesne compiler, the
adopter guide, and, when you give it a database, read-only checks of a spec against live
Postgres.

The compiler tools run the Demesne compiler as WebAssembly inside the server, so they need no
database and no native binary. Every tool takes the spec as files, `[{ "path": "authz.demesne",
"text": "…" }]`, in order; nothing is read from your disk.

## Install

The server speaks MCP over stdio: `npx -y @demesne-sh/mcp@23.0.0`.

**Claude Code**

```sh
claude mcp add demesne -- npx -y @demesne-sh/mcp@23.0.0
```

or, in a project's `.mcp.json`:

```json
{
  "mcpServers": {
    "demesne": {
      "command": "npx",
      "args": ["-y", "@demesne-sh/mcp@23.0.0"]
    }
  }
}
```

**Claude Desktop**: add the same `mcpServers` entry to `claude_desktop_config.json`
(Settings, Developer, Edit Config).

**Cursor**: add the same `mcpServers` entry to `.cursor/mcp.json` in the project, or to
`~/.cursor/mcp.json`.

### Live tools

The live tools are registered only when `DEMESNE_DATABASE_URL` is set. They run the native
`demesne` CLI, found in this order: the path in `DEMESNE_CLI`, then `@demesne-sh/cli`
installed beside this package, then `demesne` on `PATH`. To install both with npx:

```json
{
  "mcpServers": {
    "demesne": {
      "command": "npx",
      "args": ["-y", "-p", "@demesne-sh/mcp", "-p", "@demesne-sh/cli", "demesne-mcp"],
      "env": { "DEMESNE_DATABASE_URL": "${DEMESNE_DATABASE_URL:-}" }
    }
  }
}
```

The connection string comes only from `DEMESNE_DATABASE_URL`, as a URL or as keyword/value
pairs; no tool takes a connection string, host or password. The server never prints it or its
password: both are masked in every output and error. Use the CLI of the same version as this
package; the `version` tool reports both.

## Tools

| tool | needs a database | what it does |
|---|---|---|
| `validate_spec` | no | parse and validate; every error or warning with its file and line, and the summary line |
| `inspect_spec` | no | the model: levels, subjects, role stores, and each object's relations, permissions (expression trees), requires, admissions and compiled RLS policies, with source lines |
| `emit_spec` | no | what `demesne emit` prints: SQL (`all`, `rls`, `definers`, `enablement`, `triggers`, `pdp`, `manifest`, `migrate` from a previous manifest), TypeScript or Go (`claims`, `pdp`, `projections`, `framework`, `all`), the Supabase profile, or one file's share of a spec in several files |
| `version` | no | the compiler's version, whether the live tools are on, and the native CLI and its version |
| `explain_read` | yes | `demesne explain`: whether a caller with the given claims can read one row, and why, through the live SELECT policies |
| `check_spec` | yes | `demesne check`: the spec binds to the live schema, the RLS role is not `BYPASSRLS`, globally scoped role assignments, and schema traps |
| `table_coverage` | yes | `demesne coverage`: the live tables no object governs |
| `introspect_schema` | yes | `demesne introspect`: counts of the `public` schema's tables, columns and foreign keys |
| `scaffold_spec` | yes | `demesne scaffold`: a starter spec from the `public` schema |

Each tool returns structured JSON (`structuredContent`, described by its output schema) and
readable text. `demesne diff` is not offered: it creates temporary tables and functions to
compare definitions, which a read-only session refuses.

## Resources

Each page of the adopter guide is a resource, `demesne://docs/<page>`, such as
`demesne://docs/index` and `demesne://docs/spec-language`. Links between pages point at
these URIs.

## Read-only, and its limits

Every connection the live tools open is held read-only by Postgres, not by trust in the
code. The server rewrites the connection string it passes to the CLI so that the session starts
with `default_transaction_read_only=on`, placed where it wins over any value the connection
string, its `options`, a service file or `PGOPTIONS` gives. Postgres then refuses every
`INSERT`, `UPDATE`, `DELETE`, `CREATE` (temporary tables included), `ALTER`, `DROP`, `GRANT`,
`TRUNCATE` and `nextval()` in those sessions, including writes made inside functions a policy
calls. It also sets `target_session_attrs=read-only`, so the CLI checks each connection is
read-only before using it and refuses one that is not.

What that does not cover:

- **Reads.** The tools read what the connecting role may read. `explain_read` assumes the
  spec's RLS role (`SET LOCAL ROLE`) and shows up to 25 visible relationship records per
  relation; `scaffold_spec` shows the schema. Connect as a role made for this, with no more
  than it needs.
- **The setting is a session default.** A session could lift it with `SET` or
  `BEGIN READ WRITE`. The included commands never do, and a spec's strings reach SQL only as
  quoted literals and plain identifiers, so a spec cannot add such a statement.
- **Load.** Queries take `ACCESS SHARE` locks. The server stops a CLI run after 60 seconds or 4
  MiB of output; a query the database is still running may outlive it until Postgres notices
  the closed connection.
- **Your own `target_session_attrs`** is replaced: every session is read-only, so every host
  qualifies, and a preference for a standby is not kept.

## Development

```sh
pnpm build:wasm   # scripts/build-wasm.sh wasm nodejs
pnpm build        # TypeScript, and the guide copied from ../../../docs
pnpm test
```

The live tests start a throwaway cluster when `initdb`, `pg_ctl` and `psql` are on `PATH`, or
create a scratch database through `DEMESNE_PG_URL` when it names a local server, and are skipped
otherwise. They run the CLI in `DEMESNE_CLI`, or the workspace's `target/debug/demesne` or
`target/release/demesne` (`cargo build -p demesne-cli`). `DEMESNE_REQUIRE_PG=1` makes a missing
Postgres or a missing CLI an error, as CI sets it.
