---
title: "The CLI"
---

| command | needs a DB | what it does |
|---|---|---|
| `demesne validate <spec>` | no | parse + validate the spec |
| `demesne emit <spec> [rls\|definers\|enablement\|triggers\|warming\|pdp\|all]` | no | print the generated SQL; `warming` prints one query a policy, which readies a new connection for it and touches no row, and one call of each function a policy comes to only by a row; `--target ts` prints TypeScript, `--target go` Go |
| `demesne introspect <dsn>` | yes | summarise the live schema |
| `demesne scaffold [-i] <dsn>` | yes | generate a starter spec from the schema (`-i`: interactive — asks for the RLS role + definer/table schemas, lists ungoverned tables as TODO stubs) |
| `demesne check <spec> <dsn>` | yes | validate, bind to the live schema, verify the RLS role is not `BYPASSRLS`, and look for schema traps |
| `demesne diff <spec> <dsn>` | yes | generated-vs-live drift both ways: policies, definers, triggers, orphans, and any role or default privilege granted a function the SQL revokes; `--grantee <role>` accepts that role's grants of the grantable functions |
| `demesne coverage <spec> <dsn>` | yes | list live tables with NO governing object (ungoverned → no RLS) — the drift/gap check |
| `demesne call <spec> <dsn>` | yes | call a copy of every function the spec compiles to, through every branch, and fail on any that names a column, table, function or type the database lacks; a trigger's function is named, not called. Rolled back, but run it on a database nobody is using |

`<dsn>` defaults to `$DATABASE_URL`. Every `<spec>` may be several files, given in
order; see [A spec in several files](multiple-files.md). The engine package
never touches a database; only the CLI links a Postgres driver, for the
live-database subcommands.

Editor support: a VS Code syntax-highlighting extension for `.demesne` lives in
`editors/vscode/` (a TextMate grammar, no build step).
