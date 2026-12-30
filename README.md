<p align="center">
  <img src="assets/logo.png" width="220" alt="Demesne, Zanzibar-style authz framework compiled to RLS">
</p>

<h1 align="center">Demesne</h1>

---

Write your authorization rules once, in a single spec file. Demesne compiles them into Postgres Row-Level Security, so the database enforces access on every query — a forgotten `WHERE` clause, a background job, or an ad-hoc `psql` session can't reach data the rules forbid.

It takes the idea behind Google's Zanzibar — a declarative schema of who-relates-to-what — but skips the separate authorization service. There's no `Check` API to call, no second datastore to keep in sync, no consistency tokens. The policy lives in the one place it can't be bypassed: the data path.

## Upgrading to 23.0.0

Check readers of `<table>_accessors_conditional` before installing the new SQL.
Two empty claim arrays mean the name alone cannot establish access. For a person,
check `<table>_admits` with their claims. See the [release notes](CHANGELOG.md#v2300)
for the listing changes and the new fields in the Rust syntax tree.

## The problem

Authorization usually lives in application code — a service you call, or `if` checks spread across handlers. Both only protect the paths that remember to ask. Miss one and the rule isn't there.

Demesne moves the decision into Postgres, so access is a property of the data rather than a step in the request. One `.demesne` file compiles to two layers:

- **Row-Level Security — the enforcement floor.** Demesne generates the policies and the trusted `SECURITY DEFINER` functions they call. Every query is filtered by the same rules, whether it comes from your app, a cron job, or a database console.
- **A verb gate — for actions RLS can't see.** Some permissions aren't about rows ("can this user *publish*?"). For those, Demesne generates a TypeScript or Go capability map, or a Rust one through its crates, that you check at the request boundary.

The same spec also produces the JWT claims your sessions carry. Change the spec, regenerate, and the database floor and the application code move together — nothing to hand-write and keep in sync.

## How it works

A spec describes four things:

- a **topology** — your tenancy shape, e.g. `tenant → project`;
- the **subjects** that act — users, customers, staff;
- the **objects** they act on — your tables;
- the **relations and permissions** that connect them — ownership, roles, sharing, group membership.

From those, Demesne emits the RLS policies, the `SECURITY DEFINER` kernel, the verb-gate map, and the claims contract. Every trusted function is generated, so there's no opaque hand-written SQL to audit. CI byte-compares each generated artifact against a committed golden file, and asserts that every `Can<Verb>` point-check inlines the matching policy's `USING` clause verbatim — so the application surface cannot drift from the floor without failing the build. Set `$DEMESNE_PG_URL` and the suite additionally installs the emitted kernel in a real Postgres and checks the SQL agrees with the Rust and TypeScript resolvers case for case. For a database you have already deployed to, `demesne diff <spec> <dsn> --exit-code` reports drift between the spec and the live policies, definers and triggers, in both directions.

From the command line:

```sh
npx @demesne-sh/cli validate authz.demesne               # parse and check the spec
npx @demesne-sh/cli emit authz.demesne all > authz.sql   # policies, the SECURITY DEFINER kernel, triggers
npx @demesne-sh/cli emit authz.demesne --target ts framework > src/authz.ts   # the typed TypeScript surface
npx @demesne-sh/cli emit authz.demesne --target go framework authz > authz/authz.go   # the typed Go surface
```

A spec can also be split into several files, compiled as one model, with each
file's share of the SQL emitted on its own (`emit <files> --file <file>`); see
[A spec in several files](docs/multiple-files.md).

Or from Rust:

```rust
let spec = demesne_syntax::parse(&src)?;      // text → AST
demesne_emit_sql::validate(&spec)?;           // static checks

let sql = demesne_emit_sql::Sql::new(&spec);
let rls = sql.emit_rls()?;                    // Postgres RLS policies
let defs = sql.emit_definers()?;              // the SECURITY DEFINER kernel
let pdp = demesne_model::pdp::emit_pdp(&spec)?; // the capability map
let claims = spec.claims_contract()?;         // the JWT claims the policies read (SpecExt)
```

TypeScript applications use `@demesne-sh/runtime`, and Go applications the module [`demesne.sh/go`](go/README.md). Both run the same Rust runtime compiled to WebAssembly. The Go engine stays frozen at v0.93.1 on the `release/v0.93` branch.

Adopting Demesne on an existing database is a short loop: introspect the schema, scaffold a starter spec, edit it, emit the SQL, apply it as a migration. The [guide](docs/README.md) walks through it end to end.

## The spec language

[`examples/example.demesne`](examples/example.demesne) is a complete worked spec — a small document app. The building blocks:

| Block | Declares |
| --- | --- |
| `topology` | the tenancy hierarchy; a `virtual` root sits above tenancy |
| `vocabulary` | permissions, presets, and a rank ladder |
| `rolestore` | where role assignments live, so the role checks can be generated |
| `subject` | who acts: where they sit in the hierarchy, how far they reach, how they're identified |
| `object` | a governed table — its relations, permissions, and optional per-record sharing |
| `grant` | a scoped, revocable, expiring grant of reach into part of the hierarchy |

Permissions are a small boolean algebra over those terms — union, intersection, and fail-closed negation — so `viewer and not banned` or `(owner or shared) and not banned` compile straight to an RLS predicate. `@holds(<perm>)` gates a branch on the caller holding an admin permission, matched against the rolestore's materialized permission arrays at query time, so role edits change the floor without a re-emit.

A `permission` grants; a `require` constrains. Because Postgres ORs permissive policies together, every term in a `permission` line can only ever widen. `require <verb> = <expr>` emits the same predicate `AS RESTRICTIVE`, which Postgres ANDs with the permissive set — a floor under the permission rather than another branch beside it, per verb, and carried into the generated app surface as well as the policy. See [`require.demesne`](examples/require.demesne).

## Spec introspection

`demesne visualise authz.demesne` opens a local model explorer and visual rule editor.
Drag relations into permission trees, inspect detailed relationships and compiled
conditions, and review validated source changes before saving. `demesne inspect authz.demesne --format json`
exports the same model. With a database connection, `demesne explain` reports
live SELECT policy evidence, compiled branch checks and visible relationship
records under supplied caller claims.
See [the workbench guide](VISUALISE.md) for commands and the explanation limits.

The compiled spec is the single source of your vocabulary, so you can build a role-management or permission-admin UI from it without re-declaring the permission list. `spec.vocabs` holds each declared vocabulary and its permissions; a permission that carries the open `*` model segment, like `docs:read:*` rather than a concrete `docs:read`, is parameterized. `spec.expanded_presets(rolestore)` maps each preset of that rolestore's vocabulary to its fully resolved permission set, and expands both `+` references and the `= *` wildcard. Demesne returns generic data. How you bucket, label, and lay it out is your UI's job.

```rust
for v in &spec.vocabs {
    for p in &v.permissions {
        let parameterized = p.contains('*'); // drive a permission picker
    }
}
let presets = spec.expanded_presets("staff")?; // preset → resolved permissions, for a role editor
```

## Worked examples

The patterns that are easy to get subtly wrong by hand are each a few lines of spec, and each ships with a test that asserts the generated policy actually enforces the intended reach:

| Pattern | Spec |
| --- | --- |
| Folder → document inheritance, unbounded nesting | [`inheritance.demesne`](examples/canonical/inheritance.demesne) |
| Groups within groups (transitive membership) | [`groups.demesne`](examples/canonical/groups.demesne) |
| Role-based access control | [`rbac.demesne`](examples/canonical/rbac.demesne) |
| `viewer ∩ member − banned` | [`boolean.demesne`](examples/canonical/boolean.demesne) |
| Narrowing a permission you cannot take back (`AS RESTRICTIVE`) | [`require.demesne`](examples/require.demesne) |

`cargo test -p demesne-emit-sql --test canonical` runs them.

## With a coding agent

The Claude Code plugin in this repository teaches an agent the spec language
and connects it to the Demesne MCP server, which validates, inspects and emits
specs with the compiler:

```
/plugin marketplace add demesne-sh/demesne
/plugin install demesne@demesne
```

With `DEMESNE_DATABASE_URL` set, the server also checks a spec against your
database, over connections it opens read-only. For any other MCP client, see
[`ts/packages/mcp`](ts/packages/mcp/README.md). The skill is
[`plugins/demesne/skills/demesne/SKILL.md`](plugins/demesne/skills/demesne/SKILL.md),
and the site serves the guide as `llms.txt` and `llms-full.txt`.

## How it compares

Demesne is a Zanzibar-class relationship model, but it compiles into Postgres instead of running as a separate `Check` service. [CAPABILITIES.md](CAPABILITIES.md) has the full matrix and an honest comparison with Zanzibar, Ory Keto, OpenFGA, Cerbos, and Oso — including where each of those is the better fit.

## What to expect

- **Authorization, not authentication.** Demesne reads the session your auth provider issues — Clerk, BetterAuth, Supabase Auth — and decides what each user can reach. Signing users in stays with your provider; Demesne sits alongside it.
- **Postgres only.** Compiling to RLS is the whole idea; a Supabase deployment profile ships ([SUPABASE.md](SUPABASE.md)).
- **A library and CLI, not a service** — nothing extra to run or scale next to your database.
- **Every rule must be expressible as a SQL predicate.** Reverse "who can see this?" queries are supported but deliberately conservative (fail-closed), not exhaustive.
- **No dependencies in the core.** The compiler and runtime crates use only the standard library and never open a connection; `demesne-postgres` and the CLI link a Postgres driver for the live-database commands.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
scripts/build-runtime-wasm.sh && (cd ts && pnpm -r test)
```

## License

Apache 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). Demesne is made by
[Tiny Tiger Studio](https://tinytiger.studio).
