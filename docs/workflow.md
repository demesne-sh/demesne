---
title: "The workflow"
---

```mermaid
flowchart TB
  accTitle: The Demesne workflow
  accDescr: Scaffold a starter spec, edit it until validate and check pass, emit and apply the SQL, then verify with diff. When a rule changes, edit the spec again and emit a migration.
  scaffold(Scaffold a starter spec) --> edit(Edit the spec)
  edit --> check(Validate and check)
  check -- refused --> edit
  check --> emit(Emit and apply the SQL)
  emit --> verify(Verify with diff)
  verify -. a rule changes .-> edit
```

1. Introspect your database and scaffold a starter spec:

   ```
   demesne scaffold "$DATABASE_URL" > authz.demesne
   ```

   The starter infers your tenancy hierarchy from the foreign-key graph and emits
   one containment-only object per scoped table. Treat it as a draft and review
   every line. The schema can't tell a tenancy level from an owner principal:

   - A tenancy level is a container every row lives in.
   - An owner principal is a customer or user a row belongs to.

   Both look the same in the schema: a table that many rows reference.

2. Edit `authz.demesne` to express your real policy. Mark which inferred "levels"
   are actually owner principals, then add owner axes, roles, descriptors
   (per-record ACLs), and subjects. See [the spec language](spec-language.md).

3. Validate the spec, and check it binds to your live schema:

   ```
   demesne validate authz.demesne
   demesne check    authz.demesne "$DATABASE_URL"
   ```

   `check` fails loudly if the spec references a table or column your database
   doesn't have — a typo, a missing migration, or drift.

   It also looks for schema traps around the tables the spec governs:

   - A view over a governed table without `security_invoker = true` reads as
     its owner, at any depth of views over views, and so does a materialized
     view. If the owner bypasses RLS, every reader sees every row, so `check`
     fails. Otherwise it warns, because the policies judge the owner, not the
     reader.
   - A unique index over a nullable topology or scope column, without
     `NULLS NOT DISTINCT`, lets rows where that column is NULL repeat. That is
     the shared tier. A partial unique index on the other columns, `WHERE col IS
     NULL`, covers it instead.
   - A policy that compares a row column through COALESCE, NULLIF, CASE, a
     cast, a function or an operator can't use an index on the column, so it
     runs row by row.

4. Emit the generated SQL and apply it as a normal migration, and record what it
   creates:

   ```
   demesne emit authz.demesne all      > 0001_authz.sql        # definers + policies + triggers
   demesne emit authz.demesne manifest > authz.manifest.json   # every object that SQL creates, and who may run each function
   # review it, run it in your migration tool, and commit the manifest beside it
   ```

   Demesne owns one layer: the idempotent policies, definers, closure triggers,
   and RLS enablement. `emit … all` includes `ENABLE`/`FORCE ROW LEVEL SECURITY`
   for each governed table. Both are required:

   - A policy is inert on a table where RLS isn't enabled.
   - A non-`FORCE`d table lets the table owner read past the policy.

   Tables, columns, indexes, and `GRANT`s stay in your own migrations.

   When the spec changes, write the next migration from the last manifest:

   ```
   demesne emit authz.demesne migrate authz.manifest.json > 0002_authz.sql
   demesne emit authz.demesne manifest > authz.manifest.json
   ```

   `CREATE OR REPLACE` alone never removes anything, so a definer, policy or
   trigger the spec renamed or removed would stay live and keep answering.
   `migrate` writes, as one transaction, the objects that changed since the
   manifest (each object's digest is in it), then drops each object the
   manifest records and the spec no longer emits. An object that didn't change
   is not written again, so its table isn't locked. If your migration runner
   wraps each file in a transaction of its own, as sqlx does, give
   `--no-transaction`: a `COMMIT` inside its transaction would end it early.
   Otherwise apply the file as it is, so that no reader ever sees a table
   between a policy's drop and its creation. `migrate` also drops first a
   function whose parameters changed, with the policies that call it, since
   `CREATE OR REPLACE` cannot rename a parameter. It writes only what changed,
   so it doesn't undo a hand edit to an unchanged object: `diff` reports one,
   and applying the whole SQL (`demesne emit authz.demesne all`) restores it.

   - Each drop names the object exactly. A function is named by its argument
     types, because `DROP FUNCTION IF EXISTS f(text)` succeeds, doing nothing,
     when the live function is `f(text, text)`.
   - It ends by re-querying the catalogs. If anything it dropped is still there,
     under another signature say, the migration raises and changes nothing.
   - It never drops a table, since tables hold data. It never disables RLS on a
     table that is no longer governed, so that table fails closed. A comment
     names each one for you to act on.

   No manifest yet? Make one from the spec your database was last migrated with:
   `demesne emit old.demesne manifest`.

5. Verify drift any time:

   ```
   demesne diff authz.demesne "$DATABASE_URL"
   ```

   `diff` compares the spec's SQL with the live database in both directions:

   - `MISSING`: a generated policy, definer, trigger or governed table that isn't
     live.
   - `CHANGED`: a live policy whose command, roles, permissive or restrictive
     kind, `USING` or `WITH CHECK` differs from the generated one, or a definer
     or trigger whose definition differs.
   - `INVALID`: a generated statement that doesn't compile against the live
     database, for example one calling a function that isn't there.
   - `ORPHAN`: a policy live on a governed table, a function live in a definer
     schema, or a trigger calling one, that the spec doesn't generate.

   A permissive orphan is an open path. A missing or changed `_require` policy
   is a floor that has quietly stopped being enforced.

   Postgres stores a policy's expression in its own form, so `diff` creates each
   generated object as a temporary copy, reads both sides back as Postgres
   prints them, and rolls back. It needs the `TEMP` privilege and a primary, not
   a hot standby, and it takes no lock on your tables.

   For definers you write by hand in a definer schema, list each one in a file,
   one per line, exactly as its `ORPHAN` line names it (`function
   auth.my_helper(text)`), and pass `--allow <file>`. An entry that matches
   nothing live is reported as `STALE`, so the list can't outlive what it
   excuses. `--exit-code` fails on any of these.

   A role you grant the manifest's `grantable` functions to, such as a
   worker's, holds them by design. Pass `--grantee <role>` once for each such
   role, and `diff` accepts its grants of those functions. Its grant of any
   other function the SQL revokes, and every default privilege, are still
   reported. `--grantee PUBLIC` is refused, since PUBLIC holds exactly what the
   SQL grants it, and so is `--grantee authenticated`, the role every policy is
   written for: a grantable function answers for any id, so it is never a
   grantee.
