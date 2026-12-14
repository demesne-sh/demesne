# Explore a spec and explain a read

`visualise` opens a local web app bundled with the native CLI. It needs no Node
installation, downloads or hosted service.

```sh
demesne visualise authz.demesne
demesne visualise authz/core.demesne authz/documents.demesne --no-open --port 8080
```

The server binds to `127.0.0.1`. The default port is chosen by the operating
system; the terminal prints its address. Ctrl-C stops it. `visualize` is an alias.

The explorer shows topology levels, subjects, role stores and objects. Select
an object to see its relations, permission expressions, additional admissions,
requirements and compiled policy conditions. AND, OR, NOT and quantified
expressions retain their tree structure. The declaration tree does not by
itself include all implicit containment, reach and subject guards: inspect the
compiled conditions for those. Source buttons select the declaration's line.
Templates are shown expanded; source positions point to their declarations.

## Edit rules and source

The source editor validates a draft after typing pauses. The diagram keeps its
last valid model while a draft has errors and labels that model as stale.
Validation uses the same compiler as `validate`, including multi-file validation
in the supplied order. Each preview uses the selected file's draft and the saved
contents of the other files. Other open drafts remain in their file tabs.

Review & save shows the changed lines before saving the selected file. The
whole spec must validate. The editor preserves the text you write, including
formatting and comments. It checks the saved text has not changed since it was
loaded and replaces the file through a temporary sibling. A conflicting disk
edit is refused; reload to resolve it. The app polls for disk changes every two
seconds. Saving does not regenerate SQL or apply a database migration.

Open **Edit rule visually** on a permission. Drag a relation onto a branch to
add it, or move existing branches between groups. Select a branch and use the
buttons to add terms, change AND/OR, negate, wrap, reorder or remove it. These
controls also work without dragging. Undo steps back through the visual preview.
Apply to draft parses the proposed expression and validates the entire spec;
an invalid edit leaves the source unchanged. Review & save then writes the file.
Only the permission expression is replaced; surrounding declarations and comments
remain byte-for-byte unchanged. Shared templates and expressions containing
comments use source editing to avoid changing other objects or discarding comments.
Requirements, admissions and relation declarations remain editable in source.

Relationship details show columns, claims, filters, slots, paths and grant
configuration, with links to referenced objects and incoming object relations.
Large expressions expand branches on demand. File polling checks a content
revision before recompiling an unchanged spec.

## Inspect without a browser

```sh
demesne inspect authz.demesne --format json
```

The versioned JSON contains `schemaVersion`, `compilerVersion`, the ordered
files, levels, subjects, role stores, objects and warnings. Each object includes
relations, permission trees, requirements, admissions and compiled policy
conditions. Locations contain a file and a one-based line. Each tree node has
an `op`, its displayed `text`, a compact `label` and `children`; a quantified leaf's children
include its bracketed expression. The command also runs through the compiler's
existing WASM `run` export. It does not require a database.

## Explain live row visibility

Set `DATABASE_URL` to the database whose policies you want to examine. The
connection must be allowed to assume the spec's configured connection role.
Save the caller's claims as a JSON object in a local file, then run:

```sh
demesne explain authz.demesne document view --id doc-123 --claims caller.json
demesne explain authz.demesne document view --id doc-123 --claims caller.json --format json
demesne visualise authz.demesne --database
```

The browser's Explain access to a row form uses the saved spec to locate the
table and accepts the row ID and caller claims. Database credentials stay in
the server process. Claims are not written to spec files.

The result answers whether this row is visible through the **live SELECT
policies**, under the supplied claims. It runs in a read-only, repeatable-read
transaction, with RLS enabled, a ten-second statement timeout and a three-second
lock timeout. It rolls back the role and claims with the transaction. It refuses
a role or table for which RLS is inactive.

For a visible row it reports each applicable live SELECT or ALL policy, whether
the policy is permissive or restrictive, its SQL expression and its observed
boolean result. SQL NULL remains NULL. Policies added outside Demesne are
included; policies for roles the caller does not inherit are excluded. The
database's row visibility is the decision, not a second evaluator in Rust or
JavaScript. Policy results are diagnostic observations in the same snapshot,
not a record of Postgres's short-circuit evaluation; volatile functions can
return different values when evaluated again.

Visible rows also include standalone branch checks compiled by the same RLS
emitter. Each branch includes its containment and guards; additional admissions
and requirements are represented by the policy results above. These independent
checks must not be combined to reconstruct the decision. A quantified body is
checked inside its scope, not with invented values for bound variables.

Relationship observations return only the declared relationship columns from
rows visible to the caller. They can show direct column values and linked edge,
grant, composition, closure, group and condition records. They are supporting
context, not a claim that a particular record proved access. They do not bypass
policies on relationship tables or expose SECURITY DEFINER internals. Missing
SELECT privileges, opaque representations and failing diagnostic queries are
reported as unavailable; the live policy decision remains available.

Diagnostics are bounded to 64 branches, 32 relationships and 25 records per
relationship. Truncation is explicit. Each diagnostic query has a one-second
statement timeout and its own savepoint within the same read-only snapshot.

An absent or hidden row returns `absent-or-hidden` without per-row evidence.
The tool does not bypass RLS to distinguish a missing row from an inaccessible
one. It therefore cannot explain which condition rejected a hidden row.

The supplied spec selects the table, key, claims setting and connection role;
its correspondence to deployed policies and functions is **not verified** by
`explain`. Use `demesne diff` to investigate deployment drift. The output states
this distinction rather than attributing a live decision to an unverified
local rule.

This first explanation surface supports SELECT permissions and a single-column
key. It does not explain writes, capability gates, application-only checks,
the internals of external functions, historical decisions or hidden relationship
rows inside a generated definer. Declared-row settings beyond the
claims object are not supplied by the command. Successful diagnostic execution
exits zero for both visible and absent-or-hidden results; a diagnostic error
exits nonzero.
