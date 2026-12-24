---
title: "The typed app framework (emit … --target ts framework)"
sidebar:
  label: "Typed app framework"
---

Above the runtime glue, Demesne can generate the typed TypeScript your app is built on.
The generated module gives you:

- a `Claims` interface, `mint`, and `sessionSetupSQL` for the session envelope;
- per-object `canView` and `canEdit`, plus `listResources` and `checkMany`;
- `can<Verb>(held)` for verb permissions, and `caps(held)` — a typed boolean per verb-gate permission, for UI affordances;
- `roleTiers(held)` — a typed boolean per role tier, plane and scoped, for UI affordances;
- a per-rolestore holds resolver (`holds`, `holdsRoles`);
- a reusable `check(q, object, verb, id)`;
- `checkHandler`, a framework-agnostic `Request` → `Response` entry point.

The generated module imports `@demesne-sh/runtime`, which runs demesne's Rust runtime compiled to
WebAssembly, in Node, Workers and the browser. Everything runs under the caller's claims, and
the database decides: the generated check delegates to the same compiled predicate the RLS
policy enforces.

Generate it with the `demesne` CLI, and add the runtime to your package:

```
demesne emit authz.demesne --target ts framework > src/authz.ts   # deterministic
npm install @demesne-sh/runtime
```

The output is the same for the same spec and CLI version, so commit it and let CI
regenerate it to check for drift.

A Rust application builds the same surface from the crates: `demesne-emit-rust` writes the
spec's static tables from `build.rs`, and `demesne-runtime` runs them.

**In Go.** `--target go framework <pkg>` generates the same surface as a Go package, over the
module `demesne.sh/go`, which runs the same Rust runtime as WebAssembly on
wazero, with no cgo:

```
demesne emit authz.demesne --target go framework authz > internal/authz/authz.go
go get demesne.sh/go
```

Its checks hang off a `Surface` that `authz.New(runtime)` builds from a `demesne.Runtime`:
`s.Doc.CanView(ctx, q, id)`, `s.Holds(ctx, q, principalID, scope)`,
`s.Check(ctx, q, object, verb, id)`, and `s.CheckHandler(q)`, an `http.Handler`. `q` is a
`demesne.Querier`, which `demesne.FromSQL` makes from a `*sql.Tx`. The module's
[README](../go/README.md) covers the wiring and concurrency. The Go engine stays frozen at
v0.93.1 on the `release/v0.93` branch, where `Spec.EmitFramework(pkg)` generates its older
package.

**Wiring a connection.** The module declares a `Querier` with one method,
`query(text, params) → { rows }`, which a node-postgres `Client` or `Pool` already satisfies.
Run the generated `can<Verb>` inside a transaction that has already run `sessionSetupSQL(true)`
and bound the `mint(claims)` result.

**A few sharp edges.**

- *Composite primary keys.* An object with `pk (a, b, …)` has no single-column row
  identity, so it gets no `can`, `listResources`, or `checkMany`. The generated code
  lists it in a banner. Check those rows through a related object or your own
  predicate.
  `@kept` finds such a row by every column of the key. Every other term that finds a
  row by its key takes a column `id`, and `validate` warns where the SQL does so: that
  is right only where the table has one and it is unique.
- *Admission filters.* `holds` bakes in the generic active-assignment read. When
  you need adopter filters such as disabled roles or scoped grants, use the
  `assignmentsSQL` + `resolveHeld` seam instead: run your own filtered read, then
  resolve. That covers the application plane. If the same rule must also hold under RLS,
  put it in the relation `rolejoin` names rather than in the read — the emitted
  definers join that relation and cannot see an application filter.
- *Extra claims.* `Claims.extra` carries deployment claims the spec's contract
  doesn't model.
- *Which verbs get a row check.* Only `select` (read) and `update` (edit) get one,
  and the reusable `check` covers those. `@pdp` verbs decide on held permissions —
  call `can<Verb>(held)`, or read `caps(held)` for a boolean; passing one to `check`
  throws a capability-gate error, never a silent "ungoverned". Insert and delete
  have no pre-flight check.
- *Two affordance axes.* `caps(held)` answers the verb axis: can this principal
  publish? `roleTiers(held)` answers the role-tier axis: is this principal a platform
  admin, or a tenant owner? A wildcard role or a global plane membership can't be read
  off the verb set, so the two stay separate accessors over separate held sets. Both
  are UI hints; the floor still decides. `roleTiers` reads a held-roles set
  (`EffectiveRoles`), resolved by the generated `holdsRoles` / `resolveHeldRoles`, or
  built from a session with `newEffectiveRoles`. A preset at a `virtual` level
  is a plane role and lists first; the rolestore's scoped presets follow.
- *Multiple rolestores.* The holds surface is suffixed per rolestore (`holdsStaff`,
  `holdsOps`, …). A `@pdp` verb whose permission no rolestore vocabulary covers is
  flagged in a banner: nothing can produce its `held`, so resolve it yourself or
  add a rolestore.
