---
title: "wildcard — a NULL scope column on the row side"
sidebar:
  label: "wildcard"
---

The rule above is about a role assignment: NULL at a scope level means "every
value at that level". A row can want to say the same thing. A role definition
that belongs to the whole workspace rather than to one project stores
`project_id = NULL` and means *all* projects, not *no* project.

Containment does not read it that way by default, and it must not: `scoped
tenant > project` emits

```sql
tenant_id = <tenant claim> AND project_id = <project claim>
```

and `NULL = anything` is NULL, so a workspace-wide row is invisible to every
session — including the one that owns it. Mark the level to opt that column into
the assignment-side reading:

```demesne context=project-role-store
object role {
  table  roles
  scoped tenant > project wildcard
  permission view = @holds(members:read) @rls maps select
}
```

The marked level's conjunct becomes

```sql
tenant_id = <tenant claim> AND (project_id IS NULL OR project_id = <project claim>)
```

Three things to know before using it:

- **It is additive on the marked level and nothing else.** The emitted predicate
  gains exactly one disjunct, `<col> IS NULL`. Every row that was visible before
  is still visible, on the same terms; the only rows whose visibility changes are
  the NULL ones, which no session could reach at all. Unmarked levels — including
  the parent, and including the same level on a different object — keep the bare
  equality, so a project-scoped row stays invisible to another project's session.
- **It says "everywhere below the parent", not "nowhere".** A row with a NULL
  project is reachable from any session in its tenant, which is what a
  tenant-wide row means. If you want a partition instead — workspace sessions see
  only workspace rows — do not mark the level; store a real value.
- **It is containment, not permission.** The authority conjunct is untouched, and
  it is what decides who may write such a row. `@holds` passes the *row's* scope
  columns to the definer, so a NULL project is checked at tenant scope: an
  assignment pinned to one project does not satisfy it. On a containment-only
  object (`@scoped` alone) there is no such check, and any session in the tenant
  can write a wildcard row — mark the level there only if that is what you mean.

The marker is rejected where it could not bind: on a virtual level, which emits
no containment conjunct at all, and on a level entity's own level, whose scope
column is the primary key. Both would be silent no-ops otherwise.

## Bounding the wildcard, and `exact`

`wildcard` admits a NULL row to every session beneath the parent, for every
operation. `confers` bounds it to the operations that should see such a row:

```demesne context=project-role-definitions
scoped tenant > project wildcard confers select
```

The named operations keep `(project_id IS NULL OR project_id = <claim>)`. Every
other operation gets

```sql
project_id IS NOT DISTINCT FROM <project claim>
```

which a NULL row passes only for a session that carries no project claim. So
with `confers select`, a session standing in one project reads the shared rows
and cannot insert, change or delete one. Leave `insert` out of the list unless a
session standing in a project is meant to write rows that every project sees:
with `insert` conferred, the check on a new row is the widened form, and nothing
stops such a session from leaving the column unset.

`exact` is the partition the wildcard is not. It gives every operation the
`IS NOT DISTINCT FROM` form:

```demesne context=estate-spaces
object notice {
  table notices
  scoped estate > space exact
  permission view   = @scoped @rls maps select
  permission create = @scoped @rls maps insert
}
```

A notice with no space is the estate's own. A session standing at the estate,
with no space claim, reads and writes those rows and no space's. A session
standing in a space reads and writes that space's rows and never the estate's.
The column is nullable, as a wildcard's is, and the marker is rejected on a
virtual level and on a level entity's own level for the same reasons.

Because the check keys on the permission verb at query time,
editing a role's permissions array changes the floor immediately, with no
re-emit — unlike preset-key grants, whose key sets are baked into definer
bodies. `@holds` needs a rolestore with a `permissions` column and a verb from
its vocabulary, and rides the @rls and @check layers; in a @pdp permission,
write the permission key as a bare term.

A vocabulary permission can **imply** others, so one held verb confers a set:

```
vocabulary admin {
  permission platform:manage implies *
  permission tenant:manage   implies project:manage, billing:*, invitations:*
  permission project:manage  implies records:*, content:*
  permission records:read
  permission records:write
  …
}
```

An implication item is a permission of the same vocabulary, a `<domain>:*`
wildcard standing for every permission in that domain, or a bare `*` for the
whole vocabulary. Implication is transitive (`tenant:manage` reaches
`records:read` through `project:manage`) and cycles are a compile error. The two
axes are independent and both bind: the **key** is the ceiling — what level of
authority the role carries, fixed by the vocabulary, not by where it is
assigned — and the **scope** is the subtree it carries that authority over. A
`project:manage` role assigned at tenant scope therefore reaches every project
in that tenant but still confers no `billing:*`.

The closure is compiled into every surface from the one declaration: the
runtime's `resolve` (Rust, and TypeScript through WebAssembly) expands a held permission into its closure, and the
SQL definer tests the role's array against a generated
`<admin>_perm_implied_by(p_perm)` reverse closure with an array overlap. A NULL
`permissions` column fails closed.

## A term the scope never lets hold

A level that is neither `wildcard` nor `exact` compares its column with the
caller's claim before every rule of the object, an `@rls predicate` that another
object borrows included. A rule that asks for `@row(<column>, null)` or
`@claim("<key>", null)` at such a level can never hold there, and `validate`
warns of it. Leave the level out of `scoped` and ask `@within(<level>)` where a
rule needs it, make the level `wildcard` or `exact`, or take the term out.

The warning leaves out a level that a grant widens, and one that an `admit` arm
drops with `at`. A level that is `wildcard` for some operations alone counts as
open for all of them. A `require` is not read, since it is asked of the arms that
drop the level too.
