---
title: "Borrowing predicates"
sidebar:
  label: "Borrowing predicates"
---

## Borrowing a predicate for an operation

A predicate-only permission compiles with no operation, so a bounded wildcard and
a grant that confers only `select` both take their strict form. A version history
table that borrows its document's reach would then read less than the document.
Naming the operation compiles the borrowed permission as that operation would:

```demesne context=borrowed-template-reach
object version {
  table versions
  scoped estate > space
  relation reader: viewer via object template_reach->bound on template_id for select
  relation writer: viewer via object template_reach->bound on template_id
  permission view = @scoped and reader @rls maps select
  permission edit = @scoped and writer @rls maps update
}
```

This emits `template_reach_can_bound_for_select` beside `template_reach_can_bound`.
`for` applies only to a predicate-only permission; a permission that maps an
operation already has one.

## A borrow asked once a statement

A borrowed permission is a function call on the row's column, and Postgres runs
it for every row the statement reads. Each call parses the claims setting once,
as `jsonb`, and reads every claim from that one binding, reading an unset or
empty setting as no claims:

```demesne from=examples/tree.demesne
relation open_space: member via object space->view on space_id
```

When the column is one the object is contained by, every row the policy admits
holds the same value there, the caller's claim, and the answer is the same for
all of them. `pinned` says so:

```demesne from=examples/tree.demesne
object page {
  table pages
  scoped estate > space
  relation open_space: member via object space->view on space_id pinned
  permission view = @scoped and open_space @rls maps select
}
```

The call becomes `(SELECT auth.space_can_view(<space claim>))`, which Postgres
evaluates once for the statement. The rows admitted are the same, since the
containment term beside it already requires `space_id` to equal that claim.

The compiler accepts the marker only where that holds, and refuses it:

- on a column that is not one of the object's scope columns;
- on a `wildcard` or `exact` level, whose column may be NULL;
- on a level that a grant or a claim reach widens for the operation, since a
  row reached that way holds another value;
- inside a `require`, which is compiled outside the permission's containment.
  Borrow there without `pinned`.

## A policy borrows by the borrowed rows

When the borrowed permission is the whole of the other table's read rule, a
policy needs no definer to ask it: the caller may read the row exactly when the
caller may read the other table's row. The policy then reads that row itself,
under that table's own policies, named in the tables schema:

```sql
EXISTS (SELECT 1 FROM public.docs AS demesne_borrowed WHERE demesne_borrowed.id = notes.doc_id)
```

Postgres plans that read into the statement as a join, where a definer call
starts a plan of its own for every row. The answers are the same, since the
policies on `docs` are the borrowed permission and its `require`.

A policy borrows this way only when all of these hold, and calls
`<object>_can_<verb>` otherwise:

- the borrowed verb is the other object's one `@rls` permission that maps
  `select`, and the borrow names no operation or `for select`;
- the other object has no `admit` arm for `select`, since a borrow lends the
  permission without it while the table's policy holds it;
- no other object rules the same table, whose policies would then be more than
  the one permission;
- the borrow is not `pinned`, which is already asked once a statement.

A definer never borrows this way. It runs as its owner, past every policy, so
a read of the other table there would admit every row. A borrow inside a
definer, a point check or an export is always the definer call.

Two things follow. The caller reads the other table, so it needs `SELECT` on
that table's key, as it does to read the table at all. And a borrow definer
that only policies called is now called by no policy: it is emitted as
`revoked`, if a generated function still calls it, or not at all. Code of your
own that called `<object>_can_<verb>`, which was never `callable`, gets
`permission denied` or finds no function; read the other table's row under its
policy instead, or `export` the permission.

## Credential confinement, admit arms and exported permissions

An integration token belongs to no principal table. Its authority is its kind and
the folder it is confined to, carried as claims:

```demesne context=folder-people-and-tokens
object folder {
  table folders
  scoped estate > space
  relation confined:        robot via closure paths(ancestor_id, descendant_id) on id        from claim folder_id missing allow
  relation confined_parent: robot via closure paths(ancestor_id, descendant_id) on parent_id from claim folder_id missing allow
  relation member: person via grant folder_members(folder_id, principal_kind, principal_id, access)
  permission view   = @holds(folders:read) + member:read  @rls maps select
  permission create = @holds(folders:write)              @rls maps insert
  permission edit   = @holds(folders:write)              @rls maps update
  admit select, update = @kind("robot") and @within(estate) and @within(space) and confined
  admit insert         = @kind("robot") and @within(estate) and @within(space) and confined_parent
  export edit as folder_write_allowed(id text as check_folder_id, estate_id text as row_estate_id, space_id text as row_space_id)
}
```

`via closure ... from claim <key>` keys the closure on a claim instead of the
owner. `missing allow` treats a token with no folder claim as unconfined;
`missing deny` refuses it. With no `base`, on the relation or on a `closure`
declaration, the closure is yours to maintain and no trigger is emitted. A
claim-keyed closure names no principal, so a reverse enumerator refuses to
reverse it inside a permission.

`admit <ops> = <expression>` adds an arm to the table's policy for those
operations, contained like the permission. It is not part of the permission: a
`via object folder->view` borrow lends `view` without it, and the accessor
listing for `folders` lists people rather than tokens. The `Can<Verb>` point
checks and exports do include it, because they answer for the table.

An arm can ask that a claim is absent, beside the terms that admit. Here a token
confined to no folder reads its space's settings, and one confined to a folder
reads none:

```demesne context=folder-people-and-tokens
object space_settings {
  table space_settings
  scoped estate > space
  permission view = @holds(folders:read) @rls maps select
  admit select = @kind("robot") and @within(estate) and @within(space) and @claim("folder_id", null)
}
```

The test compiles to `<claim> IS NULL` and only narrows. Written alone, or
beside nothing but other tests, it would admit every request that lacks the
claim, so it is refused there:

```demesne invalid context=folder-people-and-tokens
object space_settings {
  table space_settings
  scoped estate > space
  permission view = @holds(folders:read) @rls maps select
  admit select = @claim("folder_id", null)
}
```

`export <verb> as <name>(<column> <type> [as <parameter>], ...)` emits the
operation's whole predicate (the permission, its admit arms and its `require`)
as a boolean function over parameters in place of the row's columns. A
hand-written move function can then ask whether the caller may write the folder
at its destination with the same predicate the policy enforces, rather than a
second copy of it. Every row column the predicate reads must be bound.
