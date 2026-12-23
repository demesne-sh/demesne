---
title: "A permission held at every value of an array"
sidebar:
  label: "Permissions over arrays"
---

`@holds` asks whether the caller holds a permission at the row's scope. Some
rows name several places at once. An invitation to three spaces should be
written only by someone who may invite to all three:

```demesne context=estate-space-role-store
object invite {
  table invites
  scoped estate
  permission view   = @holds(invites:read)  + @holds(invites:read every space_ids at space)  @rls maps select
  permission create = @holds(invites:write) + @holds(invites:write every space_ids at space) @rls maps insert
}
```

`@holds(<permission> every <column> at <level>)` reads an array column of the
row. It is true when the array is not empty and the caller holds the permission
at every value in it, each taken as the scope at `<level>`, beside the row's own
scope columns at the levels above. An assignment pinned to one space satisfies
its space and no other, and an estate-wide assignment satisfies them all.

Every value must also be a real place inside the row's own scope. The compiler
finds the object that declares `level <level>` and requires each value to be a
row of it whose parent columns equal the row's. A value from another estate, an
id that names nothing, and a NULL element each make the term false. So does a
NULL array.

The term compiles to one generated function, `<admin>_has_perm_every_<level>`,
which the policy calls with the array. The object must be scoped at every level
above `<level>`, and the rolestore must hold assignments at `<level>`. A reader
listing cannot name these callers, so an object whose listing would need to is
refused, as with any term the listing cannot state.

## A generated column from the elements a row holds

The elements say which rules a row holds, and a query may want that in a plain column, to
leave rows out before the policy judges each. A generated column needs an immutable
expression, and Postgres has none that joins an array. `elements` makes one:

```demesne context=estate-spaces
object doc {
  table docs
  scoped estate
  relation shared: member via edge doc_shares(member_id, doc_id) key rule
  permission view = some r in rules_live prefix "read." held rules_held (shared) @rls maps select
  elements doc_ways = rules_live prefix "read." joined
  elements doc_open = rules_live prefix "read." except prefix "read.s.", "read.standard" any
}
```

`joined` answers the elements that start with the prefix, each once in byte order with a
space between, and an empty text where there is none. `any` answers whether there is one.
`except` passes over elements by their text or by a prefix. The prefix must be one that a
`some` of the object binds in the same column, so the two can't drift apart.

```sql
ALTER TABLE docs ADD COLUMN ways text NOT NULL GENERATED ALWAYS AS (auth.doc_ways(rules_live)) STORED;
```

The function reads no table and decides nothing: the policy still judges every row a query
keeps. PUBLIC may run it, since whoever writes a row runs what its columns call.

**Never edit an `elements` line that a column stands on.** Postgres doesn't work stored
values out again when a function's body changes, so the old ones would stay. Write a line
with a new name, and the column again over it.
