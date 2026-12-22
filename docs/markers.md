---
title: "Markers: a container that confines the operations it names beneath it"
sidebar:
  label: "Markers"
---

Some containers are owned by one activity while it lasts: a space made by a
job, a folder made by an import. Rows under such a container should be written
only by that activity, whoever else can reach them.

```demesne from=docs/contexts/marked-spaces.demesne
object space {
  table spaces
  level space
  scoped estate > space
  marker made_by from claim job_id confines insert, update, delete
  …
}
```

`marker <column> from claim <key> confines <operations>` goes on the object
that declares a level. Every other object scoped at that level gains one more
restrictive condition for each named operation:

| The row's level column | The container's marker | The write |
|---|---|---|
| NULL | | is asked nothing |
| names no container, or one the caller does not hold | | is refused |
| names a container the caller holds | NULL | passes |
| names a container the caller holds | set | passes when the session's claim equals it |

A marker confines its ops to callers whose containment, reach or claim-only
branch holds the container, for every container, top-level included. The
caller's containment holds a container when the caller's claims name it and
each level above it. A reach holds it when one of the caller's grants reaches
it. A claim-only branch, which asks only the caller's claims, such as an
operator's membership or a platform role, holds every container. Declaring a
marker for an operation makes that operation holder-only, so a `@public` or
`@self` permission for it admits only callers who hold the row's container.
Those terms ask nothing of where the row sits, yet the row is refused beneath
any container the caller does not hold, whatever its marker column holds.

No object is edited: the condition joins each object's
`<table>_<operation>_require` policy, its point checks and any predicate
another object borrows from it. The container's own row keeps its own rule.
Several markers on one level all apply. With `through closure <table>`, naming
a closure declared over the container's table, every marked container above
the row's own confines too.

The object that declares a level may instead be scoped at exactly the levels
above it, for a container that callers stand above rather than in:

```demesne from=docs/contexts/marked-spaces-above.demesne
object space {
  table spaces
  level space
  scoped estate
  marker made_by from claim job_id confines insert, update, delete
  …
}
```

Its own rows keep the rules they would have if it declared no level. Its
containers are held by the levels above them: the caller's containment holds
a container when the caller's claims name each level above it, whether or not
they name the container, and a reach holds it when one of the caller's grants
reaches a level above it. A claim-only branch holds every container, as
before. So a caller standing in the estate writes beneath any of its spaces
that is unmarked or marked with the caller's claim, and beneath no space of
another estate. The level is refused on an object scoped neither at it nor at
exactly the levels above it.

Reads are confined only when `select` is named, and a marker that confines
`select` must confine `update` and `delete` as well: Postgres applies a write
only to rows the read policy shows, so the compiler refuses a spec in which a
write could pass where the read is refused.

Each marker compiles to `<table>_<column>_marker_admits(container, claim)`,
a definer, because the caller may not be able to read the container's row. It
answers only for a container the caller holds. For any other it is false,
whatever the container's marker column holds, so calling it directly tells a
caller nothing about another tenant's containers.

## Lending the markers to one permission: `lend markers`

Some writes belong to an act on the containers themselves, not to the activity
that marked one: closing an estate records an event about every space in it,
marked or not. An object may let one named permission pass its markers:

```demesne context=marked-spaces
object space_event {
  table space_events
  scoped estate > space
  permission view    = @scoped @rls maps select
  permission record  = @scoped @rls maps insert
  permission closing = @scoped and @row(kind, "closed") and @claim("act", "close") @rls predicate
  lend markers for insert to closing
}
```

`lend markers for <operations> to <permission>` turns the markers' condition
for those operations into "the markers admit the row, or the permission holds".
It widens nothing else. The write must still pass a permission of its own, so
above a caller still needs `record`, and it must still pass the object's
`require` for that operation. Every other row keeps the markers' whole
condition, and so does every other object. The lent permission carries its own
containment and its own `require`, and it is compiled for the operation. A
subject whose reach passes the containment, such as a platform role, must still
meet the permission's terms to pass the markers.

The permission is one of the object's own and is `@rls predicate`. An operation
is lent once, and only where a marker confines it.

`lend markers for <operations> to <permission> at <level>` is for a row written
through [an arm that binds its own level](borrowing.md): the caller stands above
the level and carries no claim for it, so the permission's containment there
could never hold. It drops the same containment from what is lent as
`admit … at` does, and is refused on the same terms: a level above it stays, and
every branch of the permission binds the level, and each level beneath it, as an
arm's must. The permission still needs an
arm or a permission that admits the row. An operation may be lent twice, once
plainly and once at the level; either passes the markers.

## An object scoped above the level: `beneath`

An object scoped only above a level may still place each row in one of the
level's containers, by the level's column, without being contained by it:

```demesne context=marked-spaces
object ledger {
  table ledgers
  scoped estate
  beneath space
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
}
```

`beneath <level>` says the rows sit beneath the level's containers. The
level's markers then confine them exactly as they confine an object scoped at
the level: a ledger naming a marked space is written only under the space's
claim, and one naming no space is asked nothing. Nothing else about the object
changes. The object must be scoped at exactly the levels above the level, and
some object must declare the level.

## The nearest marked container: `through nearest closure`

With `through closure`, every marked container above the row's own confines
it, so a container marked inside another is written under neither claim alone.
When marked containers nest and the inner one should decide, read the closure
for the nearest one instead:

```demesne context=notes-in-spaces
closure paths(anc, des)
  base spaces(id, parent_id)
  depth hops

object space {
  table spaces
  level space
  scoped estate
  marker made_by from claim job_id confines insert, update, delete through nearest closure paths
  marker kept_by from claim kind_id confines insert, update, delete through nearest closure paths
}
```

The nearest container at or above the row's own that carries any of the
object's nearest markers decides. Each of its markers applies, an unset one
passing, and the marked containers above it don't confine. An unmarked
container belongs to the nearest marked one above it. Where a closure holds two
marked containers equally near, both decide, so a write needs the claims of each.
In a tree there is only ever one: a unique index on the descendant and the depth
keeps it so.

| The row's container | Nearest marked at or above | `job_id`, `kind_id` that write |
|---|---|---|
| unmarked, under no marked one | none | any |
| `made_by` J, `kept_by` K | itself | J and K |
| unmarked, under the one above | that one | J and K |
| `made_by` J2, `kept_by` K2, under the first | itself | J2 and K2 |
| `kept_by` K3 alone | itself | any job, and K3 |

The closure must declare `depth`, which says which container is nearest, and
every nearest marker of an object reads the same closure.
