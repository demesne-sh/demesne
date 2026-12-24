---
title: "Shaping reach"
sidebar:
  label: "Shaping reach"
---

A grant, a wildcard and a borrowed permission cover most trees. The constructs
below cover the cases where one reach has to differ by object, by operation or by
where the session stands. Every one of them compiles into the same policies and
definers as everything else, so the floor, the `Can<Verb>` point checks and the
reverse enumerators keep agreeing. The examples use a document service: an
estate holds spaces, a space holds a tree of folders, and `paths` is the folder
closure (one row per ancestor and descendant pair, including the self pair).

## An accessor's role join widens at the deepest level the store covers

A role assignment left NULL at its deepest scope column reaches everything below
it. The accessor enumerator used to widen only at the object's own leaf, so a
document scoped `estate > space > folder` behind a rolestore that stops at
`space` pinned `space` strictly and lost the space-wide assignment from its
listing, while the policy still admitted it. The widening now lands at the
deepest level both the object and the store carry.

## A claim that lifts one level

```demesne from=examples/reach.demesne
grant overview at folder via claim view_mode = "all" confers select
```

A helpdesk supervisor whose session carries `view_mode = all` reads documents in
every folder of the space they stand in. The disjunct lands inside the `folder`
containment term of every object scoped at `folder`, next to any edge reach
there, so the estate and space terms and the object's own permission still
apply. It lands only on the operations it names, which is why `confers` is
required: a supervisor's writes stay confined to their own folder. There is no
edge, no subject and no definer, and the claim is minted by your session code the
way a `@kind` value is.

## Scope levels on a grant edge

A support approval is issued for a whole estate, or narrowed to one space, or to
one folder. The edge carries the deeper columns and the grant names them in order:

```demesne from=examples/reach.demesne
grant support at estate
  via edge approvals(holder_id, estate_id)
  active ended_at expires expires_at
  scope space  on space_id  missing deny
  scope folder on folder_id missing allow
```

`<table>_reach` and `<table>_reach_set` then admit an approval when each deeper
column is NULL (the approval covers every value there) or equals the session's
claim for that level. They read the session, not the protected row, so an
approval pinned to a folder reaches nothing while its holder stands in a sibling
folder. `missing` says what an absent claim means at that level: `deny` refuses a
pinned approval to a session that names no space, `allow` admits a
folder-pinned approval to a session standing at the space, where the object's own
folder term then bounds what it reads. The session claims are read through
`NULLIF`, so the definers answer rather than raise when called outside a request.

Three more functions come with a ladder. `<table>_reach_unscoped` and its `_set`
admit only approvals with every scope column NULL, and are emitted where a
policy uses them. `<table>_reach_in_<level>`
takes the selection as parameters, one per level down to that one, for callers
that are not policies, and is yours to call (`callable`). Each identifier must be given: NULL, or the
empty string for text identifiers, is refused, even for an approval that covers
every value there. To ask at a level higher up the ladder, call that level's function;
the grant's own level has none. An approval pinned deeper than the level asked about is
refused where that deeper level says `missing deny`, and admitted where it says
`missing allow`: a folder's approval reaches its space above.

An object chooses which of these its policies use, per operation:

```demesne context=support-approvals
object invoice {
  table invoices
  scoped estate
  reach support unscoped
  permission view = @scoped @rls maps select
}

object space {
  table spaces
  level space
  scoped estate > space
  reach support bound space for select
  reach support unscoped for update, delete
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
}
```

`unscoped` keeps estate billing away from a narrowed approval. `bound space`
admits an unscoped approval, or a narrowed one only for the row at the space the
session stands in, so a space-pinned helper can name its own space without
enumerating the others. The bound level must be one of the grant's scope levels,
and the object need not be scoped at it: an estate-scoped table whose rows carry
a `space_id` can let a space-pinned helper read its own space's rows and no
other space's, while the estate's own containment stays as declared.
`ValidateAgainst` requires that column on the object's table.

## A grant widens where the caller stands

A grant at a scope level lets its holder stand at rows the holder's own claims
do not name. It does not answer the rest of the permission. With

```demesne context=estate-space-folder-levels
grant support at estate via edge approvals(holder_id, estate_id)
subject helper { anchor control; reach via grant support; identifies sub; roles none }

object ledger {
  table ledgers
  scoped estate
  permission view = @scoped and @row(state, "open") @rls maps select
}
```

the policy is `(<the grant reaches estate_id> OR estate_id = <claim>) AND state
= 'open'`. A helper reads the open ledgers of the estates it is approved for,
and no shut one. The same holds on a level's own table (`level space; scoped
estate > space`), and on an object with a level below the grant's, where the
grant widens that one level's column and the lower columns and the terms still
apply. A permission with no term under the scope at all, such as
`view = @self(holder_id)`, gives a grant's holder nothing: there is no scope
for the grant to widen.

To let the grant's holders pass without the other terms, say so. There are two
ways, and both emit a branch of their own beside the rest:

```demesne context=support-ledger
permission view = (@scoped and @row(state, "open")) + via grant support @rls maps select
```

names the grant in the permission, and

```demesne context=audit-approvals-ledger
reach audit unscoped for select
```

declares it on the object for the operations it lists (see above; it needs a
grant with scope levels). An operation no such line names is bound by the
terms.

A grant named in a permission is refused where it would add nothing: on an
object with a level below the grant's, or where the reaching subject is
anchored at the grant's own level. There the grant already widens that level
for its holders and the permission's other terms bind them, so the term would
change no row. The whole-row pass cannot be stated on such an object.

A `pinned` borrow is refused on an object whose terms bind a grant's callers
this way, since such a caller's row need not hold the caller's own claim.

Before v5.0.0 a grant at an object's own lowest level, or reaching a level's
own table, passed without the permission's terms even when nothing said so.
Upgrading narrows those rules. Read every such object, and add
`+ via grant <name>` where the pass was meant: that permission then emits what
it did.

## Two directions over one edge

Documents are administered downward: a session at a folder reads the documents of
every folder beneath it. Templates are inherited upward: a folder reads the
templates of every folder above it and none of its children's. Both read the
same closure, with the columns swapped:

```demesne context=estate-space-folder-levels
grant descendants at folder via edge paths(ancestor_id, descendant_id) confers select
grant ancestors   at folder via edge paths(descendant_id, ancestor_id) named paths_up confers select
subject viewer { anchor folder; reach via grant descendants; identifies folder_id; roles none }

object template {
  table templates
  scoped estate > space > folder wildcard confers select
  reach descendants via ancestors for select
  permission view = @scoped @rls maps select
}
```

A grant's definers are named after its edge table. Two grants over one table
that emit different predicates must not share those names, so validation refuses
them until one is `named`. `reach <grant> via <other>` takes the subject's reach
through a different grant at the same level for the named operations, and the
reverse enumerator follows the same choice.

`via` takes a list, and the list may include the grant itself. An atlas is read
from the folder it is kept at, from every folder above it and from every folder
beneath:

```demesne from=examples/tree.demesne
object atlas {
  table atlases
  scoped estate > space > folder wildcard confers select
  reach descendants via descendants, ancestors for select
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
}
```

The folder term of the read becomes `folder_id IN (<descendants' set>) OR
folder_id IN (<ancestors' set>)` beside its own equality. The update names
neither grant, so it stays where the session stands. Each listed grant must be
an edge grant at the same level that confers the operations, and the reverse
enumerator lists the readers of every one.

This puts both directions into containment, for every term of the permission.
When the two directions must lead to different terms, such as everything
beneath but only public rows above, write them as closure relations instead, as
[A tree read in both directions](trees.md) does.
