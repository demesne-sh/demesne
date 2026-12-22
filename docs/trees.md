---
title: "A tree read in both directions"
sidebar:
  label: "Trees in both directions"
---

A reach puts the tree into containment, where it applies to every term of a
permission alike. A closure relation is a term, so one object can use both
directions and give each to different operations. A template is read by a
session standing at the folder it is kept at, at any folder above it, or at any
folder beneath it, which inherits it. It is written only from its own folder or
from above:

```demesne context=estate-spaces
closure paths(ancestor_id, descendant_id)

object template {
  table templates
  scoped estate > space
  relation beneath: member via closure paths(ancestor_id, descendant_id) on folder_id from claim folder_id missing allow
  relation above:   member via closure paths(descendant_id, ancestor_id) on folder_id from claim folder_id missing deny
  permission view   = @scoped             @rls maps select
  require view      = beneath + above + @row(folder_id, null)
  permission create = @scoped and beneath @rls maps insert
  permission edit   = @scoped and beneath @rls maps update
}
```

A closure relation names the closure's two columns, and the order is the
direction. The first column is the caller's side and the second is the row's.
Ancestor first, the caller's folder is the ancestor, so the relation reaches
rows at that folder and beneath it. Descendant first, it reaches rows at that
folder and above it. The closure holds each folder's pair with itself, so both
include the folder the caller stands at.

The `closure` declaration says which column is which. A relation whose columns
are not the declared pair, in one order or the other, is refused. Without a
declaration the first relation over the table fixes the edge, and later
relations are read against it the same way.

Over a declared closure each relation compiles to a set the statement computes
once:

```sql
folder_id IN (SELECT auth.paths_descendants(<claim>))   -- ancestor first
folder_id IN (SELECT auth.paths_ancestors(<claim>))     -- descendant first
```

Over an undeclared one it stays the per-row lookup
`auth.paths_reachable(<claim>, folder_id)`, with the arguments swapped for the
upward direction. Declaring the closure is how a spec moves to the set form.
`<closure>_reachable(ancestor, descendant)` is generated either way.

These functions answer only for the caller's own node. Each keeps its
argument, since the policy passes the claim, and returns nothing when the
argument is not the claim the relations over the closure read. A caller cannot
run one to list another node's tree. Code of your own that needs any node's
ancestors or descendants reads the closure table, under a role that may.

`missing allow` admits a caller that carries no folder claim, and `missing deny`
refuses one. Above, a session standing at the space, with no folder, reads and
writes every template in it. A row with a NULL `folder_id` is in neither set, so
the read's floor names it with `@row(folder_id, null)`, and no session standing
in a folder can write it.

## The ordered path

```demesne context=folder-templates
closure paths(ancestor_id, descendant_id) depth depth
```

`depth` names the closure column that holds how many edges separate a pair: 0
for a folder and itself, 1 for its parent. With it the compiler also emits
`<closure>_path(<node>)`, which returns the node's ancestors and the node
itself, root first, each with its depth. Code that folds what each level
declares into what the node is served reads the levels in that order. No
policy calls it and it answers for any node, so `EXECUTE` is revoked from
PUBLIC: grant it to the role that folds.

## Maintenance from the declaration

```demesne from=examples/chains.demesne
closure paths(ancestor_id, descendant_id)
  base folders(id, parent_id)
  scope space_id
  depth depth
```

`base` names the table the tree is kept in, with its id and parent columns. The
compiler emits one trigger function on it, `<closure>_maintain`, that keeps the
closure equal to the parent pointers through an insert, a change of parent and
a delete. It trusts the rows already there, so a closure adopted with rows in
it must already be right. The closure table needs a unique key on exactly the
ancestor and the descendant.

- `scope` names a column the base and the closure both carry, such as the
  tenant a tree belongs to. Every pair is written with its node's value, a
  parent must be in the same scope, and a row's scope cannot change once it is
  in the tree.
- `depth` is written on every pair. A unique index on the descendant and the
  depth keeps a node from ever having two ancestors equally near. Make it
  immediate, not deferrable: every step of a move leaves a tree.
- Every write that changes the closure first takes a transaction-level advisory
  lock, `pg_advisory_xact_lock(hashtext('<closure>'), hashtext(<scope>))`, or
  `(hashtext('<closure>'), 0)` with no scope. Moves in one scope run one at a
  time, and other scopes are not held up. Code that must read a stable tree,
  such as a check made before a move, takes the same key.
- A write that would corrupt the tree is refused with `check_violation` and a
  named constraint, which an application can map to its own error:
  `<closure>_acyclic` for a row made its own ancestor, `<closure>_parent_known`
  for a parent the closure does not hold in that scope, and
  `<closure>_scope_fixed` for a changed scope column. Insert a parent before
  its children. Within one statement that means listing it first.

## Two columns of one row

A closure relation can compare two of the row's columns where it would
otherwise compare a column with a claim. `from column <column>` names the row's
other column, which takes the caller's side of the order. An assignment may name
a team only at or beneath the team that leads it:

```demesne context=estate-spaces
closure lineage(ancestor_id, descendant_id)
  base teams(id, parent_id)
  scope space_id

object team {
  table teams
  scoped estate > space
  permission view = @scoped @rls maps select
}

object assignment {
  table assignments
  scoped estate > space
  relation within_lead: member via closure lineage(ancestor_id, descendant_id) on team_id from column lead_team_id missing allow
  relation over_lead:   member via closure lineage(descendant_id, ancestor_id) on team_id from column lead_team_id strict missing deny
  permission view   = @scoped @rls maps select
  permission create = @scoped @rls maps insert
  require create    = within_lead
  permission escalate = @scoped and over_lead @rls maps update
}
```

Ancestor first, the row's `team_id` must sit at or beneath its `lead_team_id`.
Descendant first, at or above it. `strict`, after the column, leaves a node out
of its own subtree, so `over_lead` holds only for a team strictly above the
lead. `missing` speaks for the other column: `missing allow` passes a row with
no `lead_team_id` and `missing deny` refuses it. A row whose own `team_id` is
NULL is in no subtree, so it fails either way.

Each relation compiles to one lookup generated for the closure,
`<closure>_descends(ancestor, descendant, strict)`:

```sql
(lead_team_id IS NULL OR (team_id IS NOT NULL AND auth.lineage_descends(lead_team_id, team_id, false)))
```

The lookup answers only for pairs in the caller's own part of the closure, so
the closure must be declared with `base` and a `scope` that the base object
holds at one of its levels, here the space. The lookup is true only for a pair
whose scope is the caller's claim at that level, and a caller with no such claim
gets false. A relation between two columns over any other closure is refused,
since its lookup would tell any caller how any two nodes are related:

```demesne invalid context=estate-spaces
closure lineage(ancestor_id, descendant_id)

object assignment {
  table assignments
  scoped estate > space
  relation within_lead: member via closure lineage(ancestor_id, descendant_id) on team_id from column lead_team_id missing allow
  permission view   = @scoped @rls maps select
  permission create = @scoped @rls maps insert
  require create    = within_lead
}
```

Like `@row`, such a relation tests the row and names nobody, so it only
narrows: write it in a `require`, or in an `and` beside a term that grants.
Alone or as a branch of a union it is refused, and an accessor listing cannot
enumerate it. It is refused under `not`, and inside the brackets of a `none`,
too: its lookup is false for a pair outside the caller's part of the closure,
so either would admit there.

## The nearest declaration

Settings often inherit down a tree: a folder uses its own theme, or its
parent's, or the nearest one above that sets a colour. Folding that in the
application takes the path and one read per level. A `nearest` lookup answers
in one call:

```demesne from=examples/tree.demesne
object theme {
  table themes
  scoped estate > space
  nearest theme_color(color text) via closure paths on folder_id
  permission view = @scoped @rls maps select
}
```

`theme_color(<node>)` returns `color` from the nearest row at or above the
node, counting only rows where the column is set. The closure must be declared
with `depth`. When the closure has a `scope` the object is also scoped by, a
row that names no node is the last resort for every node in its scope: above,
a theme with a NULL `folder_id` is the space's own.

The function takes a node and returns a column's value whatever the caller may
read, so `EXECUTE` is revoked from PUBLIC. Grant it to the roles that should
ask: a role your policies run as, if a policy calls it, or the owner of a
trigger that refuses a write against the inherited value.

`where <column> = "<value>"` after the node column counts only the rows whose
column holds the value, at every level and for the last resort alike:

```demesne from=examples/chains.demesne
object skin {
  table skins
  scoped estate > space
  nearest live_skin(id text) via closure paths on folder_id where status = "live"
  permission view = @scoped @rls maps select
}

object banner {
  table banners
  scoped estate > space
  permission view = @scoped @rls maps select
  require view    = @claim("folder_id", null) + @nearest(live_skin, skin_id from claim folder_id)
}
```

`@nearest(<lookup>, <column> from claim <key>)` is true of a row whose column
equals what the lookup answers at the node the caller's claim names. Above, a
caller standing in a folder reads only the banners of the live skin that serves
that folder: the nearest one at or above it, else the space's own. It is
written only in a `require`, because it names nobody. Where nothing serves the
node, or the caller carries no such claim, the term is unknown and the floor
admits nothing, so say which callers stand outside it, as `@claim("folder_id",
null)` does here. The lookup is read live, once a statement, so a change of
the nearest row counts at once.

The lookup is not PUBLIC's, and a policy runs as the caller. So the term calls
`<lookup>_own(<node>)`, emitted only when a term asks for it, which answers at
the caller's own claimed node and at no other.

`named <name>` on the declaration replaces the closure's table name at the
front of every generated function and trigger. Use it when a function of the
default name already exists.

A relation may still carry `base` itself, as before, and then maintenance is the
plain form with no lock, depth, scope or refusal. A closure has one base: two
relations naming different ones, or a relation disagreeing with the
declaration, are refused.

`examples/tree.demesne` is the worked spec.
