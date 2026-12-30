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

## Objects that borrow of each other

Two objects may borrow of each other as long as no permission comes back to
itself. Here a part is added by whoever may change its whole, and changing the
whole asks who may edit it:

```demesne context=estate-spaces
object whole {
  table parts
  scoped estate
  relation itself: member via object part->edit on id
  permission changed = itself @rls predicate
}
object part {
  table parts
  scoped estate
  relation keeper: member via keeper_id
  relation whole: member via object whole->changed on whole_id
  permission view = @scoped @rls maps select
  permission edit = @scoped and keeper @rls maps update
  permission add = @scoped and whole @rls maps insert
}
```

Were `edit` to ask `whole` too, the spec would be refused, and the finding names
the way round: each function would call the other without end. What a permission's
`require`, the `admit` arms and the markers lent to it ask counts as asked by it.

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

Without the marker a policy does the same by itself wherever the call stands
beside `<column> = <claim>` in the same `and`: there the claim is the column. That holds
where `=` means the same value, as it does for text, numbers and ids. For a type whose `=`
takes two values as one, such as `citext`, the function is asked with the claim's spelling.

## A borrow asked once for the row a request names

A save of one document may write thirty rows of a child table, and each asks the
same document's right. `asked once at claim` names a claim that says which row to
ask about first:

```demesne context=estate-spaces
object doc {
  table docs
  scoped estate
  permission view = @scoped @rls maps select
  permission writing = @scoped and @row(status, "open") @rls predicate
}

object line {
  table lines
  scoped estate
  relation doc: member via object doc->writing on doc_id asked once at claim written_doc
  permission view = @scoped @rls maps select
  permission add = @scoped and doc @rls maps insert
}
```

The policy asks

```sql
CASE WHEN doc_id = (SELECT <written_doc>) THEN (SELECT auth.doc_can_writing((SELECT <written_doc>)))
     ELSE auth.doc_can_writing(doc_id) END
```

and Postgres works the sub-select out once a statement. The claim opens nothing:
every row is still compared, the right is asked in full, and a row of another
document, a request without the claim and a claim that names somebody else's
document are judged as without the words. Give the claim a name of its own, which
no rule reads. A borrow asked so always calls the function, also where a policy
would have read the borrowed rows. It is written in policies alone: a function, and
a way in that `outline claim` keeps apart, runs once a row and would gain nothing.

## A borrow asked together for the rows a request names

A search finds the ids of a few thousand documents first and then reads their lines.
Asked of each row, the document's right is a function call for every line. `asked
together in setting` names a setting that lists the ids the request is about to read,
and the policy asks for all of them at once:

```demesne context=estate-spaces
object doc {
  table docs
  scoped estate
  permission view = @scoped @rls maps select
  permission reading = @scoped and @row(status, "open") @rls predicate
}

object line {
  table lines
  scoped estate
  relation doc: member via object doc->reading on doc_id asked together in setting docs_named
  permission view = @scoped and doc @rls maps select
}
```

The request writes the ids as a JSON array of strings in `request.docs_named`, before
the statement and for its transaction alone:

```sql
SELECT set_config('request.docs_named', '["d1", "d2"]', true);
```

The policy asks

```sql
CASE WHEN doc_id IN (<the ids named>) THEN doc_id IN (SELECT auth.doc_can_reading_named_in_docs_named())
     ELSE auth.doc_can_reading(doc_id) END
```

and Postgres works each list out once a statement. The function returns the named ids
that the caller's own claims admit, by the same rule `doc_can_reading` asks of one row.
The setting opens nothing: an id that the caller may not read is left out of the list,
and a row whose id isn't named is asked as without the words. A request that names
nothing gets the same answers more slowly. A setting that isn't a JSON array, or an id that isn't of the
spec's id type, fails the statement.

The rule asks of all the named rows at once what it would otherwise ask of each: a chain,
by `auth.<object>_composition_<relation>_among(ids)`, and a borrow, by
`auth.<object>_can_<permission>_among(ids)`, so that a lender of a thousand documents is
judged once. Where the rule keeps a caller out by a chain or a borrow, each row is asked
by itself.

Name the ids where a statement reads many rows of many documents. For one document,
`asked once at claim` is the shorter way. Like it, these words are written in policies
alone, and every relation that asks a borrow on the same column says the same words.
A rule that asks one stays in its policy under [`outline whole`](claims.md#a-large-rule-kept-whole),
since a function would ask of all the named rows again for each row it judges.

A table that is read by many documents and written for one takes both: `asked once at
claim written_doc and together in setting docs_named`. A row of the claim's document
is judged by the one ask, a row whose document is named with the others named, and any
other by itself.

The function's name holds the setting's. A name longer than the 63 bytes Postgres keeps
is refused, and so is one that another function of the spec has.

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

## Borrowing an admission

`via object <object>-><verb>` lends the permission alone. `via object <object>
admits <op> on <column>` asks instead whether the other table's policies for
`<op>` admit its row: the permission that maps `<op>`, the arms for `<op>`, and
that permission's `require`, as the point checks and exports answer. A token
that may edit a folder through its arm then writes that folder's notes too:

```demesne context=folder-people-and-tokens
object folder {
  table folders
  scoped estate > space
  relation confined: robot via closure paths(ancestor_id, descendant_id) on id from claim folder_id missing allow
  permission view = @holds(folders:read)  @rls maps select
  permission edit = @holds(folders:write) @rls maps update
  admit select, update = @kind("robot") and @within(estate) and @within(space) and confined
}

object folder_note {
  table folder_notes
  scoped estate > space
  relation folder_writer: person via object folder admits update on folder_id
  permission view   = @holds(folders:read) @rls maps select
  permission create = folder_writer        @rls maps insert
}
```

The borrow calls `folder_admission_for_update(folder_id)`, a definer that
answers as the folder's update policy would, and is `STRICT`, so a row with no
folder is admitted by none of it. A policy never reads the folder's row in its
place, as it may for a borrowed verb. The compiler refuses `pinned` and `for`
beside `admits`, an operation no `@rls` permission of the object maps, and a
borrow of an admission in a select permission that the accessor listing
enumerates: the arms and the `require` name no readers to list.

```demesne invalid context=folder-people-and-tokens
object folder {
  table folders
  scoped estate > space
  permission view = @holds(folders:read)  @rls maps select
  permission edit = @holds(folders:write) @rls maps update
}

object folder_note {
  table folder_notes
  scoped estate > space
  relation folder_writer: person via object folder admits update on folder_id for update
  permission view   = @holds(folders:read) @rls maps select
  permission create = folder_writer        @rls maps insert
}
```

## An arm that binds its own level

An arm is contained like the permission: the row's column at each level of its
scope is held to the request's claim there. `admit <ops> at <level> = <expression>`
drops that hold at the level, and at any level of the scope beneath it, for that
arm alone, because its terms bind them themselves. Here a person standing at the estate, with
no space claim, writes a note at any space they may edit:

```demesne context=folder-people-and-tokens
object space {
  table spaces
  level space
  scoped estate
  permission view = @holds(folders:read)  @rls maps select
  permission edit = @holds(folders:write) @rls maps update
}

object space_note {
  table space_notes
  scoped estate > space
  relation space_writer: person via object space->edit on space_id
  permission view   = @holds(folders:read)  @rls maps select
  permission create = @holds(folders:write) @rls maps insert
  admit insert at space = space_writer
}
```

The arm compiles to the estate's conjunct and its terms, with no conjunct on
`space_id`. The borrow asks the space's own row, which the space's rule holds to
the request's estate, so a note lands only at a space the caller may edit there.
Its function is `STRICT`, so a row with no space is admitted by none of it. The
permission, the object's other arms and its `require` keep every conjunct.

The compiler refuses an arm at a level unless a level above it stays to contain
the row, and every branch of the expression borrows, unpinned, from the level's own object on the object's
column for that level, a verb or an admission. A pinned borrow is asked at the claim, which the arm no
longer holds the row to. What the borrow asks must also name the caller on
every branch, through a relation to a principal, a grant, `@holds` or `@self`:
a borrowed permission that tests only claims, such as `@scoped`,
`@kind("robot")` or a closure from some other claim, holds at every space the
request's estate reaches. For an admission that means the permission and each of
the object's arms for the operation. A borrow inside what is asked is followed in
turn, to a depth of 16 borrows. A branch that binds nothing would admit a row
at any space:

```demesne invalid context=folder-people-and-tokens
object space {
  table spaces
  level space
  scoped estate
  permission view = @holds(folders:read)  @rls maps select
  permission edit = @holds(folders:write) @rls maps update
}

object space_note {
  table space_notes
  scoped estate > space
  relation space_writer: person via object space->edit on space_id
  permission view   = @holds(folders:read)  @rls maps select
  permission create = @holds(folders:write) @rls maps insert
  admit insert at space = space_writer + @kind("robot")
}
```

A closure from the caller's own claim at the level does name the caller, under
two conditions. Its relation reads the level's own object on its key, or on the
parent edge its closure is kept from, walking down. And the same branch holds
the row with a plain `@within` at every level above, so the row stays in the
request's own estate. A space whose parent is at or beneath the caller's own
space sits beneath it, never beside it. Here a robot records the making of a
space it may make. That is a space beneath its own, or, for a robot standing at
the estate with no space claim, any space of its estate:

```demesne context=folder-people-and-tokens
closure space_tree(ancestor_id, descendant_id)
  base spaces(id, parent_id)

object space {
  table spaces
  level space
  scoped estate
  relation made_beneath: robot via closure space_tree(ancestor_id, descendant_id) on parent_id from claim space_id missing allow
  permission view   = @holds(folders:read)  @rls maps select
  permission create = @holds(folders:write) @rls maps insert
  admit insert = @kind("robot") and @within(estate) and made_beneath
}

object space_note {
  table space_notes
  scoped estate > space
  relation space_maker: robot via object space admits insert on space_id
  permission view   = @holds(folders:read)  @rls maps select
  permission create = @holds(folders:write) @rls maps insert
  admit insert at space = space_maker
}
```

The closure still names nobody in four cases: it comes from any other claim, it
reads any other column, it reads the parent edge upward, or the branch's
`@within` is missing, `nullable` or inside a union. It also names nobody when
what it reads is reached through a further borrow.

### A level above the innermost

`admit … at` may name any level of the scope that has another above it. The arm
then drops the row's containment at that level and at each level beneath it, and
every branch must bind them all. The named level takes a borrow, as above. Each
level beneath it takes one of three terms:

- such a borrow, from that level's own object on its column;
- `@row(<column>, null)`, so the row stands at no such container;
- a [transient subject](transient-subjects.md) on that column, so the row stands
  at the one the request's claim names. A `transient set` doesn't count.

Here a person standing at the estate records something at any space they may
edit, either at no folder or at the folder their request was made for:

```demesne spec
topology { level estate level space parent estate level folder parent space }
subject person { anchor folder; reach self; identifies sub; roles none; binds owner }
subject made_folder { anchor folder; reach self; identifies made_folder; roles none; transient }

object space {
  table spaces
  level space
  scoped estate
  relation owner: person via owner_id
  permission view = owner @rls maps select
  permission edit = owner @rls maps update
}

object entry {
  table entries
  scoped estate > space > folder
  relation space_writer: person via object space->edit on space_id
  relation made: made_folder via folder_id
  permission create = @self(author_id) @rls maps insert
  admit insert at space = (space_writer and @row(folder_id, null)) + (space_writer and made)
}
```

An `update` or a `delete` finds only the rows a read shows, so an arm for either is
refused unless a `select` arm at the same level, or at one above it, stands beside
it: without one the write would change nothing and say nothing. The check asks
for the arm, not that its terms cover the write's.

The arm doesn't prove that the folder belongs to that space: a foreign key on both
columns, or whatever mints the claim, must hold that.

## Exporting a permission

`export <verb> as <name>(<column> <type> [as <parameter>], ...)` emits the
operation's whole predicate (the permission, its admit arms and its `require`)
as a boolean function over parameters in place of the row's columns. A
hand-written move function can then ask whether the caller may write the folder
at its destination with the same predicate the policy enforces, rather than a
second copy of it. Every row column the predicate reads must be bound.
