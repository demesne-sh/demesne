---
title: "Rules stored as data"
sidebar:
  label: "some, every and none"
---

Some adopters let their own users write access rules. The rules are rows, not
spec text, so the spec cannot name each one. It says instead how a stored rule
is read: which elements a row carries, what each element requires, and what the
caller must hold. The constructs below compile to the same policies and
definers as everything else, and each is refused where it could admit a caller
by itself.

## `some`: one element of an array column

```demesne context=estate-spaces
object doc {
  table docs
  scoped estate
  relation shared: member via edge doc_shares(member_id, doc_id) key rule
  permission view = some r in rules_live prefix "read." held rules_held (
      (@element prefix "read.share." and shared) + (@element prefix "read.open." and mode access = "open")
  ) @rls maps select
}
```

`some <name> in <column> ( … )` is true of a row when one element of the array
column satisfies the brackets. `prefix "<text>"` binds only the elements that
start with the text. `held <claim>` binds only the elements the claim's JSON
array also holds, so a rule the caller's credential does not carry is never
tried.
`clear of <claim>` binds only the elements the claim's JSON array does not
hold: a deny-list. When the claims carry no array under that name (the claim
is absent, or holds anything but an array), or the array holds a `null`, it
binds none, so a call that never worked the list out admits nothing through
it, rather than everything. `held` and `clear of` may both be written, in that
order, and each narrows.

Inside the brackets:

- `@element prefix "<text>"` tests the bound element.
- `@element held <claim>` is true when the bound element is one of the claim's
  JSON array, as `held` after the column is, but only where the term asks it.
  One arm can then ask the held list of some elements and not of others:

  ```demesne from=docs/contexts/estate-docs-element-held.demesne
  permission view = some r in rules_live prefix "read." (
        (not (@element prefix "read.h." + @element prefix "read.k.") + @element held rules_held)
    and every s in setting rule_slots where role = "require" nonempty ( … )
  ) @rls maps select
  ```

  asks `rules_held` of the elements that start `read.h.` or `read.k.` alone.
  A test of the element, of the declared row or of the row narrows the term it
  is joined to by `and`, and so does a `not`, `and` or `+` made only of such
  tests and `via conditions` relations, so stored conditions too can be asked
  of some elements alone: `(not (@element prefix "read.t.") + terms) and …`.
  Written alone, or joined by `+`, it would admit by itself, and it is refused.
- A **keyed edge**, `via edge <table>(<principal>, <object>) key <column>`,
  matches rows of the table whose key column equals the bound element. `on
  <row column>` matches the object against that column and not the row's key,
  and `where <column> = "<value>"` keeps only rows holding the value.

One element is bound at a time: a `some` does not nest. A keyed relation is
refused outside a `some`. How an object's reader listing names the callers a
`some` admits is under the conditional enumerator, above.

In the scan of the elements, the element is the column `v`, and demesne writes
the row's own columns by their bare names. A column of the row named `v`, read
inside brackets the scan judges by a `mode`, an `@row`, an `@clock` or a
relation's column, would compare the element instead of the row's value, so it
is refused, naming the term. Brackets that read no element are judged after
the scan and read the row's `v` as written. A composition's `path`, though,
judges a `some` with its element bound inside the scan, so there such brackets
are refused too. Rename the column, or test it beside the `some` rather than in
its brackets.

When nothing in the brackets reads the bound element (no `@element`, no keyed
or slot-bound relation, no `every` or `none`), the `some` tests its bounds
first and its brackets after:
`CASE WHEN EXISTS (SELECT 1 FROM unnest(<column>) … WHERE <bounds>) THEN (<brackets>) IS TRUE ELSE false END`.
The answer is the one the brackets give inside the element scan, but there
Postgres runs brackets that read no element once a row before it scans, so a
row with no element to bind would pay for them. The `CASE` keeps the order
whatever Postgres's cost estimates would make of a conjunction. Inside a
`not` the brackets are `IS NOT FALSE`, as wherever a negation meets what
cannot be decided.

Each `some` is a scan of its column of its own, and arms that each write `some
r in <column>` scan it once each, in the order they compile: a row only the
last of them admits pays for every scan before it. One `some` whose brackets
join the arms by `+` scans the column once:

```demesne from=docs/contexts/estate-docs-joined-arms.demesne
permission view = some r in rules_live prefix "read." (
      (@element prefix "read.s." and (owner + mode access = "open"))
    + (not (@element prefix "read.s.") and every s in setting rule_slots where role = "require" nonempty ( … ))
) @rls maps select
```

compiles to one `EXISTS (SELECT 1 FROM unnest(rules_live) … WHERE <first arm>
OR <second arm>)`. demesne does not join separate `some` terms this way itself,
because the joined scan answers as they do but does not fail where they do, and
a spec that writes it owns the difference:

- Separate terms try the first arm on every element before the second arm on
  any. One scan tries every arm on the first element, then every arm on the
  next. An element an arm cannot judge, because the claim or setting it reads
  is malformed or a call it makes raises, now raises before a later element
  that an earlier arm admits, where the separate terms would have answered;
  and an element an earlier arm admits can answer before a later element on
  which that arm would have raised.
- A test of the row moved inside the brackets, such as `mode access = "open"`
  above, is asked inside the scan, so where it is null the `some` answers false
  where `mode access = "open" and some …` answered null. A rule reads both as a
  refusal, but they differ inside a `not`, under an upper bound and in an
  excepted row's brackets, where a null counts.
- Bounds belong to the whole `some`. An arm's own prefix becomes an `@element
  prefix` test. `clear of` has no element test: `not @element held <claim>`
  is true of every element when the claim is absent, and raises when it holds
  anything but an array, where `clear of` binds none.
- Brackets that read no element, which a `some` of their own asks once after
  its bounds, are asked once for each element that reaches them.

## `every` and `none`: what a table declares for the element

An element often needs several things at once, and which things is itself
data:

```demesne context=estate-docs-rule-slots
permission view = some r in rules_live held rules_held (
      every s in rule_slots(rule) where role = "require" (
          (@slot(kind, "share") and shared) + (@slot(kind, "grant") and granted:read) )
  and none  s in rule_slots(rule) where role = "except" (@slot(kind, "share") and barred)
) @rls maps select
```

`every <name> in <table>(<key column>) ( … )` reads the rows of the table whose
key column equals the bound element, and holds when the brackets hold for each
of them. `none` holds when they hold for none. `where` keeps only the rows
holding a value. `@slot(<column>, "<value>")` tests the declared row, and
`@slot(<column> held <claim>)` is true when its column is one of the claim's
JSON array. A keyed edge or a `via composition` with `slot <column> [from
<declared column>]` matches one of its own columns against the declared row's.

`none` bars when the brackets cannot be decided for a row, and `every` fails on
one. A plain `not` keeps its meaning: it is true of what is not known to be
true.

An `every` over no rows holds, so an element that declares none, or whose rows
were removed by whatever route, is held back by nothing. Where that must
refuse, write `nonempty` after the table and its `where`: `every s in
rule_slots(rule) where role = "require" nonempty ( … )` holds only when at
least one counted row exists and the brackets hold for each. It compiles to
`EXISTS (<the counted rows>) AND NOT EXISTS (<a counted row the brackets
fail>)`. `nonempty` belongs to `every` alone: a `none` over no rows already
holds, so `none … nonempty` is refused.

A scope reads something of its rows: a `where`, a `@slot` or a slot-bound
relation. One whose brackets read nothing of them is refused.

The fields a scope reads of its rows are named, inside its brackets, as the
row's own columns are. A column of the row with the name of one of those
fields, read in the brackets by a `mode`, an `@row` or a relation, would read
the declared row's field, so it is refused, naming the scope: rename the column
or the field.

The scopes joined by one `and` are tested in the order written:
`CASE WHEN <first> THEN <second> ELSE false END`, so the second is never asked
of an element the first refuses. Postgres would otherwise order them by its
cost estimates, which can run a `none` whose brackets are dear before an
`every` that refuses for less. A scope's answer is always true or false, so
the order changes no answer. Write the scope that refuses most often, or most
cheaply, first. Other terms beside them stay conjuncts of their own.

### Required and excepted rows in one pass

An `every` and a `none` that read the same rows by one column, with the same
brackets, are written once:

```demesne context=estate-docs-some-brackets
every s in setting rule_slots where role = "require" nonempty and none where role = "except" (
    (@slot(kind, "share") and shared) + (@slot(kind, "grant") and granted:read) )
```

means `every s in setting rule_slots where role = "require" nonempty ( … ) and
none s in setting rule_slots where role = "except" ( … )` with the same
brackets, and is that pair everywhere a pair is read: in checks, listings and
messages. `and none where` follows an `every` that has a `where`, names the same
column and another value.

Wherever such a pair stands, written either way, demesne judges both in one
statement that names the brackets once: it passes over the required rows and
then the excepted ones, and fails on a required row whose brackets are not true
or an excepted row whose brackets are not false. Required rows are read first,
as the pair reads them, so it answers and raises where the pair would. A term
the two sides judge differently, such as a composition, which a `none` asks for
its upper bound, is asked of each row by its own side:
`CASE WHEN demesne_slot.role = 'require' THEN <its lower bound> ELSE <its upper bound> END`.
Brackets written otherwise on the two sides, or rows read otherwise, are judged
as two scopes. At an ancestor, a composition's judgment cuts the two sides'
brackets differently, so there the pair is two scopes too.

### An exception whose row was deleted

An excepted row bars whoever passes a composition: "all but who reads the document
it names". Delete that document and the composition admits nobody, so whoever was
barred by it is let in. `@gone(<composition>)` keeps the bar:

```
every s in setting rule_slots where role = "require" nonempty and none where role = "except" (
    (@slot(kind, "share") and shared)
  + (@slot(kind, "lend") and lent)
  + (@slot(kind, "lend") and @slot(role, "except") and @gone(named)) )
```

`named` is a `via composition` over a table with one row for each row this one names,
whose second column holds no row's key once that row is gone, as a foreign key with
`ON DELETE SET NULL` leaves it:

```
relation named: member via composition doc_names(doc_id, named_id) slot field from param
```

- `@gone` is true where the table has a row for this one, in the declared row's slot
  if the composition binds one, that names nothing that is there. A row that names
  nothing at all has no such row, and isn't barred.
- It asks nothing of the caller, so it bars everybody, and it is always true or
  false. It is refused wherever it could admit: write it in a `none`, or in brackets
  an `every` shares, beside the `@slot` value that the `every` leaves out.
- The composition has no `path` and isn't over the object's own table, where a null
  parent says that there is none.
- Every writer that brings a row back under its key must lay the names of it again.

An exception by what a caller reads is asked when the row is read. Whoever stops
reading the named row, by leaving a role or by deleting what let them read it, is no
longer barred. For a bar that nobody can step out of, name people or roles.

### Declared rows from a setting

`every <name> in setting <key> ( … )`, and `none` likewise, reads the rows
from the setting `request.<key>` in place of a table. The caller sets it
beside the claims, for the transaction, to a JSON object keyed by element,
each value a JSON array of objects, one a declared row:

```sql
SELECT set_config('request.rule_slots', '{"read.share.k1": [{"kind": "share", "role": "require"}, {"kind": "share", "role": "except"}]}', true);
```

```demesne context=estate-docs-rule-slots
permission view = some r in rules_live held rules_held (
      every s in setting rule_slots where role = "require" nonempty (
          (@slot(kind, "share") and shared) + (@slot(kind, "grant") and granted:read) )
  and none  s in setting rule_slots where role = "except" (@slot(kind, "share") and barred)
) @rls maps select
```

It compiles to `jsonb_to_recordset(<setting> -> <element>) AS demesne_slot(<fields> text)`,
with the setting read once a statement as
`(SELECT NULLIF(current_setting('request.<key>', true), '')::jsonb)`, so an
element calls no function: where the call works the rows out once, the policy
reads them for the cost of one parse. They are kept out of the claims because
every definer that reads a claim parses the whole claims setting on each call,
and rows a project declares by the hundred would make each of those calls
pay. `where`, `@slot`, `nonempty` and the slot-bound relations read an
object's fields as they read a table's columns.

- An element the object does not name declares no rows, as a table holding
  none for it.
- A value that is not an array, JSON `null` among them, or an entry that is
  not an object, fails the statement, and so does a setting that is not JSON.
- A field an entry lacks is NULL. One that is not a string reads as its JSON
  text.
- When the setting holds no object (it is unset, empty, or holds anything
  else), the term cannot be decided. It admits nobody, as `every` or as
  `none`, and inside a `not` it holds, so the `not` refuses too.

A field names a JSON key, which is case-sensitive while Postgres folds an
unquoted column name, so a field in upper case is refused. A definer reads the
setting as a policy does. A `path` reads its rows from a table only.

A permission's declared rows come through one generated function per table
and key, `<table>_declared_by_<key>`, which returns the columns permissions
read and no others. It takes the key as an argument and answers for any key: a
policy calls it with a row's own element, so it cannot be bound to a claim,
and any caller can run it. Keep nothing in a table a permission declares that
a caller of any tenant should not learn. A `path` reads its rows through a
function of its own (below), which no caller may run.

A definer that compiles a whole permission, such as the function another
object borrows it through (`via object`), reads the declared rows from the
table itself, as the function would, since it already runs as their owner.

A borrow of a permission that holds `some` terms is PL/pgSQL. It reads the
row's element columns once and asks which of the permission's families (each
`some`'s column and prefix) the row holds an element of. A row of one family
runs the permission with every other family's `some` taken out, and a row of
none runs it with all of them out; that is exact, since a `some` with no
element to bind is false. A row of several families runs the whole
permission. Each query is planned once a session, and a call starts only the
one it runs, so a permission of many families costs a row about what its own
family costs. Up to eight families are dispatched; a permission with more
compiles to one SQL query, as one with none does. Under `outline whole` a large
permission isn't split so: its function already asks the cheap parts first, and one
copy is quicker to compile.
