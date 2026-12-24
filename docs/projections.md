---
title: "Projections: some columns of rows the caller cannot read whole"
sidebar:
  label: "Projections"
---

A policy admits a row or hides it. It cannot show two columns of a row and
keep the rest. Field rules can, but they work through database roles, so with
one connection role for every request they cannot tell one caller from another.

A `projection` is a second way into a table that carries its own columns and
its own rule:

```demesne context=estate-spaces
object space {
  table spaces
  level space
  scoped estate > space
  projection space_cards(id text, name text as title) = @kind("member")
  permission view = @scoped and @row(status, "open") @rls maps select
}
```

`projection <name>(<column> <type> [as <output>], ...) = <expression>` emits a
function, `<name>()`, that returns the named columns of every row the
expression admits. Above, any member of the estate lists the id and name of
every space, including a closed one whose row `view` hides, and never sees
`status`. Query it like a table: `SELECT id, title FROM auth.space_cards()`.

The expression is compiled as an `admit` arm is: inside the object's
containment, with the same terms and the same validation, and with no part of
the object's own permissions. The columns are a fixed list, so adding a column
to the table exposes nothing new.

A projection is not inlined into the query that calls it. It computes every
admitted row first and the caller filters afterwards, so it suits small tables
of declarations, not large tables of content. Callers a projection admits are
not in the object's reader listing, which lists who reads whole rows.

## Keeping one plan

Postgres plans a projection's query on every call. Where the rows are few, planning a
long rule can cost more than reading them. `keeps one plan` has each connection plan the
query once, for every caller:

```demesne context=estate-spaces
object doc {
  table docs
  scoped estate
  relation picked: member via owner_id
  projection docs_picked(id text) keeps one plan = @kind("member") and picked
}
```

The rows are the same. Postgres plans again when a table the query reads changes shape.
A plan made for no caller in particular can't know how many rows a claim names, so a
borrow that begins at a list of keys in the claims is worked out first and its rows looked
up by those keys. The manifest marks the function `"one_plan": true` in `heads`.

A projection that takes a value or goes `through` a relation can't say so, nor can one whose
rule reads a claim for each row. Don't write it where one caller's rows are few and
another's are most of the table: one plan suits only one of them.

## Taking a value

A projection over a large table should not compute every row it admits. Give it
the value to look for, and an index can find the rows:

```demesne context=estate-spaces
object doc {
  table docs
  scoped estate
  permission view = @scoped and @row(status, "open") @rls maps select
  projection docs_naming(id text) given (topic text) where topic_ids holds topic = @kind("member")
}
```

`given (<value> <type>, …)` names the function's parameters, each `p_<value>`; a
type followed by `list` is an array. `where` says how a row must match them, each
test joined with `and`:

| Test | Compiles to |
|---|---|
| `<column> = <value>` | `column = p_value` |
| `<column> >= <value>`, and `>`, `<=`, `<` | `column >= p_value`, which a B-tree index serves |
| `<column> holds <value>` | `column @> ARRAY[p_value]`, which a GIN index serves |
| `<predicate>(<column or value>, …)` | a declared `external predicate` |
| `<column> starts <value> in <language>` | `column @@ to_tsquery(…)`, which a GIN index on the `tsvector` serves |
| `<column> near <value>` | `column %> p_value`, which a trigram index serves |
| `(<test> or <test> …)` | `(… OR …)` |

A value only narrows. The rule after `=` still decides which rows the caller
may have, and it never reads a value, so a caller can't widen what they see by
what they pass. Every value taken must be read, and a NULL value matches nothing.

Two bounds make a range, and over a partitioned table they leave out the
partitions beyond it, which a filter on the function's answer can't:

```demesne context=estate-spaces
object visit {
  table visits
  scoped estate
  permission view = @scoped @rls maps select
  projection visits_between(seen_at timestamptz) given (lower timestamptz, upper timestamptz) where seen_at >= lower and seen_at < upper = @kind("member")
}
```

`starts` finds the rows whose words begin with the value's. The language is a text
search configuration: a value the projection takes, or a name in quotes. The value
is quoted inside the query, so a sign of the query language in it is only a
character. Several words match in their order, each by its beginning, and an empty
value matches nothing. A value that names no text search configuration is an error
from the database.

`near` finds words close to the value, misspelt ones too. It reads the session's
`pg_trgm.word_similarity_threshold`, and needs `extension pg_trgm` declared, with
`schema "<name>"` where it isn't in `public`.

```demesne context=estate-spaces
extension pg_trgm

object doc {
  table docs
  scoped estate
  permission view = @scoped and @row(status, "open") @rls maps select
  projection docs_found(id text) given (word text, lang text) where (words starts word in lang or title near word) = @kind("member")
}
```

An `or` stands in brackets, between single tests. A NULL value fails its own test
and leaves the others of an `or` to decide.

An external predicate is your own SQL. Write it `LANGUAGE sql`, without
`SECURITY DEFINER` or a `SET` clause, and Postgres puts its body in the query, so
the indexes behind the operators it uses still serve. Written any other way it is
called for each row. It may see rows the rule would refuse, so it must not raise
an error that quotes one. Among its arguments, a name that `given` declares is
the value, never a column, so give a value a name no column has.

## An array that holds the caller's claim

`@row(<column> holds claim <key>)` is true of a row whose array column has the
claim among its elements. It compiles to `column @> ARRAY[<claim>]`, and a
request without the claim passes no row. Beside an `or` the index may not be
used, so give such a rule a projection of its own where the table is large.

## A text that contains the caller's claim

`@row(<column> contains claim <key>)` is true of a row whose text or jsonb column has
the claim's value anywhere in its text. It answers whether anything still names an id,
without showing the row that does. It compiles to `strpos(column::text, <claim>) > 0`.
A request without the claim, or with an empty one, passes no row. No index serves it,
so every row that the rest of the rule admits is searched.

## Taking a window of rows through a chain

A list of rows that a caller reads only through another row is slow: the row's rule
follows the chain for each row in turn, and most may lead nowhere. `through` asks the
chain of many rows at once:

```demesne context=estate-spaces
object doc {
  table docs
  scoped estate
  relation owner: member via owner_id
  relation lent: member via composition doc_routes(below_id, above_id) where chain = "lent"
  permission view = @scoped and (owner + lent) @rls maps select
  projection lent_docs(id text) through lent window by made_at timestamptz descending, id text = @kind("member") and @row(shelved, "no")
  projection lent_word(id text) through lent sample 200 = @kind("member") and @row(shelved, "no")
}
```

A window's function takes a place in the order, or nulls for its start, and how many
rows to look at: `lent_docs(p_from_made_at, p_from_id, p_most)`. It answers one row:

| Column | |
|---|---|
| `ids`, `far_ids` | The rows whose chain reaches a row the caller is shown, each beside that row. A row that reaches two stands twice. |
| `ended` | Whether the rows ran out before `p_most` of them. |
| `stopped_made_at`, `stopped_id` | The last row looked at, null where `ended` is true. Pass them on as the next place. |

`lent_docs_back` looks the other way, each column's direction reversed. The order must
end in the object's key, so that rows alike in the rest are not passed over, and its
columns must hold no null: a row where one does can be passed over. `validate` with a
database warns of a column that may be null. Half a place, or a `p_most` below 1, is an error.

**The ids are candidates and not an answer.** The projection's own rule says which rows
are looked at, and the chain which of them reach something. The object's permission may
ask more, so read the rows themselves under it, with the ids as a filter. **The place
it stopped at may be a row the caller isn't shown**: keep it on the server, or seal it.

The rows are taken before the chain is asked, so the work is bounded by `p_most` and not
by how many the caller is shown. An index that begins with the columns its rule compares
and goes on in the window's order lets Postgres read no more rows than those.

Where the chain `asks <permission> for select`, the generator writes that permission twice
from one rule: `<object>_passes_<permission>_for_select(id)` for a row, and the same name
with `_among(ids)` for a set, which the window asks once. The set's gives back those of the
ids it lets in, 5,000 at a time in one snapshot. It is for generated functions alone: no role
may run it, and a spec that gives a function of its own that name is refused.

### A window through a borrow

A table that keeps a row for each value of another object's row, so as to list those
in a value's order, is asked the other object's rule. A policy asks it before the
`LIMIT` counts, so a caller who may read few walks them all. `through` a borrow, a
window takes the next rows by the order alone and then judges what they stand for
together:

```demesne context=estate-spaces
object doc {
  table docs
  scoped estate
  relation owner: member via owner_id
  permission view = @scoped and owner @rls maps select
}
object doc_key {
  table doc_keys
  pk (doc_id, field_id)
  scoped estate
  relation doc: member via object doc->view on doc_id
  permission view = @scoped and doc @rls maps select
  projection docs_by_key(doc_id text) given (field text) where field_id = field through doc window by key bytea, doc_id text = @kind("member") and @within(estate)
}
```

It answers `ids`, those of the documents looked at that the borrowed permission lets the
caller see, in the window's order, then `ended` and the place it stopped at, as above.
`docs_by_key_back` looks the other way. The projection returns the column the borrow is
`on`, the window ends by it, and `where` holds every other column of the key to a value,
so that no document stands twice. The projection's rule says which rows may be looked at
and is all that guards the place it stopped at: that may be a value of a document the
caller isn't shown, so seal it. Nothing says whether the caller may order by the field:
ask that in the rule.

`sample <rows>` answers one word of the first rows by the key, to choose a query by:
`few` where there are fewer than that, `all` where every one reaches a row the caller is
shown, and `some` otherwise.

## Asking whether another projection lists a row

`@listed(<projection>, <column>)` is true of a row whose column holds the key of a
row the projection answers. A row that belongs to another can be shown where the other
is listed, without writing the other's rule again:

```demesne context=estate-spaces
object person {
  table people
  scoped estate
  permission view = @scoped and @row(hidden, "no") @rls maps select
  projection people_here(id text) = @kind("member") and @row(hidden, "no")
}
object address {
  table addresses
  scoped estate
  permission view = @scoped @rls maps select
  projection addresses_here(id text) = @kind("member") and @listed(people_here, person_id)
}
```

It compiles to `person_id IN (SELECT id FROM auth.people_here())`, so the list is worked
out once a statement and each row is looked up in it. That suits a read of many rows.
A read of one row works out the whole list for it, so borrow the rule with
`via object` there. Inside a function that `outline claim` makes, the list is worked out
for each row.

The projection must return its object's key and take no values, its rule may not ask a
relation marked `never passed on`, and neither its rule nor a rule it borrows may ask a
listing. `@listed` is refused under a `not`, since a row may be
missing from a list for more than one reason, and so is a relation that borrows from an
object whose rules ask a listing, there or in the brackets of a `none`.

A generated function that asks a listing runs as its owner, so it answers also for a role
that may not run the listed projection itself.

## A table with an exclusion

A projection is compiled without its object's `require`. Over a table whose read
asks an [exclusion](exclusions.md), it asks the exclusion itself, or gives a
reason before the `=`: `unexcluded <exclusion> "<why>"`.
