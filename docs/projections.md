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

The projection must return its object's key and take no values, and its rule, or a rule
it borrows, may not ask a listing. `@listed` is refused under a `not`, since a row may be
missing from a list for more than one reason, and so is a relation that borrows from an
object whose rules ask a listing, there or in the brackets of a `none`.

A generated function that asks a listing runs as its owner, so it answers also for a role
that may not run the listed projection itself.

## A table with an exclusion

A projection is compiled without its object's `require`. Over a table whose read
asks an [exclusion](exclusions.md), it asks the exclusion itself, or gives a
reason before the `=`: `unexcluded <exclusion> "<why>"`.
