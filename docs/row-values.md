---
title: "@row: narrow a term to rows with a value"
sidebar:
  label: "@row"
---

```demesne context=workspace-members-and-customers
permission view = owner + (member and not @row(owner_kind, "customer"))   @rls maps select
```

`@row(<column>, "<value>")` is true of a row whose column holds the value. It
tests the row and names nobody, so it never admits a caller by itself: it is
written inside an `and`, beside a term that grants, and narrows that term to
the rows it is true of. Above, a member reaches every row except one a
customer owns.

It compiles to `<column> = '<value>'`. Negated, it compiles to `(<column> =
'<value>') IS NOT TRUE`, so `not @row(...)` is true of a row whose column is
NULL: "this row is not a customer's" holds for a row nobody owns.

`@row(<column>, null)` tests for NULL instead of a value: it compiles to
`<column> IS NULL`, and negated to `(<column> IS NULL) IS NOT TRUE`.

Validation refuses a row term anywhere it would be the reason a caller is
admitted: as a branch of a union, as the only term, and inside an `and` whose
other terms are all negations or row terms. A `require` is different. Nothing in
it admits anyone, so there a row term may stand as a branch by itself.

It is not `mode`. A `mode` term is the object's visibility: a row carrying
that mode is open to everyone the term is scoped to, the mode column is what
`track visibility` records, and its values are the visibilities the access
surface lets a row be set to. `@row` is none of those. It reads any column,
changes nothing about how the object is tracked or shared, and only narrows.

The column `track visibility` records is that of the first `mode` term at the
top of a permission, or, where no permission has one there, of the first one
inside a `some` term's brackets: `some r in tags prefix "read.s." ((mode
visibility = "public") + owner)` names `visibility` as `mode visibility =
"public"` at the top would. A `mode` term inside `every` or `none` brackets
names none: those brackets are about the declared rows, whose fields can share
a column's name. The access surface reads and sets a row's visibility through
the same terms: its column, and the visibilities it accepts, are those of the
`mode` terms at the top of the permissions, or of those inside `some` brackets
where none is at the top.

In the accessor listing a row term beside a relation narrows it exactly, as a
`mode` conjunct does: the relation's principals are listed only on rows where
the term holds. Beside a claim or another term that makes the listing
conditional, it is exact the same way: the conditional row appears only where
the row term holds.
