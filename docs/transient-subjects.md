---
title: "transient: a subject that stands for one request"
sidebar:
  label: "transient subjects"
---

A subject is usually a principal that exists between requests: a customer, an
operator, a service. Sometimes the application decides, for one request, that
the caller may act on rows belonging to someone else: a job writing a record it
attributes to a customer, a collaborator adding a child under a parent they may
edit. Bypassing RLS for that write takes every read beside it out of the
containment too. A transient subject keeps the write under RLS instead:

```demesne context=tenant-members
subject delegate { anchor tenant reach self identifies acting_for roles none transient }

object doc {
  table docs
  scoped tenant
  relation owner:      member via owner_id where owner_kind = "member"
  relation acting_for: delegate via owner_id where owner_kind = "member"
  permission view   = owner + acting_for   @rls maps select
  permission create = owner + acting_for   @rls maps insert
}
```

The session code sets `acting_for` only after deciding the caller may act for
that owner, and only for that transaction. The relation compiles like any
column relation, `owner_id = <acting_for claim> AND owner_kind = 'member'`, and
sits inside the object's containment, so the write and every read in the same
transaction stay in the caller's scope.

It differs in the accessor listing. The claim is carried by whichever request
the application gave it to, so nobody can be named: the relation contributes a
conditional row, `('claim', NULL, NULL, 'read', 'acting_for', owner_id)`, and
the object enumerates through `<table>_accessors_conditional`.

A transient subject is `reach self` and `roles none`, binds no plane, and is
identified by its claim directly rather than via a membership. A relation to
one is a column relation and names no standing subject beside it. A set may
also be the principal of a keyed edge, as described below.

## `transient set`: a claim that lists several values

One request can be given the same standing over several values of a column:
every row of two categories, say, and of no other. Declared `transient set`, a
subject's claim holds a JSON array, and a relation to it admits a row whose
column is any element:

```demesne context=tenant-members
subject curator { anchor tenant reach self identifies curates roles none transient set }

object doc {
  table docs
  scoped tenant
  relation owner:   member via owner_id where owner_kind = "member"
  relation curated: curator via category
  permission view = owner + curated   @rls maps select
}
```

The relation compiles to a membership test, `category = ANY(ARRAY(SELECT e FROM
jsonb_array_elements_text(<curates claim>::jsonb) e))`. The array is read once
for a statement, not once for a row. It reads the claim as an array whether the
session minted one or minted its text as a string, so a claims type whose
values are strings carries a set as `["a","b"]`.

Three cases are worth knowing:

- **No claim, or an empty array, admits nothing** where the relation widens a
  rule. The relation is false, not an error.
- **Where the relation narrows a rule, no claim refuses.** Under a `not`, or
  inside a `none`, an empty array is "none of them" and the request passes. A
  claim that is absent, or `null`, can't say, so the relation counts as holding
  and the request is refused. So does a list with a `null` in it, which names
  one the caller can't: `["ann", null]` is refused on every row, not on `ann`'s
  alone, a row whose column is NULL among them. Mint `[]` for a request with none. Where an
  absent claim does mean none, the rule says so: `not (curated and
  not @claim("curates", null))`.
- **A claim that is not an array is an error.** One bare value, or an object,
  fails the statement. A set that was minted wrongly refuses loudly; it is
  never read as empty or as everything.
- **A `null` element matches no row,** and a row whose column is NULL is in no
  set.

A set may also be the principal of a [keyed edge](rules-as-data.md),
`relation shared_before: past_self via edge doc_shares(member_id, doc_id) key
rule`. The relation holds when any listed value has the edge, so a caller who
took over another member's account can be given, or refused, what that member's
edges say: write `shared + shared_before` wherever `shared` stands, exceptions
included. The function reads the claim itself and takes no principal, so a
caller cannot ask it about anyone else.

On a column, it is listed as a transient subject is: a conditional row keyed on the claim
and valued from the row's column, which reads "a request whose claim lists this
value". A set names one subject, so a relation cannot put it beside another,
transient or standing.

## What an absent claim leaves undecided

A relation to a transient subject compiles to `<column> = <claim>`, and
`@claim("<key>", "<value>")` to `<claim> = '<value>'`. For a request that
carries no such claim, either one is NULL: undecided, neither true nor false.
Where the term widens a rule, an undecided answer refuses, as a false one
would. Where it narrows, what happens depends on what holds the term:

- **A bare `not` reads it as false.** `not acting_for` compiles to
  `(…) IS NOT TRUE`, so a request with no `acting_for` claim passes it. Where
  the `not` widens the rule, that fails open: a request that should carry the
  claim, and lost it on the way, is admitted as one the term doesn't name.
- **A `none`, a `some` or `every` under a `not`, and a composition's upper
  bound count it as holding,** so the request is refused. An exception
  `none s in … (@slot(kind, "delegate") and acting_for)` bars every request
  that carries no `acting_for` claim. So does an exception by a composition
  whose rule holds `acting_for` anywhere, since a composition that narrows is
  asked by its upper bound, which counts what cannot be decided as reached
  (see [Chains whose hops depend on the
  caller](chains.md)).

`validate` warns of each such term, in both directions: where the undecided
answer refuses the request, and where a bare `not` that widens the rule admits
it. It gives the line, the claim, and, when the term is inside a
composition's rule, the composition that asks for it:

```text
warning: docs.demesne: line 12: permission doc.view: borrowed is asked by its upper bound, and in the rule it follows, acting_for is undecided for a request that carries no "acting_for" claim (line 12): such a request counts as reaching every row it names, so it refuses the request
warning: docs.demesne: line 9: permission doc.view: acting_for is undecided for a request that carries no "acting_for" claim, and the `not` over it reads an undecided term as false, so it admits such a request as if the term were false
```

The first is an exception by a composition, the second `view = owner and not
acting_for`.

It names a term only where the claim's absence decides something: a rule that
asks for the claim in each of its ways in refuses the request whatever the term
reads, so nothing is named there. A borrow that narrows (`not page_shelved`) is
read the same way: where the lender's rule asks for a claim in each of its ways
in, the borrow is false without it, and the `not` admits. Where only some of the
lender's ways in ask for it, nothing is named, and the borrow is still false for
a request that would have come in by those alone.

A hold on one purpose, `not @claim("act", "stamp") + @kept(shelf)`, is not named: a
request with no `act` claim is of no purpose, and the clause holds one alone.

The warning changes nothing that is emitted. To decide the term, give every
request the claim, with a value no row holds when the request acts for nobody,
or restate the rule so the term no longer narrows. A claim your sessions mint
on every request cannot be missing, so name it with `--carries <key>,…` on
`validate`, `emit`, `check`, `diff` or `coverage`, or in the set
`validate_warnings_carrying` takes, and neither direction is named for it.

What the warning cannot know:

- **Which claims every request carries,** unless `--carries` says so. It names
  only a transient subject's claim, which the session sets only for the
  requests it decides on, and an `@claim` test. A standing subject's claim
  (`sub`, say), the facts a `via conditions` relation compares (where an
  undecided answer is meant to bar; see `nonempty`), and a row's NULL column
  leave a term undecided in the same way, and are not named. In a composition's
  upper bound a relation over a NULL column is decided: it names nobody, as
  [chains.md](chains.md) says.
- **Which lists a borrowed rule needs.** A `not` over a `via object` borrow asks
  that rule as it stands, where an absent list is empty and admits nobody, so
  the `not` passes. A chain in that rule is asked by its upper bound, as above. Its rule may read the list for other callers only, so the
  borrow is not refused; the warning names each list it reads.
- **Whether another term decides the rule first.** `@row(locked, "yes") and
  acting_for` is false for every unlocked row, whatever the claim. The warning
  names a term wherever it could leave the rule undecided.
- **What lies past the one rule an upper bound follows.** For a composition,
  it reads the rule the composition's upper bound inlines, and not that
  rule's own compositions.
