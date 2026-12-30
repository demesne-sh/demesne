---
title: "Chains whose hops depend on the caller"
sidebar:
  label: "Caller-dependent chains"
---

`via composition` over a closure table reaches a row through a chain of rows.
The closure is shared by every caller, so a closure row cannot say whether
each hop on the way holds for this caller. Three additions make the chain
exact.

```demesne from=docs/contexts/estate-docs-lent-chain.demesne
object doc {
  table docs
  scoped estate
  nested 1
  relation lent: member via composition doc_lends(borrower_id, lender_id) slot field from param
      path trail along (
        every h in trail_hops(trail) (
            (@slot(kind, "claim") and @slot(rule held rules_held))
          + (@slot(kind, "live") and @holds_at(doc_id, rule slot field for select)) ) )
  …
}
```

**`path <column> along ( … )`.** The closure row's column is its path key, and
the table in the brackets holds one row for each hop the path passes through
that needs checking. The closure row counts only when the brackets hold. A
relation followed for several operations may keep a path for each: `path
select seen, update changed, delete dropped along ( … )`. The chain reads those
rows through `<table>_along_<key>`, which returns only the columns paths read.
Only the chain calls it, so no caller may run it, and a table of hops may hold
a tenant's rows.

**`rows <column> less <n>`: a path that says how many rows it has.** An `every`
over no rows holds, so a closure row whose hops were lost, or not written yet,
would let its whole path through. Where the closure keeps how many steps a
route has, name the column after the path:

```
path trail rows depth less 1 along ( … )
```

The path then has as many rows in its table as `depth` says, less one: a route of one
step passes through nobody, and one of three passes through two. All the rows
the table holds for the key are counted, whatever a `where` in the brackets
leaves out, so the brackets may read one table only. When the numbers agree the
brackets are asked as before. When there are fewer rows, or more, or the column
is null, the path is undecided: the chain lets nobody in by that closure row,
and an exception through it bars. Without `rows` nothing is counted.

**A hop the claim decides.** `@slot(rule held rules_held)` is one array test,
with no lookup.

**A hop judged live.** `@holds_at(<record column>, <element column>)` asks
whether the element the hop names holds at the row it names, for this caller.
It is the permission's `some` brackets, compiled for one element at one row:
the row is inside the caller's containment, the element is in the row's column
and passes the `some`'s `prefix` and `held`, and the brackets hold. The
composition the path is on is taken as followed at that row, since the closure
row is the proof of it. When the composition binds a `slot`, the hop names the
column that says which slot it follows (`slot field`), and only that slot is
taken as followed. `for <operation>` judges every hop for one operation;
without it a hop is judged for the operation the composition is followed for.

The brackets are not all a hop asks. Whatever the `some` is and-ed with in the
permission is asked at the row too, so a write that repeats the read rule,
`edit = <write terms> and <the read rule>`, asks the read part at every hop: a
row is changed through a chain only by a caller who could change each row on
the way, and so reads each as a change reads it. What the `some` is or-ed with
is another way in, not part of the hop, and is not asked. A rule whose `some`
stands alone asks its brackets alone.

**A hop the other kind of chain confers.** A chain may pass from one
composition into another: a row read as the row above it is in a tree, where
that row is read by a borrow. The closure row for such a route has a hop at
the middle row whose element holds there by the borrow, not by the tree.
`@holds_at(<record column>, <element column> given <relation>)` judges the hop
with `<relation>` taken as followed at that row instead of the composition the
path is on, which is then judged as any other composition is:

```demesne context=estate-docs-tree-and-lent-chains
relation under: member via composition doc_routes(below_id, above_id) where chain = "tree"
    path route along (
      every h in route_hops(route) (
          (@slot(kind, "claim") and @slot(rule held rules_held))
        + (@slot(via, "tree") and @holds_at(doc_id, rule for select))
        + (@slot(via, "lend") and @holds_at(doc_id, rule slot field given lent for select)) ) )
```

`given` names a composition of the same object that has a `path`, and `slot`
is then the slot of that composition: it is written where that composition
binds a slot, and only there. Anything else is refused.

**A hop that asks a rule of its row.** A route can pass through a row that no
rule in the route names, and the caller may be barred there. `@required_at` asks
whether the caller passes the row a hop names. It has two forms:

- `@required_at(<record column> for <operation>)` asks the object's `require`
  for the operation, with the markers it holds, and that the row is inside the
  caller's containment. It does not ask `require written update`, which judges
  the row a change leaves.
- `@required_at(<record column>, <permission>)` asks one permission of the
  object, marked `@rls predicate`. Use it where a hop should ask less than the
  `require`: a change whose route passes a row the caller can't read but
  isn't barred from changing, say.

```
every h in route_hops(route) (
    (@slot(kind, "live") and @holds_at(doc_id, rule for update))
  + (@slot(kind, "middle") and @required_at(doc_id, may_pass_change)) )
```

The row must exist: a route through a row that is gone doesn't hold. Where a
composition is followed under a `not` or inside a `none`, a rule that can't be
decided counts as passed, so the exclusion stands. A `require` or permission
that itself follows a composition with a `path` is refused, through a borrow
too, and so is one that isn't there. A permission is asked with its own
`require`, where its exclusions stand.

Because the hop is judged when the row is read, a change at a middle row ends
or gives access at once, in the same transaction, with nothing to maintain.

**`nested <n>`.** The rule at a hop may itself need another composition, a
second borrow, say. `nested` says how many such compositions deep a hop is
judged. The hop's own composition costs no level. With `nested 1` another
composition in a hop's rule is followed, and one inside *its* hops is not.

**Past the nesting, the safe answer.** Each generated function is a lower
bound of the rule, and has an upper bound beside it (`…_upper`) where
something narrows by it:

- a composition that widens a rule is followed by the lower bound, so what
  cannot be followed does not admit;
- a composition under `not` or inside `none` is followed by the upper bound,
  so what cannot be followed bars, and so does what cannot be decided.

A row that names nobody is decided: in the upper bound a relation over a column,
or a keyed edge that stands on one, is false where that column is null. A claim
the caller doesn't carry decides nothing, since a request may leave it out while a
person stands behind it, so the relation stays undecided and bars. Where a missing
claim does mean that nobody is there, say so in the rule, with `@claim`. A list that
elements are held against is decided: without the claim, `some r in … held <claim>` holds
nothing, in either bound. A relation
over a claim that lists several is undecided without that claim even where its
column is null.

Inside the nesting the two agree and the answer is exact. Size `nested` to the
rules you accept, and refuse a rule that needs more.

A borrow under a `not` asks the lent rule as it stands, so a claim the caller doesn't carry
is a no there, and so is a null column. Only the chains in it are asked by their upper
bounds: what a chain can't follow or decide bars. The function that answers there is named
`…_upper`, and is written only where a `not` asks it.

**A chain the read rule does not name.** An ancestor is judged by its own rule,
with the compositions in it cut: the chain's own where it widens the rule,
because the closure holds a route on through the ancestor, and every other
composition term as a bound would, false in the lower bound and true in the
upper, the reverse under a `not`. An exception through one composition thus
bars a caller whom the row it reaches may admit through another. A write or
delete chain, a composition with a `path` that the permission mapping select
does not name, follows the read rule's chains instead, the compositions with a
`path` that the read rule does name, one call each at the ancestor, with the
access the arm is judged for, as the policy on the ancestor itself does. Each
of those judges its own ancestors with nothing followed, so the calls never go
deeper. The same holds at a write or delete chain's hops. A caller who may
change the ancestor, and reads it only through one of its read chains, may then
change the rows beneath it through the write chain; and an exception through a
write chain bars such a caller.

**`asks`: what the far end is asked.** The row at the far end of a chain is held to
its own `require`, with the compositions in it cut. A `require` that follows a chain
itself then admits nobody there by that chain, so a row lent on is lost to callers
who read its lender. `asks` names a permission to ask there instead, for each
operation:

```
relation lent: member via composition doc_routes(below_id, above_id) where chain = "lent" slot field from param
    path trail along ( … )
    asks may_pass_read for select, may_pass_edit for update
relation next_lent: member via composition doc_routes(below_id, above_id) where chain = "next" slot field from param

permission may_pass_read = @within(estate) and some r in rules_live … next_lent … @rls predicate
```

- The permission takes the place of the `require` alone. The far row's own
  permission for the operation, its containment and its markers are asked as before.
- It is marked `@rls predicate` and follows no composition with a `path`, through a
  borrow or a marker's `lend` either. It may follow one without: that is one step
  further, and the row it reaches is judged with every composition cut. In an
  exception, what lies past that step counts as holding, so it bars.
- It must admit nobody whom the `require` refuses, or the spec is refused. It may be
  narrower: one of the `require`'s ways alone, say. A composition in it stands for
  the one the `require` follows over the same table, columns and `slot`, and which
  rows its `where` picks is not compared: keep those rows to the first step of the
  chain they stand for.
- The two are compared way by way, up to 512 of them. Past that they are compared as
  they are written: a permission that is one of the `require`'s alternatives, word for
  word but for the compositions above, is taken however long both are.
- An operation `asks` doesn't name asks the `require`. Name each operation the
  composition is followed for, a write's reading included: a write's far end is
  shown to read only where what it is asked shows what reading asks.

**`without`: an exception that goes on barring.** A rule may keep a row from somebody
who would read it, by a relation it asks under a `not`:

```
permission view = readable and not hidden   @rls maps select
```

An exception that bars whoever reads a far row then lets them in as soon as that row
is hidden from them. A chain for the exception alone can be asked without the relation:

```
relation lent_plain: member via composition doc_routes(below_id, above_id) where chain = "lent" slot field from param
    path trail along ( … )
    asks may_pass_read for select
    without hidden
```

`hidden` then answers no at the far row and wherever a hop is judged by the row's own
rule. The name of an exclusion the object is `excluded by` can stand there too: each
`@excluded` of it then keeps out nobody at those rows, so to be kept from one row never
lets anybody into another. Everything else is asked as it is written: the permission a hop asks by
`@required_at`, the one the composition `asks` at the far row, one that a relation asks
of the same row (`via object doc->shown on id`), and all that these follow. An exception
whose far row is itself read through another stops barring where any of them asks
`hidden`, so write those for the exception too: a chain of one step more, `without
hidden`, and a permission for the far row that follows it. Such a chain may let somebody
in inside an `@rls predicate` that exceptions alone ask. Everything that asks the
predicate is then a chain with a `without`, at the far row or at a hop, or a relation of
the object that such predicates alone use. Whatever else asks it, a check or another
object say, is named and refused.

What a chain with a `without` `asks` is held to the `require` with the same names left
out, and to all else it says. There a chain `without` something and the one it stands
beside count as one step, once the permission names the first. Everywhere else a chain
`without` something stands only for one asked without no more than it is.

It is refused where:

- a rule follows the chain outside an exception;
- the relation lets somebody in, or shares its name with an exclusion;
- a rule asks the relation inside brackets or in `@session`;
- a rule asks the relation, a grant, by its access (`shut:read`): name the exception
  as a relation of its own;
- no rule that the chain judges a row by asks the relation: neither the permission it
  is `judged by`, or else the one mapped to the operation, nor its `require`, nor what
  the markers are lent to.

A permission that holds such an exception admits fewer callers, so a rule
that asks that permission under a `not` admits more. An exception is a `none`, or a `@slot` whose value the
`where` of its `every` leaves out.

**`never passed on`: a relation that lets in at the row and lends nothing on.** A
composition asks the far row's own rule, so whatever lets a caller into that row lets
them into what borrows from it. Where one way in is for the row alone, say so:

```
relation opened: member via object opening->held on id never passed on
```

`opened` still lets its holder read the row. Reached by any composition of the object,
with a `path` or without, it holds for nobody, and the far row's other ways in are
asked as before. **At a hop the term answers no.** It isn't dropped as if it weren't
there: in `@row(kind, "open") and opened` that would leave the first test alone, and
let in everybody it holds for. The hops ask a rule of their own, written without these
terms, and never the one that a plain read of the row asks.

The mark is refused where it would let somebody in, or where a hop would ask the
relation all the same: under a `not`, inside brackets, in `@session`, on a composition,
and in a permission that a hop asks by name.

Another object that borrows the row's rule, `via object`, is a hop too: the relation
answers no there as well, and to a grant table that asks who may edit the row. An
object that is to pass it on says so:

```
relation on_doc: doc via object doc->view with the marked on doc_id
```

`demesne validate` names each borrow `with the marked`, so the list of them is the list
of what an opening shows beside the row itself; an object written later is shut until it
says otherwise. A borrow of a permission that only a marked relation gives, by its own rule or
by its `require`, is refused unless it says so too. Under a `not`, a borrow has to say `with the marked`: left out, whom only
the marked relation lets in would pass the `not`. A listing of readers through a hop still
names whom the relation lets into the far row, so `<table>_admits` decides.

What answers for the row itself asks the relation as the row's own policy does:
`<table>_accessors`, `<table>_accessors_shown` and `<table>_admits`. So whoever it lets
into a row may be shown who else reads that row.

A projection asks the relation too, since it answers for the object's own rows. So
`@listed` of a projection whose rule asks a marked relation is refused: another object's
rows would be shown by it.

A marked borrow has no readers to list by name. An arm that lets somebody in by one alone
is listed as a row that names nobody and carries the arm's claims, so the arm has to ask a
`@claim`, such as one that says the caller has openings at all.

**`followed for select`: a chain that asks reading in every rule.** A composition is
followed for the operation of the rule it stands in: in `require edit` it asks who
may change the far row, not who reads it. Written after the `path`, or the `slot`
where there is none, `followed for select` makes it ask reading wherever it stands:

```
relation org_lent: member via composition doc_routes(below_id, above_id) where chain = "lent" slot field from param
    path trail along ( … )
    followed for select
    asks may_pass_read for select
```

It then needs a path column and a permission for reading alone, and no other
operation can be written after `for`. An exception through it bars whoever reads the
far row from a change too. To follow one closure both ways, declare two relations.

**`judged by <permission>`: a chain that asks one permission all the way.** A chain
followed for a change asks who may change the far row, and judges each hop marked `for
update` by the same permission, with every way in that it has. Where a rule must not count
one of them, a loan say, write a permission without it and a chain of its own:

```
relation above_ruled: doc via composition doc_routes(below_id, above_id) where chain = "tree"
    path trail along ( every h in trail_hops(trail) ( @holds_at(doc_id, rule for update) ) )
    followed for update judged by ruled
permission ruled = @scoped and some r in rules_live prefix "write." held rules_held ( keeper + above_ruled ) @rls predicate
```

The far row is then asked `ruled` and its own `require`, not `edit` and the one for a
change, and each hop judged for that operation is asked `ruled`. As in any chain, a hop is
asked a `require` only where the path says so, by `@required_at(<record column>,
<permission>)`. `asks <permission> for update` adds to what the far row is asked and stands
in place of nothing. The permission is an `@rls predicate` that holds a `some`,
and the chain is followed for `update` or `delete`. Only predicates may ask such a chain.
Under a `not` or inside a `none`, there or where the predicate is borrowed, it is asked by its
upper bound, so who can't be judged is kept out. A hop marked for the other operation is judged
by that operation's own permission. A grant that confers the operation counts at the far row
and at a hop as it does in any chain.

A chain asked `without` something can be `judged by` a permission for reading too
(`followed for select`), and any rule may follow it in an exception. The far row and each
hop marked for the operation are asked that permission in place of the one mapped to it,
so a rule there that needs two chains can find the second `without` the same names. Only
what an exception follows may ask the permission.

**`on <column> or <key>`: a row asked by the routes of another.** A closure's rows are
often filed by the record alone, and a version or a copy of it has none. Such a row
would be let in by no chain, and barred by no exception through one. Name the column
that holds the record's key, after the `where` and the `slot`:

```
relation lent: member via composition doc_routes(below_id, above_id) where chain = "lent" slot field from param
    on root_id or id
```

The chain is asked by `root_id`, and by `id` where that is null. `@gone` over the
relation follows it, and so does a listing. The second name must be the object's own
key. A keyed edge takes the same words after its `key`:
`via edge doc_shares(member_id, doc_id) key rule on root_id or id`. A grant says it
where it is asked, inside a rule's brackets alone:
`@slot(kind, "grant") and grantee:read on root_id or id`. A bare `grantee:read` is
always asked of the row's own grants.

The column is followed one step, never further. Where a copy can be made of a copy, it
must name the record itself, not the copy above. Whoever can write the column chooses
whose routes the row is judged by, so let nobody change it once it is laid.

**The evaluator.** The permission's `some` brackets, compiled for one element
at one row, are what a hop judges, and the hop inlines them. No function of
them is emitted, since nothing would call it. To ask whether the caller passes
a permission on one row, declare a `check` (see [Checks](checks.md)): it reads the
stored row and answers what the policy does.

**What a chain costs.** A row its own rule admits is judged inside the policy's
statement. A row reached through a chain, or through any composition, is judged
behind a function, because the caller cannot read the closure. That function
judges each ancestor once a statement. The policy passes it a token, `(SELECT
gen_random_uuid()::text)`, which Postgres computes once for the statement, and
the function keeps each ancestor's answer under that token while the statement
runs. A thousand rows that share one ancestor pay for one judgment of its rule.
A route's path is judged only when its ancestor admits, and its answer is kept
the same way, under the path's key: a path reads nothing of the row but its key,
so rows that share a path share one judgment of its hops. Nothing is kept from
one statement to the next, so a change at any hop counts in the next statement
of the same transaction. On a development machine, with 3000 rows over three
ancestors, a list read went from 56 to 26 µs a row and an update from 493 to
170; over three ancestors and three paths that each ask a hop, from 60 to 11 and
from 513 to 82. With every row its own ancestor, the cost is what it was: 32 and
522 µs a row before, 32 and 480 after. A point read through a composition costs
about 10 µs more, 6 to 9 percent: 157 to 159 µs a statement before, 167 to 171
after. That is the cost of the per-statement token: the policy's sub-select, the
uuid it computes, and the note a call makes the first time it sees a token,
since the memo is set up only on a token's second call. Measure on your own data
before you put a chain on a list read.

Every function demesne writes in PL/pgSQL, a chain's helpers among them, is
written so to keep its plans, and each is declared with
`SET plan_cache_mode = force_generic_plan`. Postgres would otherwise plan a
statement afresh for each call for as long as those fresh plans look cheaper
than a kept one, which a large rule with a value that folds it away can keep
doing for every call. Triggers are not functions of this kind and set no plan
mode.

The answers live in transaction-local settings named after the function:
`demesne.<definers schema>.<function>.memo`; `.memo_head`, which holds the
statement's start time, and `.memo_head_0` onwards, a copy of each claims or
`request.<name>` setting the rule reads, in the order of their names; eight
slots for ancestors, `.memo_0` to `.memo_7`, and, where a route has a path,
eight for paths, `.memo_p0` to `.memo_p7`, beside `.memo_once`, which notes the
tokens asked once in at most 512 bytes. That is a fixed set of names however
many statements run, which matters because a session never frees a setting's
name. Each slot holds one token's answers, at most 1,024. A new token takes the
next slot in turn, so the eight cover the call sites one statement asks: an
update asks its edit rule's composition and its read rule's, in its check as
well as its filter. A full slot drops the older half of its answers if any of
them was asked twice, and starts counting again; so rows that come beside each
other share an answer however many the statement reads. A token whose answers
are never asked twice while a slot fills stops keeping ancestors, or paths, for
the rest of its statement; one that keeps neither stops asking the memo. The answers are kept with the exact text of the claims, of each
`request.<name>` setting the rule reads, and of the statement's start time: each
call compares every setting with its copy, and if any of them changes, even
within a statement, the memo starts again and takes its copies afresh. Postgres
runs the function in no parallel worker, since it is labelled PARALLEL UNSAFE,
as every function demesne emits is. A definers schema or function whose name is
not in lower case keeps no memo, since a setting's name is folded to lower case
and two such names could meet.

Within each of its judgments, a chain's function reads a `request.<name>`
setting, or a held-rules list from the claims, once, however many times the
judgment names it. Postgres evaluates each read of a setting in a statement on
its own, so a judgment that asks an element's slots three times, and a hop's
judgment that asks them again for each hop, parsed the setting each time it
reached it, at a cost that grows with the setting's size. A read the judgment
names more than once is now a `MATERIALIZED` common table expression of that
statement, which Postgres evaluates the first time the judgment reaches it and
not at all if it never does; a read named once stays where it is. So a judgment
reads nothing it would not have read before, raises only where it did, and a
rule that admits on its first branch never parses a setting its later branches
ask.

A chain with no `path` reads the claims once a call. Each claim a rule names was
a sub-select that parsed the whole claims setting again, so a judgment that asks
fifty claims could parse them fifty times. Its function now reads every claim it
names into a record with one `json_to_record`, or `jsonb_to_record` where the
claims are cast so, and only when a call has to judge an ancestor: a call the
memo answers reads none. A claim that is missing, null, a list, an object or
written twice reads as it did, and claims that are no JSON object hold none, as
before. Claims that are not JSON at all raise as they did, though now whenever
the function judges, where a rule that admitted before it named a claim read
none; under the `json` cast so does a name or a value anywhere in them that
holds `\u0000`, which raised only where a rule read it. A claim whose name is longer than the 63 bytes Postgres keeps of a column's
name is still read where the rule names it, and so is every claim of a chain with
a `path`. The policies are unchanged.

A judgment that admits on an early arm starts only the plan of the arms before
it. Postgres starts every sub-select of a statement when the statement starts,
whether a row reaches it or not, about half a microsecond each, so a rule with a
few cheap arms first and two hundred sub-selects after them paid for all of them
on every call, even where ownership admitted at once. A chain's ancestor
judgment now keeps, in the order the rule compiles, its first arms that each
start at most eight sub-selects, until they would start more than 24 in all:
ownership, `@claim` terms, a grant, a light `some`. It ends in a call to
`<object>_<verb>_rest` (`_upper_rest` for the upper bound, `_rest_2` onwards for
another set of arms the same rule cuts to), which reads the row again by its
table and place and judges the remaining arms there:
`… OR auth.doc_view_rest(docs.tableoid, docs.ctid, p_statement)`. It is passed
the row's place rather than the row, since Postgres builds a whole-row value by
detoasting every column, and a wide row made every call pay for that. SQL's own
`OR` evaluates the call only where the arms before it do not admit, and keeps
its unknown answer; the arms keep their order, so the judgment answers and
raises as it did whole. The function is STABLE, runs as its caller, is not
STRICT, and EXECUTE on it is revoked: only the chain's function, which runs as
the definers' owner, calls it. Every chain that judges the same arms calls the
one function, and a chain's memo head counts the settings it reads. A tail of
fewer than five sub-selects stays inline, since a call that reaches the tail
pays a few microseconds for it, and the level below the one a policy calls is
judged whole.

Write first the arm most callers are admitted by, and know the order a rule
compiles in: at each `+`, the terms that are not a bare `some` come first and
the bare `some` terms after them, each group in the order written, and a
parenthesized group counts as one term that is not a bare `some`. So
`owner + (some … + some …) + some r in … ( … )` compiles the parenthesized pair
before the last `some`, whatever their order in the text.

An arm too heavy for the head can still leave its first arms there when it is a
conjunction. In `owner + ((a + b + some …) and (c + d + some …))`, where every
part begins with arms light enough for the head and `a` and `c` are relations,
the head holds the first arm of each part, each part tested `IS TRUE`, joined by
`AND`: `… OR ((a) IS TRUE AND (c) IS TRUE) OR auth.doc_delete_rest(…)`. It
admits only where each part admits on the arms it holds, which are the arms the
conjunction would have read first anyway, and otherwise answers false, never
unknown, so the tail judges the conjunction again from its start and an unknown
part, or an error in a part's later arms, surfaces where it did. A
parenthesized group inside a part is counted arm by arm, a conjunction inside a
part leaves its own head the same way, and the arms count against the head's
budget. A conjunction is left to the tail whole when one of its parts has no
light first arm, or when the budget has no room left for one.

A part's head ends at its first arm that admits by more than a claim. An arm
admits only by a claim when it is an `@claim` test or a relation to a
`transient set` subject, alone, narrowed by `and`, or joined by `+` with others
of the kind. Such a claim grants a whole part in bulk, and few requests carry
it. The head keeps the ones written before the arm that ends it, which the
conjunction reads first anyway, and leaves every arm after that arm to the
tail, where it starts no sub-select for a request the head admits and none
before the call for one it does not. A part whose light first arms all admit
only by a claim leaves the conjunction to the tail whole: its head would admit
almost no request, and every other request would pay for the sub-selects it
starts. In `owner + (((@row(owned, "true") and owner) + @claim("writes_all",
"true") + writers + some …) and (c + d + some …))`, with `writers` such a
relation, the head holds `@row(owned, "true") and owner` of the first part and
`c` of the second. Written `(@claim("writes_all", "true") + writers + (@row(owned,
"true") and owner) + some …)`, the first part's head is the three arms in that
order. Without the owner's arm, the first part admits only by a claim and the
head stops at `owner`.

The function takes the token as its last argument, `p_statement`. NULL judges
each call on its own, which is what a function demesne emits passes when it
calls one, with one exception: a chain's function passes its own token on to
the compositions it follows from its ancestors and hops, such as the read
chains a write chain follows, so that rows asking the same ancestor of those
share one judgment too. That is exact because every function demesne emits is
STABLE: each judgment in a statement reads the snapshot the statement began
with, even where a trigger writes the rows the chain reads while the statement
runs, so an answer depends only on what the memo is keyed by. The form without the argument, which earlier releases emitted, is
still there and passes NULL, so a call of your own needs no change. To share
answers across your own statement's rows, pass a value no other statement
passes, as the policy does.

A helper the policy calls for every row must check that it is asked about the
caller, and parsing the claims for each call would cost more than the lookup it
guards. So on a spec with a chain, and in every `via conditions` check, the
helper remembers what it verified: the first call in a transaction reads the
claims, checks the argument against them, and stores the argument and the exact
text of the claims setting in two transaction-local settings named
`demesne.<definers schema>.<function>.own` and `.seen`. A later call compares
its argument and the claims setting's current text with those, and parses
nothing. If the claims text differs in any byte, the call verifies against the
claims again, so a remembered value never answers for other claims. An empty
claims setting is never taken as the one remembered: a setting made for one
transaction reads as empty, not unset, in the session's later transactions, so a
call made with no claims set always verifies. With 291 bytes of claims, the
check makes a directly admitted row cost 10 to 16 percent more than it did
without it, 2.0 to 4.8 µs. The cost grows with the claims, since each call reads
their text twice, once to refuse an empty setting and once to compare it in full
with the text remembered: with 8 KB of claims, a directly admitted row costs 48
to 63 percent more, 7.4 to 18 µs. The first read in a transaction parses the
claims and stores the two settings, which adds 16 to 21 µs once.

A helper no chain calls, outside a `via conditions` check, remembers nothing and
parses the claims on each call, so a policy pays the check each time it calls
such a helper for a row. On a spec with no chain, with 291 bytes of claims, a
row the read policy rejects after trying each of its terms costs 2.3 µs more,
3.7 percent, than it did without the checks, and a row an ordinary term admits
costs nothing more.

A generated function that already passes the caller's own claim calls a copy
of the helper with no check, `<function>_inside`, which neither PUBLIC nor
`authenticated` can run. The copy is `SECURITY INVOKER`, so it runs as the
owner of the generated function that calls it, and a grant of it made by
mistake reads only what the caller may. Hops therefore pay nothing for the
binding.

A write permission that repeats the read rule, `edit = <write terms> and <the
read rule>`, follows the read rule's compositions for writing. The compiler
accepts that a composition followed for writing reaches no further than for
reading. It refuses the shape when the read rule narrows by a composition,
because there the write could admit a row the read does not show: mark the
permission `blind`, or keep such an exception out of the rule the write
repeats.

`examples/chains.demesne` is the worked spec: a chain with a stored condition,
a membership asked by the caller and by the space the caller stands in, and a
`nearest … where` floor. Its live-Postgres proof is
`crates/postgres/tests/chains_example_pg.rs`.
