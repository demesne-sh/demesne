---
title: "@claim — a condition on the request, in a permission"
sidebar:
  label: "@claim"
---

```demesne context=owned-and-shared
permission view = owner + grantee:read + @claim("view_all", "true")   @rls maps select
```

The caller's request carries `view_all = "true"`, and that alone admits them.
The term compiles to the obvious test against the claims accessor and nothing
else: no edge, no subject, no definer. Like `@kind`, the claim is minted by your
session code, so what it means and who may be given it is yours to decide.

It takes two arguments rather than an infix `=` because a permission expression
has no comparison operator — it is terms combined with `and`, `or` and `not` —
and introducing one would raise a precedence question against `and`/`or` that
every existing expression would silently inherit. The two-argument form is the
shape `@kind` and `@external` already use.

A `@claim` is legal only in an `@rls` permission. A claim is read at the row
layer; a permission that compiles to no policy has no row layer to read it in,
so the term would be quietly ignored. That is a refusal, not a warning.

## A claim that has to be proven

A claim is believed: whoever mints it decides who passes. Where a value opens
much, a spec can make the database look for itself:

```demesne spec
topology { level estate }
subject person { anchor estate; reach self; identifies sub; roles none }
prove claim span = "estate" by estates->spans at claim estate_id

object estates {
  table estates
  scoped estate
  relation keeper: person via keeper_id
  permission view = @scoped @rls maps select
  permission spans = keeper and @row(state, "open") @rls predicate
}

object entry {
  table entries
  scoped estate
  permission view = @within(estate) and @row(state, "shown") and @claim("span", "estate") @rls maps select
}
```

Wherever a rule reads `span` for `"estate"`, in an `@claim` or in a
`grant ... via claim`, the permission `spans` must hold too, asked of the row of
`estates` whose key is the caller's `estate_id`. With no such row the claim is
not proven. Other values of the claim are read as before.

`spans` is an ordinary `@rls predicate`, so it can ask for a role, a membership
or a row, with every term a permission takes. It is asked once for each place in
a statement that reads the value, and only of a caller who carries it.

Under a `not`, or in a `none`, the claim is taken at its word: a caller who carries
it is kept out there whether or not the proof holds, since asking the proof would
let in whoever failed it. A borrow whose rule reads the value has a second function
for those places, `<object>_can_<verb>_upper`, which asks no proof. The compiler
checks in its own output that the second is asked only where it keeps a caller out,
and the first only where it lets one in.

Four things are refused, each with the way it is reached:

- a rule whose text doesn't show which of the two a place needs;
- a proof that reads the claim it proves;
- a value no rule reads, which is most often one spelt otherwise;
- a proof of a claim that names a level, a subject or the caller's kind.

One place the check takes on trust: where a generated function keeps an answer in
a variable and tests it later, the answer counts as one that lets a caller in.

## A claim with a second that keeps out

A caller may be held to less than they hold: an agent given two of its owner's five
roles, or a token narrowed to one kind of record. A list cut that way is right where a rule
lets somebody in. Where a rule keeps somebody out it is wrong: a row kept from role
`auditor` would be shown to the auditor's agent, whose list doesn't name the role any more.

A spec can name a second claim, which says what the caller holds uncut:

```demesne spec
topology { level estate }
subject person { anchor estate; reach self; identifies sub; roles none }
subject shelved { anchor estate; reach self; identifies shelves; roles none; transient set }
claim shelves barred by shelves_uncut

object note {
  table notes
  scoped estate
  relation keeper: person via keeper_id
  relation listed: shelved via shelf
  permission view = keeper and not listed @rls maps select
}
```

Where a rule keeps a caller out, a test of `shelves` holds by `shelves`, or by
`shelves_uncut`, or where `shelves_uncut` isn't said. That is so under a `not`, in a `none`, down a
composition, in a hop's `held` list, in a grant to a role, for `@holds` where the claim is a
role store's `held claim`, and through `via object`, whose rule has a second function for
those places. Where a rule lets a caller in, only `shelves` is asked, and the SQL is the same
as without the line.

**Say the second on every request**, also for a caller nothing cuts. There it is the same text
as the first, and Postgres doesn't look at it again. A request that leaves it out is
kept out wherever the claim would keep anybody out.

Where a rule keeps out whoever the claim doesn't name, the second isn't asked, since a longer
list would let more in: `not (keeper and not listed)`, or a `clear of` list.
A role's own rows are read as they are, so a role store's `within claim` has no second.

These are refused:

- a second that the spec names anywhere else, since a rule could let somebody in by it;
- a claim that says who or where the caller is, that a `grant`, a `marker` or an exclusion
  goes by, or that a `prove` proves;
- a claim that a `held` grant is counted `within`;
- a second whose function would have a name that Postgres cuts at 63 bytes, or that another
  function has;
- a rule that keeps a caller out by the claim in a way that can't be asked of the second, such as
  an `@external` that is given two claims with a second.

The compiler checks in its own output that a second is asked only where it keeps a caller out.

A later file cannot `replace` a proof. `<table>_accessors_conditional` still
lists the claim a caller must carry and does not ask the proof: take the answer
from `<table>_admits`.

## Ways in that few callers use

Some claims open a way in for one job at a time: an import, a sweep, a send. An
ordinary request carries none of them, and still pays for each. Postgres copies a
policy into every statement on its table, sets up the claims it reads each time
the statement runs, and keeps all of it with the prepared statement. `outline`
takes those ways in out of the policies:

```demesne spec
topology { level estate }
subject person { anchor estate; reach self; identifies sub; roles none }
outline claim job except "none"

object entry {
  table entries
  scoped estate
  relation writer: person via writer_id
  permission view = @scoped and (writer + (@claim("job", "none") and @row(state, "shown")) + (@claim("job", "import") and @claim("batch", "open") and @row(state, "draft")) + (@claim("job", "send") and @claim("batch", "open") and @row(state, "ready")) + (@claim("job", "sweep") and @claim("batch", "open") and @row(state, "gone"))) @rls maps select
}
```

`writer` and the way in for `"none"` stay in the policy. The other three go to
the function `auth.entries_select_apart_1(entries)`, and the policy keeps one test
before its call: that the claim holds `import`, `send` or `sweep`. Each way in
keeps its own test inside the function. Who is admitted doesn't change.

A call that a way in asks of the claims alone stays in the policy too, beside that
test, where Postgres asks it once a statement and not once a row.

A way in is taken out only where every path through it needs a value that
`except` doesn't name, through the rules it borrows too. One that any other
caller could take stays, as does one that calls an `external predicate` not declared
`stable`, one under a `not`, and a group that reads
fewer than five claims. The function runs with the caller's rights, as the policy
does, and is `STABLE`, so it sees the rows the policy sees.

Postgres reads such a function's text as the caller when it is first called, so
the role the policies are for needs `USAGE` on the definers' schema:
`GRANT USAGE ON SCHEMA auth TO authenticated;`. A policy alone doesn't need it.
Without it the callers who carry one of the values get `permission denied for
schema`, and nobody is admitted by it.

It has a price for a caller who does carry such a value: a call for each row, and
the row handed over whole. In one measurement that was 1 microsecond a row for
small rows and 35 for a row with a 41 KB value stored outside it. Name the value
of a job that reads many large rows after `except` too, and its ways in stay in
the policy.

The function takes the row as a `record`, so it doesn't stand in the way of a
migration that drops the table or changes its columns. Called with a row of any
other table, it raises an error. A column a policy names
Postgres refuses to drop; one that only such a function names it doesn't, and the
next call fails. A function a later spec no longer needs stays until you drop it.

### A large rule kept whole

`outline whole claim job except "none"` moves every rule that reads ten claims or
more into one function, `auth.<policy>_kept`, for every caller. Postgres sets up
each claim a policy reads whenever a statement starts, and keeps that with every
prepared statement of every connection. A function's own plans are made once a
connection and shared by all its statements.

The function is handed the claims once and the columns the rule reads, never the
whole row, whose large values Postgres would have to fetch. It asks one question: is the
rule true? It looks at the ways in that need nothing but the row and the claims,
goes straight to those of the caller's own `job`, and calls another function only
when those say no. What needs no row, such as the rights a member holds, is asked
once a statement, by `auth.<policy>_kept_told`, and only when a row needs it. A
column that every way in holds equal to a claim stays in the policy too, where an
index can serve it. Who is admitted doesn't change.

It costs more than the policy's own text where a statement reads many rows its
caller may not see. A rule stays in its policy where it reads a system column,
asks `@kept`, asks a borrow `asked together in setting`, or calls an `external
predicate` not declared `stable`; `demesne validate` names each, with the claims it
reads. The other terms above, on `USAGE`, and the `record`, hold here too. A column
the rule reads is named in the policy, so Postgres refuses to drop it.

Refused: a claim that names a level, a subject or the caller's kind; an empty
value or one named twice; and a line that takes nothing out.

## Which side it lands on is the whole story

On a **conjunct** a claim narrows. Beside a relational term, the listing names
the relation's principals as candidates and leaves the claim to
`<table>_admits`, like its claim-side siblings. Beside only other conditions, it
joins their conditional row as one more claim the caller must carry.

On a **disjunct** it does the opposite. It admits callers no other branch
admits, and unlike a relational term it names no subject that can be read back
off a row. An owner is a column, a grantee is a row in the grant table, a member
is a row in the membership table — a claim is a condition on the request, and
nothing in the database records who satisfies it. Drop it from the listing and
the answer is not shorter but wrong: it says "these are the people who can read
this row" when the truth is "these, plus anyone whose request carries this
claim".

`@claim` is not alone in this, and the rule is about the POSITION rather than
about which terms are special. Two others admit readers no query can name, and
both are covered the same way:

| disjunct | who it admits that cannot be named |
| -- | -- |
| `@claim("k", "v")` | anyone whose request carries the claim |
| `@app_scope` | anyone presenting no subject claim at all |
| `mode <col> = "<v>"` | anyone, when the row carries that mode |

`@app_scope` is the subtle one, because part of it IS nameable: where a
rolestore exists, the role branch enumerates the assignments, and that branch
still stands. The conditional row is the REMAINDER — a trusted caller holding no
assignment anywhere satisfies the term and appears in no table.

So an object whose read carries one of these does not get a plain enumerator. It
gets

```
auth.<table>_accessors_conditional(p_id)
  → (source, principal_kind, principal_id, access, via_claim_keys text[], via_claim_values text[])
```

which is the identity rows it always had, widened with two array columns,
plus one row per admission that names nobody. Each carries a **NULL principal
id**, the `source` that admitted it, and the claims a caller's request must
carry to be admitted: every one of them, the i-th key with the i-th value. A
value read from the row, such as a scope column under `@within`, is that column's
value. A row that needs no claim, such as `@public` or a `mode` on its own, has
NULL arrays. One kind of row names both a principal and claims: somebody an
exclusion leaves out unless they stand above it
([where it is kept](exclusions.md#where-it-is-kept)).

A row that names somebody says how far the listing vouches for them. NULL arrays:
they read the row, whatever else their request says. Empty arrays, `'{}'`: a claim, a
`require` or an exclusion may keep them out, so ask `<table>_admits` as that person. Test
`via_claim_keys IS NULL`, not the array's length, which is NULL for an empty array too.

Where every side of an `and` lets in some callers it can't name, somebody one side names is
listed when the other sides name them too, or let in everybody on the row as it is. A side
that opens by a claim adds nobody's name; its own row says which claim. Where neither a
name nor a conditional row stands for a way in, one row says so: its source is `unsaid`,
its principal NULL and its arrays empty. A listing with that row isn't whole.

Where the term carries a test against the **row**, the row is anchored on it and
appears only when it actually holds — a `mode` row shows up on a public row and
not on a private one, and `@app_scope(exclude admin_owner)` contributes nothing
to an admin-owned row. Where the term narrows to one kind of caller —
`mode … for admin` — `principal_kind` is filled, because only the id was ever
unknowable.

`auth.<table>_accessors` is not emitted for that object. That is the load-bearing
part. A caller that has not been updated asks for a function that is not there
and fails loudly, rather than being handed a confident and incomplete list. The
NULL principal is deliberate for the same reason: a sentinel principal would
render as a person in any caller that did not know to look for it, and a boolean
beside the function is something a caller can ignore without writing a line of
code that acknowledges it. A NULL in the column you were going to read is neither.

A conjunction of ONLY such terms — `(@app_scope(exclude admin_owner) and
@kind("service"))` — is one conditional admission rather than a refusal. The
`source` comes from the term that admits, or is `claim` when every term is a
claim. The others qualify it: each `@claim`, `@kind`, `@session` and
non-nullable `@within` is one more entry in the row's claims, and every
row-side condition is ANDed into the anchor. A conjunct no single row can
state, such as a negated claim, `@scoped`, a nullable `@within` or `@holds`, is
dropped: the row admits more callers than the conjunction does, never fewer, and
`<table>_admits` decides the rest. A conjunction carrying a
*relational* term is untouched: it is enumerable, and folding it would lose the
subjects it can name.

A **negated** claim is the mirror case and is simply dropped. `and not
@claim(…)` narrows, and dropping any conjunct can only add names to the listing,
so the listing names candidates the claim may refuse, and `<table>_admits`
refuses them. Reversing it would be meaningless anyway — "everyone who does not
carry the claim" is no more enumerable than everyone who does. This is not
extended to the other claim-side builtins: `@app_scope` *gates* the role branch,
so negating it is not a conjunct that lifts out cleanly, and `not @app_scope`
still fails closed.

So is an `or` beside other conjuncts in which **nobody** is named: every term of it
tests the request or the row, or borrows a permission made of nothing else, such as
`not waiting`, where another table says what waits. Whom the other conjuncts name is
listed, and `<table>_admits` says whether the row is one they read.

A `via object` **borrow** of a permission that lists conditionally makes the
borrower's listing conditional too. The readers the permission names are listed
by name, and each of its conditional rows is listed as well, read on the row the
borrow names: its claims and row conditions are the borrowed object's, and they
come through a borrow of a borrow the same way. A `@row` or `mode` written
beside the borrow narrows those rows as it narrows the names, and a claim beside
it is left to `<table>_admits`. The object that lends such a permission also gets

```
auth.<table>_<verb>_accessors_named(p_id)
  → (source, principal_kind, principal_id, access)
```

which lists only the readers the permission names. It is called `_named` because
it is not every reader: `<table>_accessors_conditional` is. Under a `not`, a
borrow of such a permission takes nobody off the listing, since the listing
can't say who it bars.

A borrow is still refused where no listing could state its readers: a verb that
is not the other object's select verb, an admission (`admits <op>`), an object
with no `via grant` relation, or a permission whose own readers can't be listed.

In the runtime, `resource_access_surface` refuses
a conditional object and names the alternative,
`conditional_resource_access_surface`, which returns the same surface over the
conditional function, reports `is_conditional()`, and whose `accessors_sql()`
selects the claim columns. A caller written against the conditional constructor
stays correct if a claim is added to the spec later.

A union whose every arm is conditional, such as `@kind("auditor") + (mode
visibility = "open" and @claim("tier", "gold"))`, names nobody, so its own
branch lists no row and its listing is its conditional rows alone. Each arm is
one of them, so no caller an arm admits is left out.

A **`some`** whose brackets name principals is listed through rather than as one
condition, branch by branch. Each branch of its brackets that is a relation
naming principals (a column, a grant, a group, or a closure no claim confines),
alone or beside conditions on the request, the row or its mode, or such a
condition alone, is listed on the rows whose column holds an element the term
binds by its prefix: the principals by name, the conditions as conditional rows
on the same rows. An `every` over declared rows in the brackets is listed
through its body, its `@slot` tests set aside, and a `none` beside it bars no
one the listing names. A branch one `@element prefix` test guards, `@element
prefix "read.s." and (owner + mode access = "open")`, is listed as a `some` of
its own with that prefix would be: what it names, on the rows whose column
holds an element with the guard's prefix. Any other branch, one that tests the
bound element otherwise, uses a keyed relation, a composition or a borrow, or
is guarded but names nobody, adds one conditional row with the `some` source,
admitting every caller on a row whose column holds an element, beside the
principals the other branches name. The `held` claim, the declared
rows' tests and a `none`'s bars are no row's to state, so they are left to
`<table>_admits` as a claim conjunct is: the listing names candidates they may
refuse, and never fewer callers than the policy admits.

## One tail, two shapes

A permission carrying `and`/`not` composes into a single SQL expression; a pure
`+` chain is a union of per-relation branches. They differ there and nowhere
else: the **role branch** and **composition**'s `<table>_direct_accessors` split
belong to the object rather than to the expression, so both shapes pick them up
from the same tail. A composition on a disjunct is added by that tail; one
nested inside an `and` refuses, because a union arm added afterwards is not an
intersection.

## The listing names candidates; `<table>_admits` decides

The listing answers "who could read this row?", and it never names fewer
principals than the policy admits. It can't state every condition a policy puts
on the request: the containment every scoped policy starts with, a reach set
from a grant or a closure, an `@external` predicate that takes a claim, a claim
beside a relation. So for every object with a listing and a select policy, the
definers also include

```
auth.<table>_admits(p_id, p_claims jsonb) → boolean
```

It answers whether a request carrying `p_claims` would see the row. It runs the
table's own select policy, `admit` arms included, and its `require view`
policy, with `p_claims` set as the request's claims for the length of the call;
the caller's own claims are back in place when it returns. It runs the compiled
predicate itself, so its answer is the database's, and there is no second
evaluator to drift from it. It is `STRICT`: a NULL id or NULL claims returns
NULL.

Use the two together. List the candidates, build each one's claims the way your
session code mints them, and ask `_admits` about each. In the runtime,
`ResourceAccessSurface::admits_sql()` (`admitsSQL` in `@demesne-sh/runtime`) returns
`SELECT auth.<table>_admits($1, $2::jsonb)`: bind the row's key and the claims
as JSON text.

`_admits` answers for any claims, so it can probe a row its caller can't read:
whether the row exists, and whatever its policy tests. It is emitted with
`EXECUTE` revoked from PUBLIC; grant it only to the role your trusted server
code uses. If your definer schema has default privileges that grant execute on
new functions, as an exposed schema on Supabase often does, revoke it from
those roles too. `demesne diff` reports it as changed when PUBLIC may execute
it live.

The enumerators are emitted the same way. `<table>_accessors`,
`<table>_accessors_conditional`, `<table>_direct_accessors`,
`<table>_<verb>_accessors` and `<table>_<verb>_accessors_named` name the
principals that reach whatever row id they are given, so PUBLIC cannot run them
either: grant them to the role that lists accessors.

**A generated function is the policies' tool, not an API for your code.**
Code of your own that needs to know who reaches what, or what lies beneath a
node, reads the tables itself (the closure, the grant table, the role store)
under a role that may. Only the functions listed below are yours to call.

**A generated function is PUBLIC only where something must run it as the
caller.** Each but the `_inside` copies (below) is `SECURITY DEFINER`. A
policy runs as the caller, and so do the generated application checks (a
`@check` permission's point check, the edit check and the async check), so a
function either calls must be one the caller may run. So must a function a
spec line makes yours to call:

- `export <verb> as <name>(…)`: the permission, judged for the caller at the
  values you pass;
- `probe <name>(…)`: a fact about rows inside the caller's containment;
- `projection <name>`: the columns of the rows the caller's select admits;
- `check <verb> as <name>(<key> …)`: whether the caller passes a
  predicate-only permission on the row the key names;
- an exclusion's `scopes for <access> as <name>`: the scopes the caller is kept from;
- `<principal>_can_access_<object>`, for a `@kernel` permission;
- `<flat>_resources()`, which the generated app surface reads to list an
  object whose select is one materialized group;
- a grant's `<table>_reach_in_<level>`, which answers whether the caller holds
  the grant at the selection you pass (see the reach ladder below).

A function meant for a role you grant, such as a listing of accessors, is
emitted with `EXECUTE` revoked from PUBLIC and listed `grantable` (below).
Every other generated function is called only by other generated functions,
which run as their owner, so it is revoked too. That includes the closure
functions a relation reads (`_descendants`, `_ancestors`, `_reachable`) and a
role helper such as `has_<role>_role` that only other functions call, so SQL
of your own that calls one as the caller role gets `permission denied`.

A generated function nothing calls, that no spec line makes yours and that is
not meant for a role you grant, is not emitted at all: a grant's `_reach` or
`_reach_unscoped` no policy calls, the functions of a closure no relation
reads, or a role check, membership, borrow or grant check that no permission
uses.

**The SQL states the right of PUBLIC and of `authenticated` to every
function it creates.** Each `CREATE OR REPLACE FUNCTION` is followed by
`GRANT EXECUTE … TO PUBLIC` or `REVOKE EXECUTE … FROM PUBLIC, authenticated`.
`CREATE OR REPLACE` keeps the privileges a function already has, so without
the statement a function an earlier release revoked would stay revoked after a
release that makes it PUBLIC. A revoke also names `authenticated`, the role
every policy is written for, so a grant made to it by name, by a grant over
the whole schema or by default privileges does not outlast applying the SQL.
Applying the SQL leaves PUBLIC and `authenticated` exactly the right it
states, and undoes a revoke or a grant to PUBLIC made by hand. A grant to any
other role stays. `demesne diff` reports a function whose right for PUBLIC
differs live, in either direction, and, as `GRANTED`, each other role that may
run a function the SQL revokes (see `diff` above).

**The manifest says who may run each function.** `demesne emit … manifest`
puts every function the SQL creates in exactly one of these lists:

- `callable`: a spec line makes it yours to call, as listed above;
- `grantable`: PUBLIC may not run it, and it is yours to grant to a role of
  your own. These are the listings of accessors, `<table>_admits`,
  `<closure>_path`, a `nearest` lookup for any node, and the maintenance a
  worker runs: the async tier's `<index>_apply()`, `_rebuild()` and
  `_watermark()`, and a materialized group's `<flat>_reconcile()`. They answer
  for any id they are given, so grant them only to a server-side role you
  trust, such as a worker's, never to a role your API's callers run as. Each
  is an interface, and a release changes one only as it changes a `callable`
  one;
- `internal`: PUBLIC may run it, and no spec line makes it yours to call. Each
  is one a policy or a generated check calls as the caller, or a trigger's
  function, whose `EXECUTE` Postgres checks when the trigger is created, not
  when it fires;
- `revoked`: PUBLIC may not run it, and only the generated functions call it;
- `for_policies`, there only where the spec keeps large rules in functions
  (`outline whole`): PUBLIC may not run it, and the SQL grants it to
  `authenticated`, since a policy calls it as the caller. If you set privileges
  from the manifest yourself, grant these to `authenticated`: without the grant
  Postgres refuses every statement on the policy's table.

Code of your own calls what `callable` lists, and what `grantable` lists from a
role you granted it to. The compiler refuses a spec whose policy or generated
check would call a `grantable` function, and names both. A manifest written before
these lists existed has none of them; it still reads, as one that does not
record who may run its functions, and `migrate` uses it as before.

**A function PUBLIC may run answers only about the caller.** One that takes a
principal answers only when that argument is one of the caller's own identity
claims, and returns false for any other. Which argument is the principal is
decided where the function is generated, not by its name, so a parameter of an
export or a probe is never taken for one. A policy always passes the claim, so
nothing a rule decides depends on this; it stops a caller running the function
directly to ask about someone else. A statement of your own that must ask
about another principal reads the tables itself, under a role that may.

All of this rests on the claims setting being the door's alone to set. A
caller who can run arbitrary SQL as the caller role can call `set_config` and
so write any claims it likes, and the settings a helper remembers its check
in, and read whatever those claims reach. **Never let a caller run arbitrary
SQL as the caller role.** Expose tables, and functions you wrote, through an
API that sets the claims itself.

One function has a second side. A rule on the admin table itself may pass a
row's column as the principal and a claim as the scope
(`via memberin tenant(id, @tenant_id)`), so `<admin>_memberin_<level>` then
also answers for the scope that claim names, and for no other scope. A spec
with no such rule gets the principal binding alone. A `memberin` that takes
both sides from the row, `via memberin <level>(<column>, <column>)`, is
refused: it passes no claim, so it would admit no one but the row's own
principal.

A select `admit` arm adds a conditional row to the listing, with the `admit`
source and the claims and row conditions the arm states. A conjunct no row can
state, such as a relation confined by a claim, is left out of that row, so the
row admits more callers than the arm does, never fewer.

An arm belongs to the select policy, not to the select permission, so a
`via object` borrow of the permission never reaches it. When the arms are all
that make an object's listing conditional, the object also gets

```
auth.<table>_<verb>_accessors(p_id)
  → (source, principal_kind, principal_id, access)
```

which lists the permission's readers alone, and a borrow of the permission
lists through it. `<table>_accessors_conditional` reads it and adds the arm
rows, and `<table>_accessors` is still not emitted.
