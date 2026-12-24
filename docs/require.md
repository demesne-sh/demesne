---
title: "require — the clause that narrows"
sidebar:
  label: "require"
---

Every term in a `permission` line is a **disjunct**, and Postgres ORs permissive
policies together, so a `permission` can only ever say "you may *also*…". A
`require` clause says "…but only if":

```demesne from=examples/require.demesne
object invitation {
  table  invitations
  scoped tenant
  relation sender: admin via invited_by

  permission view   = @holds(invitations:write) + sender @rls maps select
  permission create = @holds(invitations:write)          @rls maps insert
  permission edit   = @holds(invitations:write) + sender @rls maps update

  require create = @external(invitation_projects_in_tenant, tenant_id, project_ids)
  require edit   = @self(invited_by)
}
```

`require <verb> = <expr>` compiles to a second policy on the same table and the
same command, emitted `AS RESTRICTIVE` and named `<table>_<op>_require`. Postgres
**ANDs** the restrictive set with the permissive one, so the require is a floor
under the permission rather than another branch beside it. Above, a tenant-wide
`invitations:write` holder is still admitted by `invitations_insert` — which
never reads `project_ids` — and is still refused by `invitations_insert_require`
if the row names a project outside its tenant.

Four properties are worth knowing before you reach for it:

- **It is per-verb.** `require create` restricts INSERT and nothing else. That
  matters: a containment rule applied to SELECT would *hide* rows that violate
  it, and a row you cannot see is a row you cannot revoke.
- **It only narrows.** The widening terms — `@scoped`, `@public`, `@open`, and
  `via grant` — are rejected in a `require`. The rest of the term vocabulary
  (relations, `@holds`, `@within`, `@kind`, `@self`, `@session`, `mode`, and the
  boolean algebra above) composes as usual.
  Three tests stand as a branch of their own only here: `@row(<column>, null)`,
  `@claim("<key>", null)` and `@within(<level> exact)`, and the last is written
  only here. See "Tests of the row and the request in a `require`" below.
- **It reaches every surface.** The narrowing is ANDed into the same compiled
  predicate the app surface runs, so `CanEdit` / `canEdit`, `@check`
  point-checks, and a verb borrowed through `via object <Other>-><verb>` all
  carry it. There is no second evaluator to keep in step.
- **A `require` with no matching `permission` is a compile error.** A restrictive
  policy with no permissive policy beside it denies everyone, so the compiler
  refuses rather than emitting a silent lockout.

## `external predicate` — the one thing the compiler does not own

Every demesne term relates one row to one principal. Some constraints are not of
that shape — "every element of this array column satisfies P" is the common one —
and rather than invent a quantifier syntax, a `require` may call a predicate you
supply:

```demesne from=examples/require.demesne
external predicate invitation_projects_in_tenant(text, text[])
```

The declaration is the whole surface: name and argument types, returning
`boolean`, living in the definer schema. `@external(<name>, <arg>, …)` calls it
with row columns, `@claim` keys, or `"string"` literals, and the compiler checks
arity, emits the call, and counts the name as satisfying the definer-closure
check (V11). You write the function body — as `SECURITY DEFINER` with a pinned
`search_path`, like every generated definer — and ship it in your own migration.

Add `stable` after the arguments, as in `external predicate reached(text) stable`,
where the function is `STABLE` or `IMMUTABLE`. A rule that calls it can then move
into a function of its own under [`outline`](claims.md). The SQL demesne emits
reads the function's volatility from the database, and stops where it is
`VOLATILE` or missing.

An `@external` term is legal **only inside a `require`**. That is the point of
the restriction: an adopter-supplied predicate can subtract authority and can
never add it, so the worst a wrong one can do is lock people out. A declared
external that no `require` calls is a compile error too — an unused escape hatch
is an unaudited one.

`examples/require.demesne` is the worked spec, with its live-Postgres proof in
`ts/packages/example-app/test/require.test.ts`.

## Tests of the row and the request in a `require`

A floor often has to say which rows it applies to, or which requests. Three
tests do that. Each names nobody, so none could admit a caller from a
`permission`, and in a `require` each can only exempt a row or a request from
the floor.

```demesne from=examples/tree.demesne
object draft {
  table drafts
  scoped estate > space
  permission view = @scoped @rls maps select
  require view    = @claim("folder_id", null) + not @row(visibility, "private")
}

object ledger {
  table ledgers
  scoped estate
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
  require edit    = @within(space exact)
}
```

- `@row(<column>, null)` is true of a row whose column is NULL, and compiles to
  `<column> IS NULL`. Negated, it is true of a row whose column holds a value.
  It follows the rules of `@row`, so in a `permission` it narrows another term
  and never stands alone.
- `@claim("<key>", null)` is true of a request that carries no value for the
  claim: the key is missing from the claims, or is JSON `null`. An empty string
  is a value, so it is not absent. It compiles to
  `<claim> IS NULL`. Above, a request confined to a folder never reads a private
  draft, and a request confined to none reads them all. Like `@row`, in a
  `permission` or an `admit` arm it narrows another term and never stands alone.
- `@within(<level> exact)` is true when the row's column at the level is not
  distinct from the request's claim there. A row with a NULL column passes for a
  request that names nothing at the level, and for no other. It compiles to
  `<column> IS NOT DISTINCT FROM <claim>`. Above, a ledger row is changed from
  the space it names, and a row naming no space is changed only by a request
  standing at the estate.

In a `require`, a row test may be a branch of a union by itself, negated or not:
`require view = owner + @row(folder_id, null)` exempts the rows that name no
folder from the floor. A `permission` still refuses that shape, and refuses
`@claim("<key>", null)` as a branch too, because there the branch would admit
every caller. `@within(<level> exact)` is refused in a `permission` and in an
`admit` arm for the same reason, even inside an `and`. To contain a whole object by the
exact rule, scope it `<level> exact` instead.

## A composition in a `require`

A `require` may name a composition relation: at the top, under `and` and
`not`, and inside `some`, `every` and `none` brackets. The term asks what it asks
in a permission, whether some row the composition's table names for this row
admits the caller. Each such row is judged by its own rule for the operation,
its requirement included, with the compositions in it cut as "A chain the read
rule does not name" says.

```demesne context=estate-spaces
object doc {
  table docs
  scoped estate
  relation owner:  member via owner_id
  relation shared: member via shared_id
  relation follow: member via composition doc_follows(child_id, parent_id)
  permission view = owner + shared @rls maps select
  require view    = owner + follow
}
```

A row is read by its owner, and by a caller it is shared with whom some row it
follows admits.

**The table is the route, not the chain.** The requirement is met by whoever
any row the table names admits. Take x, which follows y, which follows z, with
all three routes in the table: x to y, y to z and x to z. A caller x is shared
with, who owns z, reads x through z, though y does not admit them: y and z are
each a row of x's, each judged by its own rule, and the chain x, y, z is not
asked as a chain. Without the route x to z, the same caller does not read x: y
is judged with its own `follow` cut, since the table would hold any route on
from y that x is meant to have. In a permission that names the composition the
two readings agree, as a caller z admits is admitted at y by y's own arm; a
requirement makes them differ wherever the permission does not name it. demesne
does not write a composition's table. The application writes every route it
means, x to z included, or keeps the table closed with a trigger of its own.

A route from a row to itself, or two rows that name each other, admit no one
the rows' other arms don't: each row reached is judged once, by its cut rule.
A composition over the object's own table whose two columns are the same
column, `docs(id, id)`, is refused: it reaches only the row itself, and a
requirement asks a composition of another row.

## A `require` of the written row alone: `require written update`

Postgres asks an update two questions: may this row be changed, and may it be left
like this. A `require` on an update permission is asked both times. `require
written update` is asked only the second, of the row as the write leaves it:

```demesne context=estate-spaces
object device {
  table devices
  scoped estate
  relation owner: member via owner_id
  permission view = owner @rls maps select
  permission edit = owner @rls maps update
  require written update = @row(is_on, "false") + (owner and @claim("purpose", "register"))
}
```

An owner may switch a device off, though it is on when they do. They may leave
one on only while registering it.

It compiles to a policy of its own, `<table>_update_written`, `AS RESTRICTIVE FOR
UPDATE USING (true) WITH CHECK (<rule>)`. An object has at most one. It names the
operation, `update`: an insert has no stored row to tell apart, and a delete
writes none, so both are refused. It takes the terms a `require` takes, except a
composition, and a rule may also be a `not` of a `@claim` or a `@kind` by itself.

**A purpose that locks and never writes.** `SELECT … FOR UPDATE` and the other row
locks ask an update's first question and not its second. An arm that admits a
purpose to `update` so that it can lock rows also lets it write them, and lets a
write of another arm start from them. An arm like that is safe only with this
clause beside it:

```demesne context=estate-spaces
object note {
  table notes
  scoped estate
  relation author: member via author_id
  permission view = author @rls maps select
  permission edit = author @rls maps update
  admit select, update = @claim("purpose", "lock") and @within(estate)
  require written update = not @claim("purpose", "lock")
}
```

Under the purpose every update and every `INSERT … ON CONFLICT DO UPDATE` that
reaches a row is refused, even one that changes nothing. A lock taken only to ask
whether the caller may change a row then says yes where the write is refused.

**A column that stays as it was.** `@kept(<column>, …)` is true of a written row whose
columns hold what the stored row holds:

```demesne context=estate-spaces
object badge {
  table badges
  scoped estate
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
  require written update = @kept(pool, grade) + (@claim("act", "promote") and @kept(pool) and @row(grade, "gold"))
}
```

Everybody leaves both columns alone, but for a promotion, which may set the grade to
gold. To hold only some callers, name them: `not @claim("act", "sort") + @kept(grade)`.
A new row is never asked, and an `INSERT … ON CONFLICT DO UPDATE` is asked where it
updates. The key needs no naming, since the stored row is found by it: an update that
changes the key, or any column of a key of several, finds no stored row and is refused.
One that takes another row's key is held to that row's values, and the key, being
unique, refuses it. A policy sees the written row alone, so the old key can't be asked
for: a purpose that moves a row to another key can't be held by `@kept` on that object.

A column of a key of several may be NULL, and its row is found by that. Name the
table's own key with `pk`: checked against a database, a key column the table doesn't
have is an error, and a key no unique index covers earns a warning, since a write to one
of the rows that share it passes with the values of another.

The term calls `<table>_kept_<n>(<key>, ROW(<columns>))`, which compares the values as
they are stored, so a value that is equal and written otherwise, such as `1.0` over
`1.00`, counts as a change. A key of several columns is passed as `ROW(<key>, …)`. It is
the only kind of generated function that is `VOLATILE`. An update that waits for
another's write of the row is judged again afterwards, and must be held to what that
write left: a `STABLE` function would refuse the update that leaves the column alone,
and let through the one that puts the old value back. `@kept` is refused in any other
clause and under a `not`.

Whoever may run SQL as the role may call the function itself, and learn whether a row of
a given key holds given values, a row they can't read included. Name no column whose value
can be guessed and mustn't be confirmed.

**All columns but the ones named.** `@kept(all except <column>, …)` holds every other
column of the table, so a purpose can say what it writes:

```demesne context=estate-spaces
object pass {
  table passes
  scoped estate
  permission view = @scoped @rls maps select
  permission edit = @scoped @rls maps update
  require written update = not @claim("act", "stamp") + @kept(all except stamped_at)
}
```

A column the table gains later is held without a word here. The function is handed the
whole written row, sets the named columns aside and compares the rest with the stored
row's. That row is the one `BEFORE` triggers have left, its generated columns worked
out: name a column such a trigger sets, and one generated from a column you name, or the
write is refused. `demesne check` against a database warns of the second. An `AFTER`
trigger's own update is asked by itself.

**The application's check sees only the stored row.** `canEdit`, and a borrow of
the update, ask the part of the rule that the request settles, its `@claim` and
`@kind` tests. Every other test counts as met there, plain or under a `not`, as
the write may change what it reads. So the check says no only where no written
row could pass, and may say yes to a write the policy then refuses. It is asked
beside what the check asked already, so a borrow never gains by it.

A table whose rows no policy shows earns a warning: an update or a lock finds no row
there, so the clause is never asked. Any object of the table may show them, by an
`@rls` permission that maps `select` or an `admit select`.

## `require` does not replace a trigger

**`BYPASSRLS` skips policies. It does not skip triggers.** If any lane in your
system writes on a pooled connection whose role carries `BYPASSRLS` — an
operator console, an MCP or agent lane, a migration job, a psql session — then
no policy demesne emits is consulted on that lane at all, permissive or
restrictive. "The moat holds even when application code is wrong" is only true
of lanes that go through policies.

So the durable arrangement for an invariant you actually depend on is both:

- **`require`** for the RLS floor — declared in the spec, compiled into every
  surface, drift-checked by `demesne diff`.
- **a trigger** for the bypass lanes — the same invariant, enforced where
  policies are not.

A trigger also reaches two things a policy cannot. RLS `WITH CHECK` sees only the
NEW row, so a rule about **OLD versus NEW** other than `@kept` has to be a trigger. And a trigger can be conditioned on `TG_OP`, so an
invariant can be enforced on INSERT without also being enforced on the UPDATE
path that cleans up rows which predate it.

Claim-side builtins (`@kind`, `@session`, `@app_scope`, `@within`, `@scoped`,
`@holds`, `@claim`) compose inside intersections: `(@kind("admin") and grantee:read)`
enforces both in the emitted policy. Beside a relational term, the reverse
accessor enumeration lists the relation's principals as candidates and leaves a
claim-side conjunct to `<table>_admits` (below), which decides which of them a
given request admits. A row-side conjunct, `@row`, `not @row` or a `mode`, tests
the row rather than the request, so the listing applies it: the relation's
principals are listed only on rows where it holds. `@holds` narrows the listing
too, but only the principals of its own store's kind, so a request carrying more
than one subject's claims is never left out. A conjunction with no relational
term is one conditional row instead (below), which carries every claim it
requires, and the enumeration refuses, fail-closed, only a conjunction in which
no term can be listed at all. A
`@public`, `@open`, or `@self` conjunct still refuses: the first two would mean
"everyone", and `@self` binds a row column to the caller's claim, which the
enumerator cannot reverse.

`@app_scope(exclude a, b)` may name more than one owner plane. Each is ANDed
on, so the app plane admits a subject-less caller minus every plane named — a
table owned on two planes (an admin owner column and a customer owner column)
subtracts both, and a caller with no subject of its own reads neither.

A permission can also gate on what the caller *holds*: `@holds(docs:publish)`
means "the caller's admin role confers `docs:publish` at this row's scope" and
compiles to a generated `<admin>_has_perm` definer matching the verb against the
rolestore's materialized `permissions` array (`p_perm = ANY(...)`). It scopes
like the runtime's holds resolver: an assignment left NULL at a scope level is a
wildcard at that level, so a tenant-wide assignment reaches every project and an
assignment left NULL at the *root* level is global — it reaches every tenant.
That root NULL is how a platform-wide scope is expressed; there is no separate
level for it.
