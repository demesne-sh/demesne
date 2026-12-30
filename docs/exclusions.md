---
title: "Exclusions: keeping somebody out whatever else lets them in"
sidebar:
  label: "Exclusions"
---

A permission says who may. An exclusion says who may not, and where it is asked
it wins: over a grant, a role, a public row and a permission added next year.
The compiler refuses a read of the table that neither asks it nor says why. Declare the table
your exclusions are kept in, and say which of them cover an object's rows:

```demesne spec
topology {
  level estate
  level space parent estate
}
subject member { anchor estate; reach self; identifies sub; roles none }
closure paths(anc, des) base spaces(id, parent_id)

exclusion barred {
  table     bars
  scoped    estate
  covers    what what_id
  principal who who_id
  until     ends_at
  narrowed  topic_id
  access    read stops_read, write stops_write
  person    member
  kind "member" named
  kind "team"   held teams_held
  kind "guild"  member via guild_members(person_id, space_id) where status = "active" through closure paths
}

object doc {
  table docs
  scoped estate
  relation owner: member via owner_id
  relation grantee: member via grant doc_grants(doc_id, principal_kind, principal_id, access) read admits write
  excluded by barred
    covers "doc" id, "owner" owner_id, "space" space_id through closure paths, "estate" estate_id
    spares owner_id
    narrowed topic_id
  permission view = owner + grantee:read @rls maps select
  permission edit = owner + grantee:write @rls maps update
  require view = not @excluded(barred, read)
  require edit = not @excluded(barred, read) and not @excluded(barred, write)
}
```

## What covers a row

A row of `bars` covers a `doc` when all of these hold:

- its `estate_id` equals the doc's, for each level in `scoped`;
- its `what` and `what_id` match one of the object's `covers`: the kind as
  written, and the id in the column named. `through closure` covers what is
  beneath the id too;
- `ends_at` is null or still to come;
- `topic_id` is null or equals the doc's. An object that names no `narrowed`
  column is covered only by exclusions that leave theirs null;
- the column for the access asked is true.

The columns are handed to the check, so a new row is judged by its own values.

**A row at no level is excluded.** Where the row's column for one of the
exclusion's levels is null, no exclusion can match it, so the row counts as
excluded for every person the exclusion judges. `demesne check` names each
object whose column may be null.

Some tables hold rows that belong to no level, such as a person who works across
them all. Say `within claims` after the covers, and the exclusions asked are
those of the request's own levels, whatever the row's columns hold:

```demesne context=barred-docs
object person {
  table people
  scoped estate wildcard
  excluded by barred covers "owner" id spares id within claims
  projection people_met(id text) = @claim("act", "find") and not @excluded(barred, read)
}
```

A request whose claim for one of those levels is empty or missing is shown no row,
except one that `spares` it. A row that has a level of its own is judged by the
request's too, so one excluded only at its own level is shown to a request at
another. Use it only where rows may be at no level: `demesne check` warns where
the table's level columns are never null.

## Where it is kept

Every exclusion that covers a row counts, wherever in a tree of organisations it was
made. Where somebody above has to see or change what is beneath them all the same, say
in the declaration where an exclusion is kept:

```text
kept at space_id through closure paths from claim space_id or claim reach "estate"
```

`kept at` names the exclusion's column, null for one of the whole estate, and the
closure of the tree. The first claim says where in the tree the caller stands. The
second, with its value, says that a caller with no such claim stands above the whole
tree. The declaration changes nothing by itself. A rule asks for it:

```text
require view = not @excluded(barred, read, except beneath)
```

counts every exclusion but those kept strictly beneath where the caller stands. One kept
where the caller stands counts, and so does one kept above, beside, or at a place the
tree doesn't hold. **A caller the claims don't place has every exclusion counted**: so
does one whose first claim is missing or empty and whose second isn't there or has
another value.

Put the words in the read as well as in the write. Postgres changes only rows the read
shows, so a write that leaves out what the read counts is refused, unless the read has
a way in that says `@unexcluded`. The list `scopes for` makes counts what the read
counts, so it leaves out the same exclusions once each `@excluded` of the read for that
access says the words. Where only some of them do, it counts every exclusion, and
`validate` says so.

[The listing of readers](#who-is-listed) does know. It becomes
`<table>_accessors_conditional`, and somebody left out only by exclusions kept beneath
some place has a row for each place above all of them, with the claims that say they
stand there: `{space_id}` with `{top}`, or `{space_id,reach}` with `{"",estate}` for the
whole estate. The row says what they could read from there. It doesn't say that they
may stand there: ask that of whatever gives out the claim, and show nobody as a reader
by a row whose claims they can't have. A table that takes its readers from such an
object, or from the row it is part of, is refused, since its listing couldn't say it.

## Whom it names

The person is the request's `sub`, the identity claim of the `person` subject.

| Kind | Names the person when |
|---|---|
| `named` | the id is theirs |
| `held <claim>` | the claim's JSON array holds the id |
| `held <claim> by <rolestore>` | the same, and [a listing](#who-is-listed) reads who holds it from the rolestore |
| `member via <table>(<person>, <group>)` | a row puts them in the id, or beneath it with `through closure` |

**A missing list binds.** For a grant, a request that carries no list of teams
holds none, and is refused. For an exclusion that would let somebody through.
So a claim that is absent, null or no array matches every exclusion of its kind
that covers the row, and only `[]` says the person holds none. Leave the claim
out when you did not find out, and never send a list you know to be short.

A request with no person is never excluded, and neither is the person in the
`spares` column.

## Where it is written

`@excluded(<exclusion>, <access>)` stands only in a `require` or in a
projection's rule, and only under `not`. An update or a delete should ask the read as well as its own access:
Postgres changes only rows the read shows, so without it an excluded person's
write would change nothing and report success, and the compiler refuses it.

Each check first asks, once a statement, whether an exclusion in the request's
estate names the caller and still stands. For anybody else the rows are not asked
about one by one, however many exclusions name other people.

A chain asks it again for each row it judges above another. Where the spec has an
[`outline whole claim`](claims.md#a-large-rule-kept-whole) line it is asked of each kind of
principal by itself, which an index on the scope columns, the kind and the principal
answers: here `(estate_id, who, who_id)`.

An access that nothing in the spec asks is refused too: a row that took only
that would keep nobody from anything. So is an object that maps a write and
never asks an access that another object asks, unless it says why:
`unexcluded barred for write "a job alone writes it"`.

## Every other read of the table

A `require` belongs to one object's permission. A projection is compiled without
it, and so is a second object over the same table. Once a table's read asks an
exclusion, each of these must do one of three things, or the compiler refuses it:

- ask it: `and not @excluded(barred, read)` in a projection's rule, or a
  `require` on a second object's permission;
- borrow, from the row itself, a permission that asks it;
- say why not, with `unexcluded <exclusion> "<why>"`.

```demesne context=barred-docs
object doc_entry {
  table docs
  scoped estate
  relation seen: member via object doc->view on id
  permission counted = @scoped @rls predicate
  check counted as doc_counted(id text)
  unexcluded barred for counted "a count is the same for everybody"
  projection entries(id text) = seen
  projection taken_ids(id text) unexcluded barred "whether an id is taken is the same for everybody" = @kind("member")
}
```

`for <names>` names the permissions and projections the reason speaks for. Without it the
reason speaks for every read of the object, and for one added next year. A second
object over the table needs its own `excluded by` to ask, and is judged by the
covers it lists there. A reason for an
exclusion the table's read does not ask is refused.

A read with several alternatives must ask in each of them. One that must not ask
carries its reason itself, so that every other still has to:

```demesne context=barred-docs
object doc_text {
  table docs
  scoped estate
  relation owner: member via owner_id
  excluded by barred covers "doc" id
  permission text = @scoped @rls predicate
  check text as doc_text_readable(id text)
  require text = @claim("act", "merge") and @unexcluded(barred, "a merge moves every row")
    or owner and not @excluded(barred, read)
}
```

`@unexcluded` compiles to nothing. A borrow of such a permission counts as asking.

## What keeps the caller out

A long list spends its time asking about rows it then leaves out. `scopes for
<access> as <name>`, at the end of `excluded by`, makes a function that says once
what the caller is kept from, so that a query can pass over those rows first:

```
excluded by barred covers "doc" id, "space" space_id through closure paths
  narrowed topic_id scopes for read as barred_scopes
```

`barred_scopes(p_topic_id)` returns a row of `kind` and `id` for each scope that an
exclusion of the caller covers, and for everything beneath one that is covered
through a closure. It is made of the same conditions as the check. It answers for
the request's person alone and takes nobody's id, so the manifest lists it
`callable`: a query calls it as the caller whose rows it narrows.

**Use it as a condition, and never answer it.** It lists the ids of things the caller
may not know of. Where the claim that lists what they hold is missing, a missing list
binds here too, so it also lists what an exclusion of somebody else covers, though
never whom. Ask it only inside a `WHERE`, and keep it out of every column you return,
every count, every error and every log.

It only narrows: the policy still decides. Four things are the query's to keep:

- **Spare whom the exclusion spares.** The function can't: that is the row's column.
- **Keep the rows a rule shows anyway**, under `@unexcluded`.
- **Compare each kind with each column that covers it.** On a kind the query doesn't
  know, don't narrow at all.
- **Read an empty answer as nothing to pass over**, not as nobody excluded: the
  function reads the request's own levels, and a request that names none gets no
  row, while the check still judges.

## One answer for everybody

An answer that is computed once and shown to many can't ask about a caller.
`not @excluded(<exclusion>, <access>, anyone)` leaves out a row that any standing
exclusion of that access covers, whoever it names and whoever asks. It spares
nobody, the owner included.

Without the `not`, and only in a projection beside a term that grants, it answers
the rows that are covered, so you can tell whether a shared answer still holds.
It names no person. It must give a reason, since whoever is kept from a row would
be told that the row is covered.

## Who is listed

`<table>_accessors` leaves out a person that an exclusion of the read names, by
name, by membership or by a role. It keeps the row of a role or an organisation
that one names, because somebody may still get in by it. Others it can't leave
out stay listed too, though the policy refuses them:

- one who is let in by a role or by a grant to anyone. The listing names the
  role, not its people;
- one who is let in by a grant to whoever holds a word. The listing gives the
  grant's kind with no principal and says nothing of the place the grant is
  held to, so a screen that shows it adds the place where the row names one;
- one excluded by something only a claim says. Write `held <claim> by
  <rolestore>` for roles, and the listing reads who holds one there. It counts
  only a role held for the exclusion's whole scope, since a narrower one is not
  held in every request. `validate` warns of a `held` kind without one, on an
  exclusion that a listed read asks;
- anybody in a level's own listing, which is not filtered.

`<table>_<exclusion>_excluded(<id>)` lists whom the row's exclusions name, with
each access taken, so a screen can show the listing and then "except". It
answers only a caller who may read and update the row, and it names every
exclusion that covers it, whoever made each one. If some who may edit a row
may not know of all of them, read the table under its own rules for them
instead. Like the listing it is granted to nobody until you grant it.
