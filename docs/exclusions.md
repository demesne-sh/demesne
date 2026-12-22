---
title: "Exclusions: keeping somebody out whatever else lets them in"
sidebar:
  label: "Exclusions"
---

A permission says who may. An exclusion says who may not, and it wins: over a
grant, a role, a public row and a permission added next year. Declare the table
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
  relation grantee: member via grant doc_grants(doc_id, principal_kind, principal_id, access)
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

## Whom it names

The person is the request's `sub`, the identity claim of the `person` subject.

| Kind | Names the person when |
|---|---|
| `named` | the id is theirs |
| `held <claim>` | the claim's JSON array holds the id |
| `member via <table>(<person>, <group>)` | a row puts them in the id, or beneath it with `through closure` |

**A missing list binds.** For a grant, a request that carries no list of teams
holds none, and is refused. For an exclusion that would let somebody through.
So a claim that is absent, null or no array matches every exclusion of its kind
that covers the row, and only `[]` says the person holds none. Leave the claim
out when you did not find out, and never send a list you know to be short.

A request with no person is never excluded, and neither is the person in the
`spares` column.

## Where it is written

`@excluded(<exclusion>, <access>)` stands only in a `require`, and only under
`not`. An update or a delete should ask the read as well as its own access:
Postgres changes only rows the read shows, so without it an excluded person's
write would change nothing and report success, and the compiler refuses it.

Each check first asks, once a statement, whether the request's estate has any
exclusion at all.

## Who is listed

`<table>_accessors` leaves out a person that an exclusion of the read names, by
name, by membership or by a role, and a role that one names. Two people it can't
leave out stay listed, though the policy refuses them:

- one who is let in by a role or by a grant to anyone. The listing names the
  role, not its people;
- one excluded by something only a claim says. Write `held <claim> by
  <rolestore>` for roles, and the listing reads who holds one there. It counts
  only a role held for the exclusion's whole scope, since a narrower one is not
  held in every request.

`<table>_<exclusion>_excluded(<id>)` lists whom the row's exclusions name, with
each access taken, so a screen can show the listing and then "except". It
answers only a caller who may read and update the row, and it names every
exclusion that covers it, whoever made each one. If some who may edit a row
may not know of all of them, read the table under its own rules for them
instead. Like the listing it is granted to nobody until you grant it.
