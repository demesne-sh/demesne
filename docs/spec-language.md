---
title: "The spec language, briefly"
sidebar:
  label: "Overview"
---

```demesne spec
// How a claim is read from the session, and the RLS connection role a session
// assumes (defaults shown; omit the block to use them). `role` is optional.
claims via "request.jwt.claims" json role authenticated

// The tenancy shape: a DAG of levels. One parent = a chain/tree; `parents A, B`
// = a multi-parent DAG; `virtual` = a synthetic root with no scope column.
topology {
  level tenant
  level project parent tenant
}

// A verb grammar → the capability PDP. Presets bind at a @level; rank delegates.
vocabulary admin {
  permission content:read   permission content:write
  preset viewer @ project = content:read
  preset owner  @ tenant  = *
  rank owner > viewer
}

// Where role assignments live, so the compiler GENERATES the role definers.
rolestore admin {
  assignments role_assignments
  kind        principal_kind = "admin"
  subject     principal_id
  scope       tenant_id project_id
  rolejoin    role_id roles id key
  revoked     revoked_at
}

// Actors. `binds owner|admin` declares a subject's plane explicitly.
subject admin    { anchor tenant  reach descendants identifies sub          roles configurable admin    binds admin }
subject customer { anchor project reach self        identifies customer_id  roles none                  binds owner }

// A named, reusable permission set the APP defines and applies with `use` — the
// generic way to name an access pattern (containment-only here) and reuse it.
template contained {
  permission view   = @scoped @rls maps select
  permission create = @scoped @rls maps insert
  permission edit   = @scoped @rls maps update
  permission delete = @scoped @rls maps delete
}

// A containment-only config table: inherits the template; supplies its own scope.
object configs { table configs; scoped tenant > project; use contained }

// A governed content table — composed from plain relations + terms (owner-
// origination, a per-record visibility mode, an app-managed grant store / ACL).
// owner is the unified (owner_id, owner_kind) principal reference.
object record {
  table  records
  scoped tenant > project
  relation owner:   customer via owner_id where owner_kind = "customer"
  relation grantee: customer via grant record_acl(record_id, principal_kind, principal_id, access)
  permission view = @app_scope + owner + mode access_mode = "public" + grantee:read + grantee:write @rls maps select
  permission edit = @app_scope + owner + grantee:write                                              @rls maps update
}
```

The subject that `binds admin` is the one a rule asks about when it checks a
role. A role relation (`via role`), a role walk (`tenant->owner`), `@holds`,
`@session` over a role relation, a `memberin … reachedby`, `@self` and
`selfcheck` all pass that subject's claim. Validation refuses them in a spec
where no subject binds admin and none is identified by `sub`, since they would
read `sub`, a claim nothing declares. It refuses them in a permission, a
requirement, an `admit` arm or a relation's path alike. Add `binds admin` to
the subject they ask about.

Permission expressions are a boolean algebra over the grant terms: union (`a + b`
/ `a or b`), intersection (`a and b`), exclusion/negation (`a and not b`), and
parentheses, with precedence union < intersection < `not`. So `viewer and member`,
`viewer and not banned`, and `(owner + shared) and not banned` all compile to RLS.
A bare `not` reads a condition it can't determine (a NULL claim) as false, so
the negation holds, and where it widens the rule that fails open. An exclusion
written as `none`, or a `some` or `every` under a `not`, denies instead. [What an absent claim leaves
undecided](transient-subjects.md#what-an-absent-claim-leaves-undecided) says which, and `validate` names the
terms in both directions. A union-only expression is unchanged.

A grant term names the class of grant it admits: `grantee:read` admits a grant
whose access is `read`, and no other. A grant relation can say that one class
admits others:

```demesne context=customer-record-grants
relation grantee: customer via grant record_acl(record_id, principal_kind, principal_id, access) read admits write, delete
```

Now `grantee:read` admits write and delete grants too, so a customer granted
write reads the record it may write. Postgres checks an UPDATE's or a DELETE's
WHERE against the select policy, so without the clause a write-only or
delete-only grant changes nothing. Each class lists every class it admits on one
clause, because admitting is not transitive. The clause changes only the body of
the grant's definer, which still answers in one call; no policy that calls it
changes.

A grant row can also name a role, or no one:

```demesne context=record-grants-to-anyone
relation grantee: customer via grant record_acl(record_id, principal_kind, principal_id, access)
  role "role" held held_roles
  anyone "anyone" at write, delete
  read admits write, delete
```

A row whose kind is `role` admits each caller whose `held_roles` claim, a JSON
array, lists the row's principal. A row whose kind is `anyone` and whose
principal is null admits every caller, at the classes `at` lists, or at every
class when it lists none. Together they compile to one more definer beside the
subject's, `<table>_grants_to_role_or_anyone`, which reads the claim itself,
once per statement, so no caller can ask about roles it doesn't hold. Every grant term calls it once,
at its class, where either can admit there.

Leaving `read` out of `at` keeps a read a column check: here the application
sets `visibility` to `public` while a grant to anyone stands, and a list never
looks a grant up per row. A write or a delete is judged one row at a time, so
the grant's definer costs little there. The resource-access surface lists each
kind among its grant kinds. A grant to anyone has a null principal: the
surface's `grant_insert_for` and `revoke_delete_for` take the principal as an
`Option`, and finding one standing takes a unique key on the grant table that
treats nulls as equal (`NULLS NOT DISTINCT`).

A grant can also go to whoever holds a word, such as everybody who is signed in:

```demesne context=record-grants-to-anyone
relation grantee: customer via grant record_acl(record_id, principal_kind, principal_id, access)
  held "signed_in" by granted_words within team_id from claim team_id
```

A row whose kind is `signed_in` and whose principal is null admits each caller whose
`granted_words` claim, a JSON array, lists `signed_in`. `within` holds it to a place: the
record the grant is on must name no team, or the team of the caller's `team_id` claim. A
caller with no such claim is admitted only to a record that names none. The record is
found by the id the term asks by, so with `on <column> or <key>` a copy is judged by the
place of the record it copies. A relation may have several such lines, one for each kind,
and each admits at every class. They are arms of the same definer. The object's own scope
is asked beside a grant as ever, so a word opens no row that the scope keeps shut.

The place is read from the stored row, not from the row as it is being written. An
`UPDATE` that moves a record to another place is therefore judged, for the row it writes
too, by the place it leaves. Keep the column from being changed by whoever a word lets
in, with a trigger or a rule of its own.

A list that reads the grant table alone doesn't ask any of this: compare the place there
too, and by the record's own column, unless a key holds the grant's copy of it to that.
