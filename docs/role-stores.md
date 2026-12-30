---
title: "Role stores"
sidebar:
  label: "Held permissions and forms"
---

## A role store's held permissions

```demesne from=docs/contexts/role-store-held-claim.demesne
rolestore staff {
  assignments role_grants
  …
  permissions permissions
  held claim held_verbs
}
```

A credential can carry permissions of its own: a key minted for one job, say.
`held claim <key>` names a claim holding them as a JSON array. `@holds(<p>)` is
then also true when the array holds the permission, or one that implies it,
**and the row stands where the session stands**:

- at the top level the row's scope column equals the session's claim;
- at a lower level the session's claim is absent, or equal to the row's column;
- a row of an object not scoped at a level the session names is not reached.

So a held permission follows the same containment as an assignment, never
wider and never onto an unset level. Assignments count as before.

No table records which credentials carry a permission, so an object's reader
listing can't name their callers. It names whoever the assignments admit, and
adds one row with the `held` source and no principal for the rest. An object that
borrows the permission lists both, for the rows whose borrow reaches them:

```demesne context=role-store-held-claim
object folder {
  table  folders
  scoped estate > space
  relation reader: staff via grant folder_acl(folder_id, principal_kind, principal_id, access)
  permission view = @holds(docs:read) + reader:read @rls maps select
}

object page {
  table  pages
  scoped estate > space
  relation in_folder: folder via object folder->view on folder_id
  relation reader:    staff  via grant page_acl(page_id, principal_kind, principal_id, access)
  permission view = (in_folder and @row(shared, "yes")) + reader:read @rls maps select
}
```

A shared page lists the holders of a role that reads its folder, the folder's own
readers, the page's readers and one `held` row. A page that isn't shared lists its
own readers alone.

## A role store narrowed by a credential

```demesne from=docs/contexts/role-store-within-claim.demesne
rolestore staff {
  assignments role_grants
  …
  permissions permissions
  within claim only_verbs
}
```

A person can act through a credential that may do less than they can: a token
made for one task, say. `within claim <key>` names a claim holding the only
permissions their assignments count for, as a JSON array. `@holds(<p>)` is then
true where an assignment gives the permission **and the array holds it, or one
that implies it**. Each row is still judged by the assignment that reaches it,
so a permission in the array counts at every level the person holds it, and at
none they do not.

| The session's claim | An assigned permission counts |
|---|---|
| absent | as it would without the line |
| an array | when the array holds it, or one that implies it |
| an empty array, or anything that is not an array | never |

Mint the claim even when it holds nothing: an absent one narrows nothing. The
claim only ever narrows. It does not touch what `held claim` counts, a relation
read through a role's name, or a membership test, and the access listings name
whoever the assignments admit, so they may name more callers than a policy
admits, never fewer.

## A role asked where the row is, wherever the caller stands

`@holds` asks for a role at the row's own scope, and the permission it stands in also holds the
row to the caller's claims. A session that names no estate therefore passes none, though the
person may hold a role in several. Someone opening an invitation from their inbox is such a
caller. `@rls predicate anywhere` leaves that hold out:

```demesne spec
topology { level platform virtual level estate parent platform level space parent estate }
vocabulary staff { permission docs:read permission docs:write }
rolestore staff {
  assignments role_grants
  subject     grantee_id
  scope       estate_id space_id
  rolejoin    role_id roles id key
  permissions permissions
  within claim only_verbs
}
subject staff { anchor estate; reach descendants; identifies sub; roles configurable staff; binds admin }

object space {
  table spaces
  level space
  scoped estate > space
  permission view   = @holds(docs:read) @rls maps select
  permission placed = @holds(docs:read) @rls predicate anywhere absent refuses
}

object letter {
  table letters
  scoped platform
  relation placed: staff via object space->placed on space_id
  permission view = placed @rls maps select
}
```

A letter is read by whoever holds a role with `docs:read` at its space, or at that space's
estate. The space's own row says which estate that is, so a plain `@holds` may be asked so only
by an object that is a level's own (`level <name>`). Any object may ask
[`@holds(<permission> every <column> at <level>)`](array-permissions.md) anywhere: it looks each
listed place up, and passes only where every one lies in the row's own scope and the caller holds
the permission there.

- **Only roles count.** The list in a `held claim` was made for the place the session stands at,
  and is never asked.
- **Every branch needs a `@holds`**, not under a `not`. Beside it a branch may ask `@row`,
  `@claim`, `@kind` and `@within`. Anything else is refused.
- **`absent` is required where the store has a `within claim`.** A session without that claim
  narrows nothing, and here no claim holds it to one place either. `absent refuses` makes the
  predicate false for it. `absent counts` lets its roles count whole.
- **Borrow it plainly**, with no `for`, and never under a `not`. It binds no level for an
  `admit … at`, since the row it asks may lie in another estate.

**A credential held to certain places must be asked for them.** A token made for one space may
act for a person with roles in many, and this predicate asks the person's roles alone. If a claim
of yours says which places a session is held to, the rule that borrows the predicate has to test
it too.

**A role above every estate counts at every row.** An assignment whose scope columns are all
NULL reaches each space there is, so its holder passes everywhere. If those people aren't meant,
keep them out in the rule that borrows the predicate.

## A role store whose roles have forms

A role's definition, its name and its permissions, can exist in more than one
form at once: the form being edited and a form that was released, say. Which
one applies depends on the session, not on the role. The role store says where
each form is kept, and every generated check reads the roles table itself.

```demesne from=docs/contexts/role-store-forms.demesne
rolestore staff {
  assignments role_grants
  …
  rolejoin role_id roles id key
  permissions permissions
  form claim channel = "draft" base
  form claim channel = "live" permissions live_permissions
  absent claim reads "live"
  unversioned estate_id null
  active disabled_at null
}
```

- `form claim <key> = "<value>" base`: a session whose claim has the value
  reads the base columns, `rolejoin`'s key and `permissions`.
- `form claim <key> = "<value>" permissions <column> [key <column>]`: such a
  session reads the role's permissions from the named column, and its name
  from the `key` column when one is given.
- `absent claim reads "<value>"`: the form a session with no value for the
  claim takes. It is required. The compiler refuses a store that has forms and
  does not say, so no session is left to a default.
- `unversioned <column> null`, or `= "<value>"`: a role that passes any such
  line has the base form only, whatever the claim says.
- `active <column> null`, or `= "<value>"`: which roles are in force. It needs
  no forms beside it.

A role that fails an `active` line is no role. For the others:

| The role's row | The session's claim | The role is |
|---|---|---|
| passes an `unversioned` test | anything | its base name and permissions |
| any other | a value a `base` form names | its base name and permissions |
| any other | a value a `permissions` form names, the column not NULL | that form's name and permissions |
| any other | the same, the column NULL | no role |
| any other | absent | what the `absent claim reads` form gives |
| any other | a value no form names | no role |

"No role" means it matches no role name and holds no permission. So a form
never written, or one withdrawn by setting its column to NULL, confers
nothing, and a credential carrying a value the spec does not name holds
nothing through a versioned role. Send only the values the spec names.

The rule covers every generated read of a role: `@holds`, a role matched by
name, and the access listings. Assignments are read as before, and so is a
membership test that reads the assignment without its role.
