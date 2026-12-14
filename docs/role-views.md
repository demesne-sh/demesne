---
title: "A rolestore's role relation may be a view"
sidebar:
  label: "Role relations as views"
---

`rolejoin <fk> <relation> <id> <key>` names a **relation**, not specifically a
table. It is interpolated verbatim as a bare relation into every read that joins
it — the emitted definers, `AssignmentsSQL`, `ListForPrincipalSQL` — so a view
serves exactly as a table does, and `ValidateAgainst` binds it from whatever
`information_schema` reports, which does not distinguish the two.

That is the supported way to apply an admission rule the **database** must also
honour. The `assignmentsSQL` + `resolveHeld` seam is an application read path; the
emitted definers run inside Postgres, where no application filter reaches. A rule applied
only in the application therefore holds in the session and the PDP while every RLS branch ignores it —
the two planes disagree, and nothing in the generated artefacts says so. Naming a
filtered relation here applies the rule to both at once, and to any definer a
later spec change adds:

```
rolejoin role_id roles_active id key
```

with `roles_active` a view over the role table carrying whatever the adopter's
policy is — a `disabled_at IS NULL`, a tenant partition, an RP scope. Demesne
still bakes in none of it; it just stops being an application-only choice where to put it.

**If the underlying table has RLS, create the view `WITH (security_invoker =
true)`.** A view otherwise runs with its *owner's* rights, and a migration role is
usually a superuser or carries `BYPASSRLS` — so a default view reads the base
table with RLS switched off, and anything granted `SELECT` on it reads across
every tenant. Under `security_invoker` the view is exactly as reachable as the
table it wraps, and a SECURITY DEFINER function still sees every row, because
inside one the querying role is the function's owner. `demesne check` finds the
views that miss it.

A spec can declare more than one rolestore, and `@holds` resolves to **the
rolestore whose vocabulary declares the permission** — not to whichever
rolestore was declared first. With exactly one rolestore nothing changes. With
several, a permission declared in two vocabularies, or a vocabulary backing two
rolestores, is a compile error rather than a silent pick; there is no `via`
selector, because a selector could disagree with the vocabulary and the
vocabulary is what the delegation guard already enforces. The default (first)
rolestore keeps the `<admin>_has_perm` / `<admin>_perm_implied_by` definer
names; every other rolestore gets `<rolestore>_has_perm` /
`<rolestore>_perm_implied_by`.

That is what lets a **plane** exist alongside the tenant hierarchy. A rolestore
whose assignments live at a level *above* the ones its scope columns name
declares `plane <level>`:

```
rolestore platform {
  assignments role_assignments
  kind        principal_kind = "admin"
  subject     principal_id
  scope       tenant_id project_id
  plane       platform
  rolejoin    role_id roles id key
  revoked     revoked_at
  permissions permissions
}
```

`plane` names the deepest level an assignment in this rolestore may carry.
Levels at or above it keep the wildcard-on-NULL matching described above; every
scope column *below* it is **pinned `IS NULL`**, in the emitted definer, in the
assignment fetch, and in the runtime's `resolve`. Pinning is not the
same as omitting the columns: with `plane platform` (the virtual root) the
generated check takes no scope argument at all and reads

```
EXISTS (SELECT 1 FROM role_assignments ra JOIN roles r ON r.id = ra.role_id
  WHERE ra.principal_kind = 'admin' AND ra.principal_id = user_id
    AND ra.tenant_id IS NULL AND ra.project_id IS NULL
    AND ra.revoked_at IS NULL AND p_perm = ANY(r.permissions))
```

so a `platform:manage` row written at a tenant scope satisfies nothing. Because
the plane is a rolestore and not a vocabulary entry, `preset tenant_owner @
tenant = *` still star-expands only its own vocabulary and can never reach a
permission that lives on another plane. A `plane` that leaves a level below it
unnamed in `scope` is rejected: an unnamed level cannot be pinned, and the check
would accept an assignment scoped there. `examples/planes.demesne` is the
worked two-plane spec.

The language adds five more constructs on top of that:

- **Permission templates.** A named, reusable permission set. Declare it with
  `template <name> { … }` and apply it with `object … use <name>`. A using object
  can `omit` a verb or override one with its own permission line.
- **Level-scoped grants.** Scoped, revocable operator or impersonation reach,
  declared with `grant … at <level> via edge …`. A subject reaches through it with
  `reach via grant <name>`. A permission can also be conferred by it directly:
  `permission create = via grant <name>` grants only the grant's holders and
  suppresses the containment branch. That gives, for example, an operator-only
  write that excludes a tenant's own admins. A grant gives reach, not the
  verb: see [A grant widens where the caller
  stands](reach.md#a-grant-widens-where-the-caller-stands).
- **Unbounded-depth hierarchies.** `relation … via closure <C>(anc,desc) base
  <B>(id,parent) on <col>`. The compiler generates a trigger-maintained
  transitive-closure table plus an indexed reachability lookup. The cost is write
  amplification. A `closure` declaration says the same once for every relation
  over the table, and adds reads in both directions, an ordered path, and
  maintenance with a partition, a depth and a lock. See [A tree read in both
  directions](trees.md).
- **Nested groups.** `relation … via group <C>(group,member) edge <E>(member,group)
  on <col>`. Group-in-group membership over a many-to-many edge — a userset of
  usersets. The compiler maintains the membership closure, and the RLS term tests
  transitive membership.
- **Cross-object references.** `relation … via object <Other>-><verb> on <col>`.
  The general tuple-to-userset. This object's grant is "the caller passes the
  related object's `<verb>` permission," borrowing whatever that object's policy
  expresses, evaluated at the related row.

It also lets the spec name two deployment schemas. `definers schema "<name>"` is
where the generated SECURITY DEFINER kernel lives; `tables schema "<name>"` is
where your governed tables live. The table schema qualifies the emitted
ENABLE/FORCE, policy, and trigger DDL. Both default to `auth`/`public`, so a spec
that omits them emits byte-identically.

A word on `virtual`, because it is the one keyword whose name undersells what it
does. A virtual level is the operator plane *above* tenancy: the place platform
staff live. It carries no scope column, so a subject anchored there is not
scoped to anything and reaches every row of every object beneath it. That reach
is disjoined into each policy, which is what makes platform staff platform
staff.

The consequence is that a virtual level cannot host graded access. An `@holds`
gate on a global object compiles correctly and is then never consulted, because
the plane-wide reach beside it is already true for anyone holding any preset. It
is rejected at validate rather than compiled into a policy that looks graded and
is not.

So `virtual` does not mean "I have no tenancy." A single-tenant deployment still
wants a real level with a scope column, even if exactly one row ever occupies
it; that column is what `@holds` keys on. Reach for `virtual` only when you
genuinely want a plane whose members outrank the whole tree.

Row-layer gating is by capability, not by role identity. `via role` asks "does
this principal hold any role here", and `@holds(<domain>:<verb>)` asks "does the
role it holds grant this verb". There is deliberately no way to gate a policy on
which preset someone holds: matching role keys as string literals cannot see
what a role actually grants, so two roles with identical permissions would get
different row access. `rank` still orders presets for delegation and for the
generated surfaces, never for enforcement.

Identifiers are `text` by default, because they arrive as JWT claims. If your
keys are another SQL type, declare it once — `identifiers uuid` — and the emitter
types every generated definer parameter with it and casts identifier claims to it
(`(claims ->> 'sub')::uuid`). Columns are still passed natively, so indexes stay
usable. Any SQL type works (`uuid`, `bigint`, `citext`, a domain); nothing in the
emitter special-cases a particular one. Value claims like `@kind` stay `text` —
they are compared against string literals, not keys. A spec that omits the
declaration emits byte-identically to one written before it existed.

A level grant and a descriptor's ACL edge are the same reachability-grant concept
at different granularities — a level subtree versus a single row. They're unified
in the spec but kept as separate physical stores, never one generic tuple table.
