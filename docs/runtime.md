---
title: "The runtime glue"
sidebar:
  label: "Runtime glue"
---

Enforcement lives in the database, but your app still needs a little runtime: to
mint claims, enforce verbs, and answer point-checks. The `demesne-runtime` crate ships these
as pure helpers, built from a spec through `SpecExt` and `SurfaceExt` in `demesne-model`, and
none of them re-evaluate policy in app code. `@demesne-sh/runtime` has the same functions for
TypeScript, in camelCase (`buildClaims`, `mintClaimsFor`, `sessionSetupSQL`, `authorize`,
`resolve`, …), built from the projection `demesne emit <spec> --target ts` writes.

- **The session and claims wrapper** takes a principal to an in-force RLS session
  without hand-mapping field names.
  - `spec.claims_contract_entries()` — the structured claims contract. Each key
    comes with its source: the topology level whose scope id feeds it, and/or the
    subjects whose `identifies` feeds it. `claims_contract()` returns the flat list
    of keys.
  - `spec.build_claims(&Principal { subject, id, scopes })` — maps a principal's typed
    inputs onto the contract. The inputs are which subject it is, that subject's
    id, and the scope id per topology level. The subject id maps to its
    `identifies` key, and each scope id to that level's claim key. Add a contract
    key to the spec and it flows through with no code change. A principal that also
    carries non-contract keys adds them to the returned map before minting.
  - `spec.mint_claims(&values)` / `spec.mint_claims_for(&principal)` plus
    `spec.session().claims_set_sql(lifetime)` — render the validated `request.jwt.claims` blob and
    the `set_config` statement that installs it. `mint_claims_for` is
    `build_claims` then `mint_claims`.
  - `session.set_role_sql(lifetime)` / `session.session_setup_sql(lifetime)` — the statement
    sequence that opens an RLS session: `SET [LOCAL] ROLE <role>`, then the claims
    `set_config`. Run them in order in your transaction; the second binds the
    minted blob to `$1`. The RLS role is spec-declared via `claims … role <r>` and
    defaults to `authenticated`. On a pooled connection pass
    `SettingLifetime::Transaction`, so the role and claims end with the transaction.
- `pdp.authorize(procedure, holds) → Allow | Deny | NotGoverned`, on a `Pdp` from
  `demesne_model::pdp::emit_pdp` — the verb gate at your request boundary, for the verb permissions RLS can't see.
- `spec.holds_resolver(rolestore)` — the holds resolver. It produces the `holds`
  callback `authorize` takes, so you never hand-write "given a principal and
  scope, what permissions do they hold?".
  - `HoldsResolver::assignments_sql()` builds the active-assignment read: every role
    a principal holds across all scopes (`$1` is the principal id; filters on kind,
    subject, and not-revoked). You execute it — under the principal's claims, or as
    a trusted read for another subject. The runtime never runs it. Adopter-specific
    admission rules stay your policy: a disabled role, or a client- or RP-scoped
    grant. Compose them around this read; the runtime bakes in none.

    This seam governs the **application** plane only. The same spec also emits SECURITY
    DEFINER bodies that join the rolestore's role relation, and no application
    filter reaches inside those, so an admission rule applied only here holds in the PDP
    and is ignored by every RLS branch. A rule that must hold on **both** planes
    belongs in the relation the spec names — see *A rolestore's role relation may
    be a view* below.
  - `HoldsResolver::resolve(rows, scope) → EffectivePerms` folds those rows into the
    effective permission set at a query scope. It keeps each assignment whose scope
    contains the query and unions their permissions. The root column is a strict
    tenancy boundary: a grant pinned deeper covers that subtree, so a higher-level
    grant answers a lower-level query but never the reverse. This boundary is
    derived from the rolestore's scope columns. `EffectivePerms::holds` is the
    `authorize` callback. A role's permissions come from a materialized
    `permissions` column when the rolestore declares one, so operator-configured
    custom roles resolve verbatim; otherwise they come from expanding the role key
    through the vocabulary.
  - `Vocabulary::preset_permissions(name)` — expands a preset into a flat permission
    set, handling `*`, nested preset refs, and fail-closed on cycles. The same logic
    seeds or validates a materialized `permissions` column. `rank_of` and
    `presets_at_or_above` expose the rank ladder for delegation.
- `resolve_roles(assignments, scope) → EffectiveRoles` — the role-tier read,
  the sibling of the holds resolver. `resolve` answers "what permissions does this
  principal hold here?"; `resolve_roles` answers "what role tiers does it hold here?",
  which a wildcard role (`owner = *`) or a global plane role can't be read off the
  permission set. It reads the same assignment rows, keeping each role key whose scope
  contains the query. A role granted at an empty scope is a global plane role, held in
  every scope: the same boundary the generated `has_<plane>_role` definer enforces.
  `EffectiveRoles::holds` reports membership of one role key. `EffectiveRoles::new(keys)`
  builds the set straight from a session when you already know the held keys and don't
  need a database read.
- `spec.role_assignment_surface(rolestore)` — the control-plane write side of the
  rolestore, the dual of the holds resolver's read. It generates the assign,
  revoke, and list statements so you never hand-write them.
  - `assign_insert(id, subject, role, scope, granted_by, extra)` — the `INSERT … RETURNING`
    that confers a role at a scope (kind inlined; scope and grantor bound).
  - `revoke_sql()` — the idempotent soft-revoke: `UPDATE <revoked> = now()[,
    <revoked_by>] WHERE <pk> = $1 AND <revoked> IS NULL`.
  - `list_for_role_sql()` / `list_for_principal_sql()` — the by-role audit view and the
    by-principal active view, joined to the role's key and permissions.

  Each builds SQL plus ordered args you execute under the caller's session. The
  `role_assignments` table's own RLS denies an out-of-scope write, so the runtime
  never re-checks it. The audit columns (`pk`, `granted … by`, `revoked … by`) are
  optional rolestore declarations. The intersection-cap delegation guard — "can't
  grant a role you don't hold" — is a separate primitive.
- `Vocabulary::cap_grant(held, requested) → DelegationCap { allowed, unknown, excess }`
  — the delegation cap, the "you can't grant a permission you don't hold" guard
  when authoring or assigning a role. `unknown` is the requested perms outside the
  vocabulary (fail-closed); `excess` is the valid perms the grantor doesn't hold.
  It composes with the holds resolver: pass the grantor's
  `EffectivePerms::permissions()` as `held`. It owns only the intersection and
  validity. The rest is adopter glue you wrap around it: a rank floor (via `rank_of`
  / `presets_at_or_above`), a higher-plane bypass, and the principal-kind check.
- `spec.vocabs` and `spec.expanded_presets(rolestore)` — the introspection
  read for a role-management or permission-admin UI built from the compiled spec, the
  single source of the vocabulary, with nothing re-declared. `spec.vocabs` holds
  every declared vocabulary and its permissions in declaration order. A permission that
  carries the open `*` model segment (`docs:read:*`) rather than a concrete one
  (`docs:read`) is parameterized, so a picker can split the model segment itself.
  `expanded_presets(rolestore)` resolves each preset of that rolestore's bound
  vocabulary to a flat permission set. It expands both `+` preset references and the
  `= *` wildcard to the full vocabulary, reusing the `preset_permissions` logic and the
  same rolestore-to-vocabulary binding the generated `holds` surface uses. Each
  permission list is sorted, and the map is ordered by preset name. A vocabulary with no presets yields an empty map. It returns generic data
  only: which permissions exist, which are parameterized, and what each preset resolves
  to. It never decides what any of that means; the bucketing, labeling, and layout are
  your UI's job, not the runtime's.
- `spec.grant_surface(name)` — the control-plane write side of a `grant … via edge`
  store (operator or impersonation reach), the dual of the reach definer.
  - `grant_insert(id, grantee, level, granted_by, expires_at, extra)` — issue a grant,
    so the grantee reaches that level node. Declared extra columns (`column <col>`)
    are written from `extra` and projected back, so a response echoing them isn't
    emptied.
  - `revoke_sql()` — soft-revoke (stamp the active column) when the grant is
    revocable, otherwise a hard `DELETE`. Idempotent.
  - `list_sql()` — grants with three optional filters: `$1` grantee, `$2` level,
    `$3` active-only. The active predicate is built from the grant's own active and
    expiry columns — the same conjuncts the reach definer uses — so reads and writes
    agree.

  Build SQL plus args; the caller runs them behind its own eligibility gate. The
  edge exposes no app-role write policy, so a self-grant is impossible. The audit
  and extra columns (`pk`, `granted by`, `revoked by`, `created`, `column <col>`)
  are optional grant declarations.
- `spec.point_check_sql(object)` — a read-check query you run under the principal's
  claims. The database answers "can this principal see this row?" through the real
  policy. Use it for UI affordances, never as a substitute for enforcement.
