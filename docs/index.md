---
title: "Adopting Demesne on your Postgres app"
sidebar:
  label: "Introduction"
---

This guide walks you through putting Demesne on an existing Postgres database, from a starter spec to enforced policies. It assumes you know your own schema and nothing about any particular deployment.

Demesne compiles one authorization spec into four things:

- a Postgres Row-Level Security policy set;
- the SECURITY DEFINER kernel those policies call;
- a verb-level PDP, the capability map RLS can't express;
- the JWT claims contract your sessions present.

Enforcement lives in the database, not in a separate authorization service. A row is provably invisible to the wrong tenant at the storage layer, not just in your app code.

It borrows Zanzibar's declarative schema but drops its runtime: there is no Check service and no parallel reachability evaluator. The trade is deliberate. Demesne fits multi-tenant Postgres apps that have a hierarchical tenancy plus an ACL grant tail.
