---
title: "What it is not"
sidebar:
  label: "What it is not"
---

Demesne is not general-purpose ReBAC, and not a Zanzibar- or Permify-style Check
service. The graph reachability you express compiles to inline sargable
predicates, SECURITY DEFINER `EXISTS` checks, and an opt-in closure index — all in
Postgres, all on the query's own plan. If you need a standalone authorization
service that evaluates relations at request time across heterogeneous stores,
that's a different tool. Demesne's bet is that enforcement compiled into your
database is worth the constraint.
