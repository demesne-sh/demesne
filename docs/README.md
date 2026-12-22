# Demesne guide

How to put Demesne on an existing Postgres database, from a starter spec to enforced policies. Start with [Adopting Demesne](index.md).

## Start here

- [Adopting Demesne on your Postgres app](index.md)
- [The workflow](workflow.md)
- [The CLI](cli.md)

## The spec language

- [The spec language, briefly](spec-language.md)
- [require — the clause that narrows](require.md)
- [@claim — a condition on the request, in a permission](claims.md)
- [@row: narrow a term to rows with a value](row-values.md)
- [transient: a subject that stands for one request](transient-subjects.md)
- [wildcard — a NULL scope column on the row side](wildcard.md)
- [A permission held at every value of an array](array-permissions.md)
- [A rolestore's role relation may be a view](role-views.md)

## Rules stored as data

- [Rules stored as data](rules-as-data.md)
- [via conditions: comparisons stored as rows](via-conditions.md)
- [Chains whose hops depend on the caller](chains.md)

## Role stores

- [Role stores](role-stores.md)

## Rows and containers

- [@clock: a row's instant against now](clock.md)
- [Markers: a container that confines the operations it names beneath it](markers.md)
- [Exclusions: keeping somebody out whatever else lets them in](exclusions.md)
- [Probes: asking about rows the caller cannot read](probes.md)
- [Projections: some columns of rows the caller cannot read whole](projections.md)
- [Checks: one row against a permission lent with predicate](checks.md)
- [What track owner records](track-owner.md)
- [A changelog the application writes](changelog.md)

## Shaping reach

- [Shaping reach](reach.md)
- [A tree read in both directions](trees.md)
- [Borrowing predicates](borrowing.md)

## Your application

- [The runtime glue](runtime.md)
- [The typed app framework (emit … --target ts framework)](typed-framework.md)

## Organising a spec

- [A spec in several files](multiple-files.md)
- [What it is not](what-it-is-not.md)
