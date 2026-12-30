# demesne-cli

The `demesne` command line: validate a spec, emit SQL, TypeScript and Go, and check it against a live Postgres (`introspect`, `scaffold`, `check`, `diff`, `coverage`).

```
cargo install demesne-cli --version 23.0.0 --locked
demesne validate authz.demesne
demesne emit authz.demesne all
demesne visualise authz.demesne
demesne inspect authz.demesne --format json
demesne explain authz.demesne document view --id doc-123 --claims caller.json
```

Prebuilt binaries are on the GitHub releases page and in the `@demesne-sh/cli` npm package.

`visualise` serves its bundled model explorer, visual rule editor and source editor on loopback.
`explain` uses `DATABASE_URL` to report live SELECT policy evidence, compiled branch checks and visible
relationship records without
bypassing RLS. It supports single-column keys; hidden and absent rows are
indistinguishable. See the repository's `VISUALISE.md` for details.

Part of [demesne](https://github.com/demesne-sh/demesne).
