# @demesne-sh/cli

The Demesne CLI, distributed as a prebuilt binary for the JavaScript toolchain. Compile one
`.demesne` spec into a Postgres RLS enforcement floor and a typed, equivalence-checked app surface.

```sh
npx @demesne-sh/cli@23.0.0 emit app.demesne all
# or install it
npm i -D @demesne-sh/cli@23.0.0
```

This package is a thin launcher: on install, npm pulls the one
`@demesne-sh/cli-<platform>` optional dependency that matches your OS and CPU, and the `demesne`
bin execs that binary. No Rust toolchain required.

Prefer a standalone binary? Grab one from the [GitHub releases](https://github.com/demesne-sh/demesne/releases), or build from source — clone the repo and run `cargo build --release -p demesne-cli`.

See the [project README](https://github.com/demesne-sh/demesne#readme) for the spec grammar and
the full command reference (`demesne help`). Licensed under Apache-2.0.
