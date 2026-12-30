# @demesne-sh/runtime

The Demesne TypeScript runtime uses WebAssembly to run the Rust routines for
claims, permissions and role assignments. The generated TypeScript surface
imports this package.

Install the runtime and generate a matching surface from your spec.

```sh
npm install @demesne-sh/runtime@23.0.0
npx @demesne-sh/cli@23.0.0 emit authz.demesne --target ts framework > authz.ts
```

Apply the matching SQL in Postgres. The database enforces the row policies.
See the [example application](https://github.com/demesne-sh/demesne/tree/v23.0.0/ts/packages/example-app)
and [release notes](https://github.com/demesne-sh/demesne/releases/tag/v23.0.0).
