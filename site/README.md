# demesne.sh

The landing page, the docs and the playground, built with Astro and Starlight.
From the repository root:

```sh
npm ci --prefix site
npm run --prefix site build
npm run --prefix site preview
```

`npm run --prefix site dev` builds the playground once and starts Astro's dev
server. The site is TypeScript throughout and needs Node 22.23.4 or later.
`SITE_URL` sets the address that absolute links, the sitemap and `llms.txt`
point at; it defaults to `https://demesne.sh`.

## Docs

The docs are the Markdown pages in the repository's `docs/` directory, which
GitHub renders as they are, and `src/content.config.ts` loads them into
Starlight. `src/docs/sidebar.ts` orders them; a page missing from it fails the
build. `src/docs/remark-docs.ts` turns links between pages into site routes and
adds an "Open in playground" link under each runnable snippet.

Every `demesne` fence names how it compiles, and `tests/docs.test.ts` compiles
each one:

- `spec`: the snippet is a whole spec.
- `from=<file>[,<file>]`: the snippet is an excerpt of a spec in the
  repository. An `…` stands for any run of text.
- `context=<name>`: the snippet completes `docs/contexts/<name>.demesne`,
  replacing its `// snippet` line or, without one, appended to it.
- `invalid` or `invalid context=<name>`: the snippet must be refused.

A fence with none of these fails the test. `/llms.txt` lists the pages and
`/llms-full.txt` holds all of them in one file, for agents.

A ` ```mermaid ` fence is a diagram. GitHub draws it from the source, and the
build renders it to an inline SVG in the site's colours, through Playwright and
the installed Google Chrome, so the page ships no diagram script.

## Playground

The playground uses the same HTML, CSS and JavaScript as `demesne visualise`.
`build.ts` copies that workbench from `crates/cli/src/visualise/assets` into
`public/playground/` and connects it to the Rust compiler, built to WebAssembly,
through `src/playground/adapter.ts` and a Web Worker. Changes to the workbench
belong in those shared sources. The build also writes the public examples and
each docs snippet, so `/playground/?snippet=<id>` opens the spec a snippet
compiles in.

The browser adapter opens local files and the examples, validates drafts,
applies the compiler's source-preserving visual edits and downloads specs. Live
database explanations need the native CLI and a database connection. Specs stay
in memory on the device; there are no analytics, remote fonts or uploads.

## The Go module

`demesne.sh/go` is the Go module in the repository's `go/` directory.
`src/pages/go/index.astro` serves the `go-import` tag the Go command reads to
find it, and sends a browser to the module's reference on pkg.go.dev. The site
test checks the tag against `go/go.mod`.

## Checks

`npm run --prefix site build` compiles the WebAssembly, type-checks the worker
and the Node code (`tsconfig.worker.json`, `tsconfig.node.json`), runs
`astro check` over the pages and components, and builds into `dist/`.
`npm run --prefix site test` then compiles every docs snippet and every example
and exercises the playground's compiler. `wasm/`, `public/playground/`,
`.astro/` and `dist/` are generated and ignored.

## Design

The landing page and the docs share one design: `src/styles/tokens.css` holds
the colours and fonts, `src/styles/components.css` the brand, buttons, GitHub
button and footer, and `src/components/` their markup. `src/styles/docs.css`
maps Starlight's variables onto the tokens, and `src/components/docs/` replaces
Starlight's header and footer with the shared ones. The site is dark only, so
the docs have no theme switch.

The GitHub button asks the GitHub API for the star count once per browser tab.
If GitHub refuses, it shows its label alone, still a link to the repository.
