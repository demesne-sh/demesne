---
title: "A spec in several files"
sidebar:
  label: "Several files"
---

A spec can be split into files, given in order:

```sh
demesne validate core.demesne extra.demesne
```

The files compile as one model, as if each file's text ran on from the file
before it, so a spec split into files emits what the same text emits as one
file. Each file may refer to what the files before it declare, and never to what
a later file declares. The files are applied in order: the spec made of a file
and the files before it, its prefix, is what a database holds once the files up
to it are applied, so every prefix has to validate on its own.

A finding names its file, as in `extra.demesne:12: permission note.view
references unknown relation "nobody"`. A finding that belongs to no line names
the last file of the prefix it was found in. A spec in one file still reports
`line 12: …`.

`--file` prints one file's share of the SQL:

```sh
demesne emit core.demesne extra.demesne --file core.demesne  > core.sql
demesne emit core.demesne extra.demesne --file extra.demesne > extra.sql
```

A file's share is what its prefix creates that the prefix before it does not,
or creates differently, followed by the drops of what the prefix before it
creates and this prefix no longer does. The first file's share is its whole SQL.
Applied in order, the shares leave the database holding what the whole spec's
SQL creates. When a later file changes something an earlier file created, the
later file writes it again: a `@store_manage` dispatch gains its arm in the
file that adds an object to the grant table, and its `CREATE OR REPLACE`
replaces the earlier body; a policy a later subject's reach widens is written
again with it.

`--file` takes the emit kinds `all`, `manifest` and `migrate`. The manifest is
the prefix's: what the database holds once the files up to the one named are
applied, which is what the next `migrate` of that file compares with. Every
other kind, and `--target ts` or `--target go` with it, covers the files given, so a build that
ships fewer files passes fewer.

## `replace`

A later file may write `replace` before a declaration. It takes the place of the
earlier files' declaration of the same kind and name:

```demesne from=testdata/multi/base.demesne,testdata/multi/extra.demesne
replace grant support at tenant via edge support_grants(holder_id, tenant_id) active ended_at
```

Any declaration can be replaced: an object, a subject, a grant, a vocabulary, a
rolestore, a template, an external predicate, a `procedures`, `ungoverned` or
`fieldscopes` block, and the declarations a spec makes once (`topology`,
`claims`, `definers`, `tables` and `identifiers`). A replacement needs an
earlier declaration to replace, so a spec in one file refuses `replace`. Without
it, a later file can't declare again what the spec declares once, or an external
predicate an earlier file declares.

From Rust, `demesne_syntax::parse_files` compiles the files into `SpecFiles`,
whose `prefix(k)` and `spec()` are ordinary specs, and
`demesne_emit_sql::validate_files`, `file_sql` and `file_migration` validate and
emit them. A build script adds files with `Builder::spec`. The compiler's
WebAssembly build has `diagnostics_files`, and `@demesne-sh/runtime` runs the
TypeScript emitted for the files given like any other.
