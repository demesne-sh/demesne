---
title: "A changelog the application writes"
sidebar:
  label: "Changelogs"
---

`via grant ... tracked`, `track owner` and `track visibility` keep a changelog
of access changes in `<definers>._authz_changelog`. By default the generated
triggers write each row and send it with `NOTIFY`. An application that writes
its own events in the writer's transaction, through an outbox for example, can
take that over:

```demesne from=examples/changelog.demesne
changelog checked
```

The triggers on the tracked tables then write nothing and send nothing. They
become deferred constraint triggers that run at commit and refuse the
transaction, with `check_violation` and the constraint
`<table>_changelog_written`, unless the changelog holds a row for each change,
written by the same transaction. The row a change needs is the one the default
trigger would have written: the same `rel`, `resource_id`, `principal_kind`,
`principal_id` and `op`. A new owner needs a `revoke` for the old owner and a
`grant` for the new one, and a visibility change needs a `visibility` row with
empty principal columns.

The changelog table gains a `txid` column, which defaults to the writing
transaction, and that is how a row is matched to its change. The application's
role needs INSERT on the table. Order within the transaction doesn't matter,
since the check runs at commit. `examples/changelog.demesne` declares one over
a tracked grant, an owner and a visibility.

## A changelog that is only announced

Where nothing reads the table, a spec can leave it out:

```demesne from=docs/contexts/announced-docs.demesne
changelog announced
```

The triggers send each change with `NOTIFY` as before and write no row, and the
table is not generated. A listener that was away hears nothing of what it missed,
so it has to take any access as changed when it comes back. A database that has
the table keeps it until you drop it. `via grant ... async` keeps its index from
the table's rows, so the two are refused together.
