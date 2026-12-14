---
title: "@clock: a row's instant against now"
sidebar:
  label: "@clock"
---

`@clock(<column> reached)` is a row test, true when the column's instant is not
in the future. An unset column is never reached, so `not @clock(closes_at
reached)` is true of a row with no closing time.

```demesne context=timed-notices
permission view = @scoped and @clock(opens_at reached) and not @clock(closes_at reached) @rls maps select
```
