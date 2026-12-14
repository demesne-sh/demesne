---
title: "What track owner records"
sidebar:
  label: "track owner"
---

`track owner` records a row's owner through the object's first relation
`via <id> where <kind> = "<value>"`. A change to either column logs a `revoke`
for the old owner and a `grant` for the new one, each carrying the kind column
as its principal kind.

`track owner via <relation>` names the relation instead. A named relation with a
kind column is recorded as above. A relation `via <column>` with no kind column
names one subject type, and the changelog writes that type as the principal
kind, so only a change to the column is logged:

```demesne context=authored-docs
relation author: member via author_id
track owner via author
```

Validation refuses a named relation the object does not declare, one that is
not `via <column>`, and one with no kind column that names more than one
subject type, since the changelog could not say which an owner is.
