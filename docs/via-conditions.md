---
title: "via conditions: comparisons stored as rows"
sidebar:
  label: "via conditions"
---

```demesne context=estate-docs-stored-conditions
relation terms: member via conditions doc_terms(doc_id, term, op) values (num, txt, at, list, lat, lng) key rule on id from claim facts
```

Each row of the table names a term, an operator and a stored value, in the
column that fits its type: a number, a text, an instant, and optionally a list
and a latitude and longitude. The claim is a JSON object keyed by term. The
relation holds for a row of the object when every stored condition holds
against the claim's value for its term. With `key` it reads only the
conditions stored for the bound element.

Each comparison reads *stored, operator, caller's value*:

| Operators | Stored value | Caller's value |
|---|---|---|
| `eq`, `ne` | number, text or instant | the same |
| `lt`, `le`, `gt`, `ge` | number or instant | the same |
| `not_before`, `not_after` | instant | none: compared with `now()` |
| `in`, `not_in` | number or text | a JSON array of numbers and texts |
| `includes`, `not_includes` | list | one value |
| `contains`, `prefix`, `suffix`, and `not_` of each | text | text |
| `caller_contains`, `caller_prefix`, `caller_suffix`, and `not_` of each | text | text, the other way round |
| `within_km` | latitude, longitude, and the radius in `num` | `{"lat": …, "lng": …}` |

For `eq`, `ne`, `includes` and `not_includes` the claim's value may be a JSON
array: the caller is any of these. `eq` and `includes` hold when they hold for
one element, `ne` and `not_includes` when their opposites hold for none. A
`null` element is one the caller can't name: it leaves unknown what the other
elements don't settle, as an element that can't be compared with what is stored
does. For a caller who is `["ann", null]`, `eq` holds on what `ann` owns and is
unknown on the rest, and `ne` is never true. An empty array leaves the
condition unknown, and so does one of nulls alone, or one with an element that
is a boolean, an array or an object.

`in` and `not_in` differ in two ways. An empty array is decided: nothing is in
it. An element of the other kind is decided too: the number `5` is not the
stored text `"5"`, so `not_in` holds for `[5]` where `ne` is unknown. A `null`
element leaves them unknown unless another element equals the stored value, and
a boolean, an array or an object leaves them unknown throughout.

The answer has three values. It is false when any condition is decided false.
It is unknown when none is false and one cannot be decided: the claim has no
value for the term, or one of the wrong form. Otherwise it is true. A negated
operator is its own operator and is unknown on a missing value, where `not`
around the positive would be true. An empty stored list is a known value.

Numbers are double precision. Text is compared by code point. `within_km` is
the haversine distance on a sphere of radius 6371.0 km, admitted when the
distance is at most the radius, and unknown for a latitude outside −90 to 90,
a longitude outside −180 to 180 or a negative radius. Declare `extension postgis` (with `schema
"<name>"` when it is not on the search path) and it compiles to `ST_DWithin`
on geography instead.

A row, or with `key` an element, that stores no condition holds. Where that
must refuse, write `nonempty` last: `… key rule on id from claim facts
nonempty`. The answer over no stored condition is then unknown, so the
relation admits nobody there, and an exception it narrows still bars.

### Conditions whose rows are gone

The conditions go with the row they are stored for. Something that outlives the
row, such as a note about it, may still have to be read by the rule the row had.
Write `kept` last:

```demesne context=estate-docs-stored-conditions
relation terms: member via conditions doc_terms(doc_id, term, op) values (num, txt, at) key rule on id from claim facts kept
```

A second function is then written, `<object>_kept_<relation>_hold(p_terms jsonb,
p_values jsonb)`. It takes the conditions as a JSON array, each as `to_jsonb`
writes its row of the table, and compares them as the first function does, by
the same operators and with the same three answers. Keep them as the row goes:

```sql
SELECT jsonb_agg(to_jsonb(t)) FROM doc_terms t WHERE t.doc_id = 'd1' AND t.rule = 'r1';
```

It reads no table and runs with its caller's rights, and every role may run it. With `key`, hand it the
conditions of one element at a time. It answers for whatever values it is
given, where the first answers only for the claim's own: hand it the claim. For
no conditions at all, a NULL or anything that isn't an array, it answers
unknown. An empty array holds, and is unknown with `nonempty`. A column added
to the table later is NULL in what was kept before, and one that is renamed is
lost from it.

A conditions relation only narrows. A rule in which it could admit a caller by
itself is refused.
