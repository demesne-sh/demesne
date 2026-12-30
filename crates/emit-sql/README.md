# demesne-emit-sql

Compiles a demesne spec into Postgres: row-level security policies, the `SECURITY DEFINER` kernel, enablement, triggers, closures, changelogs and the Supabase profile, and runs the validation that needs the compiled SQL.

In 23.0.0 a named entry from `<table>_accessors_conditional` with two empty
claim arrays needs a further check. For a person, call `<table>_admits` with
their claims before treating the row as readable.

Part of [demesne](https://github.com/demesne-sh/demesne).
