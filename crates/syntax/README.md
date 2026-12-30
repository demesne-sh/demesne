# demesne-syntax

The lexer, parser and syntax tree for `.demesne` authorization specs. It turns spec text into a `Spec` value; validation and code generation live in `demesne-model` and the `demesne-emit-*` crates.

When upgrading to 23.0.0, add `rows: None` to existing `CompPath` literals
and `anywhere: None` to existing `Perm` literals to keep the previous behaviour.
The non-exhaustive structs `ViaComposition` and `ViaConditions` also gain fields.
Their defaults leave `without` empty and `kept` false. See the
[release notes](https://github.com/demesne-sh/demesne/releases/tag/v23.0.0).

Part of [demesne](https://github.com/demesne-sh/demesne).
