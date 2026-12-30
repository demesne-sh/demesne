#![doc = "The demesne spec language: tokens, the parser and the AST it produces."]
#![forbid(unsafe_code)]

mod ast;
mod error;
mod files;
mod lexer;
mod parser;

pub use ast::{
    AbsentList, Admit, Anywhere, ArgSrc, BarredClaim, Beneath, Builtin, Changelog, ClaimProof, ClaimsAccessor, Closure, ClosureBase, CompPath, Comparison,
    Counted, Covered, DeclaredScope, DeclaredSource, ElementsAnswer, ElementsExcept, ElementsFn, ExcludedBy, ExcludedKind, ExcludedScopes, ExcludedUse,
    Exclusion, ExportParameter, Extension, External, ExternalArg, FarEndAsk, FieldRule, FieldScopeEntry, FieldScopes, Gate, GivenValue, Grant, GrantAdmits,
    GrantAnyone, GrantHeld, GrantRole, GrantScope, GrantUse, Guard, GuardOp, Implication, KeptAt, Level, Marker, MarkerClosure, MarkerLend, Matching,
    Membership, Nearest, Object, Outline, OwnerChangelog, OwnerKind, PassedOn, PathRows, Perm, PermNode, PermissionExport, PointCheck, Pos, Preset, Probe,
    ProbeAnswer, ProcEntry, Procedures, Projection, Quantifier, Relation, RelationKind, Repr, Require, RequiredOf, RoleForm, RoleStore, SessionRel, SomeScope,
    Spec, Subject, Taken, Template, Term, TermKind, TextLanguage, Through, Topology, TrackOwner, Unexcluded, UngovEntry, Ungoverned, ViaClosure, ViaColumn,
    ViaComposition, ViaConditions, ViaEdge, ViaGrant, ViaGroup, ViaMemberIn, ViaObject, Vocabulary, WindowColumn,
};
pub use error::{Error, Finding};
pub use files::{SpecFiles, parse_files};
pub use parser::{MAX_NESTING, parse, parse_bytes, rewrite_permission};
