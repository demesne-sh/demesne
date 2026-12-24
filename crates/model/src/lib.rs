#![doc = "The demesne model: topology, the analysis every emitter shares, structural validation, schema binding, and the runtime surfaces a spec compiles to."]
#![forbid(unsafe_code)]

mod admission;
pub mod analysis;
pub mod closure;
pub mod conditional;
mod error;
pub mod framework;
pub mod listed;
pub mod pdp;
pub mod scaffold;
mod schema;
mod spec;
mod surfaces;
pub mod topology;
mod validate;
pub mod vocab;

pub use admission::{ClaimMatch, ClaimValue, ConditionalAdmission, ConditionalExt, ListedBorrow, SomeListing};
pub use error::Error;
pub use schema::{
    Column, ForeignKey, Nullability, Schema, TableCoverage, exclusion_scope_warnings, kept_key, table_coverage, validate_against, window_order_warnings,
};
pub use spec::{Principal, ReachGrantRef, SpecExt};
pub use surfaces::SurfaceExt;
pub use validate::{Structure, never_open, passed_on, unsaid_levels, unshown_written_requires, validate_structure, written_policy};
