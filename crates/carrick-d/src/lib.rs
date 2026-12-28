//! A small, strict subset of DTrace's D language for carrick's host-side tracer (#5429).
//!
//! Scripts run only on the host over a [`carrick_look::Looks`] list and a symbol resolver
//! ([`Names`]). Nothing in D that carrick doesn't implement is ever ignored or approximated:
//! it is refused with its line number before anything runs.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod ast;
mod catalog;
mod diff;
mod engine;
mod format;
pub mod mistakes;
mod names;
mod parse;

pub use ast::{
    AggName, BinOp, Clause, Expr, Limits, Line, ParseError, ProbeSpec, Script, Stmt, UnaryOp, Var,
};
pub use catalog::{
    Catalog, DEFAULT_PROVIDERS, FieldDesc, FieldType, PlaceDesc, PlaceMatch, ProviderDesc,
};
pub use diff::{BasisPoints, DeltaBasisPoints, DiffOutput, DiffRow, DiffTable, Direction, diff};
pub use engine::{AggKey, AggTable, KeyPart, LostSummary, RunConfig, RunOutput, RuntimeError, run};
pub use names::{NameTable, Names, NoNames, Symbol};
pub use parse::{parse, parse_with_catalog};
