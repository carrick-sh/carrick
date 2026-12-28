//! A small, strict subset of DTrace's D language for carrick's host-side tracer (#5429).
//!
//! Scripts run only on the host over a [`carrick_look::Looks`] list and [`carrick_inspect::Names`].
//! Nothing in D that carrick doesn't implement or cannot yet know is ever ignored or approximated:
//! it is refused with its line number before anything runs.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod ast;
mod catalog;
mod check;
mod diff;
mod engine;
mod format;
pub mod mistakes;
mod parse;

pub use ast::{
    AggName, BinOp, ByteLimit, Clause, DType, DurationNs, Expr, Limits, Line, MAX_PRINTF_WIDTH,
    MIN_TICK_INTERVAL, ParseError, ProbeSpec, RateHz, RowLimit, Script, Stmt, UnaryOp, Var,
};
pub use catalog::{
    Availability, BUILTIN_VARS, Catalog, DEFAULT_PROVIDERS, FORMAT_SPECS, FieldDesc, FormatArgKind,
    FormatSpecDesc, PlaceDesc, PlaceMatch, ProviderDesc, VarDesc,
};
pub use check::{check_for_run, check_script, func_name_literals, missing_func_names};
pub use diff::{
    BasisPoints, DeltaBasisPoints, DiffOutput, DiffRow, DiffTable, Direction, RunSummary, diff,
};
pub use engine::{
    AggKey, AggTable, CustomEvent, FieldValue, KeyPart, LostSummary, RunConfig, RunOutput,
    RuntimeError, SampleCounts, TableKind, run, run_with_custom_events,
};
pub use parse::{parse, parse_with_catalog};
