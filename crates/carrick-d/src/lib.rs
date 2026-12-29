//! A small, strict subset of DTrace's D language for carrick's host-side tracer (#5429).
//!
//! Scripts run only on the host over a [`carrick_look::Looks`] list (and [`carrick_inspect::Names`]
//! when `lock:::waits` is used). Nothing in D that carrick doesn't implement or cannot yet know is
//! ever ignored or approximated: it is refused with its line number before anything runs.
//!
//! Kernel symbol names, `lock`, `caller_place`, `func()`, `stack()`, and `arg0` are refused upfront
//! in this piece and will land in a follow-up once the tracer base supplies function-level names
//! and lock identity. `lock:::waits` delegates to [`carrick_look::waiters`] to count how many CPU
//! samples are waiting on a spinlock.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod ast;
mod catalog;
mod check;
mod engine;
mod format;
pub mod mistakes;
mod parse;

pub use ast::{
    AggName, BinOp, ByteLimit, Clause, DType, DurationNs, Expr, Limits, Line, LooksFacts,
    MAX_PRINTF_WIDTH, MIN_TICK_INTERVAL, ParseError, ProbeSpec, RateHz, RowLimit, Script, Stmt,
    UnaryOp, Var,
};
pub use catalog::{
    Availability, BUILTIN_VARS, Catalog, DEFAULT_PROVIDERS, FORMAT_SPECS, FieldDesc, FormatArgKind,
    FormatSpecDesc, PlaceDesc, PlaceMatch, ProviderDesc, VarDesc,
};
pub use check::{NamesAvailability, check_for_run, check_script};
pub use engine::{
    AggKey, AggTable, CustomEvent, FieldValue, KeyPart, LostSummary, RunConfig, RunOutput,
    RuntimeError, SampleCounts, run, run_full,
};
pub use parse::{parse, parse_with_catalog};
