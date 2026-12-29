//! A small, strict subset of DTrace's D language for carrick's host-side tracer (#5429).
//!
//! Scripts run only on the host over a [`carrick_look::Looks`] list and [`carrick_inspect::Names`].
//! Nothing in D that carrick doesn't implement or cannot yet know is ever ignored or approximated:
//! it is refused with its line number before anything runs.
//!
//! Why lock waiting is a dedicated probe (`lock:::waits`) rather than `func(arg0) == "wait"`:
//! the compiler inlines helpers such as `_mm_pause` and `atomic_load` inside `SpinLock::wait`,
//! and several other kernel files also define a `wait` function. `lock:::waits` delegates to
//! [`carrick_look::waiters`], which walks the whole stack using DWARF line info.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod ast;
mod catalog;
mod check;
mod engine;
mod format;
pub mod mistakes;
mod parse;
mod symbols;

pub use ast::{
    AggName, BinOp, ByteLimit, Clause, DType, DurationNs, Expr, Limits, Line, LooksFacts,
    MAX_PRINTF_WIDTH, MIN_TICK_INTERVAL, ParseError, ProbeSpec, RateHz, RowLimit, Script, Stmt,
    UnaryOp, Var,
};
pub use catalog::{
    Availability, BUILTIN_VARS, Catalog, DEFAULT_PROVIDERS, FORMAT_SPECS, FieldDesc, FormatArgKind,
    FormatSpecDesc, PlaceDesc, PlaceMatch, ProviderDesc, VarDesc,
};
pub use check::{
    NamesAvailability, check_for_run, check_script, func_name_literals, missing_func_names,
};
pub use engine::{
    AggKey, AggTable, CustomEvent, FieldValue, KeyPart, LostSummary, RunConfig, RunOutput,
    RuntimeError, SampleCounts, run, run_full,
};
pub use parse::{parse, parse_with_catalog};
pub use symbols::{KernelSymbols, LinePresence, format_named};
