//! A small part of DTrace's language D, for looks at a kernel from the host (#5429).
//!
//! A script runs on what somebody has seen: [`carrick_look::Looks`]. It needs no machine, and nothing in the kernel.
//! `where-it-waits` in `carrick-ladder` is the command: it starts a machine, runs one program there, looks at the kernel, and runs a script on that.
//!
//! **A person can trust each answer.** It is right, or it says what isn't known, or the script is refused before it runs, with a sentence that says
//! why. Four things hold that:
//!
//! - What isn't known is no number: [`Known`].
//! - A place has only what it can know: [`PLACES`]. The same words anywhere else are refused.
//! - Each table is in the answer, in the script's order. An empty one says why it is empty.
//!
//! - What is said about the run comes from the looks alone, after the script is over: [`TheRun`].
//!
//! What DTrace has and we don't is refused by its name. What both have means the same, and `tests/dtrace-records` has what `dtrace` on a Mac says. **There
//! is one difference in what a number is worth:** a result that doesn't fit into its type is an error here. An `int` has 32 bits, as in D, so
//! `2147483647 + 1` doesn't fit. `dtrace` says -2147483648 to it, as if nothing were wrong. [`help`] has all types.
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod answer;
mod ast;
mod catalog;
mod check;
mod known;
pub mod mistakes;
mod parse;
mod run;
mod the_run;
mod value;

pub use answer::{Answer, Errors, Table, Tries};
pub use ast::{AggName, ByteLimit, DType, DurationNs, Line, Refused, RowLimit, Script, Var};
pub use catalog::{EVERYWHERE, NOT_YET, PLACES, Place, PlaceDesc, VARS, VarDesc, help};
pub use known::{Known, WhyNot};
pub use parse::parse;
pub use run::{KernelNames, Limits, Seen, ThreadRounds, run};
pub use the_run::{CpuLooks, LockWaits, Missed, Rate, Reached, TheRun, ThreadLooks};
pub use value::Value;
