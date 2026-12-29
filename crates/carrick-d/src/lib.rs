//! A small part of DTrace's language D, for looks at a kernel from the host (#5429).
//!
//! A script runs on what somebody has seen: [`carrick_look::Looks`]. It needs no machine, and nothing in the kernel.
//!
//! **A person can trust each answer.** It is right, or it says what isn't known, or the script is refused before it runs, with a sentence that says
//! why. Three things hold that:
//!
//! - What isn't known is no number: [`Known`].
//! - A place has only what it can know: [`PLACES`]. The same words anywhere else are refused.
//! - Each table is in the answer, in the script's order. An empty one says why it is empty.
//!
//! What DTrace has and we don't is refused by its name. What both have means the same: `tests/dtrace-records` has what `dtrace` on a Mac says.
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
mod value;

pub use answer::{Answer, CpuLooks, Errors, LockWaits, Missed, Reached, Table, ThreadLooks, Tries};
pub use ast::{AggName, ByteLimit, DType, DurationNs, Line, Refused, RowLimit, Script, Var};
pub use catalog::{EVERYWHERE, NOT_YET, PLACES, Place, PlaceDesc, VARS, VarDesc, help};
pub use known::{Known, WhyNot};
pub use parse::parse;
pub use run::{KernelNames, Limits, Seen, ThreadRounds, run};
pub use value::Value;
