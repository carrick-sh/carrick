#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

/// A personality switches this CPU's timer off and eats its wakes.
fn f<S: Sys>(){ S::A::alarm(None); S::A::cpu().pending.store(0, std::sync::atomic::Ordering::Relaxed); }
fn main(){ let _: fn() = f::<Fake>; }
