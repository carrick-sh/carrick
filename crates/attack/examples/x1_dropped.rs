#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(s: Shootdown<Fake>, o: OldSpace<Fake>, l: Loan<Fake>) { drop(s); drop(o); drop(l); }
fn main(){ let _: fn(_,_,_) = f; }
