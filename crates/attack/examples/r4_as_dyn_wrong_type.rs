#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

trait T: Send+Sync {} trait U: Send+Sync {} impl T for u32 {}
fn f(r: Ref<u32>) -> Ref<dyn U> { as_dyn!(r, dyn U) }
fn main(){ let _: fn(Ref<u32>) -> Ref<dyn U> = f; }
