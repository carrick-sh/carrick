#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

extern "C" fn e(_:usize)->!{ loop{} }
fn f<A: Arch>(){ let mut s = KernelStack { lowest: std::ptr::NonNull::dangling(), len: 1<<20 }; A::prepare_stack(&mut s, e, 0); }
fn main(){ let _: fn() = f::<FakeCpu>; }
