#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

/// A system call puts its own, running, thread on a run queue: another CPU then runs the same stack.
fn syscall<S: Sys>(cx:&mut Cx<S>){ S::queue(cx.me.word().seat(), &mut cx.at) }
fn main(){ let _: fn(&mut Cx<Fake>) = syscall::<Fake>; }
