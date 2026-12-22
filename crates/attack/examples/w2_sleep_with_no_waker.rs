#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn syscall<S: Sys>(cx:&mut Cx<S>){ S::switch_away(cx.me.word().seat(), &mut cx.at, || true) }
fn main(){ let _: fn(&mut Cx<Fake>) = syscall::<Fake>; }
