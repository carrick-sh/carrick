#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

/// This CPU's own list, still borrowed after the thread has slept and moved to another CPU.
fn f<S: Sys>(g:&Gate<Clock, ObjectL, S>, cx:&mut Cx<S>){
    S::drain_list(|mine| {
        let _ = g.wait(&mut cx.at, &cx.me, Instant(1), Until::default());
        mine.run(&mut cx.at.lend());
    })
}
fn main(){ let _: fn(&_,&mut Cx<Fake>) = f::<Fake>; }
