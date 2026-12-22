#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(g:&G<ObjectL>, cx:&mut Cx<Fake>){
    let (cpu, mut at) = ThisCpu::<Fake>::here(&mut cx.at);
    let _ = g.wait(&mut at, &cx.me, Instant(1), Until::default());
    cpu.host.ring();
}
fn main(){ let _: fn(&_,&mut Cx<Fake>) = f; }
