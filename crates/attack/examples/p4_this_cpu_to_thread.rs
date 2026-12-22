#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(cx:&mut Cx<Fake>){
    let (cpu, _) = ThisCpu::<Fake>::here(&mut cx.at);
    std::thread::scope(|s| { s.spawn(|| cpu.host.ring()); });
}
fn main(){ let _: fn(&mut Cx<Fake>) = f; }
