#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

struct O { node: Node<Clock, ObjectL, Fake> }
impl Observer<Clock> for O { type Ref = Ref<O>; fn granted(_:&Ref<O>, _:&mut At<Drain>, _:()){} }
fn f(gate: Gate<Clock, TimerL, Fake>, o:&Ref<O2>, at:&mut At<Top>) {
    gate.enrol(at, o, |o: &O2| &o.node, Instant(1));
    gate.tick(at, Instant(1));   // granted: off the queue, on the drain list
    drop(gate);                  // nothing is queued, so nothing objects. `granted` hasn't run yet.
}
struct O2 { node: Node<Clock, TimerL, Fake> }
impl Observer<Clock> for O2 { type Ref = Ref<O2>; fn granted(_:&Ref<O2>, _:&mut At<Drain>, _:()){} }
fn main(){ let _: fn(_,&_,&mut At<Top>) = f; }
