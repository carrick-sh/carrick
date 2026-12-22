#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

struct O { node: Node<Clock, ObjectL, Fake> }
impl Observer<Clock> for O { type Ref = Ref<O>; fn granted(_:&Ref<O>, _:&mut At<Drain>, _:()){} }
fn f(gate: G<ObjectL>, o:&Ref<O>, at:&mut At<Top>) -> Box<G<ObjectL>> {
    gate.enrol(at, o, |o: &O| &o.node, Instant(1));
    Box::new(gate) // moved: the node still names the old address, and no `Drop` ran
}
fn main(){ let _: fn(_,&_,&mut At<Top>) -> _ = f; }
