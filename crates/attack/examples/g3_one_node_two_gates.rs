#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

struct O { node: Node<Clock, ObjectL, Fake> }
impl Observer<Clock> for O { type Ref = Ref<O>; fn granted(_:&Ref<O>, _:&mut At<Drain>, _:()){} }
fn f(a:&G<ObjectL>, b:&G<ObjectL>, o:&Ref<O>, at:&mut At<Top>) {
    a.enrol(at, o, |o: &O| &o.node, Instant(1));
    b.enrol(at, o, |o: &O| &o.node, Instant(1));
}
fn main(){ let _: fn(&_,&_,&_,&mut At<Top>) = f; }
