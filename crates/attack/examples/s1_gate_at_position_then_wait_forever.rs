#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

/// A *gate* (a spinlock) whose level is a sleeping one. Its closure may then wait for ever.
fn f(a:&G<PositionL>, b:&G<ObjectL>, at:&mut At<Top>, me:&Current<Fake>){
    a.with(at, |_, at| b.wait(at, me, Instant(1), Until::default()).is_ok());
}
fn main(){ let _: fn(&_,&_,&mut At<Top>,&Current<Fake>) = f; }
