#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(b:&G<ObjectL>, at:&mut At<Top>, me:&Current<Fake>){
    SpinLock::<Fake>::new().hold_with(|_| (), || b.wait(at, me, Instant(1), Until::default()).is_ok());
}
fn main(){ let _: fn(&_,&mut At<Top>,&Current<Fake>) = f; }
