#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

/// `Real`'s lock is the one kernel lock. Any crate that has an `S` can take it, with no token.
fn f<S: Sys>(b:&Gate<Clock, ObjectL, S>, at:&mut At<Top>, me:&Current<S>){
    S::Lock::new().hold(|| b.wait(at, me, Instant(1), Until::default()).is_ok());
}
fn main(){ let _: fn(&_,&mut At<Top>,&Current<Fake>) = f::<Fake>; }
