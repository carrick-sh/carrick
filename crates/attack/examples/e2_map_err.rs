#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(g:&G<ObjectL>, at:&mut At<Top>, me:&Current<Fake>) -> Result<(), Refusal> { g.wait(at, me, Instant(1), Until::default()).map_err(|_| Refusal::NoSuchCall) }
fn main(){ let _: fn(&_,&mut At<Top>,&Current<Fake>) -> _ = f; }
