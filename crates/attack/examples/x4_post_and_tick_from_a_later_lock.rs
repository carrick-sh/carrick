#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(g:&G<HeapL>, t:&Thread<Fake>, k:&'static Kernel<Fake>, l: Loan<Fake>, at:&mut At<Top>) { g.with(at, |_, at| { t.post(at, Alert::new(1)); k.timers.tick(at, Instant(0)); l.release(at) }) }
fn main(){ let _: fn(&_,&_,&'static _,_,&mut At<Top>) = f; }
