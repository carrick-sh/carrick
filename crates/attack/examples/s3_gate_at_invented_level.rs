#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(a:&G<Rank<5>>, b:&G<Rank<61>>, at:&mut At<Top>){ a.with(at, |_, at| b.with(at, |_,_| ())); }
fn main(){ let _: fn(&_,&_,&mut At<Top>) = f; }
