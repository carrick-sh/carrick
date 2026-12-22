#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(a:&G<ObjectL>, b:&G<PagesL>, at:&mut At<Top>){ let mut x = at.lend::<Drain>(); let mut y = at.lend::<Drain>(); b.with(&mut x, |_,_| a.with(&mut y, |_,_| ())) }
fn main(){ let _: fn(&_,&_,&mut At<Top>) = f; }
