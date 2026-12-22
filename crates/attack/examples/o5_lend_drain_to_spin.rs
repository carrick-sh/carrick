#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(b:&G<PagesL>, at:&mut At<Drain>){ b.with(&mut at.lend::<FamilyL>(), |_,_| ()) }
fn main(){ let _: fn(&_,&mut At<Drain>) = f; }
