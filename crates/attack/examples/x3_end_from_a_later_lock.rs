#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

/// `end` takes `MembersL` (50). Nothing says so until its body lands.
fn f(g:&G<HeapL>, p:&Process<Fake>, at:&mut At<Top>) { g.with(at, |_, at| p.end(at, carrick_wire::How::Killed)) }
fn main(){ let _: fn(&_,&_,&mut At<Top>) = f; }
