#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(a:&G<ObjectL>, at:&mut At<Top>){ a.with(at, |_, at| ThisCpu::<Fake>::here(at).0.host.ring()) }
fn main(){ let _: fn(&_, &mut At<Top>) = f; }
