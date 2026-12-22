#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(at:&mut At<Top>) -> Ref<u32> { let pool = Pool::<u32>::new::<Fake>(); Ref::new(at, &pool, 7).unwrap() }
fn main(){ let _: fn(&mut At<Top>) -> Ref<u32> = f; }
