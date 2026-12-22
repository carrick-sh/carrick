#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(at:&mut At<Top>, pool: Pool<u32>) -> (Ref<u32>, Box<Pool<u32>>) { let r = Ref::new(at, &pool, 7).unwrap(); (r, Box::new(pool)) }
fn main(){ let _: fn(&mut At<Top>, Pool<u32>) -> _ = f; }
