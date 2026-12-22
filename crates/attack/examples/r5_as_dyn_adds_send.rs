#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

trait T {} 
fn f(r: Ref<dyn T>) -> Ref<dyn T + Send + Sync> { as_dyn!(r, dyn T + Send + Sync) }
fn main(){ let _: fn(Ref<dyn T>) -> Ref<dyn T + Send + Sync> = f; }
