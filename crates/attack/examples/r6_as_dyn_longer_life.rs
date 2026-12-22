#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

trait T<'a> { fn get(&self) -> &'a str; }
trait X {}
fn f<'a>(r: Ref<dyn X + 'a>) -> Ref<dyn X + 'static> { as_dyn!(r, dyn X + 'static) }
fn main(){}
