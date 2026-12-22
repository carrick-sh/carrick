#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

struct V; impl Law for V { fn settle<L:Level>(&mut self,_:&mut At<L>){} }
fn f(a:&Locked<V, LayoutL, Fake>, pool:&Pool<u32>, at:&mut At<Top>){
    a.with(at, |_, at| Ref::new(at, pool, 7).is_ok());
}
fn main(){ let _: fn(&_,&_,&mut At<Top>) = f; }
