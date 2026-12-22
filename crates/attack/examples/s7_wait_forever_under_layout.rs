#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

fn f(a:&RwMutex<u32, LayoutL, Fake>, b:&G<PagesL>, at:&mut At<Top>, me:&Current<Fake>){ a.read(at, me, |_, at| b.wait(at, me, Instant(1), Until::default()).is_ok()); }
fn main(){ let _: fn(&_,&_,&mut At<Top>,&Current<Fake>) = f; }
