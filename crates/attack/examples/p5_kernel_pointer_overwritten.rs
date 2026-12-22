#![forbid(unsafe_code)]
#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::{Racy, Request, Op, StreamOp, StreamId, Span, SlotTable, SlotId, Ring};
type G<L> = Gate<Clock, L, Fake>;

/// `ThisCpu::here`, a safe function, follows this pointer.
fn f<S: Sys>(cx:&mut Cx<S>){
    S::A::cpu().kernel.store(std::ptr::without_provenance_mut(8), std::sync::atomic::Ordering::Relaxed);
    ThisCpu::<S>::here(&mut cx.at).0.host.ring();
}
fn main(){ let _: fn(&mut Cx<Fake>) = f::<Fake>; }
