//! Which CPU to interrupt for a thread that may be changing its CPU.
use crate::wrong;
use carrick_wire::{CpuId, Shared};
use core::sync::atomic::Ordering::Relaxed;

/// The CPU that a thread runs on, or ran on last. For whoever implements [`Platform`](crate::Platform).
///
/// Whoever tells the thread something writes the thread's word and then reads this. The thread comes to a
/// CPU, writes this and then reads its word. Between the two steps each has a full fence. So one of them
/// sees the other: the interrupt goes to the right CPU, or the thread knows already.
pub struct OnCpu<A>(A);
impl<A: Shared> OnCpu<A> {
    /// Its first CPU, until it comes to one.
    pub const fn new(cpu: A) -> Self {
        OnCpu(cpu)
    }
    /// The thread is about to go on here, and hasn't looked at its word since it came.
    pub fn moved_to(&self, cpu: CpuId) {
        self.0.store(cpu.0, Relaxed);
        if !wrong!(MovesWithoutFence) {
            A::fence()
        }
    }
    /// For `nudge`, when the thread has just been told something. Whatever was done before is visible to
    /// whoever finds a thing that the caller writes after this.
    pub fn to_interrupt(&self) -> CpuId {
        if !wrong!(NudgeWithoutFence) {
            A::fence()
        }
        self.last()
    }
    /// For whoever has the thread to itself, as when it puts it into a run queue.
    pub fn last(&self) -> CpuId {
        CpuId(self.0.load(Relaxed))
    }
}
