//! Notes what each CPU did last, for whoever reads the wreckage, and how often.
#![deny(clippy::todo)]
use crate::ThisCpu;
use carrick_arch::{CpuId, Ticks};
use carrick_mem::Sys;
use carrick_wire::{Count, Event, Out, TraceRing, index, low_half, must, wrong};
use core::sync::atomic::Ordering::{Relaxed, Release};

/// Into this CPU's [`TraceRing`]. Takes no lock, and makes no exit. An interrupt handler mustn't call
/// it.
///
/// `now` is the caller's look at the clock, so that nobody looks twice.
///
/// Bare until #4616: whatever the event is about, such as a thread's number.
pub(crate) fn trace<S: Sys>(now: Ticks, event: Event, a: u64, b: u64) {
    let cpu = ThisCpu::<S>::mine();
    let ring = ring(cpu);
    let n = ring.next.load(Relaxed);
    if !cfg!(debug_assertions) {
        // Only on this measuring branch: the entries are a table of the holds.
        ring.next.store(n + 1, Release);
        return;
    }
    let place = ring.entries.get(index(n) % ring.entries.len());
    let entry = must(place, "the trace has no such place");
    entry.time.store(now.0, Relaxed);
    entry.event.store(event as u32, Relaxed);
    entry.thread.store(low_half(cpu.thread.get()), Relaxed);
    entry.a.store(a, Relaxed);
    entry.b.store(b, Relaxed);
    ring.next.store(n + 1, Release);
}
/// How many notes this CPU has made.
///
/// Bare: a count, and the number of the next one.
pub(crate) fn noted<S: Sys>() -> u64 {
    ring(ThisCpu::<S>::mine()).next.load(Relaxed)
}
/// One more. If the thread moves meanwhile, it counts for the other CPU, and every sum is still right.
pub(crate) fn count<S: Sys>(what: Count) {
    let counts = &ring(ThisCpu::<S>::mine()).counts;
    must(counts.get(what as usize), "nobody counts that").fetch_add(1, Relaxed);
}
/// What is out, over all of these CPUs. Only right while none of them takes anything or gives it back.
pub(crate) fn out<S: Sys>(cpus: impl Iterator<Item = CpuId> + Clone) -> Out {
    let rings = ThisCpu::<S>::mine().ground.rings;
    let all = |what: Count| -> u64 {
        let of = |cpu: CpuId| {
            // SAFETY: as in `ring`.
            let ring = unsafe { rings.add(index(cpu.0.into())).as_ref() };
            must(ring.counts.get(what as usize), "nobody counts that").load(Relaxed)
        };
        cpus.clone().map(of).sum()
    };
    must(Out::of(all), "more came back than was out")
}
fn ring<S: Sys>(cpu: &ThisCpu<S>) -> &'static TraceRing {
    let mine = if wrong!(AllTraceIntoOneRing) {
        0
    } else {
        cpu.id().0 as usize
    };
    let mine = if wrong!(TraceIntoTheNextRing) {
        mine ^ 1
    } else {
        mine
    };
    // SAFETY: the loader made one for each CPU, one after the other, and all their uses are atomic.
    unsafe { cpu.ground.rings.add(mine).as_ref() }
}

/// Only on this measuring branch: a spinlock was held once, by the function that `F` is. Two entries for each, by the address of its name.
pub(crate) fn held<S: Sys, F>(is_the_one: bool, waited: bool, waits: u64, holds: u64) {
    let name = core::any::type_name::<F>();
    let at = name.as_ptr() as u64;
    let ring = ring(ThisCpu::<S>::mine());
    let all = ring.entries.len() / 2;
    let mut place = (at.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 40) as usize % all;
    for _ in 0..all {
        let (one, two) = (&ring.entries[2 * place], &ring.entries[2 * place + 1]);
        let its = one.a.load(Relaxed);
        if its == 0 || its == at {
            one.a.store(at, Relaxed);
            one.thread.store(name.len() as u32, Relaxed);
            two.thread.store(u32::from(is_the_one), Relaxed);
            one.b.fetch_add(1, Relaxed);
            one.time.fetch_add(holds, Relaxed);
            two.a.fetch_add(u64::from(waited), Relaxed);
            two.b.fetch_add(waits, Relaxed);
            return;
        }
        place = (place + 1) % all
    }
}
