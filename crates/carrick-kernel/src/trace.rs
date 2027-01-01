//! Notes what each CPU did last, for whoever reads the wreckage, and how often.
#![deny(clippy::todo)]
use crate::ThisCpu;
use carrick_arch::{Arch, CpuId, Ticks};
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
/// A program has asked for something that its personality hasn't got yet. It's counted, and the note says which call it was. Only the latest notes
/// stay, so there may be fewer of them than were counted.
///
/// Bare: the number that the program gave. Only its personality knows what that means.
pub fn lacks<S: Sys>(number: u32) {
    S::count(Count::UnknownCall);
    if !wrong!(NobodySaysWhichCallIsMissing) {
        trace::<S>(S::A::now(), Event::UnknownCall, number.into(), 0)
    }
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
