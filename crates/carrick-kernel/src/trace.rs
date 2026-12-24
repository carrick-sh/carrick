//! Notes what each CPU did last, for whoever reads the wreckage, and how often.
#![deny(clippy::todo)]
use crate::ThisCpu;
use carrick_arch::{Arch, CpuId};
use carrick_mem::Sys;
use carrick_wire::{Count, Event, TraceRing, index, low_half, must, wrong};
use core::sync::atomic::Ordering::{Relaxed, Release};

/// Into this CPU's [`TraceRing`]. Takes no lock, and makes no exit. An interrupt handler mustn't call
/// it.
///
/// Bare until #4616: whatever the event is about, such as a thread's number.
pub(crate) fn trace<S: Sys>(event: Event, a: u64, b: u64) {
    let cpu = ThisCpu::<S>::mine();
    let ring = ring(cpu);
    let n = ring.next.load(Relaxed);
    let place = ring.entries.get(index(n) % ring.entries.len());
    let entry = must(place, "the trace has no such place");
    entry.time.store(S::A::now().0, Relaxed);
    entry.event.store(event as u32, Relaxed);
    entry.thread.store(low_half(cpu.thread.get()), Relaxed);
    entry.a.store(a, Relaxed);
    entry.b.store(b, Relaxed);
    ring.next.store(n + 1, Release);
}
/// One more. If the thread moves meanwhile, it counts for the other CPU, and every sum is still right.
pub(crate) fn count<S: Sys>(what: Count) {
    let counts = &ring(ThisCpu::<S>::mine()).counts;
    must(counts.get(what as usize), "nobody counts that").fetch_add(1, Relaxed);
}
carrick_wire::record! {
    /// What somebody has of the kernel's memory: CLEAN's three numbers. The heap's own pages aren't in it, nor what is
    /// kept for ever.
    ///
    /// Bare: `frames`, `pieces` and `stacks` are counts.
    pub struct Out {
        pub frames: u64,
        /// Of the kernel's heap. Each object is one, and so is each entry of a map: a process, a number that is taken, a
        /// place in a row, an open file.
        pub pieces: u64,
        pub stacks: u64,
    }
}
/// What all of these CPUs have taken, less what they have given back. Only right while none of them does either.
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
    let less = |out, back| {
        must(
            all(out).checked_sub(all(back)),
            "more came back than was out",
        )
    };
    Out {
        frames: less(Count::FrameOut, Count::FrameBack),
        pieces: less(Count::PieceOut, Count::PieceBack),
        stacks: less(Count::StackOut, Count::StackBack),
    }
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
