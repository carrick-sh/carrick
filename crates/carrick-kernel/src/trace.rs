//! Notes what each CPU did last, for whoever reads the wreckage, and how often.
#![deny(clippy::todo)]
use crate::ThisCpu;
use carrick_arch::{Arch, CpuId};
use carrick_mem::Sys;
use carrick_wire::{Count, Event, Out, TraceRing, index, low_half, must, wrong};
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
#[inline]
fn bump(cell: &core::sync::atomic::AtomicU64, by: u64) {
    cell.store(cell.load(Relaxed).wrapping_add(by), Relaxed);
}
pub(crate) fn record_lock<S: Sys>(rank: u8, shared: bool, wait: u64, hold: u64) {
    let stats = &ring(ThisCpu::<S>::mine()).stats;
    let slot = carrick_wire::rank_slot(rank, shared);
    if let Some(stat) = stats.locks.get(slot) {
        bump(&stat.holds, 1);
        bump(&stat.wait_ticks, wait);
        bump(&stat.hold_ticks, hold);
        if wait > stat.max_wait.load(Relaxed) {
            stat.max_wait.store(wait, Relaxed);
        }
    }
}
/// Only on this measuring branch.
pub(crate) fn record_piece<S: Sys>(doing: u32, name: &'static str, bytes: usize) {
    note::<S>(doing, name.as_ptr() as u64, name.bytes(), bytes as u64, 0)
}
pub(crate) fn record_site<S: Sys>(doing: u32, rank: u8, site: &'static core::panic::Location<'static>, wait: u64) {
    let n = |by: u32| b'0' + (u32::from(rank) / by % 10) as u8;
    let line = |by: u32| b'0' + (site.line() / by % 10) as u8;
    let name = [b'L', n(100), n(10), n(1), b' '].into_iter();
    let name = name.chain(site.file().bytes());
    let name = name.chain([b':', line(1000), line(100), line(10), line(1)]);
    note::<S>(doing, core::ptr::from_ref(site) as u64, name, 0, wait)
}
pub(crate) fn record_doing<S: Sys>(doing: u32) {
    note::<S>(doing, 1, *b"BEGUN.rs:", 0, 0)
}
fn note<S: Sys>(doing: u32, key: u64, name: impl IntoIterator<Item = u8>, bytes: u64, wait: u64) {
    use core::sync::atomic::Ordering::AcqRel;
    let digit = |by: u32| b'0' + (doing / by % 10) as u8;
    let of = [b'N', digit(1000), digit(100), digit(10), digit(1), b' '];
    let mut name = Some(of.into_iter().chain(name));
    let key = key ^ u64::from(doing) << 48;
    let kinds = &ring(ThisCpu::<S>::mine()).kinds;
    let from = (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 52) as usize % kinds.len();
    for kind in kinds.iter().skip(from).chain(kinds.iter().take(from)) {
        let old = match kind.key.compare_exchange(0, key, AcqRel, Relaxed) {
            Ok(_) => {
                kind.each.store(bytes, Relaxed);
                for (to, from) in kind.name.iter().zip(name.take().into_iter().flatten()) {
                    to.store(from, Relaxed)
                }
                key
            }
            Err(old) => old,
        };
        if old == key {
            kind.taken.fetch_add(1, Relaxed);
            kind.each.fetch_add(wait, Relaxed);
            return;
        }
    }
}
pub(crate) fn record_clear<S: Sys>(ticks: u64) {
    let stats = &ring(ThisCpu::<S>::mine()).stats;
    bump(&stats.clear_count, 1);
    bump(&stats.clear_ticks, ticks);
}
pub(crate) fn record_fault<S: Sys>(ticks: u64) {
    let stats = &ring(ThisCpu::<S>::mine()).stats;
    bump(&stats.fault_count, 1);
    bump(&stats.fault_ticks, ticks);
}
pub(crate) fn record_flush<S: Sys>(ticks: u64) {
    let stats = &ring(ThisCpu::<S>::mine()).stats;
    bump(&stats.flush_count, 1);
    bump(&stats.flush_ticks, ticks);
}
pub(crate) fn record_shared_touch<S: Sys>(outcome: carrick_wire::SharedOutcome) {
    let stats = &ring(ThisCpu::<S>::mine()).stats;
    match outcome {
        carrick_wire::SharedOutcome::Ok => bump(&stats.shared_ok, 1),
        carrick_wire::SharedOutcome::LostCas => bump(&stats.shared_lost_cas, 1),
        carrick_wire::SharedOutcome::TryReadBusy => bump(&stats.shared_try_read_busy, 1),
        carrick_wire::SharedOutcome::FallbackWrite => bump(&stats.shared_fallback_write, 1),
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
