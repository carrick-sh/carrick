//! What a machine leaves behind: how its kernel died, and what it had counted.
use crate::{CpuId, Gpa, GuestRam};
use carrick_wire::{Atomics, BootRecord, Count, CrashRecord, Event, TraceRing, index, wrong};
use std::{
    fmt,
    sync::atomic::{AtomicU8, AtomicU32, Ordering::*, fence},
};

/// One CPU's last words.
#[derive(Clone, Debug)]
pub struct Crash {
    /// Which CPU it was.
    pub cpu: CpuId,
    /// The kernel's own number for the thread that was running.
    pub thread: u64,
    /// As the kernel left it. When it is shown, whatever a terminal would act on is spelled out.
    pub why: String,
    /// The program counter, the stack pointer, the frame pointer, the cause and the address.
    pub site: [u64; 5],
}
impl fmt::Display for Crash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [pc, sp, fp, cause, addr] = self.site;
        // It comes from a kernel that may be broken, and may be on its way to a terminal. A quote does
        // nothing there, and many words have one.
        let why = self.why.chars().map(|c| match c {
            '\'' | '"' => c.to_string(),
            c => c.escape_debug().to_string(),
        });
        write!(
            f,
            "cpu {} thread {:#x} crashed: {} (pc={pc:#x} sp={sp:#x} fp={fp:#x} cause={cause:#x} addr={addr:#x})",
            self.cpu.0,
            self.thread,
            why.collect::<String>(),
        )
    }
}
/// One CPU's registers, by the names that its manual has for them.
#[derive(Clone, Debug)]
pub struct RegisterFile(pub Vec<(&'static str, u64)>);

/// All of it, for whoever has to explain why the machine died.
#[derive(Clone, Debug)]
pub struct Wreck {
    /// What ended it, in the words of whoever noticed.
    pub why: String,
    /// Empty if no CPU had the time to say anything.
    pub crashes: Vec<Crash>,
    /// Those of the CPUs that somebody asked in time.
    pub registers: Vec<(CpuId, RegisterFile)>,
    /// If somebody gave up on it: what everybody waited for at that moment, a line for each thing. Empty otherwise.
    pub stood: Vec<String>,
}
impl fmt::Display for Wreck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.why)?;
        for crash in &self.crashes {
            write!(f, "\n{crash}")?;
        }
        for line in &self.stood {
            write!(f, "\n{line}")?;
        }
        if self.registers.is_empty() {
            f.write_str("\nnobody read the registers")?;
        }
        for (cpu, RegisterFile(all)) in &self.registers {
            write!(f, "\ncpu {} registers:", cpu.0)?;
            for (name, value) in all {
                write!(f, " {name}={value:#x}")?;
            }
        }
        Ok(())
    }
}

/// What each CPU that gave up says about it. Good at any time.
///
/// # Panics
/// If `record` isn't what [`KernelFile::load`](crate::KernelFile::load) returned for this RAM.
pub fn crashes(ram: &GuestRam, record: &BootRecord) -> Vec<Crash> {
    let all = one_each::<CrashRecord>(ram, record.crash, record.cpus);
    let given_up = all.filter(|(_, left)| left.text_len.load(Acquire) != 0);
    given_up
        .map(|(cpu, left)| Crash {
            cpu,
            thread: left.thread.load(Relaxed),
            why: said(&left.text_len, &left.text),
            site: left.site.each_ref().map(|word| word.load(Relaxed)),
        })
        .collect()
}
/// How often each [`Count`] happened, in its order and over all CPUs. Exact once every CPU has stopped.
///
/// # Panics
/// As for [`crashes`].
pub fn counts(ram: &GuestRam, record: &BootRecord) -> [u64; Count::ALL] {
    let mut all = [0u64; Count::ALL];
    for (_, ring) in one_each::<TraceRing>(ram, record.trace, record.cpus) {
        for (sum, count) in all.iter_mut().zip(&ring.counts) {
            // A broken kernel may have written anything there.
            *sum = sum.saturating_add(count.load(Relaxed));
        }
    }
    all
}
/// Snapshot of one lock kind's counters on one CPU.
#[derive(Clone, Copy, Debug, Default)]
pub struct LockStatSnapshot {
    /// How often this lock kind was taken.
    pub holds: u64,
    /// Total counter ticks waited to acquire.
    pub wait_ticks: u64,
    /// Total counter ticks held.
    pub hold_ticks: u64,
    /// Longest single wait in counter ticks.
    pub max_wait: u64,
}
/// Snapshot of all lock, clear, fault, flush, and shared-touch counters on one CPU.
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuLockStats {
    /// Per-level lock statistics.
    pub locks: [LockStatSnapshot; carrick_wire::LOCK_KINDS],
    /// Number of `Arch::clear` calls.
    pub clear_count: u64,
    /// Total counter ticks in `Arch::clear`.
    pub clear_ticks: u64,
    /// Number of `Space::resolve` calls.
    pub fault_count: u64,
    /// Total counter ticks in `Space::resolve`.
    pub fault_ticks: u64,
    /// Number of TLB flushes.
    pub flush_count: u64,
    /// Total counter ticks in `Arch::flush().wait()`.
    pub flush_ticks: u64,
    /// Shared-list touches completed under `LayoutLock::try_read`.
    pub shared_ok: u64,
    /// Shared-list touches that lost `PageSlot::claim` CAS.
    pub shared_lost_cas: u64,
    /// Shared-list touches where `LayoutLock::try_read` returned `None`.
    pub shared_try_read_busy: u64,
    /// Shared-list touches that fell back to `LayoutLock::write`.
    pub shared_fallback_write: u64,
}
/// Reads `(counter_hz, per_cpu_stats)` from every CPU's [`TraceRing`].
pub fn lock_stats(ram: &GuestRam, record: &BootRecord) -> (u64, Vec<CpuLockStats>) {
    let mut per_cpu = Vec::new();
    for (_, ring) in one_each::<TraceRing>(ram, record.trace, record.cpus) {
        let s = &ring.stats;
        let mut locks = [LockStatSnapshot::default(); carrick_wire::LOCK_KINDS];
        for (dst, src) in locks.iter_mut().zip(&s.locks) {
            *dst = LockStatSnapshot {
                holds: src.holds.load(Relaxed),
                wait_ticks: src.wait_ticks.load(Relaxed),
                hold_ticks: src.hold_ticks.load(Relaxed),
                max_wait: src.max_wait.load(Relaxed),
            };
        }
        per_cpu.push(CpuLockStats {
            locks,
            clear_count: s.clear_count.load(Relaxed),
            clear_ticks: s.clear_ticks.load(Relaxed),
            fault_count: s.fault_count.load(Relaxed),
            fault_ticks: s.fault_ticks.load(Relaxed),
            flush_count: s.flush_count.load(Relaxed),
            flush_ticks: s.flush_ticks.load(Relaxed),
            shared_ok: s.shared_ok.load(Relaxed),
            shared_lost_cas: s.shared_lost_cas.load(Relaxed),
            shared_try_read_busy: s.shared_try_read_busy.load(Relaxed),
            shared_fallback_write: s.shared_fallback_write.load(Relaxed),
        });
    }
    (record.counter_hz, per_cpu)
}
/// Only on this measuring branch: how often each type took a piece of the heap, over all CPUs, and the bytes that one asks for.
pub fn piece_kinds(ram: &GuestRam, record: &BootRecord) -> std::collections::BTreeMap<String, (u64, u64)> {
    let mut all = std::collections::BTreeMap::new();
    for (_, ring) in one_each::<TraceRing>(ram, record.trace, record.cpus) {
        for kind in ring.kinds.iter().filter(|kind| kind.key.load(Relaxed) != 0) {
            let name = kind.name.iter().map(|b| b.load(Relaxed)).take_while(|b| *b != 0);
            let name = String::from_utf8_lossy(&name.collect::<Vec<_>>()).into_owned();
            let is_site = name.starts_with('L') && name.contains(".rs:");
            let sum = all.entry(name).or_insert((0, 0));
            sum.0 += kind.taken.load(Relaxed);
            let each = kind.each.load(Relaxed);
            sum.1 = if is_site { sum.1 + each } else { each };
        }
    }
    all
}
/// What a CPU has noted in its [`TraceRing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Noted {
    /// How many notes this CPU made before.
    pub number: u64,
    /// By the machine's one counter.
    pub time: u64,
    /// What has happened.
    pub event: Event,
    /// The low half of the kernel's own number for the thread.
    pub thread: u32,
    /// What it is about. Whoever enters or leaves a program notes where the program is.
    pub about: u64,
    /// The second part of that, if there is one.
    pub and: u64,
}
/// The latest notes of each CPU, the oldest first. Good at any time. A CPU that goes on writes over its oldest ones, so those that it
/// may have reached meanwhile are left out.
///
/// # Panics
/// As for [`crashes`].
pub fn trace(ram: &GuestRam, record: &BootRecord) -> Vec<Vec<Noted>> {
    let all = one_each::<TraceRing>(ram, record.trace, record.cpus);
    all.map(|(_, ring)| latest(ring)).collect()
}
fn latest(ring: &TraceRing) -> Vec<Noted> {
    /// We may see a note before we see that `next` has gone up, because a CPU's stores may become visible in another order. No
    /// CPU has as many of them on their way as these notes have.
    const EARLY: u64 = 128;
    let all = ring.entries.len() as u64;
    let next = ring.next.load(Acquire);
    let note = |number: u64| {
        let entry = ring.entries.get(index(number.checked_rem(all)?))?;
        Some(Noted {
            number,
            time: entry.time.load(Relaxed),
            event: Event::of(entry.event.load(Relaxed))?,
            thread: entry.thread.load(Relaxed),
            about: entry.a.load(Relaxed),
            and: entry.b.load(Relaxed),
        })
    };
    let mut notes: Vec<_> = (next.saturating_sub(all)..next).filter_map(note).collect();
    // What we have read was there before this says how far the CPU has come.
    fence(Acquire);
    let reached = ring.next.load(Relaxed).saturating_add(EARLY);
    if !wrong!(OldNotesCount) {
        notes.retain(|noted| noted.number.saturating_add(all) > reached)
    }
    notes
}
/// What a guest has written into `text`, if it wrote the length last. Anything goes, so it may come out
/// cut short or with replacement characters, but never as an error.
pub fn said(len: &AtomicU32, text: &[AtomicU8]) -> String {
    let len = index(len.load(Acquire).into());
    let raw: Vec<u8> = text.iter().take(len).map(|b| b.load(Relaxed)).collect();
    String::from_utf8_lossy(&raw).into_owned()
}

/// What the loader placed for each CPU, side by side from `first` on.
fn one_each<'a, T: Atomics + 'a>(
    ram: &'a GuestRam,
    first: u64,
    cpus: u32,
) -> impl Iterator<Item = (CpuId, &'a T)> {
    const OURS: &str = "the loader placed them in this RAM";
    let len = u64::from(cpus).checked_mul(size_of::<T>() as u64);
    let len = len.expect(OURS);
    let all = ram.bytes(Gpa(first), len).expect(OURS);
    let places = (0..index(len)).step_by(size_of::<T>());
    let each = places.map(move |at| all.view(at).expect(OURS));
    (0..).map(CpuId).zip(each)
}
