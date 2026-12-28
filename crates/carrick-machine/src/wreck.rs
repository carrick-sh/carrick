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
/// Only on this measuring branch: where the name is and how long, whether it's the one lock, holds, those that waited, time held, time waited.
pub fn holds(ram: &GuestRam, record: &BootRecord) -> Vec<[u64; 7]> {
    let all = one_each::<TraceRing>(ram, record.trace, record.cpus);
    all.flat_map(|(_, ring)| ring.entries.chunks(2))
        .filter_map(|two| {
            let [one, two] = two else { return None };
            let [name, many] = [&one.a, &one.b].map(|n| n.load(Relaxed));
            (many > 0).then(|| {
                [
                    name,
                    one.thread.load(Relaxed).into(),
                    two.thread.load(Relaxed).into(),
                    many,
                    two.a.load(Relaxed),
                    one.time.load(Relaxed),
                    two.b.load(Relaxed),
                ]
            })
        })
        .collect()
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
