//! What a machine leaves behind: how its kernel died, and what it had counted.
use crate::{CpuId, Gpa, GuestRam, Stand};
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
    /// If somebody gave up on it: what everybody waited for at that moment.
    pub stood: Option<Stand>,
    /// The machine ended without these: whoever ended it had no more time for them. Each one's thread is in the host's kernel, and nobody
    /// can call it back from there. It may wait for a disk that doesn't answer.
    ///
    /// None of them runs anything of the guest any more. But until the host lets go, the threads of all CPUs stay, and so do the machine's
    /// memory and its place at the hypervisor.
    pub left_behind: Vec<CpuId>,
}
impl fmt::Display for Wreck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.why)?;
        for crash in &self.crashes {
            write!(f, "\n{crash}")?;
        }
        for cpu in &self.left_behind {
            write!(
                f,
                "\ncpu {} hasn't left: its thread is still in the host, and until it comes back the machine keeps its memory",
                cpu.0
            )?;
        }
        if let Some(stood) = &self.stood {
            write!(f, "\n{stood}")?;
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
/// One place in a [`TraceRing`], as it was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// A note as our kernel makes them.
    Known(Noted),
    /// Its event is none of ours, so nobody knows what the rest of it means.
    Strange {
        /// How many notes this CPU made before.
        number: u64,
        /// What stands there for an [`Event`].
        ///
        /// Bare: it names none.
        event: u32,
    },
}
impl Note {
    /// How many notes this CPU made before.
    ///
    /// Bare: a count, as in [`Noted`].
    pub fn number(&self) -> u64 {
        match self {
            Note::Known(Noted { number, .. }) | Note::Strange { number, .. } => *number,
        }
    }
    /// Nothing, if its event is none of ours.
    pub fn known(&self) -> Option<&Noted> {
        match self {
            Note::Known(noted) => Some(noted),
            Note::Strange { .. } => None,
        }
    }
}
/// What a look at a CPU's [`TraceRing`] has found.
#[derive(Clone, Debug)]
pub struct RingRead {
    /// How many notes the CPU had made when we were through. If there are more of them than the last one in `notes` says, it went on
    /// meanwhile. If there are none in `notes`, it either never made one, or it went on too fast.
    ///
    /// Bare: a count.
    pub made: u64,
    /// The latest ones that it can't have written over while we read, the oldest first. None is missing between two of them.
    pub notes: Vec<Note>,
}
/// What each CPU's ring says, and what it doesn't. Good at any time.
///
/// # Panics
/// As for [`crashes`].
pub fn rings(ram: &GuestRam, record: &BootRecord) -> Vec<RingRead> {
    let all = one_each::<TraceRing>(ram, record.trace, record.cpus);
    all.map(|(_, ring)| latest(ring)).collect()
}
/// The latest notes of each CPU, the oldest first. Good at any time. A CPU that goes on writes over its oldest ones, so those that it
/// may have reached meanwhile are left out. So are those that nobody understands. [`rings`] tells what is missing.
///
/// # Panics
/// As for [`crashes`].
pub fn trace(ram: &GuestRam, record: &BootRecord) -> Vec<Vec<Noted>> {
    let all = rings(ram, record).into_iter();
    all.map(|ring| ring.notes.iter().filter_map(Note::known).copied().collect())
        .collect()
}
fn latest(ring: &TraceRing) -> RingRead {
    latest_while(ring, || {})
}
/// `meanwhile` happens between the look at the notes and the second look at how many there are.
fn latest_while(ring: &TraceRing, meanwhile: impl FnOnce()) -> RingRead {
    /// We may see a note before we see that `next` has gone up, because a CPU's stores may become visible in another order. No
    /// CPU has as many of them on their way as these notes have.
    const EARLY: u64 = 128;
    let all = ring.entries.len() as u64;
    let next = ring.next.load(Acquire);
    let note = |number: u64| {
        let entry = ring.entries.get(index(number.checked_rem(all)?))?;
        let event = entry.event.load(Relaxed);
        let Some(known) = Event::of(event) else {
            return (!wrong!(AStrangeNoteIsSkipped)).then_some(Note::Strange { number, event });
        };
        Some(Note::Known(Noted {
            number,
            time: entry.time.load(Relaxed),
            event: known,
            thread: entry.thread.load(Relaxed),
            about: entry.a.load(Relaxed),
            and: entry.b.load(Relaxed),
        }))
    };
    let mut notes: Vec<_> = (next.saturating_sub(all)..next).filter_map(note).collect();
    meanwhile();
    // What we have read was there before this says how far the CPU has come.
    fence(Acquire);
    let mut made = ring.next.load(Relaxed);
    let reached = made.saturating_add(EARLY);
    if !wrong!(OldNotesCount) {
        notes.retain(|note| note.number().saturating_add(all) > reached)
    }
    if notes.is_empty() && wrong!(AFastCpuDidNothing) {
        made = 0
    }
    if wrong!(NobodySawItGoOn) {
        made = next
    }
    RingRead { made, notes }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RAM_BASE;

    fn note(ring: &TraceRing, numbers: std::ops::Range<u64>) {
        for number in numbers {
            let entry = &ring.entries[number as usize % ring.entries.len()];
            entry.event.store(Event::EnterUser as u32, Relaxed);
            ring.next.store(number + 1, Release);
        }
    }
    /// The CPU makes notes just while somebody reads them.
    #[test]
    fn a_cpu_that_goes_on_is_seen() {
        let ram = GuestRam::new(RAM_BASE, 2 << 20).unwrap();
        let all = ram.bytes(RAM_BASE, size_of::<TraceRing>() as u64).unwrap();
        let ring: &TraceRing = all.view(0).unwrap();
        let numbers = |read: &RingRead| read.notes.iter().map(Note::number).collect::<Vec<_>>();
        note(ring, 0..3);
        let read = latest_while(ring, || note(ring, 3..5));
        assert_eq!(numbers(&read), [0, 1, 2]);
        assert_eq!(read.made, 5, "it made two more while we read");
        // Once round the ring. So nobody knows whether what we read was whole.
        let round = ring.entries.len() as u64;
        let read = latest_while(ring, || note(ring, 5..5 + round));
        assert_eq!(numbers(&read), []);
        assert_eq!(read.made, 5 + round, "it made a whole round while we read");
    }
}
