//! Flush tests: parked-CPU skipping (x86-64 KVM) and two-page poison checking (every CPU).
use crate::support::*;
use carrick_arch::*;
use carrick_wire::Racy;
use core::{
    ptr::{NonNull, null_mut},
    sync::atomic::{AtomicPtr, fence},
};

#[cfg(target_arch = "x86_64")]
mod imp {
    use super::*;

    const CODE: u64 = 0x40_0000;
    const WINDOW: u64 = 0x40_1000;
    const STATUS: u64 = 0x40_2000;
    const READ_ONLY: Rights = Rights {
        write: false,
        execute: false,
    };
    const DATA: Rights = Rights {
        write: true,
        execute: false,
    };

    static SPACE: AtomicU64 = AtomicU64::new(0);
    static READER_READY: AtomicU64 = AtomicU64::new(0);
    static READER_DONE: AtomicU64 = AtomicU64::new(0);

    fn status_words(frame: Frame) -> &'static [AtomicU64; 4] {
        // SAFETY: zeroed frame used only as four atomics.
        unsafe { A::window(frame).cast().as_ref() }
    }
    fn first_word(frame: Frame) -> &'static AtomicU64 {
        // SAFETY: zeroed frame whose first word is updated atomically.
        unsafe { A::window(frame).cast().as_ref() }
    }

    pub fn run(cx: &mut Cx, wait_parked: bool, ask_host: bool) {
        assert!(cx.cpus >= 2, "needs at least two CPUs");
        if wait_parked && !programs::host_flushes_parked() {
            // Host does not advertise parked-CPU flushing; signal this via out[0] = 0.
            if cx.cpu == FIRST {
                cx.shared.out[0].store(0, Relaxed);
            }
            return;
        }
        if cx.cpu == FIRST {
            let space = Space::new();
            let status = new_frame();
            let frames = [new_frame(), new_frame()];
            space.map_code(CODE, programs::flush_reader(), 1);
            space.map(WINDOW, frames[0], READ_ONLY);
            space.map(STATUS, status, DATA);
            let shared = new_bytes(size_of::<Space>()).cast::<Space>();
            // SAFETY: fresh memory of its own, which nobody frees.
            unsafe { shared.write(space) };
            // SAFETY: just initialized and lives forever.
            let space = unsafe { &*shared };
            SPACE.store(shared as u64, Release);
            while READER_READY.load(Acquire) == 0 {
                core::hint::spin_loop();
            }
            // Wait until the reader has executed at least once so WINDOW is in its TLB.
            let words = status_words(status);
            while words[2].load(Acquire) == 0 {
                core::hint::spin_loop();
            }
            let peer = CpuId(1);
            let before_skipped = programs::skipped_parked();
            let rounds = cx.rounds() as u64;
            let (mut g, mut fair) = (0u64, 0u64);
            while if wait_parked {
                g < rounds
            } else {
                fair < rounds
            } {
                g += 1;
                if wait_parked {
                    while programs::is_parked(peer) {
                        core::hint::spin_loop();
                    }
                    while !programs::is_parked(peer) {
                        core::hint::spin_loop();
                    }
                }
                let rv0 = programs::steal_version(peer);
                let reads0 = words[2].load(SeqCst);
                let frame = frames[(g & 1) as usize];
                first_word(frame).store(g, SeqCst);
                space.unmap(WINDOW);
                if ask_host {
                    space.flush_page(WINDOW);
                } else {
                    programs::flush_local_only(VaRange {
                        start: user(WINDOW),
                        pages: Pages(1),
                    });
                }
                space.map(WINDOW, frame, READ_ONLY);
                words[0].store(g, SeqCst);
                if !wait_parked {
                    cx.spin(1000);
                }
                let reads1 = words[2].load(SeqCst);
                let rv1 = programs::steal_version(peer);
                if rv0 & 1 == 0 && rv0 == rv1 && reads1 > reads0 {
                    fair += 1;
                }
                cx.record_done(if wait_parked { g } else { fair } as u32);
            }
            words[3].store(1, SeqCst);
            while READER_DONE.load(Acquire) == 0 {
                core::hint::spin_loop();
            }
            cx.shared.out[0].store(rounds, Relaxed);
            cx.shared.out[1].store(words[1].load(Relaxed), Relaxed);
            cx.shared.out[2].store(words[2].load(Relaxed), Relaxed);
            cx.shared.out[3].store(
                programs::skipped_parked().saturating_sub(before_skipped),
                Relaxed,
            );
            cx.shared.out[4].store(fair, Relaxed);
            cx.shared.out[5].store(g, Relaxed);
        } else if cx.cpu == CpuId(1) {
            let space = loop {
                let addr = SPACE.load(Acquire);
                if addr != 0 {
                    // SAFETY: CPU 0 initialized `Space` before publishing `SPACE`.
                    break unsafe { &*(addr as *const Space) };
                }
                core::hint::spin_loop();
            };
            space.activate();
            let mut regs = Regs::start(user(CODE), user(0));
            regs.rdi = WINDOW;
            regs.rsi = STATUS;
            // It counts nothing while its program runs. The first CPU waits until it's back.
            cx.record_done(cx.rounds());
            READER_READY.store(1, Release);
            loop {
                match A::enter_user(&mut regs).trap {
                    Trap::Pending => {
                        A::cpu().pending.swap(0, SeqCst);
                    }
                    Trap::PageFault { va, .. } if va.get() == WINDOW => {}
                    Trap::Syscall { .. } => break,
                    other @ (Trap::PageFault { .. } | Trap::Fault(_)) => {
                        panic!("unexpected trap in flush_reader: {other:?}")
                    }
                }
            }
            READER_DONE.store(1, Release);
        } else {
            cx.record_done(cx.rounds());
        }
    }
}

pub fn flushed(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::run(cx, true, true);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}

pub fn control_not_flushed(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::run(cx, true, false);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}

pub fn control_unparked_not_flushed(cx: &mut Cx) {
    #[cfg(target_arch = "x86_64")]
    imp::run(cx, false, false);
    #[cfg(not(target_arch = "x86_64"))]
    let _ = cx;
}

const WAIT_VA_FIRST: u64 = 0x52_0000_0000;
const WAIT_VA_SECOND: u64 = 0x52_0000_1000;
const GOOD_BYTE: u8 = 0x55;
const GOOD_WORD: u64 = 0x5555_5555_5555_5555;
const POISON_WORD: u64 = 0xaaaa_aaaa_aaaa_aaaa;
const FIRST_WORD: u64 = 0x1111_1111_1111_1111;
const RO: Rights = Rights {
    write: false,
    execute: false,
};

static WAIT_SPACE: AtomicU64 = AtomicU64::new(0);
static WAIT_READY: AtomicU32 = AtomicU32::new(0);
static WAIT_STOP: AtomicU32 = AtomicU32::new(0);
static WAIT_READERS_DONE: AtomicU32 = AtomicU32::new(0);
/// Where each reader's first copy goes.
static WAIT_COPIES: [AtomicPtr<u8>; carrick_wire::MAX_CPUS] =
    [const { AtomicPtr::new(null_mut()) }; carrick_wire::MAX_CPUS];
/// The pages that go are all the same frame. There are this many so that a reader spends its time in the middle of them, and
/// little of it between two copies.
const WAIT_GOES: usize = 8;
const WAIT_ALL: usize = (1 + WAIT_GOES) * PAGE;

#[repr(C, align(64))]
struct SeqCell(AtomicU64);
/// Odd while this reader copies, one copy after the other, and even while it looks at what it has got. One cache line per
/// reader avoids false sharing on high CPU counts.
static WAIT_SEQS: [SeqCell; carrick_wire::MAX_CPUS] =
    [const { SeqCell(AtomicU64::new(0)) }; carrick_wire::MAX_CPUS];
static WAIT_SNAP: [AtomicU64; carrick_wire::MAX_CPUS] =
    [const { AtomicU64::new(0) }; carrick_wire::MAX_CPUS];
/// What [`WAIT_SEQS`] says of a reader. Each time it begins to copy, that's another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CopyNr(u64);
impl CopyNr {
    fn of(reader: usize) -> CopyNr {
        CopyNr(WAIT_SEQS[reader].0.load(SeqCst))
    }
    fn copies(self) -> bool {
        self.0 & 1 == 1
    }
}

/// The first word that this reader gets from the pages that go. Zero until it does.
fn first_that_goes(reader: usize) -> &'static AtomicU64 {
    let copy = WAIT_COPIES[reader].load(Acquire);
    // SAFETY: the reader has left it there before it was ready, and nobody frees it. Everybody writes there by whole
    // atomic words, or in the CPU layer's own copy.
    unsafe { &*copy.add(PAGE).cast() }
}
/// Whether this reader copies the pages that go, and has got something from them. Then it goes on until they have gone.
///
/// The number alone doesn't say what a reader has got, and the word doesn't say in which copies. The reader can go on to its
/// next ones between two looks, and then the word isn't of the number (#4979). So the number has to be the same before and
/// after. A test puts something in between with `meanwhile`.
fn has_some(reader: usize, meanwhile: impl FnOnce(CopyNr)) -> Option<CopyNr> {
    let nr = CopyNr::of(reader);
    meanwhile(nr);
    let has = first_that_goes(reader).load(Acquire) != 0;
    let is_still = carrick_bare::an_old_number_will_do() || CopyNr::of(reader) == nr;
    (nr.copies() && has && is_still).then_some(nr)
}
fn fill_frame(frame: Frame, word: u64) {
    // SAFETY: frame holds PAGE bytes and all accesses here are atomic u64 words.
    let words = unsafe { A::window(frame).cast::<[AtomicU64; PAGE / 8]>().as_ref() };
    for slot in words {
        slot.store(word, Relaxed);
    }
    fence(Release);
}

/// The others copy a page that stays and then [`WAIT_GOES`] pages of one frame. The first CPU unmaps those, flushes and
/// poisons the frame. Nobody gets them back until every copy that had begun is over, or a late read of the old frame could
/// find the new one (#4422, #4457).
///
/// A reader that has begun copies again and again, and only stops once the pages have gone. In each round the first CPU waits
/// until each reader has got something from there, and so remembers the first of the pages. So every flush meets every reader at
/// it, however fast either of them is. With one copy at a time, all of them were over before the interrupt came (#4949).
///
/// Before the first round, a reader goes on to its next copies just as the first CPU asks what it's doing.
///
/// `out[1]` says how often a reader had something from the pages as they went, and `out[2]` how many copies ended in the
/// middle of a page: the flush took it from under them.
pub fn waits_for_readers(cx: &mut Cx) {
    assert!(
        cx.cpus >= 2,
        "flush_waits_for_readers needs at least 2 CPUs"
    );
    let rounds = cx.rounds();
    if cx.cpu == FIRST {
        let space = Space::new();
        let first = new_frame();
        let frames = [new_frame(), new_frame()];
        fill_frame(first, FIRST_WORD);
        fill_frame(frames[0], GOOD_WORD);
        fill_frame(frames[1], GOOD_WORD);
        space.map(WAIT_VA_FIRST, first, RO);
        let goes: [_; WAIT_GOES] =
            core::array::from_fn(|n| space.entry(user(WAIT_VA_SECOND + (n * PAGE) as u64)));
        let map = |what: Entry| {
            // The first page comes last. So whoever finds that one finds them all.
            goes.iter()
                .rev()
                .for_each(|pte| pte.store(Pte::encode(what), Release))
        };
        // The tables are there now, and the pages aren't yet.
        let shared = new_bytes(size_of::<Space>()).cast::<Space>();
        // SAFETY: fresh memory of its own, which nobody frees.
        unsafe { shared.write(space) };
        // SAFETY: just initialized and lives forever.
        let space = unsafe { &*shared };
        WAIT_SPACE.store(shared as u64, Release);
        space.activate();
        while WAIT_READY.load(Acquire) < cx.cpus - 1 {
            core::hint::spin_loop();
        }
        let range = VaRange {
            start: user(WAIT_VA_SECOND),
            pages: Pages(WAIT_GOES),
        };
        let cpus = cx.cpus as usize;
        // Each reader, and where its number stands while the first CPU waits for it.
        let readers = || WAIT_SNAP.iter().enumerate().take(cpus).skip(1);
        let mut has_gone_on = false;
        while !has_gone_on {
            let has = has_some(1, |nr| {
                if !nr.copies() {
                    return;
                }
                // It gets nothing, so these copies end by themselves.
                while CopyNr::of(1) == nr {
                    core::hint::spin_loop();
                }
                map(Entry::Page(frames[0], RO));
                A::publish_entries();
                while first_that_goes(1).load(Acquire) == 0 {
                    core::hint::spin_loop();
                }
                has_gone_on = true
            });
            assert_eq!(has, None, "a reader has gone on, and its old copies count");
        }
        for round in 0..rounds {
            let old = frames[(round & 1) as usize];
            let new = frames[((round + 1) & 1) as usize];
            fill_frame(new, GOOD_WORD);
            loop {
                let mut all_copy = true;
                for (id, now) in readers() {
                    match has_some(id, |_| ()) {
                        Some(CopyNr(nr)) => now.store(nr, Relaxed),
                        None => all_copy = false,
                    }
                }
                if all_copy {
                    break;
                }
                core::hint::spin_loop();
            }
            map(Entry::Absent);
            A::flush(space.root(), range).wait();
            // Poison immediately after `wait()` returns: any reader still using a stale TLB entry
            // for `old` sees `0xaa` instead of `0x55`. Hold the pages absent until every in-flight
            // reader has stopped copying, so remapping `new` cannot hide a late read of `old`.
            fill_frame(old, POISON_WORD);
            for (id, then) in readers() {
                let its_copies = CopyNr(then.load(Relaxed));
                while CopyNr::of(id) == its_copies {
                    core::hint::spin_loop();
                }
            }
            // After the last round they stay away, or a reader that had begun would never stop.
            if round + 1 < rounds {
                map(Entry::Page(new, RO));
                A::publish_entries();
            }
            cx.shared.out[0].store(u64::from(round + 1), Relaxed);
            cx.record_done(round + 1);
        }
        WAIT_STOP.store(1, Release);
        while WAIT_READERS_DONE.load(Acquire) < cx.cpus - 1 {
            core::hint::spin_loop();
        }
    } else {
        let space = loop {
            let addr = WAIT_SPACE.load(Acquire);
            if addr != 0 {
                // SAFETY: CPU 0 initialized `Space` before publishing `WAIT_SPACE`.
                break unsafe { &*(addr as *const Space) };
            }
            core::hint::spin_loop();
        };
        space.activate();
        // A stack has no room for them (rule STACK).
        let bufs = [new_bytes(WAIT_ALL), new_bytes(WAIT_ALL)];
        let copies = bufs.map(|buf| {
            let there = NonNull::new(buf).expect("the window isn't at zero");
            // SAFETY: nobody frees it, and only this CPU has it.
            unsafe { Racy::new(there, WAIT_ALL) }
        });
        let word_of = |copy: usize, at: usize| {
            let word = copies[copy].view::<AtomicU64>(at).unwrap();
            word.load(Relaxed)
        };
        let is_good = |copy: usize, copied: usize| {
            for at in (PAGE..copied & !7).step_by(8) {
                let word = word_of(copy, at);
                assert_eq!(
                    word, GOOD_WORD,
                    "cpu {}: saw stale word {word:#x}, {at} bytes into a copy of {copied}",
                    cx.cpu.0
                );
            }
            if copied > PAGE && copied & 7 != 0 {
                let byte: u8 = copies[copy].read(copied - 1).unwrap();
                assert_eq!(
                    byte, GOOD_BYTE,
                    "cpu {}: saw stale byte {byte:#x} at the end of {copied}",
                    cx.cpu.0
                );
            }
        };
        let seq = &WAIT_SEQS[cx.cpu.0 as usize].0;
        WAIT_COPIES[cx.cpu.0 as usize].store(bufs[0], Release);
        let first = first_that_goes(cx.cpu.0 as usize);
        let (mut met, mut cut) = (0u64, 0u64);
        WAIT_READY.fetch_add(1, AcqRel);
        while WAIT_STOP.load(Acquire) == 0 {
            cx.follow_first();
            let before = seq.load(Relaxed);
            first.store(0, Relaxed);
            seq.store(before + 1, SeqCst);
            // Whoever sees a word of these copies sees their number too.
            fence(Release);
            let mut whole = 0usize;
            let copied = loop {
                // SAFETY: as many bytes from there on are in the user half, and `bufs` has room for them.
                let left = unsafe { A::read_user(bufs[whole % 2], user(WAIT_VA_FIRST), WAIT_ALL) };
                // A page that should have gone may never go. Then its poison is here.
                if left != 0 || word_of(whole % 2, WAIT_ALL - 8) != GOOD_WORD {
                    break WAIT_ALL - left;
                }
                whole += 1;
                cx.follow_first();
            };
            seq.store(before + 2, SeqCst);
            // The poison stays until this CPU has stopped. So if a copy had some, each whole one after it has some too, and it's
            // enough to look at the last whole one, and at what has come after that.
            if whole > 0 {
                is_good((whole - 1) % 2, WAIT_ALL)
            }
            is_good(whole % 2, copied);
            met += u64::from(whole > 0 || copied > PAGE);
            cut += u64::from(copied % PAGE != 0);
        }
        cx.shared.out[1].fetch_add(met, Relaxed);
        cx.shared.out[2].fetch_add(cut, Relaxed);
        cx.record_done(rounds);
        WAIT_READERS_DONE.fetch_add(1, AcqRel);
    }
}
