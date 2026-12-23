//! Flush tests: parked-CPU skipping (x86-64 KVM) and two-page poison checking (every CPU).
use crate::support::*;
use carrick_arch::*;
use carrick_wire::Racy;
use core::{
    ptr::{NonNull, null_mut},
    sync::atomic::AtomicPtr,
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
                match A::enter_user(&mut regs) {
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
/// Where each reader copies to.
static WAIT_COPIES: [AtomicPtr<u8>; carrick_wire::MAX_CPUS] =
    [const { AtomicPtr::new(null_mut()) }; carrick_wire::MAX_CPUS];
/// The pages that go are all the same frame. With this many, a copy of them takes longer than the first CPU needs to
/// notice it and to flush. On an Apple M4 a single one was never cut short (#4609).
const WAIT_GOES: usize = 8;
const WAIT_ALL: usize = (1 + WAIT_GOES) * PAGE;

#[repr(C, align(64))]
struct SeqCell(AtomicU64);
/// Even = outside `read_user`, odd = inside `read_user`. One cache line per reader avoids false
/// sharing on high CPU counts.
static WAIT_SEQS: [SeqCell; carrick_wire::MAX_CPUS] =
    [const { SeqCell(AtomicU64::new(0)) }; carrick_wire::MAX_CPUS];
static WAIT_SNAP: [AtomicU64; carrick_wire::MAX_CPUS] =
    [const { AtomicU64::new(0) }; carrick_wire::MAX_CPUS];
/// How far each reader was once the pages were there.
static WAIT_THERE: [AtomicU64; carrick_wire::MAX_CPUS] =
    [const { AtomicU64::new(0) }; carrick_wire::MAX_CPUS];

/// The first word that this reader gets from the pages that go. All zero until it does.
fn first_that_goes(reader: usize) -> &'static AtomicU64 {
    let copy = WAIT_COPIES[reader].load(Acquire);
    // SAFETY: the reader has left it there before it was ready, and nobody frees it. Everybody writes there by whole
    // atomic words, or in the CPU layer's own copy.
    unsafe { &*copy.add(PAGE).cast() }
}
fn fill_frame(frame: Frame, word: u64) {
    // SAFETY: frame holds PAGE bytes and all accesses here are atomic u64 words.
    let words = unsafe { A::window(frame).cast::<[AtomicU64; PAGE / 8]>().as_ref() };
    for slot in words {
        slot.store(word, Relaxed);
    }
    core::sync::atomic::fence(Release);
}

/// The others copy a page that stays and then [`WAIT_GOES`] pages of one frame, again and again. The first CPU unmaps
/// those, flushes and poisons the frame. Nobody gets them back until every copy that had begun is over, or a late read
/// of the old frame could find the new one (#4422, #4457).
///
/// In each round it unmaps them once somebody has copied all of them, and is in the middle of them again: the first
/// word from there is in its copy. So that CPU remembers each page, and goes on until the flush, unless it's very
/// quick. `out[2]` says how many copies ended in the middle of a page: the flush took it from under them. At a page's
/// end, a copy may just find that the next one is gone or not there yet.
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
            goes.iter()
                .for_each(|pte| pte.store(Pte::encode(what), Release))
        };
        map(Entry::Page(frames[0], RO));
        A::publish_entries();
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
        let readers = cx.cpus as usize;
        for round in 0..rounds {
            let old = frames[(round & 1) as usize];
            let new = frames[((round + 1) & 1) as usize];
            fill_frame(new, GOOD_WORD);
            loop {
                let mut in_the_middle = false;
                for id in 1..readers {
                    let s = WAIT_SEQS[id].0.load(SeqCst);
                    WAIT_SNAP[id].store(s, Relaxed);
                    // A copy that began later than that is over, and this is another one.
                    let remembers_all = s > WAIT_THERE[id].load(Relaxed) + 3;
                    // It clears this word before each copy, and says after that that it has begun.
                    let begun = s & 1 == 1 && first_that_goes(id).load(Acquire) != 0;
                    in_the_middle |= remembers_all && begun;
                }
                if in_the_middle {
                    break;
                }
                core::hint::spin_loop();
            }
            map(Entry::Absent);
            A::flush(space.root(), range).wait();
            // Poison immediately after `wait()` returns: any reader still using a stale TLB entry
            // for `old` sees `0xaa` instead of `0x55`. Hold the pages absent until every in-flight
            // reader exits `read_user` so remapping `new` cannot hide a late read of `old`.
            fill_frame(old, POISON_WORD);
            for id in 1..readers {
                let before = WAIT_SNAP[id].load(Relaxed);
                if before & 1 == 1 {
                    while WAIT_SEQS[id].0.load(Acquire) == before {
                        core::hint::spin_loop();
                    }
                }
            }
            map(Entry::Page(new, RO));
            A::publish_entries();
            for id in 1..readers {
                WAIT_THERE[id].store(WAIT_SEQS[id].0.load(SeqCst), Relaxed);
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
        // A stack has no room for it (rule STACK).
        let buf = new_bytes(WAIT_ALL);
        let there = NonNull::new(buf).expect("the window isn't at zero");
        // SAFETY: nobody frees it, and only this CPU has it.
        let copy = unsafe { Racy::new(there, WAIT_ALL) };
        let seq = &WAIT_SEQS[cx.cpu.0 as usize].0;
        WAIT_COPIES[cx.cpu.0 as usize].store(buf, Release);
        let first = first_that_goes(cx.cpu.0 as usize);
        let (mut full_reads, mut cut) = (0u64, 0u64);
        WAIT_READY.fetch_add(1, AcqRel);
        while WAIT_STOP.load(Acquire) == 0 {
            cx.follow_first();
            let before = seq.load(Relaxed);
            first.store(0, Relaxed);
            seq.store(before + 1, SeqCst);
            // SAFETY: as many bytes from there on are in the user half, and `buf` has room for them.
            let left = unsafe { A::read_user(buf, user(WAIT_VA_FIRST), WAIT_ALL) };
            seq.store(before + 2, SeqCst);
            let copied = WAIT_ALL - left;
            if copied > PAGE {
                full_reads += 1;
                cut += u64::from(left % PAGE != 0);
                for i in 0..(copied - PAGE) / 8 {
                    let word = copy.view::<AtomicU64>(PAGE + i * 8).unwrap().load(Relaxed);
                    assert_eq!(
                        word, GOOD_WORD,
                        "cpu {}: saw stale word {word:#x}, word {i} of the pages that go (left={left})",
                        cx.cpu.0
                    );
                }
                if copied & 7 != 0 {
                    let byte: u8 = copy.read(copied - 1).unwrap();
                    assert_eq!(
                        byte, GOOD_BYTE,
                        "cpu {}: saw stale byte {byte:#x} at the end (left={left})",
                        cx.cpu.0
                    );
                }
            }
        }
        cx.shared.out[1].fetch_add(full_reads, Relaxed);
        cx.shared.out[2].fetch_add(cut, Relaxed);
        cx.record_done(rounds);
        WAIT_READERS_DONE.fetch_add(1, AcqRel);
    }
}
