//! The fake CPU's page tables, what it remembers of them, and its programs.
use carrick_arch::*;
use carrick_ladder::{
    alone::{alone, stops},
    fake_cpu::{Fake, FakeCpu, FakePte, FakeRegs, FakeRoot, Setup, Step},
    one_each::own_errands,
};
use carrick_mem::Sys;
use carrick_sync::{At, Top};
use carrick_wire::Racy;
use std::{
    mem,
    sync::{
        Barrier, Mutex, OnceLock,
        atomic::{AtomicU32, AtomicU64, Ordering::SeqCst},
    },
};

const fn setup(cpus: u32) -> Setup {
    Setup {
        cpus,
        ram: 2 << 20,
        drain: own_errands,
    }
}
const READ: Rights = Rights {
    write: false,
    execute: false,
};
const WRITE: Rights = Rights {
    write: true,
    ..READ
};
const RUN: Rights = Rights {
    execute: true,
    ..READ
};
fn va(at: u64) -> UserVa {
    UserVa::new(at).expect("a program's address")
}
/// For ever, and zeroed.
fn frame(at: &mut At<'_, Top>) -> Frame {
    let frame = Fake::memory().frames.take(at).expect("room for a few");
    let number = frame.frame();
    mem::forget(frame);
    number
}
/// All that a page has.
fn page(frame: Frame) -> Racy<'static> {
    // SAFETY: nobody gives it back, and nobody has a reference to plain bytes in it.
    unsafe { Racy::new(FakeCpu::window(frame), PAGE) }
}

/// A space with tables that the test writes by hand. `carrick-mem` has tests of its own.
struct Space {
    root: FakeRoot,
    first: Frame,
}
impl Space {
    fn new(at: &mut At<'_, Top>) -> Space {
        let first = frame(at);
        // SAFETY: zeroed, ours, and there for ever.
        let root = unsafe { FakeCpu::new_root(first) };
        Space { root, first }
    }
    fn activate(&self) {
        // SAFETY: the tables are there for ever, and the tests keep the root.
        unsafe { FakeCpu::activate(&self.root) }
    }
    /// Without a flush.
    fn map(&self, at: &mut At<'_, Top>, va: UserVa, to: Entry) {
        let mut table = self.first;
        for level in [3, 2, 1, 0] {
            let n = va.get() as usize / PAGE / 512_usize.pow(level) % 512;
            let entry = page(table).view::<AtomicU64>(n * 8).expect("an entry");
            if level == 0 {
                return entry.store(FakePte::encode(to), SeqCst);
            }
            table = match FakePte::decode(entry.load(SeqCst)) {
                Entry::Table(next) => next,
                Entry::Absent => {
                    let next = frame(at);
                    entry.store(FakePte::encode(Entry::Table(next)), SeqCst);
                    next
                }
                Entry::Page(..) => unreachable!("no test maps one there"),
            }
        }
    }
    fn flush(&self, va: UserVa) {
        self.start_flush(va).wait()
    }
    fn start_flush(&self, start: UserVa) -> impl Flush {
        let pages = Pages(1);
        FakeCpu::flush(&self.root, VaRange { start, pages })
    }
}
fn load(at: UserVa) -> Result<u32, Refused> {
    FakeCpu::user_u32(at, UserOp::Load)
}

/// Also for as long as a flush has only begun, or was for another page or another space.
#[test]
fn a_stale_translation_is_used_until_the_flush() {
    alone("a_stale_translation_is_used_until_the_flush", || {
        const HERE: u64 = 0x40_0000;
        static SPACE: OnceLock<Space> = OnceLock::new();
        let both = Barrier::new(2);
        Fake::run(setup(2), |cpu, at, _| {
            let (here, behind) = (va(HERE), va(HERE + PAGE as u64));
            // Both CPUs see `now`, after CPU 0 has done `first`.
            let step = |first: &mut dyn FnMut(), now: u32, why: &str| {
                both.wait();
                if cpu == CpuId(0) {
                    first()
                }
                both.wait();
                for at in [here, behind] {
                    assert_eq!(load(at), Ok(now), "CPU {} {why}", cpu.0)
                }
            };
            let [old, new] = [frame(at), frame(at)];
            if cpu == CpuId(0) {
                page(old).copy_from(&[1; PAGE]);
                page(new).copy_from(&[2; PAGE]);
                let space = Space::new(at);
                space.map(at, here, Entry::Page(old, READ));
                space.map(at, behind, Entry::Page(old, READ));
                assert!(SPACE.set(space).is_ok());
            }
            both.wait();
            let space = SPACE.get().expect("CPU 0 made it");
            let other = Space::new(at);
            space.activate();
            let (one, two) = (0x0101_0101, 0x0202_0202);
            step(&mut || (), one, "has something else");
            let mut change = || {
                space.map(at, here, Entry::Page(new, READ));
                space.map(at, behind, Entry::Page(new, READ))
            };
            step(&mut change, one, "forgot the old page by itself");
            step(&mut || other.flush(here), one, "took another space's flush");
            let mut begin = || drop(space.start_flush(here));
            step(&mut begin, one, "flushed before anybody waited");
            both.wait();
            if cpu == CpuId(0) {
                space.flush(here)
            }
            both.wait();
            assert_eq!(load(here), Ok(two), "CPU {} still has the old page", cpu.0);
            assert_eq!(load(behind), Ok(one), "CPU {} flushed too much", cpu.0);
            step(&mut || space.flush(behind), two, "still has the old page");
        });
    })
}

/// A copy that began before the flush is over when `wait` returns. So the old page may be used again.
#[test]
fn nobody_is_left_in_an_old_page() {
    alone("nobody_is_left_in_an_old_page", || {
        const HERE: u64 = 0x1000;
        const ROUNDS: usize = if cfg!(miri) { 20 } else { 20_000 };
        const LEN: usize = if cfg!(miri) { 64 } else { PAGE };
        static SPACE: OnceLock<Space> = OnceLock::new();
        static DONE: AtomicU32 = AtomicU32::new(0);
        let both = Barrier::new(2);
        Fake::run(setup(2), |cpu, at, _| {
            if cpu == CpuId(0) {
                let pages = [frame(at), frame(at)];
                let space = SPACE.get_or_init(|| Space::new(at));
                space.map(at, va(HERE), Entry::Page(pages[0], READ));
                both.wait();
                for round in 0..ROUNDS {
                    let (old, new) = (pages[round % 2], pages[(round + 1) % 2]);
                    page(new).copy_from(&[0; PAGE]);
                    space.map(at, va(HERE), Entry::Page(new, READ));
                    space.flush(va(HERE));
                    page(old).copy_from(&[0xbd; PAGE])
                }
                DONE.store(1, SeqCst)
            } else {
                both.wait();
                SPACE.get().expect("CPU 0 made it").activate();
                let mut bytes = [0; LEN];
                while DONE.load(SeqCst) == 0 {
                    // SAFETY: a page of ours, and in the user half.
                    let left = unsafe { FakeCpu::read_user(bytes.as_mut_ptr(), va(HERE), LEN) };
                    assert_eq!(left, 0);
                    let old = bytes.iter().any(|byte| *byte != 0);
                    assert!(!old, "a copy went on in a page that was gone")
                }
            }
        });
    })
}

#[test]
fn a_copy_stops_at_a_hole() {
    alone("a_copy_stops_at_a_hole", || {
        Fake::run(setup(1), |_, at, _| {
            const START: u64 = 0x7000_0000_1000;
            const LEN: usize = 2 * PAGE;
            let space = Space::new(at);
            let pages = [frame(at), frame(at)];
            // A hole of one page, and one more behind it.
            let behind = START + (LEN + PAGE) as u64;
            for (n, to) in [START, START + PAGE as u64].into_iter().zip(pages) {
                space.map(at, va(n), Entry::Page(to, WRITE))
            }
            let last = frame(at);
            space.map(at, va(behind), Entry::Page(last, WRITE));
            page(last).copy_from(&[0xee; PAGE]);
            space.activate();

            let mut text: Vec<u8> = (0..4 * PAGE).map(|n| (n % 251) as u8 | 1).collect();
            for (skip, len) in [
                (0, LEN),
                (5, 3),
                (4090, 100),
                (3, LEN),
                (8000, 4 * PAGE - 8000),
            ] {
                let (start, fits) = (va(START + skip as u64), len.min(LEN - skip));
                pages.iter().for_each(|n| page(*n).copy_from(&[0; PAGE]));
                // SAFETY: `text` is long enough, and all of it is in the user half.
                let left = unsafe { FakeCpu::write_user(start, text.as_mut_ptr(), len) };
                assert_eq!(left, len - fits, "{skip} {len}: went on behind the hole");
                let mut there = [0; LEN];
                for (n, part) in pages.into_iter().zip(there.chunks_mut(PAGE)) {
                    page(n).copy_to(part)
                }
                assert_eq!(there[skip..][..fits], text[..fits]);
                assert!(there[..skip].iter().all(|byte| *byte == 0));
                assert!(there[skip + fits..].iter().all(|byte| *byte == 0));

                let mut back = vec![0; len];
                // SAFETY: as above.
                let left = unsafe { FakeCpu::read_user(back.as_mut_ptr(), start, len) };
                assert_eq!(left, len - fits, "{skip} {len}: went on behind the hole");
                assert_eq!(back[..fits], text[..fits]);
                assert!(back[fits..].iter().all(|byte| *byte == 0));
            }
            FakeCpu::activate_kernel()
        });
    })
}

/// A right that is added works after the flush, too.
#[test]
fn a_write_needs_the_right_to_write() {
    alone("a_write_needs_the_right_to_write", || {
        Fake::run(setup(1), |_, at, _| {
            const WHY: &str = "wrote to a page that may only be read";
            let (here, code) = (va(0x1000), va(0x2000));
            let space = Space::new(at);
            let (data, program) = (frame(at), frame(at));
            space.map(at, here, Entry::Page(data, READ));
            space.map(at, code, Entry::Page(program, RUN));
            write_steps(
                program,
                &[Step::Store(here.get(), 3), Step::Call([9, 0, 0])],
            );
            space.activate();
            let swap = |old, new| {
                let swap = UserOp::CompareAndSwap { old, new };
                FakeCpu::user_u32(here, swap)
            };
            let mut sevens = [7; 4];
            // SAFETY: four bytes of ours, and in the user half.
            let mut write = || unsafe { FakeCpu::write_user(here, sevens.as_mut_ptr(), 4) };
            let mut regs = FakeRegs::start(code, va(0));
            let fault = Trap::PageFault {
                va: here,
                access: Access::Write,
            };
            for _ in 0..2 {
                assert_eq!(load(here), Ok(0));
                assert_eq!(write(), 4, "{WHY}");
                assert_eq!(swap(0, 1), Err(Refused), "{WHY}");
                assert_eq!(swap(5, 1), Err(Refused), "{WHY}");
                assert_eq!(FakeCpu::enter_user(&mut regs), fault, "{WHY}");
                assert_eq!(regs.pc, code.get());
                // The second time, the CPU doesn't know about this yet.
                space.map(at, here, Entry::Page(data, WRITE));
            }
            space.flush(here);
            assert_eq!(FakeCpu::enter_user(&mut regs), Trap::Syscall { imm: 0 });
            assert_eq!(swap(5, 1), Ok(3), "it wasn't there, so nothing changes");
            assert_eq!(swap(3, 1), Ok(3));
            assert_eq!(load(here), Ok(1));
            assert_eq!(write(), 0);
            assert_eq!(load(here), Ok(0x0707_0707));
            FakeCpu::activate_kernel()
        });
    })
}

fn write_steps(to: Frame, steps: &[Step]) {
    let words: Vec<_> = steps.iter().map(|step| step.words()).collect();
    write_words(to, &words);
    FakeCpu::publish_code(to)
}
/// Without publishing them.
fn write_words(to: Frame, steps: &[[u64; 3]]) {
    for (word, at) in steps.as_flattened().iter().zip((0..).step_by(8)) {
        let there = page(to).view::<AtomicU64>(at).expect("in the page");
        there.store(*word, SeqCst)
    }
}

/// Also if a CPU only waits for a flush somewhere else. Until then, whoever has found nothing there does so
/// again.
#[test]
fn a_new_page_is_there_once_it_is_published() {
    alone("a_new_page_is_there_once_it_is_published", || {
        static SPACE: OnceLock<Space> = OnceLock::new();
        let both = Barrier::new(2);
        Fake::run(setup(2), |cpu, at, _| {
            if cpu == CpuId(0) {
                assert!(SPACE.set(Space::new(at)).is_ok())
            }
            both.wait();
            let space = SPACE.get().expect("CPU 0 made it");
            space.activate();
            let elsewhere = va(0x7000);
            for (here, by_a_flush) in [(va(0x1000), false), (va(0x40_0000), true)] {
                assert_eq!(load(here), Err(Refused));
                both.wait();
                if cpu == CpuId(0) {
                    let new = frame(at);
                    space.map(at, here, Entry::Page(new, READ))
                }
                both.wait();
                let why = "found what nobody has published";
                assert_eq!(load(here), Err(Refused), "CPU {} {why}", cpu.0);
                both.wait();
                if cpu == CpuId(0) {
                    if by_a_flush {
                        space.flush(elsewhere)
                    } else {
                        FakeCpu::publish_entries()
                    }
                }
                both.wait();
                assert_eq!(load(here), Ok(0), "CPU {} finds nothing", cpu.0);
                both.wait();
            }
        });
    })
}

#[test]
fn code_runs_as_it_was_published() {
    alone("code_runs_as_it_was_published", || {
        Fake::run(setup(1), |_, at, _| {
            const WHY: &str = "ran code that nobody has published";
            let code = va(0x1000);
            let space = Space::new(at);
            let program = frame(at);
            space.map(at, code, Entry::Page(program, RUN));
            space.activate();
            let run = || {
                let mut regs = FakeRegs::start(code, va(0));
                (FakeCpu::enter_user(&mut regs), regs.call[0])
            };
            let says = |n| (Trap::Syscall { imm: 0 }, n);
            write_words(program, &[Step::Call([1, 0, 0]).words()]);
            let nothing = (Trap::Fault(UserFault::Undefined), 0);
            assert_eq!(run(), nothing, "{WHY}");
            FakeCpu::publish_code(program);
            assert_eq!(run(), says(1));
            write_words(program, &[Step::Call([2, 0, 0]).words()]);
            assert_eq!(run(), says(1), "{WHY}");
            let another = frame(at);
            FakeCpu::publish_code(another);
            assert_eq!(run(), says(1), "{WHY}");
            FakeCpu::publish_code(program);
            assert_eq!(run(), says(2));
            FakeCpu::activate_kernel()
        });
    })
}

#[test]
fn a_page_that_may_not_run_faults() {
    alone("a_page_that_may_not_run_faults", || {
        Fake::run(setup(1), |_, at, _| {
            let code = va(0x1000);
            let space = Space::new(at);
            let program = frame(at);
            write_steps(program, &[Step::Call([9, 8, 7])]);
            space.map(at, code, Entry::Page(program, WRITE));
            space.activate();
            let enter = |pc: u64| {
                let mut regs = FakeRegs::start(code, va(0));
                regs.pc = pc;
                let why = FakeCpu::enter_user(&mut regs);
                (why, regs)
            };
            let access = Access::Execute;
            let fault = |va| Trap::PageFault { va, access };
            assert_eq!(enter(code.get()).0, fault(code), "ran what may not run");
            assert_eq!(enter(0x9000).0, fault(va(0x9000)), "nothing is there");

            space.map(at, code, Entry::Page(program, RUN));
            space.flush(code);
            let (why, regs) = enter(code.get());
            assert_eq!(why, Trap::Syscall { imm: 0 });
            assert_eq!((regs.call, regs.pc), ([9, 8, 7], code.get() + Step::LEN));
            // The next step reaches into a page that isn't there.
            let last = 0x1000 + PAGE as u64 - 8;
            assert_eq!(enter(last).0, fault(va(0x2000)));
            for (at, why) in [
                (
                    UserVa::END,
                    UserFault::OutOfReach {
                        va: UserVa::END,
                        access,
                    },
                ),
                (
                    u64::MAX - 7,
                    UserFault::OutOfReach {
                        va: u64::MAX - 7,
                        access,
                    },
                ),
                (0x1004, UserFault::Unaligned { va: 0x1004 }),
            ] {
                assert_eq!(enter(at).0, Trap::Fault(why))
            }
            FakeCpu::activate_kernel()
        });
    })
}

/// And looks at `pending` between any two of them.
#[test]
fn a_program_does_its_steps() {
    alone("a_program_does_its_steps", || {
        Fake::run(setup(2), |cpu, at, _| {
            const DATA: u64 = 0x5000;
            let code = va(0x1000);
            static SHARED: OnceLock<Frame> = OnceLock::new();
            let space = Space::new(at);
            let (data, program) = (*SHARED.get_or_init(|| frame(at)), frame(at));
            space.map(at, code, Entry::Page(program, RUN));
            space.map(at, va(DATA), Entry::Page(data, WRITE));
            let steps = if cpu == CpuId(0) {
                [
                    Step::Call([1, 2, 3]),
                    Step::Repeat { back: 1, times: 4 },
                    Step::Store(DATA, 77),
                    Step::Load(DATA + 8),
                    Step::Until { back: 1, n: 88 },
                    Step::Call([4, 0, 0]),
                ]
            } else {
                [
                    Step::Load(DATA),
                    Step::Until { back: 1, n: 77 },
                    Step::Store(DATA + 8, 88),
                    Step::Call([4, 0, 0]),
                    Step::Repeat { back: 0, times: 0 },
                    Step::Until { back: 0, n: 0 },
                ]
            };
            write_steps(program, &steps);
            space.activate();
            let mut regs = FakeRegs::start(code, va(0));
            let mut calls = [0; 5];
            loop {
                assert_eq!(FakeCpu::enter_user(&mut regs), Trap::Syscall { imm: 0 });
                calls[regs.call[0] as usize] += 1;
                if regs.call[0] == 4 {
                    break;
                }
            }
            assert_eq!(calls[1], if cpu == CpuId(0) { 5 } else { 0 });
            assert_eq!(regs.turns, 0);

            // This one goes on for ever.
            FakeCpu::alarm(Some(FakeCpu::now()));
            regs.call[0] = 1;
            let end = [Step::Until { back: 0, n: 0 }];
            write_steps(program, &end);
            regs.pc = code.get();
            assert_eq!(FakeCpu::enter_user(&mut regs), Trap::Pending);
            assert_eq!(regs.pc, code.get());
            FakeCpu::cpu().pending.swap(0, SeqCst);

            let load = 1 << 63;
            for wrong in [[0; 3], [load, DATA, 1], [load + 4, 0, 0], [u64::MAX; 3]] {
                assert_eq!(Step::read(wrong), None);
                write_words(program, &[wrong]);
                FakeCpu::publish_code(program);
                let undefined = Trap::Fault(UserFault::Undefined);
                assert_eq!(FakeCpu::enter_user(&mut regs), undefined);
                assert_eq!(regs.pc, code.get())
            }
            for step in steps {
                assert_eq!(Step::read(step.words()), Some(step))
            }
            FakeCpu::activate_kernel();
        });
    })
}

/// Its tables would be somebody else's memory.
#[test]
fn a_space_in_use_may_not_go() {
    stops(
        "a_space_in_use_may_not_go",
        "a space goes while CPU 1 uses it",
        || {
            let both = Barrier::new(2);
            Fake::run(setup(2), |cpu, at, _| {
                static SPACE: Mutex<Option<Space>> = Mutex::new(None);
                let shared = || SPACE.lock().expect("a panic ends the process");
                let space = Space::new(at);
                space.activate();
                if cpu == CpuId(1) {
                    *shared() = Some(space);
                    both.wait();
                } else {
                    // Nobody uses this one any more.
                    FakeCpu::activate_kernel();
                    drop(space);
                    both.wait();
                    drop(shared().take())
                }
            });
        },
    )
}
