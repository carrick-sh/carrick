//! The fake CPU's page tables, what it remembers of them, and its programs.
use carrick_arch::*;
use carrick_ladder::{
    alone::{alone, stops},
    fake_cpu::{
        Fake, FakeCpu, FakeExtra, FakePte, FakeRegs, FakeRoot, Setup, Step, at_next_fault,
        frame_at, may_run,
    },
    one_each::own_errands,
};
use carrick_mem::Sys;
use carrick_sync::{At, Top};
use carrick_wire::{HaltCode, Racy};
use std::{
    mem,
    sync::{
        Barrier, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst},
    },
    thread,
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
    /// A new entry, for everybody.
    fn show(&self, at: &mut At<'_, Top>, va: UserVa, to: Entry) {
        self.map(at, va, to);
        FakeCpu::publish_entries()
    }
    /// Only writes it.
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
/// As a kernel does it: whoever comes back for nothing goes in again.
fn enter(regs: &mut FakeRegs) -> Trap {
    loop {
        let why = FakeCpu::enter_user(regs).trap;
        if why != Trap::Pending || FakeCpu::cpu().pending.load(SeqCst) != 0 {
            return why;
        }
    }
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
                space.show(at, here, Entry::Page(old, READ));
                space.show(at, behind, Entry::Page(old, READ));
                assert!(SPACE.set(space).is_ok());
            }
            both.wait();
            let space = SPACE.get().expect("CPU 0 made it");
            let other = Space::new(at);
            space.activate();
            step(&mut || (), ONE, "has something else");
            let mut change = || {
                space.map(at, here, Entry::Page(new, READ));
                space.map(at, behind, Entry::Page(new, READ))
            };
            step(&mut change, ONE, "forgot the old page by itself");
            step(&mut || other.flush(here), ONE, "took another space's flush");
            let mut begin = || drop(space.start_flush(here));
            step(&mut begin, ONE, "flushed before anybody waited");
            both.wait();
            if cpu == CpuId(0) {
                space.flush(here)
            }
            both.wait();
            assert_eq!(load(here), Ok(TWO), "CPU {} still has the old page", cpu.0);
            assert_eq!(load(behind), Ok(ONE), "CPU {} flushed too much", cpu.0);
            step(&mut || space.flush(behind), TWO, "still has the old page");
        });
    })
}

/// What a frame of these holds, in every byte.
const ONE: u32 = 0x0101_0101;
const TWO: u32 = 0x0202_0202;
const THREE: u32 = 0x0303_0303;
/// Frames full of [`ONE`], [`TWO`] and [`THREE`].
fn numbered(at: &mut At<'_, Top>) -> [Frame; 3] {
    [1, 2, 3].map(|n| {
        let new = frame(at);
        page(new).copy_from(&[n; PAGE]);
        new
    })
}

/// A real CPU drops the entry when it is told to, and may look again at once. If the entry changes only then, it
/// keeps the old one, however long anybody waits.
#[test]
fn a_flush_is_for_what_changed_before_it() {
    alone("a_flush_is_for_what_changed_before_it", || {
        Fake::run(setup(1), |_, at, _| {
            let [one, two, three] = numbered(at);
            for (here, used) in [(va(0x1000), true), (va(0x40_0000), false)] {
                let space = Space::new(at);
                space.activate();
                let to =
                    |at: &mut At<'_, Top>, frame| space.map(at, here, Entry::Page(frame, READ));
                to(at, one);
                FakeCpu::publish_entries();
                if used {
                    assert_eq!(load(here), Ok(ONE))
                }
                let early = space.start_flush(here);
                to(at, two);
                early.wait();
                assert_eq!(
                    load(here),
                    Ok(ONE),
                    "a flush reached what changed after it began"
                );
                space.flush(here);
                assert_eq!(load(here), Ok(TWO));

                // Two at once. When the later one is over, nobody has anything from before it.
                let early = space.start_flush(here);
                to(at, three);
                space.flush(here);
                early.wait();
                assert_eq!(
                    load(here),
                    Ok(THREE),
                    "an old flush brought back an old page"
                );
                FakeCpu::activate_kernel()
            }
        });
    })
}

/// Two flushes overlap, and once the first is over, somebody puts a new page there. The other has seen that
/// nothing was there, and mustn't say so when it ends. On a real CPU, whoever finds nothing remembers nothing.
#[test]
fn a_flush_that_began_earlier_leaves_a_new_page() {
    alone("a_flush_that_began_earlier_leaves_a_new_page", || {
        Fake::run(setup(1), |_, at, _| {
            let [one, two, _] = numbered(at);
            let here = va(0x1000);
            // The second time, no CPU has had the space before the page is there.
            for new in [false, true] {
                let space = Space::new(at);
                space.show(at, here, Entry::Page(one, READ));
                if !new {
                    space.activate();
                    assert_eq!(load(here), Ok(ONE))
                }
                space.map(at, here, Entry::Absent);
                let first = space.start_flush(here);
                let second = space.start_flush(here);
                first.wait();
                space.show(at, here, Entry::Page(two, READ));
                space.activate();
                let why = "a page has gone that is there for everybody";
                assert_eq!(load(here), Ok(TWO), "{why}");
                second.wait();
                assert_eq!(load(here), Ok(TWO), "{why}");
                FakeCpu::activate_kernel()
            }
        });
    })
}

/// So a page that nobody has used yet needs a flush like any other. But as long as no CPU has had the space,
/// nobody can have looked.
#[test]
fn a_cpu_may_look_before_a_page_is_used() {
    alone("a_cpu_may_look_before_a_page_is_used", || {
        static SPACE: OnceLock<Space> = OnceLock::new();
        let both = Barrier::new(2);
        Fake::run(setup(2), |cpu, at, _| {
            let here = va(0x1000);
            let [one, two, three] = numbered(at);
            if cpu == CpuId(0) {
                let space = SPACE.get_or_init(|| Space::new(at));
                for new in [one, two] {
                    space.show(at, here, Entry::Page(new, READ))
                }
                space.activate();
                space.show(at, here, Entry::Page(three, READ))
            }
            both.wait();
            let space = SPACE.get().expect("CPU 0 made it");
            space.activate();
            let why = "didn't look before it used the page";
            assert_eq!(load(here), Ok(TWO), "CPU {} {why}", cpu.0);
            both.wait();
            if cpu == CpuId(0) {
                space.flush(here)
            }
            both.wait();
            assert_eq!(load(here), Ok(THREE))
        });
    })
}

/// A page may be written now, and nobody has flushed. As long as nobody has said that this is only a right, each CPU goes on refusing.
/// After that, each still has the old entry until that refuses something there. Then only that one CPU looks again, and only for this
/// change.
#[test]
fn a_refusal_makes_one_cpu_look_again() {
    alone("a_refusal_makes_one_cpu_look_again", || {
        static SPACE: OnceLock<Space> = OnceLock::new();
        let both = Barrier::new(2);
        Fake::run(setup(2), |cpu, at, _| {
            let here = va(0x1000);
            let writes = || {
                // SAFETY: nobody else is in that page, and it's there for ever.
                let done = unsafe { FakeCpu::write_user_bytes(here, &[7]) };
                done == 0
            };
            if cpu == CpuId(0) {
                let [one, ..] = numbered(at);
                let space = SPACE.get_or_init(|| Space::new(at));
                space.show(at, here, Entry::Page(one, READ));
                space.activate();
                assert_eq!(load(here), Ok(ONE));
                space.map(at, here, Entry::Page(one, WRITE));
                assert!(!writes() && !writes(), "it finds what nobody has told it");
                assert_eq!(FakeCpu::may_write_now(&space.root, here), Told::Nobody)
            }
            both.wait();
            let space = SPACE.get().expect("CPU 0 made it");
            space.activate();
            // It has refused already, as a CPU has that comes back from its fault.
            if cpu == CpuId(0) {
                assert!(writes(), "it goes on refusing")
            }
            both.wait();
            if cpu == CpuId(1) {
                assert!(!writes(), "it looks again for another CPU");
                assert!(writes(), "it goes on refusing")
            }
            both.wait();
            // Another page comes there, which the program may run. That needs a flush, whatever happened before.
            if cpu == CpuId(0) {
                let two = frame(at);
                space.map(at, here, Entry::Page(two, RUN));
                for _ in 0..3 {
                    assert!(!may_run(here), "nobody has flushed since it changed")
                }
            }
            both.wait();
        });
    })
}

/// A copy that began before the flush is over when `wait` returns. So the old page may be used again. Each copy
/// stops for a moment when it has found the page, so a flush that doesn't wait is over by then. It is of one word,
/// because a CPU finds the page anew for every word, and a page has 512 of them.
#[test]
fn nobody_is_left_in_an_old_page() {
    alone("nobody_is_left_in_an_old_page", || {
        const HERE: u64 = 0x1000;
        /// So often a flush has to begin while the other CPU copies.
        const MEETINGS: usize = if cfg!(miri) { 2 } else { 200 };
        const LEN: usize = size_of::<u64>();
        static SPACE: OnceLock<Space> = OnceLock::new();
        static OVER: AtomicBool = AtomicBool::new(false);
        // How many copies have begun, and how many have ended.
        static COPIES: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
        let both = Barrier::new(2);
        Fake::run(setup(2), |cpu, at, _| {
            FakeCpu::dawdle();
            if cpu == CpuId(0) {
                // With the number of the last copy that may have used it.
                let mut pages = [0; 3].map(|last| (frame(at), last));
                let space = SPACE.get_or_init(|| Space::new(at));
                space.show(at, va(HERE), Entry::Page(pages[0].0, READ));
                both.wait();
                let (mut meetings, mut round) = (0, 0);
                while meetings < MEETINGS {
                    let (old, (new, last)) = (round % 3, pages[(round + 1) % 3]);
                    // By now a copy that is still in there has had time to notice.
                    while COPIES[1].load(SeqCst) < last {
                        thread::yield_now()
                    }
                    page(new).copy_from(&[0; PAGE]);
                    space.map(at, va(HERE), Entry::Page(new, READ));
                    let [begun, ended] = [0, 1].map(|n| COPIES[n].load(SeqCst));
                    meetings += usize::from(begun > ended);
                    space.flush(va(HERE));
                    page(pages[old].0).copy_from(&[0xbd; PAGE]);
                    pages[old].1 = COPIES[0].load(SeqCst);
                    round += 1
                }
                OVER.store(true, SeqCst)
            } else {
                both.wait();
                SPACE.get().expect("CPU 0 made it").activate();
                let mut bytes = [0; LEN];
                while !OVER.load(SeqCst) {
                    COPIES[0].fetch_add(1, SeqCst);
                    // SAFETY: a page of ours, and in the user half.
                    let left = unsafe { FakeCpu::read_user(bytes.as_mut_ptr(), va(HERE), LEN) };
                    assert_eq!(left, 0);
                    let old = bytes.iter().any(|byte| *byte != 0);
                    assert!(!old, "a copy went on in a page that was gone");
                    COPIES[1].fetch_add(1, SeqCst);
                }
            }
        });
    })
}

/// Another page takes the old one's place while a CPU copies. No real CPU promises that a copy is of one page.
#[test]
fn a_copy_may_have_parts_of_two_pages() {
    alone("a_copy_may_have_parts_of_two_pages", || {
        const HERE: u64 = 0x1000;
        static SPACE: OnceLock<Space> = OnceLock::new();
        static COPIES: AtomicUsize = AtomicUsize::new(0);
        static MIXED: AtomicUsize = AtomicUsize::new(0);
        static DONE: AtomicBool = AtomicBool::new(false);
        let both = Barrier::new(2);
        Fake::run(setup(2), |cpu, at, _| {
            if cpu == CpuId(0) {
                let pages = [frame(at), frame(at)];
                page(pages[1]).copy_from(&[1; PAGE]);
                let space = SPACE.get_or_init(|| Space::new(at));
                space.show(at, va(HERE), Entry::Page(pages[0], READ));
                both.wait();
                for round in 1..=100 {
                    let copies = COPIES.load(SeqCst);
                    while COPIES.load(SeqCst) == copies {
                        thread::yield_now()
                    }
                    space.map(at, va(HERE), Entry::Page(pages[round % 2], READ));
                    space.flush(va(HERE));
                }
                DONE.store(true, SeqCst)
            } else {
                both.wait();
                SPACE.get().expect("CPU 0 made it").activate();
                let mut bytes = [0; PAGE];
                while !DONE.load(SeqCst) {
                    // SAFETY: a page of ours, and in the user half.
                    let left = unsafe { FakeCpu::read_user(bytes.as_mut_ptr(), va(HERE), PAGE) };
                    assert_eq!(left, 0);
                    let mixed = bytes.contains(&0) && bytes.contains(&1);
                    MIXED.fetch_add(usize::from(mixed), SeqCst);
                    COPIES.fetch_add(1, SeqCst);
                }
            }
        });
        assert!(MIXED.load(SeqCst) > 0, "each copy had one page")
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
                space.show(at, va(n), Entry::Page(to, WRITE))
            }
            let last = frame(at);
            space.show(at, va(behind), Entry::Page(last, WRITE));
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
            space.show(at, here, Entry::Page(data, READ));
            space.show(at, code, Entry::Page(program, RUN));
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
                assert_eq!(enter(&mut regs), fault, "{WHY}");
                assert_eq!(regs.pc, code.get());
                // The second time, the CPU doesn't know about this yet.
                space.map(at, here, Entry::Page(data, WRITE));
            }
            space.flush(here);
            assert_eq!(enter(&mut regs), Trap::Syscall { imm: 0 });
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
/// again. Another CPU does so once more, if it has had no barrier of its own. It never does so twice: a refusal is an exception, and that
/// is one.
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
                if cpu == CpuId(1) {
                    assert_eq!(load(here), Err(Refused), "CPU 1 has had no barrier");
                }
                assert_eq!(load(here), Ok(0), "CPU {} finds nothing", cpu.0);
                both.wait();
            }
        });
    })
}

/// Where the program of CPU 1 in [`faults_at_an_entry_on_its_way`] is, and where it reads.
const CODE: u64 = 0x1000;
const DATA: u64 = 0x7000;
/// CPU 0 has written an entry, and `then` does something else with it. CPU 1 has a program that reads there, and enters it again after each
/// fault, as a kernel does that finds the entry. It says to `each` how many faults there were so far, first 0. Once it has read, it asks
/// `again` whether it should do so once more.
fn faults_at_an_entry_on_its_way(
    then: impl Fn(&Space, &mut At<'_, Top>, &AtomicU64) + Sync,
    each: impl Fn(&Space, &mut At<'_, Top>, u64) + Sync,
    again: impl Fn() -> bool + Sync,
) {
    static SPACE: OnceLock<Space> = OnceLock::new();
    let (both, faults) = (Barrier::new(2), AtomicU64::new(0));
    Fake::run(setup(2), |cpu, at, _| {
        if cpu == CpuId(0) {
            let space = Space::new(at);
            let (runs, new) = (frame(at), frame(at));
            write_steps(runs, &[Step::Load(DATA), Step::Call([7, 0, 0])]);
            FakeCpu::publish_code(runs);
            space.show(at, va(CODE), Entry::Page(runs, RUN));
            space.map(at, va(DATA), Entry::Page(new, READ));
            assert!(SPACE.set(space).is_ok());
            both.wait();
            return then(SPACE.get().expect("just now"), at, &faults);
        }
        both.wait();
        let space = SPACE.get().expect("CPU 0 made it");
        space.activate();
        each(space, at, 0);
        let start = || FakeRegs::start(va(CODE), va(0x9000));
        let mut regs = start();
        loop {
            match enter(&mut regs) {
                Trap::PageFault { va: at_fault, .. } => {
                    assert_eq!(at_fault, va(DATA));
                    each(space, at, faults.fetch_add(1, SeqCst) + 1)
                }
                Trap::Syscall { .. } if again() => regs = start(),
                Trap::Syscall { .. } => return,
                other @ (Trap::Fault(_) | Trap::Pending) => {
                    panic!("neither the fault nor the call: {other:?}")
                }
            }
        }
    });
}
/// More than any count of faults in a row that ends a test.
const VERY_OFTEN: u64 = 1_000;
fn wait_for(faults: &AtomicU64, many: u64) {
    while faults.load(SeqCst) < many {
        std::thread::yield_now()
    }
}
/// This CPU has been in a program, one that only makes a call.
fn has_been_in_a_program(space: &Space) {
    space.activate();
    let mut regs = FakeRegs::start(va(CODE + Step::LEN), va(0x9000));
    while !matches!(enter(&mut regs), Trap::Syscall { .. }) {}
}
/// Another CPU has written the entry, and is in the kernel still. Until it has published that, a program may fault there however often: on a
/// busy host that was more than 100 times (#5367).
#[test]
fn a_fault_may_come_back_until_the_entry_is_published() {
    alone("a_fault_may_come_back_until_the_entry_is_published", || {
        faults_at_an_entry_on_its_way(
            |_, _, faults| {
                wait_for(faults, VERY_OFTEN);
                FakeCpu::publish_entries()
            },
            |_, _, _| {},
            || false,
        )
    })
}
/// The CPU that faults stops in the middle of its first fault, before it looks for the entry. Only then does the other one come from a
/// program, and writes it.
#[test]
fn an_entry_may_come_while_a_cpu_looks_for_it() {
    static MIDDLE: Barrier = Barrier::new(2);
    alone("an_entry_may_come_while_a_cpu_looks_for_it", || {
        faults_at_an_entry_on_its_way(
            |space, at, faults| {
                MIDDLE.wait();
                space.map(at, va(DATA), Entry::Absent);
                has_been_in_a_program(space);
                let new = frame(at);
                space.map(at, va(DATA), Entry::Page(new, READ));
                MIDDLE.wait();
                wait_for(faults, VERY_OFTEN);
                FakeCpu::publish_entries()
            },
            |_, _, faults| {
                if faults == 0 {
                    at_next_fault(|| {
                        MIDDLE.wait();
                        MIDDLE.wait();
                    })
                }
            },
            || false,
        )
    })
}
/// It was published, and the program has read there. Then the page is taken away, and the same entry comes once more, from a CPU that has been
/// in a program meanwhile.
#[test]
fn the_same_entry_may_be_on_its_way_twice() {
    static EACH_STEP: Barrier = Barrier::new(2);
    let reads = AtomicU64::new(0);
    alone("the_same_entry_may_be_on_its_way_twice", || {
        faults_at_an_entry_on_its_way(
            |space, at, faults| {
                wait_for(faults, 1);
                FakeCpu::publish_entries();
                EACH_STEP.wait();
                EACH_STEP.wait();
                space.activate();
                let same = Entry::Page(frame_at(va(DATA)).expect("it's there"), READ);
                space.map(at, va(DATA), Entry::Absent);
                space.flush(va(DATA));
                has_been_in_a_program(space);
                space.map(at, va(DATA), same);
                let before = faults.load(SeqCst);
                EACH_STEP.wait();
                wait_for(faults, before + VERY_OFTEN);
                FakeCpu::publish_entries()
            },
            |_, _, faults| {
                // It has met the entry. If it looked again after the publishing, and before it can read, it would forget that by itself.
                if faults == 1 {
                    EACH_STEP.wait();
                }
            },
            || {
                let first = reads.fetch_add(1, SeqCst) == 0;
                if first {
                    EACH_STEP.wait();
                    EACH_STEP.wait();
                }
                first
            },
        )
    })
}
fn notices(_: &Space, _: &mut At<'_, Top>, faults: u64) {
    assert!(
        faults < VERY_OFTEN,
        "nobody notices that no entry will come"
    )
}
/// It has gone to a program instead. So it has forgotten the entry, and that is a mistake of the kernel's.
#[test]
fn an_entry_that_a_program_left_behind_never_comes() {
    let name = "an_entry_that_a_program_left_behind_never_comes";
    stops(name, "a fault that never ends", || {
        faults_at_an_entry_on_its_way(
            |space, _, faults| {
                // The other one has met the entry by then.
                wait_for(faults, 1);
                has_been_in_a_program(space);
                wait_for(faults, VERY_OFTEN)
            },
            notices,
            || false,
        )
    })
}
/// The same, but it has gone to sleep.
#[test]
fn an_entry_that_a_sleeper_left_behind_never_comes() {
    let name = "an_entry_that_a_sleeper_left_behind_never_comes";
    stops(name, "a fault that never ends", || {
        faults_at_an_entry_on_its_way(|_, _, _| FakeCpu::idle(), notices, || false)
    })
}
/// Or it has halted.
#[test]
fn an_entry_that_a_halted_cpu_left_behind_never_comes() {
    let name = "an_entry_that_a_halted_cpu_left_behind_never_comes";
    stops(name, "a fault that never ends", || {
        faults_at_an_entry_on_its_way(|_, _, _| FakeCpu::halt(HaltCode::DONE), notices, || false)
    })
}
/// At each fault the kernel writes another entry, and publishes none. The other CPU is in the kernel all the time, but none of them is its.
#[test]
fn another_entry_at_each_fault_never_comes() {
    let name = "another_entry_at_each_fault_never_comes";
    stops(name, "a fault that never ends", || {
        faults_at_an_entry_on_its_way(
            |_, _, faults| wait_for(faults, VERY_OFTEN),
            |space, at, faults| {
                // Both allow what the program wants.
                let rights = if faults % 2 == 0 { READ } else { WRITE };
                let its = frame_at(va(DATA)).expect("it's there");
                space.map(at, va(DATA), Entry::Page(its, rights));
                notices(space, at, faults)
            },
            || false,
        )
    })
}

/// A real CPU may see a new entry before anybody has published it, or after. So whoever shows a page has to be
/// ready for both.
#[test]
fn a_new_page_may_be_there_too_early() {
    alone("a_new_page_may_be_there_too_early", || {
        Fake::run(setup(1), |_, at, _| {
            let space = Space::new(at);
            space.activate();
            let [one, two, _] = numbered(at);
            let pages = [0x1000, 0x2000, 0x40_0000, 0x40_1000].map(va);
            for here in pages {
                space.map(at, here, Entry::Page(one, READ))
            }
            let found = || pages.map(|here| load(here).is_ok());
            let now = found();
            assert!(now.contains(&false), "found what nobody has published");
            assert!(now.contains(&true), "never saw a page too early");
            assert_eq!(found(), now, "a CPU changed its mind by itself");
            // Whoever has seen one needs a flush to forget it, though nobody has published it.
            for here in pages {
                space.map(at, here, Entry::Page(two, READ))
            }
            FakeCpu::publish_entries();
            let want = now.map(|early| Ok(if early { ONE } else { TWO }));
            assert_eq!(pages.map(load), want);
            FakeCpu::activate_kernel()
        });
    })
}

/// A first table has entries that aren't the program's. On x86-64 they name the kernel's own tables.
#[test]
fn the_kernels_part_is_no_programs() {
    let why = "this entry is the kernel's, and no program's";
    stops("the_kernels_part_is_no_programs", why, || {
        Fake::run(setup(1), |_, at, _| {
            let space = Space::new(at);
            let entry = |n: usize| {
                let entry = page(space.first).view::<AtomicU64>(n * 8);
                FakePte::decode(entry.expect("an entry").load(SeqCst))
            };
            assert!((0..256).all(|n| entry(n) == Entry::Absent));
            entry(256);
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
            space.show(at, code, Entry::Page(program, RUN));
            space.activate();
            let run = || {
                let mut regs = FakeRegs::start(code, va(0));
                (enter(&mut regs), regs.call[0])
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
            space.show(at, code, Entry::Page(program, WRITE));
            space.activate();
            let run = |pc: u64| {
                let mut regs = FakeRegs::start(code, va(0));
                regs.pc = pc;
                let why = enter(&mut regs);
                (why, regs)
            };
            let access = Access::Execute;
            let fault = |va| Trap::PageFault { va, access };
            assert_eq!(run(code.get()).0, fault(code), "ran what may not run");
            assert_eq!(run(0x9000).0, fault(va(0x9000)), "nothing is there");

            space.map(at, code, Entry::Page(program, RUN));
            space.flush(code);
            let (why, regs) = run(code.get());
            assert_eq!(why, Trap::Syscall { imm: 0 });
            assert_eq!((regs.call, regs.pc), ([9, 8, 7], code.get() + Step::LEN));
            // The next step reaches into a page that isn't there.
            let last = 0x1000 + PAGE as u64 - 8;
            assert_eq!(run(last).0, fault(va(0x2000)));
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
                (0x1004, UserFault::Unaligned { va: Some(0x1004) }),
            ] {
                assert_eq!(run(at).0, Trap::Fault(why))
            }
            FakeCpu::activate_kernel()
        });
    })
}

/// As after an interrupt that was only for the CPU. Then nothing is in `pending`, and nothing has changed.
#[test]
fn a_program_may_come_back_for_nothing() {
    alone("a_program_may_come_back_for_nothing", || {
        Fake::run(setup(1), |_, at, _| {
            let (code, program) = (va(0x1000), frame(at));
            let space = Space::new(at);
            space.show(at, code, Entry::Page(program, RUN));
            write_steps(program, &[Step::Call([9, 0, 0])]);
            space.activate();
            let mut calls = 0;
            for _ in 0..4 {
                let mut regs = FakeRegs::start(code, va(0));
                let why = FakeCpu::enter_user(&mut regs).trap;
                if why == (Trap::Syscall { imm: 0 }) {
                    calls += 1
                } else {
                    assert_eq!((why, regs.pc), (Trap::Pending, code.get()));
                    assert_eq!(FakeCpu::cpu().pending.load(SeqCst), 0)
                }
            }
            assert!(calls < 4, "never came back for nothing");
            assert!(calls > 0, "came back for nothing each time");
            FakeCpu::activate_kernel()
        });
    })
}

/// Each CPU has its own, and whoever runs there next finds what the last program left.
#[test]
fn a_register_stays_until_the_kernel_loads_another() {
    alone("a_register_stays_until_the_kernel_loads_another", || {
        let both = Barrier::new(2);
        Fake::run(setup(2), |cpu, at, _| {
            let mine = 7 + u64::from(cpu.0);
            let (keeps, reads) = (va(0x1000), va(0x1000 + 2 * Step::LEN));
            let program = frame(at);
            let space = Space::new(at);
            space.show(at, keeps, Entry::Page(program, RUN));
            let steps = [Step::Keep(mine), Step::Call([1, 0, 0]), Step::Kept];
            write_steps(program, &steps);
            space.activate();
            // It ends where there is no step any more, and a fault leaves the answer where it is.
            let read = || {
                let mut regs = FakeRegs::start(reads, va(0));
                assert_eq!(enter(&mut regs), Trap::Fault(UserFault::Undefined));
                regs.call[0]
            };
            assert_eq!(
                read(),
                FakeExtra::LEFT_OVER,
                "what was there at the start is gone by itself"
            );
            let why = enter(&mut FakeRegs::start(keeps, va(0)));
            assert_eq!(why, Trap::Syscall { imm: 0 });
            both.wait();
            assert_eq!(read(), mine, "what a program left is gone by itself");
            let mut saved = FakeExtra::default();
            FakeCpu::save_extra(&mut saved);
            for (load, there) in [(FakeExtra::default(), 0), (saved, mine)] {
                FakeCpu::load_extra(&load);
                assert_eq!(read(), there)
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
            space.show(at, code, Entry::Page(program, RUN));
            space.show(at, va(DATA), Entry::Page(data, WRITE));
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
                assert_eq!(enter(&mut regs), Trap::Syscall { imm: 0 });
                calls[regs.call[0] as usize] += 1;
                if regs.call[0] == 4 {
                    break;
                }
            }
            assert_eq!(calls[1], if cpu == CpuId(0) { 5 } else { 0 });
            assert_eq!(regs.turns, 0);

            // This one goes on for ever.
            FakeCpu::let_the_clock_run();
            FakeCpu::alarm(Some(FakeCpu::now()));
            regs.call[0] = 1;
            let end = [Step::Until { back: 0, n: 0 }];
            write_steps(program, &end);
            regs.pc = code.get();
            assert_eq!(enter(&mut regs), Trap::Pending);
            assert_eq!(regs.pc, code.get());
            FakeCpu::cpu().pending.swap(0, SeqCst);

            let load = 1 << 63;
            for wrong in [
                [0; 3],
                [load, DATA, 1],
                [load + 6, DATA, 1],
                [load + 7, 0, 0],
                [u64::MAX; 3],
            ] {
                assert_eq!(Step::read(wrong), None);
                write_words(program, &[wrong]);
                FakeCpu::publish_code(program);
                let undefined = Trap::Fault(UserFault::Undefined);
                assert_eq!(enter(&mut regs), undefined);
                assert_eq!(regs.pc, code.get())
            }
            for step in steps.into_iter().chain([Step::Keep(5), Step::Kept]) {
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
