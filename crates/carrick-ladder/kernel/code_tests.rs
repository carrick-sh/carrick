//! The tests of `kernel/memory.rs` that run a program's machine code. So only a real CPU can.
use crate::{
    cx::Cx,
    move_tests::{Around, beside_a_move},
    shared_tests::{self, dares, glances},
    space_tests::{
        self, ALL, Active, RUN, Space, WRITE, map, map_at, protect, put, range, relocate, touch,
        unmap, va,
    },
    start,
};
use carrick_arch::{Access, Arch, Frame, PAGE, Pages, Rights, Ticks, Trap, UserRegs, UserVa};
use carrick_bare::Meeting;
use carrick_files::Node;
use carrick_ladder::{
    kernels::code::{IMAGE, LONG, PAGES_OF_TEXT, TEXT, begins, says},
    one_each::{Cpu, OneEach},
};
use carrick_mem::{
    Array, Counted, ImageBytes, Leaves, Mapped, Mark, NewMapping, PageNr, Ref, Source, Sys,
};
use carrick_sync::Until;
use carrick_wire::{Count, bytes_of, image::Name};
use core::sync::atomic::{
    AtomicU32, AtomicU64,
    Ordering::{Acquire, Relaxed, Release, SeqCst},
    fence,
};

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "code_runs_once_it_may" => code_runs_once_it_may(cx),
        "code_runs_whichever_way_it_comes" => code_runs_whichever_way_it_comes(cx),
        "moved_code_runs" => moved_code_runs(cx),
        "a_big_space_is_written_again" => a_big_space_is_written_again(cx),
        "a_page_mapped_just_now" => a_page_mapped_just_now(cx),
        "different_code_at_one_address" => different_code_at_one_address(cx),
        "a_files_pages_stay_out_of_a_move" => a_files_pages_stay_out_of_a_move(cx),
        _ => return false,
    }
    true
}

/// Runs what is at `at`, and returns what it said.
fn run(at: UserVa) -> (Trap, u64) {
    let (trap, regs) = space_tests::run(at);
    #[cfg(target_arch = "x86_64")]
    return (trap, regs.rax);
    #[cfg(target_arch = "aarch64")]
    return (trap, regs.general[0]);
}
/// The way of every program's code: written, made runnable, and run at once, by every CPU. The page is
/// always the same, so a CPU could still have the code of last time.
pub fn code_runs_once_it_may(cx: &mut Cx) {
    static CODE: AtomicU64 = AtomicU64::new(0);
    let space = Active::shared(cx);
    let first = cx.cpu.0 == 0;
    if first {
        let at = map(cx, &space, None, 1, WRITE).expect("room");
        CODE.store(at.get(), SeqCst);
    }
    cx.meet();
    let at = va(CODE.load(SeqCst));
    for round in 0..cx.rounds() {
        let n = round as u16;
        if first {
            let mut code = [0; 8];
            code.copy_from_slice(bytes_of(&says(n)));
            put(cx, &space, at.get(), &mut code).expect("it may be written");
        }
        cx.meet();
        let access = Access::Execute;
        assert_eq!(
            run(at).0,
            Trap::PageFault { va: at, access },
            "it may not run"
        );
        cx.meet();
        if first {
            protect(cx, &space, range(at, 1), Some(RUN)).expect("it\'s mapped");
        }
        cx.meet();
        let says = (Trap::Syscall { imm: 0 }, u64::from(n));
        assert_eq!(run(at), says, "a CPU ran old code");
        assert_eq!(
            put(cx, &space, at.get(), &mut [0]),
            Err(0),
            "it may not be written"
        );
        cx.meet();
        if first {
            protect(cx, &space, range(at, 1), Some(WRITE)).expect("it\'s mapped");
        }
        cx.round_done();
    }
}

/// Two other ways to a page that may run: its rights had all gone, or it could run from the start. Then it holds zeros, and not what
/// another program ran there. The last of several pages, not the first.
///
/// A CPU knows old code by the frame that it was in. So this shows something only if the page has a frame whose old code this very CPU
/// has just run. Which one a page gets is up to the kernel, and may change with it. So only one is free here: [`TheOnlyFrame`].
pub fn code_runs_whichever_way_it_comes(cx: &mut Cx) {
    let last = LAST_OF_THREE;
    // The tables stay because of a page beside them. So whoever touches one of the three needs a single frame.
    let programs = [(); 2].map(|()| {
        let space = Active::own(cx);
        let beside = map(cx, &space, Some(va(last.get() + 2 * PAGE as u64)), 1, WRITE);
        touch(cx, &space, range(beside.expect("room"), 1));
        space.leave()
    });
    cx.drain();
    cx.meet();
    let hoard = (cx.cpu.0 == 0).then(|| all_but_one(cx));
    cx.meet();
    for round in 0..cx.rounds() {
        for turn in 0..cx.cpus {
            if cx.cpu.0 == turn {
                let free = TheOnlyFrame::now(cx);
                for (program, n) in programs.iter().zip(2 * round as u16..) {
                    free.goes_to_the_last(cx, program, WRITE, |cx, space| {
                        let mut code = [0; 8];
                        code.copy_from_slice(bytes_of(&says(n)));
                        put(cx, space, last.get(), &mut code).expect("it may be written");
                        let all = range(THREE, 3);
                        for rights in [None, Some(RUN)] {
                            protect(cx, space, all, rights).expect("it's mapped");
                        }
                        let says = (Trap::Syscall { imm: 0 }, u64::from(n));
                        assert_eq!(run(last), says, "a CPU ran old code");
                    })
                }
                free.goes_to_the_last(cx, &programs[0], RUN, |cx, space| {
                    let brought = space.resolve(&mut cx.at, &cx.me, last, Access::Execute);
                    brought.expect("it may run");
                    match run(last).0 {
                        Trap::Syscall { .. } => {
                            panic!("a CPU ran old code, and it was another program's")
                        }
                        Trap::PageFault {
                            access: Access::Execute,
                            ..
                        } => {
                            panic!("the page isn't there, so {SHOWS_NOTHING}")
                        }
                        // What a CPU makes of zeros.
                        Trap::PageFault { .. } | Trap::Fault(_) | Trap::Pending => {}
                    }
                })
            }
            cx.meet()
        }
        cx.round_done();
    }
    drop((hoard, programs));
    cx.drain()
}
/// Three pages that nothing else is beside, and the last one of them.
const THREE: UserVa = UserVa::new(1 << 21).expect("a user address");
const LAST_OF_THREE: UserVa = UserVa::new((1 << 21) + 2 * PAGE as u64).expect("a user address");
/// The frame that the next page gets, whatever the kernel's order is, because no other one is free. For one CPU at a time.
#[derive(Clone, Copy)]
struct TheOnlyFrame(Frame);
impl TheOnlyFrame {
    fn now(cx: &mut Cx) -> TheOnlyFrame {
        cx.drain();
        let frames = &OneEach::memory().frames;
        let one = frames.take(&mut cx.at).expect("somebody has kept it");
        let other = frames.take(&mut cx.at);
        assert!(
            other.is_err(),
            "another one is free too, so {SHOWS_NOTHING}"
        );
        let frame = one.frame();
        drop(one);
        // The next CPU waits for it, and this one may wait for that CPU's turn.
        cx.drain();
        TheOnlyFrame(frame)
    }
    /// This program has three pages while `f` runs, and `f` touches the last one of them.
    fn goes_to_the_last(
        self,
        cx: &mut Cx,
        program: &Ref<Space>,
        rights: Rights,
        f: impl FnOnce(&mut Cx, &Space),
    ) {
        Active::with(cx, program, |cx, space| {
            map(cx, space, Some(THREE), 3, rights).expect("room");
            f(cx, space);
            let free = OneEach::memory().frames.take(&mut cx.at);
            assert!(
                free.is_err(),
                "the page hasn't taken it, so {SHOWS_NOTHING}"
            );
            unmap(cx, space, range(THREE, 3)).expect("it's mapped")
        });
        let TheOnlyFrame(now) = TheOnlyFrame::now(cx);
        assert_eq!(now, self.0, "the page had another one, so {SHOWS_NOTHING}")
    }
}
const SHOWS_NOTHING: &str =
    "this CPU may never have run old code in the page's frame, and this test shows nothing";
/// All free frames but one.
fn all_but_one(cx: &mut Cx) -> Array<Counted<OneEach>, OneEach> {
    let mut all = Array::new();
    all.reserve(&mut cx.at, 1 << 15).expect("room for all");
    while let Ok(frame) = OneEach::memory().frames.take(&mut cx.at) {
        all.push(frame).ok().expect("there aren't that many")
    }
    drop(all.pop().expect("there were some"));
    cx.drain();
    all
}

/// Three pages of code move, and run at their new place. Then other code is where they were, and that runs there. A CPU may still
/// know the old code by its address.
pub fn moved_code_runs(cx: &mut Cx) {
    const PAGES: usize = 3;
    /// How many pages from the start of a block, first here and then there: the same place in it, and another one.
    const PLACES: [[usize; 2]; 2] = [[7, 7], [7, 300]];
    let page = |at: UserVa, n: usize| va(at.get() + (n * PAGE) as u64);
    for round in 0..cx.rounds() {
        let [from, to] = PLACES[round as usize % 2];
        let old = va((1 << 30) + (from * PAGE) as u64);
        let new = va((1 << 31) + (to * PAGE) as u64);
        let space = Active::own(cx);
        let comes = |cx: &mut Cx, first: u16| {
            map(cx, &space, Some(old), PAGES, WRITE).expect("room");
            for n in 0..PAGES {
                let mut code = [0; 8];
                code.copy_from_slice(bytes_of(&says(first + n as u16)));
                put(cx, &space, page(old, n).get(), &mut code).expect("it may be written");
            }
            protect(cx, &space, range(old, PAGES), Some(RUN)).expect("it's mapped");
        };
        let runs = |at: UserVa, first: u16| {
            for n in 0..PAGES {
                let says = (Trap::Syscall { imm: 0 }, u64::from(first) + n as u64);
                assert_eq!(run(page(at, n)), says, "a CPU ran old code");
            }
        };
        let first = (round % 1000) as u16 * 10;
        comes(cx, first);
        runs(old, first);
        relocate(
            cx,
            &space,
            range(old, PAGES),
            range(new, PAGES),
            Leaves::Nothing,
        )
        .expect("room");
        runs(new, first);
        let (trap, _) = run(old);
        let access = Access::Execute;
        assert_eq!(
            trap,
            Trap::PageFault { va: old, access },
            "nothing is there"
        );
        comes(cx, first + 5);
        runs(old, first + 5);
        runs(new, first);
        drop(space);
        cx.drain();
        cx.round_done();
    }
}
/// A file of the image that this machine has.
fn file(cx: &mut Cx, name: &str) -> Node<OneEach> {
    let images = start::record().images();
    // SAFETY: `tests/code.rs` starts the rows that come here, and its machine has an image of this length.
    let image = unsafe { ImageBytes::new::<OneEach>(images.start, IMAGE) };
    let root = Node::root_of(image.expect("it's in the area for images")).expect("a good image");
    let name = Name::new(name.as_bytes()).expect("a name");
    let asker = carrick_files::Asker::nobody(&cx.me);
    let file = root.lookup(&mut cx.at, &asker, name, Until::default());
    file.expect("it isn't damaged").expect("it's there")
}
/// Private pages over a file, from its page `first` on.
fn private(
    cx: &mut Cx,
    file: &Node<OneEach>,
    first: PageNr,
    rights: Rights,
) -> NewMapping<OneEach> {
    let source = Source {
        object: file
            .object(
                &mut cx.at,
                &carrick_files::Asker::nobody(&cx.me),
                carrick_files::MayWrite::No,
                carrick_sync::Until::default(),
            )
            .expect("it's a file"),
        first,
        most: ALL,
        keeps: None,
    };
    NewMapping {
        rights: Some(rights),
        mark: Mark::default(),
        what: Mapped::Private(Some(source)),
    }
}
/// The same as `new_pages_stay_out_of_a_move`, for pages of a file. They come from before the touched page too.
fn a_files_pages_stay_out_of_a_move(cx: &mut Cx) {
    static MET: Meeting = Meeting::new("a touch brings pages of a file beside a move");
    let long = file(cx, LONG);
    OneEach::brings(Pages(16));
    let around = Around {
        maps: &|cx, space, all| {
            let new = private(cx, &long, PageNr(0), WRITE);
            map_at(cx, space, Some(all.start), all.pages.0, new).expect("room");
        },
        begins: &begins,
        reads: true,
    };
    beside_a_move(cx, &MET, &around)
}
/// Two programs of one CPU have code at the same address, from other pages of an image. They take turns, and each runs its own.
///
/// And when one CPU touches such a page for the first time in a space, the other CPU runs it already. So the kernel tells the
/// caches that it is code while it's in use. The two CPUs change places with each round.
fn different_code_at_one_address(cx: &mut Cx) {
    /// The round whose page both have.
    static BOTH_HAVE_IT: AtomicU32 = AtomicU32::new(0);
    assert_eq!(cx.cpus, 2, "each has a part of its own");
    let text = file(cx, TEXT);
    let at = va(1 << 21);
    for round in 1..=cx.rounds() {
        let page = |behind: u32| ((round + behind) % u32::from(PAGES_OF_TEXT)) as u16;
        let pages = [page(0), page(1)];
        let programs = pages.map(|page| {
            let new = private(cx, &text, PageNr(page.into()), RUN);
            let space = Active::own(cx);
            map_at(cx, &space, Some(at), 1, new).expect("room");
            space.leave()
        });
        let [(first, its), (second, its_other)] = [0, 1].map(|n| (&programs[n], pages[n]));
        if cx.cpu.0 == round % 2 {
            assert_eq!(runs(cx, first, at), (its, 1), "a new page");
            cx.meet();
            loop {
                let both = BOTH_HAVE_IT.load(Acquire) == round;
                assert_eq!(runs(cx, first, at), (its, 0), "another CPU gets this page");
                if both {
                    break;
                }
            }
        } else {
            cx.meet();
            assert_eq!(runs(cx, first, at), (its, 1), "a page that runs elsewhere");
            BOTH_HAVE_IT.store(round, Release);
        }
        assert_eq!(runs(cx, second, at), (its_other, 1), "the first one's code");
        for _ in 0..2 {
            assert_eq!(runs(cx, first, at), (its, 0), "the second one's code");
            assert_eq!(runs(cx, second, at), (its_other, 0), "the first one's code");
        }
        drop(programs);
        cx.drain();
        cx.round_done()
    }
}
/// Runs what is at `at` in `space`, and returns what it said and how many faults it had.
fn runs(cx: &mut Cx, space: &Ref<Space>, at: UserVa) -> (u16, u32) {
    Active::with(cx, space, |cx, space| {
        for faults in 0..2 {
            match run(at) {
                (Trap::PageFault { va, access }, _) => {
                    let done = space.resolve(&mut cx.at, &cx.me, va, access);
                    done.expect("it may be run");
                }
                (Trap::Syscall { .. }, said) => return (said as u16, faults),
                (other, _) => panic!("{other:?}"),
            }
        }
        panic!("a fault that never ends")
    })
}

/// A program that writes one byte into each page from one address up to another, and calls the kernel.
#[cfg(target_arch = "x86_64")]
const WRITES_EACH_PAGE: [u64; 3] = [
    0x0010_00c7_8148_0788, // l: mov [rdi], al; add rdi, 4096
    0x050f_f272_f739_4800, // cmp rdi, rsi; jb l; syscall
    0,
];
#[cfg(target_arch = "aarch64")]
const WRITES_EACH_PAGE: [u64; 3] = [
    0x9140_0421_3900_0020, // l: strb w0, [x1]; add x1, x1, 4096
    0x54ff_ffa3_eb02_003f, // cmp x1, x2; b.lo l
    0xd400_0001,           // svc 0
];
fn regs(code: UserVa, from: UserVa, to: u64) -> <Cpu as Arch>::Regs {
    let mut regs = <Cpu as Arch>::Regs::start(code, code);
    #[cfg(target_arch = "x86_64")]
    let [first, end] = [&mut regs.rdi, &mut regs.rsi];
    #[cfg(target_arch = "aarch64")]
    let [_, first, end, ..] = &mut regs.general;
    (*first, *end) = (from.get(), to);
    regs
}
/// How long a program needs for one page if its space is large and it writes to each: when the page is its own, when it
/// has a child that has them all too, and when that child has gone. It prints nanoseconds, and wants nothing but the
/// right number of faults, because a machine that is busy with something else would fail it.
fn a_big_space_is_written_again(cx: &mut Cx) {
    const PAGES: usize = 6_000;
    let nanos = |from: Ticks| {
        let ticks = u128::from(Cpu::now().0 - from.0);
        let each = ticks * 1_000_000_000 / u128::from(start::record().counter_hz) / PAGES as u128;
        each as u64
    };
    if cx.cpu.0 == 0 {
        let parent = Active::own(cx).leave();
        let code = va(1 << 21);
        let first = va(1 << 30);
        Active::with(cx, &parent, |cx, space| {
            map(cx, space, Some(code), 1, WRITE).expect("room");
            let mut bytes = [0; 24];
            bytes.copy_from_slice(bytes_of(&WRITES_EACH_PAGE));
            put(cx, space, code.get(), &mut bytes).expect("it may be written");
            protect(cx, space, range(code, 1), Some(RUN)).expect("it's mapped");
            map(cx, space, Some(first), PAGES, WRITE).expect("room")
        });
        // Returns how many faults it had, and how long each page took.
        let writes = |cx: &mut Cx| {
            Active::with(cx, &parent, |cx, space| {
                let end = first.get() + (PAGES * PAGE) as u64;
                let mut regs = regs(code, first, end);
                // What it writes. A page of zeros would look as if nobody had used it, and a fork gives such a page back.
                #[cfg(target_arch = "x86_64")]
                let byte = &mut regs.rax;
                #[cfg(target_arch = "aarch64")]
                let byte = &mut regs.general[0];
                *byte = 1;
                let (from, mut faults) = (Cpu::now(), 0);
                loop {
                    match Cpu::enter_user(&mut regs).trap {
                        Trap::PageFault { va, access } => {
                            faults += 1;
                            space
                                .resolve(&mut cx.at, &cx.me, va, access)
                                .expect("it may do that");
                            // As a kernel does it before it goes back.
                            cx.drain()
                        }
                        Trap::Pending => _ = Cpu::cpu().pending.swap(0, SeqCst),
                        Trap::Syscall { .. } => break,
                        other => panic!("{other:?}"),
                    }
                }
                (faults, nanos(from))
            })
        };
        writes(cx);
        for _ in 0..cx.rounds() {
            let (own, own_ns) = writes(cx);
            let from = Cpu::now();
            let child = shared_tests::fork(cx, &parent);
            let fork_ns = nanos(from);
            let (shared, shared_ns) = writes(cx);
            drop(child);
            cx.drain();
            drop(shared_tests::fork(cx, &parent));
            cx.drain();
            let (last, last_ns) = writes(cx);
            assert_eq!([own, shared, last], [0, PAGES, PAGES], "faults");
            for (out, ns) in (cx.shared.out.iter()).zip([own_ns, fork_ns, shared_ns, last_ns]) {
                let least = out.load(Relaxed);
                if least == 0 || ns < least {
                    out.store(ns, Relaxed)
                }
            }
            cx.round_done()
        }
    } else {
        (0..cx.rounds()).for_each(|_| cx.round_done())
    }
    cx.meet()
}

/// A program that waits until the byte at one address is the one in its register, and at once reads the byte at
/// another. There is no barrier between the two, and the kernel has no part in it. Then it calls the kernel. It counts
/// how often it has looked at the first one.
#[cfg(target_arch = "x86_64")]
const READS_WHEN_TOLD: [u64; 3] = [
    0x078a_fa75_0638_c2ff, // l: inc edx; cmp [rsi], al; jne l; mov al, [rdi]
    0x050f,                // syscall
    0,
];
#[cfg(target_arch = "aarch64")]
const READS_WHEN_TOLD: [u64; 3] = [
    0x3940_0043_9100_0484, // l: add x4, x4, 1; ldrb w3, [x2]
    0x54ff_ffa1_6b00_007f, // cmp w3, w0; b.ne l
    0xd400_0001_3940_0020, // ldrb w0, [x1]; svc 0
];
/// The register that such a program compares, and later reads into.
fn byte_of(regs: &mut <Cpu as Arch>::Regs) -> &mut u64 {
    #[cfg(target_arch = "x86_64")]
    return &mut regs.rax;
    #[cfg(target_arch = "aarch64")]
    return &mut regs.general[0];
}
/// How often it has looked.
fn looks_of(regs: &<Cpu as Arch>::Regs) -> u64 {
    #[cfg(target_arch = "x86_64")]
    return regs.rdx;
    #[cfg(target_arch = "aarch64")]
    return regs.general[4];
}
/// One CPU touches a new page, and then another one's program does. That CPU may refuse although the page is there by now. Then
/// the kernel changes nothing, and the program reads the page at its second try.
///
/// Each round has it twice. First the refusal is out of date for certain: the page comes after it, and before the
/// kernel looks. Then the program itself hears of the page, from the other CPU's plain write, and reads it with its
/// very next instruction. An Arm CPU may refuse that, and `out[0]` says how often it did. That says nothing about
/// FEAT_ETS2 (DESIGN.md D7): a branch doesn't order the two reads, so a CPU that has it may look for the page too early
/// as well. A program that must be sure reads the byte with `ldarb`.
///
/// The second case is one only if the program is waiting already when the byte comes. Otherwise the way into it is the
/// barrier that shall be missing. `out[1]` says in how many rounds it had looked in vain before.
fn a_page_mapped_just_now(cx: &mut Cx) {
    static REFUSED: Meeting = Meeting::new("a page comes when a CPU has just refused it");
    assert_eq!(cx.cpus, 2, "each has a part of its own");
    let space = Active::shared(cx);
    let page = |n: usize| va((1 << 21) + (n * PAGE) as u64);
    let [code, told, at] = [page(0), page(1), page(2)];
    // Never the same in two rounds that follow each other, and never 0, which is what the page has.
    let word = |round: u32| (round % 255) as u8 + 1;
    if cx.cpu.0 == 0 {
        map(cx, &space, Some(code), 2, WRITE).expect("room");
        let mut bytes = [0; 24];
        bytes.copy_from_slice(bytes_of(&READS_WHEN_TOLD));
        put(cx, &space, code.get(), &mut bytes).expect("it may be written");
        put(cx, &space, told.get(), &mut [word(0)]).expect("it may be written");
        protect(cx, &space, range(code, 1), Some(RUN)).expect("it's mapped");
        let mut refused = REFUSED.comes(cx.rounds());
        for round in 1..=cx.rounds() {
            cx.meet();
            refused.wait();
            map(cx, &space, Some(at), 1, WRITE).expect("room");
            touch(cx, &space, range(at, 1));
            // The other side counts what was done from here on.
            fence(Release);
            refused.come();
            cx.meet();
            unmap(cx, &space, range(at, 1)).expect("it's mapped");
            cx.drain();
            cx.meet();
            cx.meet();
            map(cx, &space, Some(at), 1, WRITE).expect("room");
            touch(cx, &space, range(at, 1));
            assert!(dares(told, word(round)), "it may be written");
            cx.meet();
            unmap(cx, &space, range(at, 1)).expect("it's mapped");
            cx.drain();
            cx.round_done()
        }
        return;
    }
    let mut refused = REFUSED.stays(cx.rounds());
    let (mut late, mut waited) = (0, 0);
    for round in 1..=cx.rounds() {
        cx.meet();
        let (faults, _) = reads_when_told(cx, &space, [code, at, told], word(round - 1), || {
            refused.stay();
            fence(Acquire)
        });
        assert_eq!(faults, 1, "nothing was there at first");
        cx.meet();
        cx.meet();
        assert_eq!(glances(at), None, "the page has gone");
        cx.meet();
        let (faults, looks) = reads_when_told(cx, &space, [code, at, told], word(round), || {});
        late += faults;
        waited += u64::from(looks > 1);
        cx.shared.out[0].store(late, Relaxed);
        cx.shared.out[1].store(waited, Relaxed);
        cx.meet();
        cx.round_done()
    }
}
/// Runs that program until it has read the page, and returns how often the CPU refused, never twice, and how often the
/// program looked at the byte. `refused` comes before the kernel looks at a refusal. By then the page is there.
fn reads_when_told(
    cx: &mut Cx,
    space: &Space,
    [code, at, told]: [UserVa; 3],
    word: u8,
    mut refused: impl FnMut(),
) -> (u64, u64) {
    let mut regs = regs(code, at, told.get());
    *byte_of(&mut regs) = u64::from(word);
    let mut faults = 0;
    loop {
        match Cpu::enter_user(&mut regs).trap {
            Trap::PageFault { va, access } => {
                assert_eq!((va, access), (at, Access::Read), "another fault");
                faults += 1;
                assert_eq!(faults, 1, "a CPU goes on refusing a page that is there");
                refused();
                let done = || {
                    let counts = OneEach::counts();
                    [Count::Flush, Count::FrameOut, Count::PageCopied].map(|c| counts[c as usize])
                };
                let before = done();
                space
                    .resolve(&mut cx.at, &cx.me, va, access)
                    .expect("a refusal that is out of date isn't the program's mistake");
                assert_eq!(done(), before, "flushes, frames and copies for nothing")
            }
            Trap::Pending => _ = Cpu::cpu().pending.swap(0, SeqCst),
            Trap::Syscall { .. } => break,
            other => panic!("{other:?}"),
        }
    }
    let read = *byte_of(&mut regs) as u8;
    assert_eq!(read, 0, "a new page is empty");
    (faults, looks_of(&regs))
}
