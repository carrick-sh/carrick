//! The tests of `kernel/memory.rs` about Linux programs: how one gets into its space, and what it finds there.
//! They need no kernel, so each CPU runs its program itself. Its file is in the image that the runner has mapped.
use crate::{
    cx::Cx,
    memory_tests::{free_frames, out},
    space_tests::{Active, Space, get, map, put, unmap, va},
    start::record,
};
use carrick_arch::{Access, Arch, PAGE, Pages, Rights, Trap, UserFault, UserRegs, UserVa, VaRange};
use carrick_elf::*;
use carrick_files::Node;
use carrick_guest_linux::{Brought, LinuxRegs, Loader, Opened, Start, place};
use carrick_ladder::{
    kernels::load::{CODE, CODE_BYTES, HELLO, PUSHES_AT},
    one_each::{Cpu, OneEach},
};
use carrick_linux_abi::{
    ByteCount, Call, CpuCan, Ends, Fd, Features, First, FirstStack, MountList, Parsed, Part,
    Payload, Program, Told, Word,
};
use carrick_mem::{Array, Counted, ImageBytes, MemObject, Ref, Sys, Transfer};
use carrick_sync::{At, Current, Killed, Top, Until};
use carrick_wire::{
    Count, Racy, StartError, Writer,
    image::{BLOCK, Name},
};
use core::{
    cell::UnsafeCell,
    ffi::CStr,
    ops::{Deref, DerefMut},
    sync::atomic::{
        AtomicBool,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
    },
};

/// False if `test` isn't in this file.
pub fn row(cx: &mut Cx, test: &str) -> bool {
    match test {
        "a_segment_that_starts_inside_a_page" => a_segment_that_starts_inside_a_page(cx),
        "a_stack_ends_at_a_hole" => a_stack_ends_at_a_hole(cx),
        "a_program_too_big_for_memory_is_not_started" => {
            a_program_too_big_for_memory_is_not_started(cx)
        }
        _ => return false,
    }
    true
}

type Regs = <Cpu as Arch>::Regs;
const X86_RUNS: bool = cfg!(target_arch = "x86_64");
/// What the image has as [`HELLO`].
#[cfg(target_arch = "x86_64")]
const HELLO_BYTES: &[u8] = include_bytes!("../programs/hello.x86_64");
#[cfg(target_arch = "aarch64")]
const HELLO_BYTES: &[u8] = include_bytes!("../programs/hello.aarch64");

/// More than crosses the kernel's stack at once, and no two pieces of it are the same.
const LONG: &CStr = {
    const BYTES: [u8; 1200] = {
        let mut bytes = [0; 1200];
        let mut n = 0;
        while n < bytes.len() - 1 {
            bytes[n] = b'0' + (n * n % 71) as u8;
            n += 1;
        }
        bytes
    };
    match CStr::from_bytes_with_nul(&BYTES) {
        Ok(text) => text,
        Err(_) => panic!("its only zero is the last byte"),
    }
};
const RANDOM: [u8; 16] = *b"sixteen of these";
/// These tests are alone, and nobody kills them.
impl Loader<OneEach> for Cx {
    fn with<R>(&mut self, what: impl FnOnce(&mut At<'_, Top>, &Current<'_, OneEach>) -> R) -> R {
        what(&mut self.at, &self.me)
    }
    fn with_a_clock<R>(
        &mut self,
        what: impl FnOnce(&mut At<'_, Top>, &dyn Fn() -> carrick_wire::WallTime) -> R,
    ) -> R {
        what(&mut self.at, &|| carrick_wire::WallTime(0))
    }
    fn file_wait<T>(
        &mut self,
        mut once: impl FnMut(
            &mut At<'_, Top>,
            &carrick_files::Asker<'_, OneEach>,
            carrick_sync::Until,
        ) -> Result<T, carrick_files::FileEnd>,
    ) -> Result<T, carrick_files::FileEnd> {
        let asker = carrick_files::Asker::nobody(&self.me);
        once(&mut self.at, &asker, carrick_sync::Until::default())
    }
    fn step(&mut self) -> Result<(), Killed> {
        Ok(())
    }
}
const PATH: &CStr = c"/bin/it";
/// Room for a payload, or for the head of a program.
type Small = [u8; 4096];
/// The kernel's stack has 16 KiB. With these on it, nothing would be left for what the tests call. They aren't from
/// the heap either, because one test leaves that without a frame.
struct Room {
    taken: AtomicBool,
    bytes: UnsafeCell<Small>,
}
// SAFETY: only whoever has taken it gets at the bytes.
unsafe impl Sync for Room {}
/// A head and a payload for each of two CPUs.
static ROOMS: [Room; 4] = [const {
    Room {
        taken: AtomicBool::new(false),
        bytes: UnsafeCell::new([0; _]),
    }
}; 4];
/// Whoever has it is alone in that room, until this goes.
struct InRoom(&'static Room);
impl InRoom {
    /// It's all zeros.
    fn new() -> InRoom {
        let free = |room: &&Room| !room.taken.swap(true, Acquire);
        let mut room = InRoom(ROOMS.iter().find(free).expect("each CPU has only two"));
        room.fill(0);
        room
    }
}
impl Deref for InRoom {
    type Target = Small;
    fn deref(&self) -> &Small {
        // SAFETY: this one has taken it.
        unsafe { &*self.0.bytes.get() }
    }
}
impl DerefMut for InRoom {
    fn deref_mut(&mut self) -> &mut Small {
        // SAFETY: this one has taken it.
        unsafe { &mut *self.0.bytes.get() }
    }
}
impl Drop for InRoom {
    fn drop(&mut self) {
        self.0.taken.store(false, Release)
    }
}

/// A file of the image.
fn file(cx: &mut Cx, name: &str) -> Node<OneEach> {
    // SAFETY: `tests/load.rs` has given the runner an image, and an image is at least one block.
    let image = unsafe { ImageBytes::new::<OneEach>(record().images().start, BLOCK) };
    let root = Node::root_of(image.expect("one block")).expect("it's packed");
    let name = Name::new(name.as_bytes()).expect("a name");
    let asker = carrick_files::Asker::nobody(&cx.me);
    let there = root.lookup(&mut cx.at, &asker, name, Until::default());
    there.expect("a good image").expect("the image has it")
}
/// What a program shows of its file.
struct Shown<'a> {
    program: &'a Program<'a>,
    object: &'a Ref<MemObject<OneEach>>,
    /// All of that file.
    bytes: &'a [u8],
}
/// Starts a program in a space of its own.
fn start(
    cx: &mut Cx,
    args: &[&CStr],
    env: &[&CStr],
    what: Shown<'_>,
) -> (Active, Result<Start, StartError>) {
    let space = Active::own(cx);
    let mut buffer = InRoom::new();
    let first = First {
        path: PATH,
        folder: c"/",
        features: Features::default(),
        mounts: MountList::default(),
    };
    let len = Payload::write(&first, args, env, &mut *buffer).expect("room");
    let payload = Payload::read(&buffer[..len]).expect("we wrote it");
    let (platform, can) = (Regs::PLATFORM, Regs::can());
    let min_sig_stack = carrick_linux_abi::Word::from(
        <<Regs as LinuxRegs>::Cpu as carrick_linux_abi::Cpu>::LONGEST_FRAME as u64,
    );
    let stack = FirstStack::new(
        payload.told(),
        PATH,
        what.program,
        platform,
        can,
        min_sig_stack,
        RANDOM,
    );
    let stack = stack.expect("short");
    let mut strings = Brought(payload.strings());
    let start = place(&space, cx, what.object, None, &stack, &mut strings);
    if let Ok(start) = &start {
        for part in what.program.parts() {
            check_part(cx, &space, &part, what.bytes)
        }
        check_stack(cx, &space, &stack, payload.strings(), start.sp);
    }
    (space, start)
}
/// The same for the program that is all in the image.
fn start_hello(cx: &mut Cx, args: &[&CStr], env: &[&CStr]) -> (Active, Result<Start, StartError>) {
    let file = file(cx, HELLO);
    let opened = Opened::read(cx, &file).expect("it's a file");
    let what = Shown {
        program: &opened.program().expect("it runs"),
        object: &opened.object,
        bytes: HELLO_BYTES,
    };
    start(cx, args, env, what)
}
fn pages(range: VaRange) -> impl Iterator<Item = u64> {
    (range.start.get()..range.end()).step_by(PAGE)
}
/// Every byte of its pages is the file's or zero, and a program may do there what the file says, and no more.
fn check_part(cx: &mut Cx, space: &Space, part: &Part, file: &[u8]) {
    let start = part.pages.start.get();
    // Whole pages show the file, also what the program doesn't ask for. If it may write there, its own zeros come first.
    let (first, shown) = part.from.map_or((0, 0), |from| {
        let first = from.from().0 / PAGE as u64 * PAGE as u64;
        let end = part.at.get() + from.len();
        let writes = part.rights.is_some_and(|rights| rights.write);
        let all = part.has_zeros && writes;
        (
            first,
            if all {
                end
            } else {
                end.next_multiple_of(PAGE as u64)
            } - start,
        )
    });
    for page in pages(part.pages) {
        let Some(rights) = part.rights else {
            check_rights(cx, space, page, None);
            continue;
        };
        for at in (page..page + PAGE as u64).step_by(256) {
            let mut there = [0xff; 256];
            get(cx, space, at, &mut there).expect("a program can always read what it has");
            for (byte, into) in there.iter().zip(at - start..) {
                let ours = file.get((first + into) as usize).filter(|_| into < shown);
                assert_eq!(
                    byte,
                    ours.unwrap_or(&0),
                    "at {into:#x} of a part at {start:#x}"
                );
            }
        }
        check_rights(cx, space, page, Some(rights));
    }
}
/// What a program may do with a page. It tries all three.
fn check_rights(cx: &mut Cx, space: &Space, page: u64, rights: Option<Rights>) {
    let end = page + PAGE as u64;
    let may = |right: fn(Rights) -> bool| rights.is_some_and(right);
    let mut last = [0; 4];
    let reads = get(cx, space, end - 4, &mut last);
    assert_eq!(reads.is_ok(), rights.is_some(), "may {page:#x} be read?");
    let zeros = last == [0; 4];
    let writes = put(cx, space, end - 4, &mut last).is_ok();
    assert_eq!(writes, may(|r| r.write), "may {page:#x} be written?");
    // Only of zeros do we know what they do. The program itself runs the others.
    if zeros || !may(|r| r.execute) {
        assert_eq!(runs(end - 4), may(|r| r.execute), "may {page:#x} run?");
    }
}
/// Whether a program may run what is at `at`, where there are zeros. They do nothing, on either CPU, but end
/// it in a way of their own.
fn runs(at: u64) -> bool {
    let at = UserVa::new(at).expect("in the user half");
    let fault = |va, access| Trap::PageFault { va, access };
    let null = UserVa::new(0).expect("a null pointer");
    let ran = if X86_RUNS {
        // `add [rax], al`, and RAX is 0. It reads there before it writes, and may stop at either.
        [fault(null, Access::Read), fault(null, Access::Write)]
    } else {
        [Trap::Fault(UserFault::Undefined); 2]
    };
    let trap = next(&mut Regs::start(at, at));
    let runs = ran.contains(&trap);
    let refused = fault(at, Access::Execute);
    assert!(runs || trap == refused, "{trap:?} at {at:?}");
    runs
}
/// As on Linux: 8 MiB from the stack's end, with all that the program finds there.
const STACK: u64 = 8 << 20;
/// Looks whether everything that goes on a first stack is there.
struct Looks<'a> {
    cx: &'a mut Cx,
    space: &'a Space,
    strings: &'a [u8],
    /// So many bytes were as they should be.
    good: usize,
}
impl Ends for Looks<'_> {
    type Error = usize;
    fn next(&mut self, into: &mut [u8]) -> Result<usize, usize> {
        // Other pieces than the loader has.
        let n = self.strings.len().min(into.len()).min(100);
        let (now, later) = self.strings.split_at(n);
        into[..n].copy_from_slice(now);
        self.strings = later;
        Ok(n)
    }
    fn put(&mut self, to: UserVa, piece: &Racy<'_>) -> Result<(), usize> {
        let (mut there, mut wanted) = ([0; 512], [0; 512]);
        let there = &mut there[..piece.len()];
        get(self.cx, self.space, to.get(), there)?;
        let wanted = &mut wanted[..piece.len()];
        piece.copy_to(wanted);
        assert_eq!(there, wanted, "at {to:?}");
        self.good += piece.len();
        Ok(())
    }
}
/// `sp` is where the stack begins, and below there is more room, and then a hole.
fn check_stack(cx: &mut Cx, space: &Space, stack: &FirstStack<'_>, strings: &[u8], sp: UserVa) {
    let rights = stack.program().stack();
    assert_eq!(sp.get() % 16, 0);
    let mut looks = Looks {
        cx: &mut *cx,
        space,
        strings,
        good: 0,
    };
    assert_eq!(stack.write(sp, Word::ZERO, &mut looks), Ok(()));
    assert_eq!(looks.good, stack.len(), "it isn't all there");
    let end = sp.get() + stack.len() as u64;
    assert_eq!(end % PAGE as u64, 0, "something is above it");
    let lowest = end - STACK;
    let whole = sp.get() - sp.get() % PAGE as u64;
    let there = get(cx, space, lowest, &mut [0]);
    assert_eq!(there, Ok(()), "how far below its end a stack goes");
    // It's one mapping, so a few pages of it say it all.
    let some = lowest + (cx.below(((whole - lowest) as usize) / PAGE) * PAGE) as u64;
    for page in [lowest, some, whole - PAGE as u64] {
        check_rights(cx, space, page, Some(rights));
    }
    assert_eq!(put(cx, space, sp.get() - 4, &mut [0; 4]), Ok(()));
    assert_eq!(runs(sp.get() - 4), rights.execute);
    assert_eq!(
        get(cx, space, lowest - 1, &mut [0]),
        Err(0),
        "no hole below"
    );
    let new = map(cx, space, None, 1, rights).expect("there is room");
    let close = lowest - GUARD * PAGE as u64..lowest;
    let new = VaRange {
        start: new,
        pages: Pages(1),
    };
    assert!(
        !close.contains(&new.start.get()),
        "how close a new mapping comes to the stack"
    );
    unmap(cx, space, new).expect("it's a whole mapping");
}
/// So many pages stay free below a stack, as on Linux.
const GUARD: u64 = 256;

/// Runs a program up to its next trap.
fn next(regs: &mut Regs) -> Trap {
    loop {
        let trap = Cpu::enter_user(regs).trap;
        if trap != Trap::Pending {
            return trap;
        }
        Cpu::cpu().pending.swap(0, SeqCst);
    }
}
/// Runs a program to its end, which must be a 7. It may write `says` on its standard output and its standard
/// error, in this order.
fn run(cx: &mut Cx, space: &Space, start: Start, says: [&[u8]; 2]) {
    let mut regs = Regs::start(start.pc, start.sp);
    let mut left = says;
    loop {
        let trap = next(&mut regs);
        assert_eq!(trap, Trap::Syscall { imm: 0 }, "at {:#x}", regs.pc());
        #[expect(clippy::disallowed_methods, reason = "this is the program's door here")]
        let (call, [a, b, c, ..]) = regs.call();
        if call == Call::Write {
            let fd = a.fd().expect("one that may be open");
            let to = &mut left[usize::from(fd == Fd::STDERR)];
            let mut from = Transfer::new(
                space,
                b.buffer_of_read_or_write(c).expect("in the user half"),
            );
            let n = from.left();
            let mut text = [0; 64];
            let text = &mut text[..n];
            let got = from.get(&mut cx.at, &cx.me, &Racy::of(text));
            assert!(got.is_ok(), "it's there");
            *to = to.strip_prefix(&*text).expect("it says something else");
            regs.answer(ByteCount::capped(n).into());
        } else {
            assert_eq!(call, Call::ExitGroup, "it makes another call");
            assert_eq!(a.exit_code().get(), 7);
            assert_eq!(left, [b"", b""], "it hasn't said everything");
            return;
        }
    }
}

/// Both of our `hello`s have their code in the middle of a page. It's there, and the program runs.
fn a_segment_that_starts_inside_a_page(cx: &mut Cx) {
    let file = file(cx, HELLO);
    let opened = Opened::read(cx, &file).expect("it's a file");
    let hello = opened.program().expect("it runs");
    let inside = |at: UserVa| !at.get().is_multiple_of(PAGE as u64);
    assert!(hello.parts().any(|part| inside(part.at)));
    let texts = [c"hello", c"", LONG, c"A=1", c"PATH=/usr/bin:/bin"];
    for _ in 0..cx.rounds() {
        let (args, env) = (cx.below(texts.len()), cx.below(texts.len()));
        let (space, start) = start_hello(cx, &texts[..args], &texts[env..]);
        let start = start.expect("there is room");
        assert_eq!(start.pc, hello.entry);
        run(
            cx,
            &space,
            start,
            [b"hello from carrick\n", b"hello stderr\n"],
        );
        drop(space);
        cx.drain();
        cx.round_done();
    }
    cx.meet();
    assert_eq!(out(Count::FrameOut, Count::FrameBack), 0, "a frame stayed");
}

const HEADER: usize = size_of::<FileHeader>();
const CODE_AT: u64 = 0x40_0000;
/// The last page of the user half.
const LAST: u64 = UserVa::END - PAGE as u64;
/// The head of a program whose first part begins at `at` and shows [`CODE`], and that has `more` of memory only.
struct Made(InRoom);
impl Made {
    fn new(at: u64, more: &[Segment]) -> Made {
        let mut head = InRoom::new();
        let mut to = Writer::new(&mut *head);
        let header = FileHeader {
            ident: Ident::ELF64,
            kind: FileKind::FIXED,
            machine: Regs::MACHINE,
            version: 1,
            entry: Address(at + PUSHES_AT as u64),
            segments: FileOffset(HEADER as u64),
            sections: FileOffset(0),
            flags: 0,
            own_len: HEADER as u16,
            segment_len: size_of::<Segment>() as u16,
            segment_count: 1 + more.len() as u16,
            section_len: 0,
            section_count: 0,
            section_names: 0,
        };
        let flags = SegmentFlags(SegmentFlags::READ.0 | SegmentFlags::EXECUTE.0);
        let len = CODE_BYTES.len() as u64;
        let own = Segment {
            flags,
            file_len: len,
            ..memory(at, len)
        };
        to.put(&header).expect("room");
        for segment in core::iter::once(&own).chain(more) {
            to.put(segment).expect("room");
        }
        assert!(to.len() <= PUSHES_AT, "the head is longer than its zeros");
        Made(head)
    }
    fn program(&self) -> Program<'_> {
        let head = &self.0[..CODE_BYTES.len()];
        let Ok(Parsed::Program(program)) =
            Program::parse(head, CODE_BYTES.len() as u64, Regs::MACHINE)
        else {
            panic!("it's a program, and all of its head is here")
        };
        program
    }
}
/// A part that has nothing in the file.
fn memory(at: u64, len: u64) -> Segment {
    Segment {
        kind: SegmentKind::LOAD,
        flags: SegmentFlags(SegmentFlags::READ.0 | SegmentFlags::WRITE.0),
        offset: FileOffset(0),
        address: Address(at),
        physical: Address(at),
        file_len: 0,
        memory_len: len,
        align: PAGE as u64,
    }
}
/// The stack never meets a part, wherever the program has them, and one that grows too long stops the program.
/// It's as high as it can be. The code itself may be in the last page.
fn a_stack_ends_at_a_hole(cx: &mut Cx) {
    const PAGES: u64 = STACK / PAGE as u64;
    const NEEDS: u64 = PAGES + GUARD;
    let page = |n: u64| UserVa::END - n * PAGE as u64;
    let code = file(cx, CODE)
        .object(
            &mut cx.at,
            &carrick_files::Asker::nobody(&cx.me),
            carrick_files::MayWrite::No,
            carrick_sync::Until::default(),
        )
        .expect("it's a file");
    for _ in 0..cx.rounds() {
        // From the top down, with gaps that are just too small or just large enough.
        let mut parts = [memory(0, 0); 5];
        let count = cx.below(parts.len() + 1);
        // How many pages below the end the stack ends, in the first gap that is large enough.
        let on_top = cx.below(2) == 1;
        let (mut below, mut expected) = (u64::from(on_top), None);
        for part in &mut parts[..count] {
            let gap = [0, 1, NEEDS - 1, NEEDS, NEEDS + 1][cx.below(5)];
            if gap >= NEEDS {
                expected = expected.or(Some(below));
            }
            let pages = 1 + cx.below(3) as u64;
            below += gap + pages;
            *part = Segment {
                flags: SegmentFlags(cx.below(8) as u32),
                ..memory(page(below), pages * PAGE as u64)
            };
        }
        let expected = page(expected.unwrap_or(below));
        // In any order.
        for n in 1..count {
            parts.swap(n, cx.below(n + 1));
        }
        // And one that says whether the stack may run, or none.
        let stack = Segment {
            kind: SegmentKind(0x6474_e551),
            flags: SegmentFlags(6 + cx.below(2) as u32),
            ..memory(0, 0)
        };
        let mut more = [stack; 6];
        more[1..=count].copy_from_slice(&parts[..count]);
        let more = &more[cx.below(2)..=count];
        let made = Made::new(if on_top { LAST } else { CODE_AT }, more);
        let what = Shown {
            program: &made.program(),
            object: &code,
            bytes: CODE_BYTES,
        };
        let (space, start) = start(cx, &[c"p"], &[], what);
        let start = start.expect("there is a place for its stack");
        // It is nearly there already. Each page would take it a while.
        let deep = start.sp.get() - start.sp.get() % PAGE as u64 - (PAGES - 4) * PAGE as u64;
        let mut regs = Regs::start(start.pc, va(deep));
        // Its own pages come as it gets there.
        let (at, access) = loop {
            let Trap::PageFault { va: at, access } = next(&mut regs) else {
                panic!("it goes on without a stack")
            };
            if space.resolve(&mut cx.at, &cx.me, at, access).is_err() {
                break (at, access);
            }
        };
        assert_eq!(access, Access::Write);
        // It may also be too high, and that isn't an overflow of ours.
        let used = expected.wrapping_sub(at.get());
        assert!(
            (STACK + 1..=STACK + 16).contains(&used),
            "no hole below, or the stack isn't where it should be: from {expected:#x} down to {:#x}",
            at.get()
        );
        drop(space);
        cx.drain();
        cx.round_done();
    }
}

/// Wherever the memory runs out, the answer is the same, and everything comes back.
fn a_program_too_big_for_memory_is_not_started(cx: &mut Cx) {
    for _ in 0..cx.rounds() {
        if cx.cpu.0 == 0 {
            run_out(cx)
        }
        cx.round_done();
    }
}
/// A program that can write to more zeros than the machine has memory isn't begun, as on Linux. With fewer it is, because
/// they are only addresses, and come when they are touched. What the loader writes needs memory at once.
fn run_out(cx: &mut Cx) {
    const FAR: u64 = 1 << 32;
    let zeros = |pages: usize| memory(FAR, (pages * PAGE) as u64);
    let only_read = |part: Segment| Segment {
        flags: SegmentFlags::READ,
        ..part
    };
    let code = file(cx, CODE)
        .object(
            &mut cx.at,
            &carrick_files::Asker::nobody(&cx.me),
            carrick_files::MayWrite::No,
            carrick_sync::Until::default(),
        )
        .expect("it's a file");
    let load_with = |cx: &mut Cx, space: &Space, parts: &[Segment]| {
        let made = Made::new(CODE_AT, parts);
        let program = made.program();
        let told = Told {
            args: 1,
            env: 0,
            bytes: 2,
        };
        let stack = FirstStack::new(
            told,
            PATH,
            &program,
            Regs::PLATFORM,
            CpuCan::default(),
            carrick_linux_abi::Word::from(
                <<Regs as LinuxRegs>::Cpu as carrick_linux_abi::Cpu>::LONGEST_FRAME as u64,
            ),
            RANDOM,
        )
        .expect("short");
        place(space, cx, &code, None, &stack, &mut Brought(b"p\0")).map(drop)
    };
    let load = |cx: &mut Cx, space: &Space, pages: usize| load_with(cx, space, &[zeros(pages)]);
    let all = (UserVa::END - FAR) as usize / PAGE;
    let Pages(most) = OneEach::memory().frames.all();
    // The heap keeps its own pages, so it gets them before anything is counted.
    let space = Active::own(cx);
    assert_eq!(load(cx, &space, most), Ok(()));
    drop(space);
    let free = free_frames(cx);
    for pages in [all, all / 2, 1 << 30, 1 << 25, most + 1] {
        let space = Active::own(cx);
        let no = Err(StartError::NoMemory);
        assert_eq!(
            load(cx, &space, pages),
            no,
            "{pages} are more than there is"
        );
        drop(space);
        cx.drain();
        assert_eq!(free_frames(cx), free, "it kept something");
    }
    for pages in [most, most / 2] {
        let space = Active::own(cx);
        assert_eq!(load(cx, &space, pages), Ok(()), "{pages}");
        for page in [0, pages / 2, pages - 1] {
            let mut was = [1; 8];
            get(cx, &space, FAR + (page * PAGE) as u64, &mut was).expect("it's the program's");
            assert_eq!(was, [0; 8], "page {page} of {pages}")
        }
        drop(space);
        cx.drain();
        assert_eq!(free_frames(cx), free, "it kept something");
    }
    // Nobody can fill what may only be read. So that can be as large as there are addresses, as on Linux.
    for pages in [most + 1, all / 2] {
        let space = Active::own(cx);
        let done = load_with(cx, &space, &[only_read(zeros(pages))]);
        assert_eq!(done, Ok(()), "{pages} that can only be read");
        drop(space);
        cx.drain();
        assert_eq!(free_frames(cx), free, "it kept something");
    }
    // But if its parts have all addresses, there is no room for a stack.
    let lowest = UserVa::LOWEST.get();
    let after = CODE_AT + PAGE as u64;
    let all = [
        only_read(memory(lowest, CODE_AT - lowest)),
        only_read(memory(after, UserVa::END - after)),
    ];
    let space = Active::own(cx);
    let none = load_with(cx, &space, &all);
    assert_eq!(none, Err(StartError::NoMemory), "no room for a stack");
    drop(space);
    cx.drain();
    assert_eq!(free_frames(cx), free, "it kept something");
    // One frame more each time, from none on, until that is enough.
    let mut hoard = Array::<Counted<OneEach>, OneEach>::new();
    hoard.reserve(&mut cx.at, 1 << 15).expect("room");
    let mut refused = 0;
    loop {
        let before = out(Count::FrameOut, Count::FrameBack) - hoard.len() as u64;
        let space = Active::own(cx);
        while let Ok(frame) = OneEach::memory().frames.take(&mut cx.at) {
            hoard.push(frame).ok().expect("there aren't that many")
        }
        (0..refused).for_each(|_| drop(hoard.pop()));
        cx.drain();
        let start = load(cx, &space, 1);
        drop(space);
        cx.drain();
        assert_eq!(
            out(Count::FrameOut, Count::FrameBack) - hoard.len() as u64,
            before,
            "it kept something"
        );
        let Err(e) = start else { break };
        assert_eq!(e, StartError::NoMemory);
        refused += 1
    }
    drop(hoard);
    cx.drain();
    assert_eq!(free_frames(cx), free, "it kept something");
    cx.shared.out[3].store(refused as u64, Relaxed);
    // A page, a block and three tables for the stack alone. The code's page is the image's.
    assert!(refused >= 5, "only {refused} frames for all of it");
    let (space, start) = start_hello(cx, &[], &[]);
    let says: [&[u8]; 2] = [b"hello from carrick\n", b"hello stderr\n"];
    run(cx, &space, start.expect("there is room"), says);
}
