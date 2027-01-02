//! How a program gets into its space.
use crate::{
    CpuOf, LinuxRegs,
    linux::LinuxThread,
    memory::{Counted, Kept, Promise, begin_heap},
    node::Node,
    signal,
};
use carrick_arch::{Arch, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_elf::{FileOffset, FileRange};
use carrick_files::{Asker, FileEnd};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    BadProgram, Cpu, Ends, FirstStack, HEAD, Parsed, Part, Program, Told, Word,
};
use carrick_mem::{
    AccessError, Allowed, Array, MapError, Mapped, MemObject, NewMapping, PageNr, Ref, Source,
    Space, Sys, Transfer, UserRange,
};
use carrick_sync::{At, Current, Ended, Killed, Top, Until};
use carrick_wire::{Racy, StartError, WallTime, index, must, stop, wrong};
use core::{ffi::CStr, iter::once};

/// Where a program begins. Its other registers are zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub pc: UserVa,
    pub sp: UserVa,
}

/// How long a program's stack is, with all that it finds there. That's Linux's usual limit, `RLIMIT_STACK` in setrlimit(2),
/// and the pages come with the first touch. (`programs/deepstack.rs` asks Linux.)
pub const STACK: usize = 8 << 20;
/// Nobody gets a place so close below the stack, unless they name it: a program that needs more finds a hole there. Linux
/// keeps as many pages free.
const GUARD: Pages = Pages(256);
/// How many bytes are in a page of a file.
const IN_A_PAGE: u64 = PAGE as u64;
const WRITE: Rights = Rights {
    write: true,
    execute: false,
};
/// A step moves so many bytes at most.
const IN_A_STEP: usize = 512;

/// Whoever loads a program: a thread, and its token.
pub trait Loader<S: Sys> {
    fn with<R>(&mut self, what: impl FnOnce(&mut At<'_, Top>, &Current<'_, S>) -> R) -> R;
    /// The same, and it can ask what time it is.
    fn with_a_clock<R>(
        &mut self,
        what: impl FnOnce(&mut At<'_, Top>, &dyn Fn() -> WallTime) -> R,
    ) -> R;
    /// Runs a file operation under the loader's wait policy. In Linux (`Steps`), this waits
    /// through `signal::wait_until_fatal` so fatal signals end the wait while caught signals
    /// stay pending for the way out.
    fn file_wait<T>(
        &mut self,
        once: impl FnMut(&mut At<'_, Top>, &Asker<'_, S>, Until) -> Result<T, FileEnd>,
    ) -> Result<T, FileEnd>;
    /// One more piece has been copied, and there may be hundreds of thousands of them. So this is where a kill is heard.
    fn step(&mut self) -> Result<(), Killed>;
}
/// A thread with a long piece of work that nothing in it waits for: many steps, and each moves 512 bytes at most.
///
/// It breathes after so many of them, and not after each. Whoever breathes gives its CPU away, and a program that computes
/// may keep that for a while. So an ordinary `execve` doesn't do it more than a few times.
pub(crate) struct Steps<'a, 'b, S: Sys> {
    pub(crate) cx: &'a mut Cx<'b, S>,
    me: &'a LinuxThread<S>,
    /// Since it last breathed.
    ///
    /// Bare: a count of steps.
    done: usize,
}
impl<'a, 'b, S: Sys> Steps<'a, 'b, S> {
    /// At most 64 KiB of strings. One takes a step however short it is, and to copy an empty one takes about 0.35 µs. So a stretch
    /// is less than 50 µs (`core.md`, 4).
    pub(crate) const IN_ONE_STRETCH: usize = 128;
    pub(crate) fn new(cx: &'a mut Cx<'b, S>, me: &'a LinuxThread<S>) -> Self {
        Steps { cx, me, done: 0 }
    }
}
impl<S: Sys> Loader<S> for Steps<'_, '_, S> {
    fn with<R>(&mut self, what: impl FnOnce(&mut At<'_, Top>, &Current<'_, S>) -> R) -> R {
        what(&mut self.cx.at, &self.cx.me)
    }
    fn with_a_clock<R>(
        &mut self,
        what: impl FnOnce(&mut At<'_, Top>, &dyn Fn() -> WallTime) -> R,
    ) -> R {
        let kernel = self.cx.kernel();
        what(&mut self.cx.at, &|| kernel.now().wall)
    }
    fn file_wait<T>(
        &mut self,
        mut once: impl FnMut(&mut At<'_, Top>, &Asker<'_, S>, Until) -> Result<T, FileEnd>,
    ) -> Result<T, FileEnd> {
        let mut non_wait = None;
        let who = self.me;
        let got = signal::wait_until_fatal(self.cx, self.me, |cx, fatal| {
            let asker = Asker::new(&cx.me, who);
            match once(&mut cx.at, &asker, fatal.until()) {
                Ok(val) => Ok(Some(val)),
                Err(FileEnd::Ended(why)) => Err(why),
                Err(other) => {
                    non_wait = Some(other);
                    Ok(None)
                }
            }
        });
        match got {
            Ok(Some(val)) => Ok(val),
            Ok(None) => Err(must(non_wait, "non-wait file error recorded")),
            Err(_) => {
                let Err(killed) = self.cx.me.word().alive() else {
                    stop("wait_until_fatal ends only a dying thread")
                };
                Err(FileEnd::Ended(Ended::Killed(killed)))
            }
        }
    }
    fn step(&mut self) -> Result<(), Killed> {
        self.done = self.done.saturating_add(1);
        let mut enough = Self::IN_ONE_STRETCH;
        if wrong!(AStretchIsTooLong) {
            enough = enough.saturating_mul(64)
        }
        if self.done < enough {
            return Ok(());
        }
        self.done = 0;
        self.cx.breathe()
    }
}
/// Where a new program's strings come from: its arguments, and then its environment.
pub trait Strings<L> {
    /// Why no more of them come. What else can fail in [`place`] becomes one too.
    type Error: From<StartError>;
    /// The next bytes, one string behind the other, each with its zero. Says how many it has put there. 0 means that no
    /// more will come.
    ///
    /// Bare: a piece of the strings, and a count of bytes.
    fn next(&mut self, by: &mut L, into: &mut [u8]) -> Result<usize, Self::Error>;
}
/// Those that came with a launch: what is left of them.
pub struct Brought<'a>(pub &'a [u8]);
impl<L> Strings<L> for Brought<'_> {
    type Error = StartError;
    fn next(&mut self, _: &mut L, into: &mut [u8]) -> Result<usize, StartError> {
        let n = into.len().min(self.0.len());
        let (now, later) = self.0.split_at_checked(n).unwrap_or((self.0, &[]));
        must(into.get_mut(..n), "at most all of it").copy_from_slice(now);
        self.0 = later;
        Ok(n)
    }
}

/// What a program finds on its stack. The random bytes are made here, for it alone.
pub(crate) fn first_stack<'a, S: Sys>(
    cx: &mut Cx<'_, S>,
    told: Told,
    path: &'a CStr,
    program: &'a Program<'a>,
) -> Result<FirstStack<'a>, StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let mut random = [0; 16];
    cx.kernel().random(&mut cx.at, &mut random);
    if wrong!(HalfOfThemAreZero) {
        random.iter_mut().skip(8).for_each(|byte| *byte = 0)
    }
    let platform = <S::A as Arch>::Regs::PLATFORM;
    let mut can = <S::A as Arch>::Regs::can();
    if wrong!(TheCpuCanDoNothing) {
        can.first = can.first.and(Some(Word::ZERO));
    }
    let min_sig_stack = Word::from(CpuOf::<S>::LONGEST_FRAME as u64);
    let stack = FirstStack::new(told, path, program, platform, can, min_sig_stack, random);
    stack.ok_or(StartError::NoMemory)
}
/// Maps the program's parts and its first stack. `space` is new, and nobody runs in it yet. `file` is where the parts are.
///
/// With an `interpreter`, that one is there too, and begins. The first stack tells it where the program is.
///
/// If it fails, or the program that is loaded has been killed meanwhile, some of that may be mapped already. It goes with
/// the space.
pub fn place<S: Sys, L: Loader<S>, F: Strings<L>>(
    space: &Space<S>,
    by: &mut L,
    file: &Ref<MemObject<S>>,
    interpreter: Option<&Opened<S>>,
    stack: &FirstStack<'_>,
    strings: &mut F,
) -> Result<Start, F::Error>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let program = stack.program();
    let its = interpreter.map(Opened::program).transpose()?;
    let stays = that_stays(its.as_ref());
    if stays.is_some_and(|its| meet(program, its)) {
        return Err(StartError::SharedPage.into());
    }
    put_parts(space, by, file, program)?;
    let StackPlace { range, begins } = make_stack(space, by, stack, stays)?;
    let its = match interpreter.zip(its) {
        Some((other, its)) => Some(put_somewhere(space, by, &other.object, its)?),
        None => None,
    };
    let mut start = Start {
        pc: its.as_ref().unwrap_or(program).entry,
        sp: range.start,
    };
    let base = its.as_ref().filter(|_| !wrong!(BaseIsForgotten));
    let base = base.map_or(Word::ZERO, Program::moved);
    start.sp = fill_stack(space, by, range, stack, base, strings)?;
    if !wrong!(ANewProgramHasNoHeap) {
        let highest = its.filter(|_| wrong!(TheHeapIsBehindTheInterpreter));
        let heap = behind(highest.as_ref().unwrap_or(program));
        by.with(|at, me| begin_heap(space, at, me, heap, begins))
            .or(Err(StartError::Killed))?
    }
    Ok(start)
}
/// An interpreter that has a place of its own. One that goes anywhere is put where there is room, once all others have their places.
fn that_stays<'a, 'b>(interpreter: Option<&'a Program<'b>>) -> Option<&'a Program<'b>> {
    interpreter.filter(|its| its.room().is_none())
}
fn meet(one: &Program<'_>, other: &Program<'_>) -> bool {
    let mut parts = one.parts();
    parts.any(|part| other.parts().any(|its| its.pages.meets(part.pages)))
}
/// Maps an interpreter where a program's own `mmap` would put so much, if it gives no address. One that has a place of its own
/// stays there.
fn put_somewhere<'a, S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    file: &Ref<MemObject<S>>,
    mut its: Program<'a>,
) -> Result<Program<'a>, StartError> {
    if let Some(room) = its.room() {
        let gap = by.with(|at, me| {
            space.change(at, me, |all, at| {
                all.gap(at, me, room).ok_or(MapError::NoMemory)
            })
        })?;
        // There is room for all of its parts. So it's the file's own mistake: it starts too far behind them.
        its = its
            .moved_to(gap.start)
            .ok_or(if wrong!(AnOddFileIsNoMemory) {
                StartError::NoMemory
            } else {
                StartError::BadProgram
            })?
    }
    put_parts(space, by, file, &its)?;
    Ok(its)
}
fn put_parts<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    file: &Ref<MemObject<S>>,
    program: &Program<'_>,
) -> Result<(), StartError> {
    for part in program.parts() {
        put_part(space, by, file, &part)?;
    }
    Ok(())
}
/// A file that somebody wants to run, as far as the kernel looks into it itself. The program's own pages stay where they are.
pub struct Opened<S: Sys> {
    /// How it begins, and behind that the headers of its segments, if they are elsewhere.
    ///
    /// Bare: [`Program::parse`] makes the type of the first, and [`More::parse`](carrick_linux_abi::More::parse) that of the
    /// second.
    read: Array<u8, S>,
    /// So much of that is its beginning. At most [`HEAD`].
    ///
    /// Bare: a count of bytes.
    head: usize,
    /// Bare: a count of bytes.
    size: u64,
    /// All of it, for [`place`].
    pub object: Ref<MemObject<S>>,
}
impl<S: Sys> Opened<S> {
    /// How the file begins.
    ///
    /// Bare: [`Script`](carrick_linux_abi::Script) makes the type of it, if it is one.
    pub(crate) fn head(&self) -> &[u8] {
        self.parts().0
    }
    /// How the file begins, and the headers of its segments, if they are elsewhere.
    ///
    /// Bare: parts of a file.
    fn parts(&self) -> (&[u8], &[u8]) {
        self.read.split_at_checked(self.head).unwrap_or_default()
    }
}
impl<S: Sys> Opened<S>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    /// Whether it's a program, [`program`](Opened::program) says. [`FileEnd::OtherKind`] if it's no file at all.
    pub fn read(
        by: &mut impl Loader<S>,
        file: &carrick_files::Node<S>,
    ) -> Result<Opened<S>, FileEnd> {
        Opened::read_node(by, &Node::from_raw(file.clone()))
    }
    pub(crate) fn read_node(by: &mut impl Loader<S>, file: &Node<S>) -> Result<Opened<S>, FileEnd> {
        let object = file.object_by(by)?;
        let size = file.attr_by(by)?.size;
        let head = size.min(HEAD as u64);
        let first = FileRange::new(FileOffset(0), head, size);
        let mut read = Array::new();
        piece(by, file, must(first, "a file's own bytes"), &mut read)?;
        // A program, a script and the shell of one, and also what turns out to be none of them.
        if !wrong!(AStartIsNoRead) {
            file.was_read_by(by)
        }
        let parsed = Program::parse(&read, size, <S::A as Arch>::Regs::MACHINE);
        let headers = match parsed {
            Ok(Parsed::More(more)) => Some(more.range()),
            Ok(Parsed::Program(_)) | Err(_) => None,
        };
        if let Some(headers) = headers {
            piece(by, file, headers, &mut read)?
        }
        Ok(Opened {
            read,
            head: index(head),
            size,
            object,
        })
    }
    /// The program in it, if this CPU can run it.
    pub fn program(&self) -> Result<Program<'_>, StartError> {
        let (head, headers) = self.parts();
        let parsed = Program::parse(head, self.size, <S::A as Arch>::Regs::MACHINE);
        let program = parsed.and_then(|parsed| match parsed {
            Parsed::Program(program) => Ok(program),
            Parsed::More(more) => more.parse(headers),
        });
        program.map_err(refused)
    }
}
/// So much of a file, on the heap, behind what is there: a kernel's stack has no room for a page.
///
/// Bare: a part of a file that nobody has looked at yet.
pub(crate) fn piece<S: Sys>(
    by: &mut impl Loader<S>,
    file: &Node<S>,
    which: FileRange,
    all: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let (before, len) = (all.len(), index(which.len()));
    by.with(|at, _| all.reserve(at, len))?;
    for _ in 0..len {
        must(all.push(0).ok(), "there is room for it");
    }
    let into = must(all.get_mut(before..), "it has just grown");
    let from = which.from().0;
    let done = file.look_at_by(by, from, into)?;
    if done != len {
        return Err(FileEnd::Damaged);
    }
    Ok(())
}
fn refused(why: BadProgram) -> StartError {
    match why {
        BadProgram::Overlaps(_) => StartError::SharedPage,
        BadProgram::Elf(_)
        | BadProgram::NotAProgram(_)
        | BadProgram::TooMany
        | BadProgram::BadPart(_)
        | BadProgram::OutOfReach(_)
        | BadProgram::BadEntry(_) => StartError::BadProgram,
    }
}
/// Its pages are the file's own, for as long as the program doesn't write to them, and behind those are zeros.
fn put_part<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    file: &Ref<MemObject<S>>,
    part: &Part,
) -> Result<(), StartError> {
    let mut rights = part.rights;
    if wrong!(EveryPartRuns) {
        rights = rights.map(|r| Rights { execute: true, ..r });
    }
    if wrong!(NoRightsIsForgotten) {
        rights = rights.or(Some(WRITE));
    }
    let mut zeros = part.pages;
    if let Some(from) = part.from {
        let end = must(
            part.at.get().checked_add(from.len()),
            "all of a part is in the user half",
        );
        let shown;
        (shown, zeros) = split(part.pages, end);
        let source = Source {
            object: file.clone(),
            first: PageNr(from.from().0 / IN_A_PAGE),
            most: ALL,
            keeps: None,
        };
        let mapped = Mapped::Private(Some(source));
        map_part(space, by, shown, rights, mapped)?;
        if wrong!(TextIsCopied) && rights.is_some() {
            copies_each_page(space, by, shown, rights)?
        }
        // On Linux too the rest shows the file if the program can't write there.
        if part.has_zeros && may_write(rights) && !wrong!(TheRestOfAPageStays) {
            clear(space, by, end, shown.end())?
        }
    }
    if zeros.pages.0 > 0 {
        map_part(space, by, zeros, rights, Mapped::Private(None))?
    }
    Ok(())
}
/// The mistake `TextIsCopied`: somebody writes to each page what is there, so each is the program's own.
fn copies_each_page<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    pages: VaRange,
    rights: Option<Rights>,
) -> Result<(), StartError> {
    allow(space, by, pages, Some(WRITE))?;
    for page in (pages.start.get()..pages.end()).step_by(PAGE) {
        #[expect(clippy::disallowed_methods, reason = "a page that is mapped")]
        let first = UserRange::new(page, 1).ok_or(StartError::BadProgram)?;
        let mut byte = [0];
        by.with(|at, me| {
            Transfer::new(space, first).get(at, me, &Racy::of(&mut byte))?;
            Transfer::new(space, first).put_bytes(at, me, &byte)
        })
        .map_err(no_page)?
    }
    allow(space, by, pages, rights)
}
/// Whoever writes gets a page of its own, and the file stays.
const ALL: Rights = Rights {
    write: true,
    execute: true,
};
fn may_write(rights: Option<Rights>) -> bool {
    rights.is_some_and(|rights| rights.write)
}
/// The pages that something before `end` lies in, and those behind them.
///
/// Bare: an address that may be just behind the user half.
fn split(pages: VaRange, end: u64) -> (VaRange, VaRange) {
    let len = end.saturating_sub(pages.start.get());
    let first = Pages(index(len.div_ceil(PAGE as u64)).min(pages.pages.0));
    let before = VaRange {
        pages: first,
        ..pages
    };
    let left = Pages(pages.pages.0.saturating_sub(first.0));
    // Behind the last page of the user half is no address, and nothing left either.
    let start = UserVa::new(before.end()).unwrap_or(pages.start);
    (before, VaRange { start, pages: left })
}
/// Whole pages of a part, with their rights. There has to be memory for all of them if the program may write there: Linux looks
/// at each mapping by itself.
fn map_part<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    range: VaRange,
    rights: Option<Rights>,
    what: Mapped<S>,
) -> Result<(), StartError> {
    let mut promise = Promise::NotYet;
    if may_write(rights) || wrong!(RefusesWhatIsOnlyRead) {
        let fits = promise.opens::<S>(range.pages);
        promise = fits
            .or(wrong!(StartsWhatNeverFits).then_some(Promise::Given))
            .ok_or(StartError::NoMemory)?
    }
    let kept = Kept {
        over_a_file: matches!(what, Mapped::Private(Some(_))),
        ..Kept::from(promise)
    };
    let mark = kept.mark();
    map(space, by, range, NewMapping { rights, mark, what })?;
    takes(by)
}
/// A mapping has been made, or a page copied. A program and its interpreter may have 73 parts each, and each part one page to copy
/// and up to two mappings.
///
/// Each counts as much as the bytes of a page. On KVM on an x86-64 host a program with 70 more mappings took 0.33 ms longer to start
/// and to end, and 0.56 ms if each had a page to copy too: 5 µs for a mapping, and 3 for a page.
fn takes<S: Sys>(by: &mut impl Loader<S>) -> Result<(), StartError> {
    for _ in 0..PAGE / IN_A_STEP {
        if !wrong!(AProgramIsOneStretch) {
            by.step().or(Err(StartError::Killed))?
        }
    }
    Ok(())
}
/// From `start` up to the end of its page there are zeros. That page is the program's own from now on.
///
/// Bare: two addresses in one page. The second may be just behind the user half.
fn clear<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    start: u64,
    end: u64,
) -> Result<(), StartError> {
    static ZEROS: [u8; PAGE] = [0; PAGE];
    let zeros = ZEROS.get(..index(end.saturating_sub(start)));
    let zeros = must(zeros, "less than a page");
    #[expect(
        clippy::disallowed_methods,
        reason = "where a part ends comes from the program's file, and from no call"
    )]
    let to = UserRange::new(start, zeros.len()).ok_or(StartError::BadProgram)?;
    let mut to = Transfer::new(space, to);
    by.with(|at, me| to.put_bytes(at, me, zeros))
        .map_err(no_page)?;
    takes(by)
}
/// Room for the stack, away from the program and from an interpreter that has a place of its own.
fn make_stack<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    stack: &FirstStack<'_>,
    interpreter: Option<&Program<'_>>,
) -> Result<StackPlace, StartError> {
    let place = StackPlace::of(stack, interpreter)?;
    let range = place.range;
    // On Linux a stack begins short, and grows as the program needs it. Each step is promised by itself, so a machine may have
    // less memory than the longest stack. This one is as long from the start, so nothing may be promised for it.
    let promise = if wrong!(AStackIsPromisedWhole) {
        let whole = Promise::NotYet.opens::<S>(range.pages);
        whole.ok_or(StartError::NoMemory)?
    } else {
        Promise::Waived
    };
    let new = NewMapping {
        rights: Some(WRITE),
        mark: a_stack(promise).mark(),
        what: Mapped::Private(None),
    };
    map(space, by, range, new)?;
    if !wrong!(NoGuardBelow) {
        keep_free(space, by, range.start)?
    }
    Ok(place)
}
/// Returns the program's `sp`.
fn fill_stack<S: Sys, L: Loader<S>, F: Strings<L>>(
    space: &Space<S>,
    by: &mut L,
    range: VaRange,
    stack: &FirstStack<'_>,
    base: Word,
    strings: &mut F,
) -> Result<UserVa, F::Error> {
    let len = stack.len();
    let sp = range.end().checked_sub(len as u64).and_then(UserVa::new);
    let sp = sp.ok_or(StartError::NoMemory)?;
    stack.write(sp, base, &mut Moves { space, by, strings })?;
    let mut rights = stack.program().stack();
    if wrong!(StackNeverRuns) {
        rights.execute = false;
    }
    if wrong!(StackAlwaysRuns) {
        rights.execute = true;
    }
    allow(space, by, range, Some(rights))?;
    Ok(sp)
}
fn a_stack(promise: Promise) -> Kept {
    Kept {
        grows_down: true,
        ..Kept::from(promise)
    }
}
/// Where a program's first stack goes. It's known before anything is mapped.
struct StackPlace {
    range: VaRange,
    /// Where Linux's would begin.
    begins: UserVa,
}
impl StackPlace {
    /// `interpreter` only if it has a place of its own. Any other goes where there is room, later.
    fn of(
        stack: &FirstStack<'_>,
        interpreter: Option<&Program<'_>>,
    ) -> Result<StackPlace, StartError> {
        let len = stack.len();
        // `execve` lets its strings have three quarters of that at most, so there is always some left.
        let room = if wrong!(StackHas128KiB) {
            len.saturating_add(32 * PAGE)
        } else {
            STACK.max(len)
        };
        let programs = [Some(stack.program()), interpreter];
        let range = hole(&programs, Pages(room.div_ceil(PAGE)));
        if wrong!(AStackAlwaysFits) {
            must(range, "there is always room for a stack");
        }
        let range = range.ok_or(StartError::NoMemory)?;
        let begins = begins_at(range, stack);
        Ok(StackPlace { range, begins })
    }
}
/// What the limits will count of this program at its start, and of the interpreter that loads it. All of that stands in their files, but
/// for the strings on the stack, so this takes no memory.
pub(crate) fn will_have(
    stack: &FirstStack<'_>,
    interpreter: Option<&Program<'_>>,
) -> Result<Counted, StartError> {
    let mut all = Counted::NOTHING;
    let its = interpreter.filter(|_| !wrong!(NobodyCountsTheInterpreter));
    let programs = [Some(stack.program()), its];
    for part in programs.iter().flatten().flat_map(|one| one.parts()) {
        all.adds(part.pages.pages, part.rights, Promise::NotYet.into())
    }
    let StackPlace { range, begins } = StackPlace::of(stack, that_stays(interpreter))?;
    let its = VaRange::up_to(begins, range.end()).pages;
    let rights = Some(stack.program().stack());
    all.adds(its, rights, a_stack(Promise::Waived));
    Ok(all)
}
/// On Linux a program's first stack has a page for each that its strings are in, and 32 below them *(record: `prlimit64-memory`)*. The
/// pointers to its strings lie there, 8 bytes for each, however short the string is. If they need more than those 32, the stack has as many
/// as it needs. (Asked on Linux 6.12. It begins at a random place there, which is a page more or less, so that is no record.)
fn begins_at(range: VaRange, stack: &FirstStack<'_>) -> UserVa {
    const BELOW: usize = 32;
    let strings = if wrong!(LongStringsAreOnePage) {
        1
    } else {
        stack.strings().div_ceil(PAGE)
    };
    let needs = if wrong!(PointersTakeNoPages) {
        0
    } else {
        stack.len().div_ceil(PAGE)
    };
    let pages = Pages(strings.saturating_add(BELOW).max(needs));
    let begins = UserVa::new(range.end().saturating_sub(pages.bytes()));
    begins.map_or(range.start, |begins| begins.max(range.start))
}
/// From wherever the strings are into the new space.
struct Moves<'a, S: Sys, L, F> {
    space: &'a Space<S>,
    by: &'a mut L,
    strings: &'a mut F,
}
impl<S: Sys, L: Loader<S>, F: Strings<L>> Ends for Moves<'_, S, L, F> {
    type Error = F::Error;
    fn next(&mut self, into: &mut [u8]) -> Result<usize, F::Error> {
        self.strings.next(self.by, into)
    }
    /// Each string is a piece of its own, however short it is, and so are a few pointers.
    fn put(&mut self, to: UserVa, piece: &Racy<'_>) -> Result<(), F::Error> {
        #[expect(
            clippy::disallowed_methods,
            reason = "we have just chosen where the first stack is"
        )]
        let to = UserRange::new(to.get(), piece.len()).ok_or(StartError::NoMemory)?;
        put_piece(&mut Transfer::new(self.space, to), self.by, piece)?;
        if !wrong!(StringsAreOneStretch) {
            self.by.step().or(Err(StartError::Killed))?
        }
        Ok(())
    }
}
fn map<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    range: VaRange,
    new: NewMapping<S>,
) -> Result<(), StartError> {
    let done = by.with(|at, me| space.change(at, me, |all, at| all.map(at, me, range, new)));
    done.map_err(StartError::from)
}
/// What the program may do there from now on.
fn allow<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    range: VaRange,
    rights: Option<Rights>,
) -> Result<(), StartError> {
    let done = by.with(|at, me| {
        space.change(at, me, |all, at| {
            all.protect(at, me, range, |part| {
                Some(Allowed {
                    rights,
                    mark: part.mark,
                })
            })
        })
    });
    done.map_err(StartError::from)
}
/// [`GUARD`], below `end`. The program has nothing there: [`hole`] has looked.
fn keep_free<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    end: UserVa,
) -> Result<(), StartError> {
    let start = end.get().checked_sub((GUARD.0 * PAGE) as u64);
    let start = start.and_then(UserVa::new).ok_or(StartError::NoMemory)?;
    let range = VaRange {
        start,
        pages: GUARD,
    };
    let new = NewMapping {
        rights: None,
        mark: Kept::from(Promise::Waived).mark(),
        what: Mapped::Reserved,
    };
    let done = by.with(|at, me| {
        space.change(at, me, |all, at| {
            if all.first_in(at, me, range).is_some() {
                return Err(MapError::Refused);
            }
            all.map(at, me, range, new)
        })
    });
    done.map_err(StartError::from)
}
fn put_piece<S: Sys>(
    to: &mut Transfer<'_, S>,
    by: &mut impl Loader<S>,
    piece: &Racy<'_>,
) -> Result<(), StartError> {
    by.with(|at, me| to.put(at, me, piece)).map_err(no_page)
}
/// For the new space alone. That it has no memory is the new program's trouble, and never the old one's.
fn no_page(e: AccessError) -> StartError {
    match e {
        AccessError::Killed(_) => StartError::Killed,
        AccessError::NoMemory => StartError::NoMemory,
        AccessError::Fault { .. } => stop("a new program's own pages are there"),
    }
}
/// Where its heap begins: behind the highest of its parts, as on Linux. If that has the last page, no address is behind it, and
/// no heap can ever grow. It can't from the last byte either, so there it begins.
fn behind(program: &Program<'_>) -> UserVa {
    let ends = program.parts().map(|part| part.pages.end());
    let end = ends.max().and_then(UserVa::new);
    let last = UserVa::new(UserVa::END.saturating_sub(1));
    let last = last.filter(|_| !wrong!(NoRoomForAHeapIsNoMatter));
    end.or(last).unwrap_or(UserVa::LOWEST)
}
/// The highest place for so many pages where none of these programs has anything, nor in the [`GUARD`] below.
fn hole(programs: &[Option<&Program<'_>>], pages: Pages) -> Option<VaRange> {
    let parts = || programs.iter().flatten().flat_map(|one| one.parts());
    let apart = if wrong!(NoHoleBelow) { 0 } else { GUARD.0 };
    let all = Pages(pages.0.checked_add(apart)?);
    let len = all.0.checked_mul(PAGE)? as u64;
    let free = |end: u64| {
        let start = UserVa::new(end.checked_sub(len)?)?;
        let range = VaRange { start, pages: all };
        let taken = parts().any(|part| part.pages.meets(range));
        (start >= UserVa::LOWEST && !taken).then_some(start)
    };
    // The highest is right below a part, or at the end of the user half.
    let ends = parts().map(|part| part.pages.start.get());
    let below = once(UserVa::END).chain(ends).filter_map(free).max()?;
    let start = UserVa::new(below.get().checked_add(apart.checked_mul(PAGE)? as u64)?)?;
    Some(VaRange { start, pages })
}

#[cfg(test)]
pub(crate) mod tests;
