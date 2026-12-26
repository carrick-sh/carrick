//! How a program gets into its space.
use crate::{
    CpuOf, LinuxRegs,
    memory::{Counted, Kept, Promise, begin_heap},
};
use carrick_arch::{Arch, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_kernel::Cx;
use carrick_linux_abi::{BadProgram, Cpu, Ends, FirstStack, Part, Program, Told, Word};
use carrick_mem::{
    AccessError, Allowed, MapError, Mapped, NewMapping, Space, Sys, Transfer, UserRange,
};
use carrick_sync::{At, Current, Killed, Top};
use carrick_wire::{Racy, StartError, must, stop, wrong};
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
/// So much crosses the kernel's own stack at once. That is small, and a [`Transfer`] takes only bytes that
/// nobody else looks at.
const PIECE: usize = 512;
const WRITE: Rights = Rights {
    write: true,
    execute: false,
};

/// Whoever loads a program: a thread, and its token.
pub trait Loader<S: Sys> {
    fn with<R>(&mut self, what: impl FnOnce(&mut At<'_, Top>, &Current<'_, S>) -> R) -> R;
    /// One more piece has been copied, and there may be hundreds of thousands of them. So this is where a kill is heard.
    fn step(&mut self) -> Result<(), Killed>;
}
/// A thread with a long piece of work that nothing in it waits for: many steps, and each moves [`PIECE`] bytes at most.
///
/// It breathes after so many of them, and not after each. Whoever breathes gives its CPU away, and a program that computes
/// may keep that for a while. So an ordinary `execve` doesn't do it more than a few times.
pub(crate) struct Steps<'a, 'b, S: Sys> {
    pub(crate) cx: &'a mut Cx<'b, S>,
    /// Since it last breathed.
    ///
    /// Bare: a count of steps.
    done: usize,
}
impl<'a, 'b, S: Sys> Steps<'a, 'b, S> {
    /// At most 64 KiB of strings or of a program. A string takes a step however short it is, and to copy an empty one takes
    /// about 0.35 µs. So a stretch is less than 50 µs (`core.md`, 4).
    pub(crate) const IN_ONE_STRETCH: usize = 128;
    pub(crate) fn new(cx: &'a mut Cx<'b, S>) -> Self {
        Steps { cx, done: 0 }
    }
}
impl<S: Sys> Loader<S> for Steps<'_, '_, S> {
    fn with<R>(&mut self, what: impl FnOnce(&mut At<'_, Top>, &Current<'_, S>) -> R) -> R {
        what(&mut self.cx.at, &self.cx.me)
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
/// Maps the program's parts and its first stack. `space` is new, and nobody runs in it yet.
///
/// If it fails, or the program that is loaded has been killed meanwhile, some of that may be mapped already. It goes with
/// the space.
pub fn place<S: Sys, L: Loader<S>, F: Strings<L>>(
    space: &Space<S>,
    by: &mut L,
    stack: &FirstStack<'_>,
    strings: &mut F,
) -> Result<Start, F::Error> {
    let program = stack.program();
    for part in program.parts() {
        put_part(space, by, &part)?;
    }
    let (sp, begins) = put_stack(space, by, stack, strings)?;
    if !wrong!(ANewProgramHasNoHeap) {
        by.with(|at, me| begin_heap(space, at, me, behind(program), begins))
            .or(Err(StartError::Killed))?
    }
    let pc = program.entry;
    Ok(Start { pc, sp })
}
/// The program that is in a file, if this CPU can run it.
///
/// Bare: a whole file, which nobody has looked at yet.
pub fn parse<S: Sys>(file: &[u8]) -> Result<Program<'_>, StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    Program::parse(file, <S::A as Arch>::Regs::MACHINE).map_err(refused)
}
fn refused(why: BadProgram) -> StartError {
    match why {
        BadProgram::Overlaps(_) => StartError::SharedPage,
        BadProgram::Elf(_)
        | BadProgram::NotAProgram(_)
        | BadProgram::NotStatic
        | BadProgram::TooMany
        | BadProgram::BadPart(_)
        | BadProgram::OutOfReach(_)
        | BadProgram::BadEntry(_) => StartError::BadProgram,
    }
}
fn put_part<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    part: &Part<'_>,
) -> Result<(), StartError> {
    // Only we write to a part that the program can't write to, and only what is in its file.
    let writes = part.rights.is_some_and(|rights| rights.write) || wrong!(RefusesWhatIsOnlyRead);
    let mut promise = Promise::NotYet;
    if writes {
        let fits = promise.opens::<S>(part.pages.pages);
        promise = fits
            .or(wrong!(StartsWhatNeverFits).then_some(Promise::Given))
            .ok_or(StartError::NoMemory)?
    }
    map(space, by, part.pages, promise.into())?;
    #[expect(
        clippy::disallowed_methods,
        reason = "where a part goes comes from the program's file, and from no call"
    )]
    let to = UserRange::new(part.at.get(), part.bytes.len()).ok_or(StartError::BadProgram)?;
    put(&mut Transfer::new(space, to), by, part.bytes)?;
    let mut rights = part.rights;
    if wrong!(EveryPartRuns) {
        rights = rights.map(|r| Rights { execute: true, ..r });
    }
    if wrong!(NoRightsIsForgotten) {
        rights = rights.or(Some(WRITE));
    }
    allow(space, by, part.pages, rights)
}
/// Returns the program's `sp`, and where the stack would begin on Linux.
fn put_stack<S: Sys, L: Loader<S>, F: Strings<L>>(
    space: &Space<S>,
    by: &mut L,
    stack: &FirstStack<'_>,
    strings: &mut F,
) -> Result<(UserVa, UserVa), F::Error> {
    let program = stack.program();
    let StackPlace { range, begins } = StackPlace::of(stack)?;
    // On Linux a stack begins short, and grows as the program needs it. Each step is promised by itself, so a machine may have
    // less memory than the longest stack. This one is as long from the start, so nothing may be promised for it.
    let promise = if wrong!(AStackIsPromisedWhole) {
        let whole = Promise::NotYet.opens::<S>(range.pages);
        whole.ok_or(StartError::NoMemory)?
    } else {
        Promise::Waived
    };
    map(space, by, range, a_stack(promise))?;
    if !wrong!(NoGuardBelow) {
        keep_free(space, by, range.start)?
    }
    let sp = range.end().checked_sub(stack.len() as u64);
    let sp = sp.and_then(UserVa::new);
    let sp = sp.ok_or(StartError::NoMemory)?;
    stack.write(sp, &mut Moves { space, by, strings })?;
    let mut rights = program.stack();
    if wrong!(StackNeverRuns) {
        rights.execute = false;
    }
    if wrong!(StackAlwaysRuns) {
        rights.execute = true;
    }
    allow(space, by, range, Some(rights))?;
    Ok((sp, begins))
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
    fn of(stack: &FirstStack<'_>) -> Result<StackPlace, StartError> {
        let len = stack.len();
        // `execve` lets its strings have three quarters of that at most, so there is always some left.
        let room = if wrong!(StackHas128KiB) {
            len.saturating_add(32 * PAGE)
        } else {
            STACK.max(len)
        };
        let range = hole(stack.program(), Pages(room.div_ceil(PAGE)));
        if wrong!(AStackAlwaysFits) {
            must(range, "there is always room for a stack");
        }
        let range = range.ok_or(StartError::NoMemory)?;
        let begins = begins_at(range, stack);
        Ok(StackPlace { range, begins })
    }
}
/// What the limits will count of this program at its start. All of that stands in its file, but for the strings on its stack, so this
/// takes no memory.
pub(crate) fn will_have(stack: &FirstStack<'_>) -> Result<Counted, StartError> {
    let mut all = Counted::NOTHING;
    for part in stack.program().parts() {
        all.adds(part.pages.pages, part.rights, Promise::NotYet.into())
    }
    let StackPlace { range, begins } = StackPlace::of(stack)?;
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
/// New pages that can be written.
fn map<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    range: VaRange,
    kept: Kept,
) -> Result<(), StartError> {
    let new = NewMapping {
        rights: Some(WRITE),
        mark: kept.mark(),
        what: Mapped::Private(None),
    };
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
/// Bare: a part of the file, which means something only to the program.
fn put<S: Sys>(
    to: &mut Transfer<'_, S>,
    by: &mut impl Loader<S>,
    bytes: &[u8],
) -> Result<(), StartError> {
    let mut copy = [0; PIECE];
    let copy = Racy::of(&mut copy);
    for piece in bytes.chunks(PIECE) {
        let copy = must(
            copy.part(0, piece.len()),
            "a piece is longer than it may be",
        );
        copy.copy_from(piece);
        put_piece(to, by, &copy)?;
        if !wrong!(AProgramIsOneStretch) {
            by.step().or(Err(StartError::Killed))?
        }
    }
    Ok(())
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
/// The highest place for so many pages where the program has nothing, nor in the [`GUARD`] below.
fn hole(program: &Program<'_>, pages: Pages) -> Option<VaRange> {
    let apart = if wrong!(NoHoleBelow) { 0 } else { GUARD.0 };
    let all = Pages(pages.0.checked_add(apart)?);
    let len = all.0.checked_mul(PAGE)? as u64;
    let free = |end: u64| {
        let start = UserVa::new(end.checked_sub(len)?)?;
        let range = VaRange { start, pages: all };
        let taken = program.parts().any(|part| part.pages.meets(range));
        (start >= UserVa::LOWEST && !taken).then_some(start)
    };
    // The highest is right below a part, or at the end of the user half.
    let ends = program.parts().map(|part| part.pages.start.get());
    let below = once(UserVa::END).chain(ends).filter_map(free).max()?;
    let start = UserVa::new(below.get().checked_add(apart.checked_mul(PAGE)? as u64)?)?;
    Some(VaRange { start, pages })
}
