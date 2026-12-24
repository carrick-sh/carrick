//! How a program gets into its space.
use crate::LinuxRegs;
use carrick_arch::{Arch, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_kernel::Cx;
use carrick_linux_abi::{BadProgram, Ends, FirstStack, Part, Program, Told};
use carrick_mem::{AccessError, MapError, Mapped, NewMapping, Space, Sys, Transfer, UserRange};
use carrick_sync::{At, Current, Killed, Top};
use carrick_wire::{Racy, StartError, must, stop, wrong};
use core::{ffi::CStr, iter::once};

/// Where a program begins. Its other registers are zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub pc: UserVa,
    pub sp: UserVa,
}

/// What a program may use of its stack, beside what it finds there. On Linux that's 8 MiB. It was less here because all
/// of it had to be there from the start. Its pages come with the first touch now, so it can grow (#4669).
const ROOM: usize = 32 * PAGE;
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
    /// Others get a turn, and a kill is heard. A load does this for each piece that it copies, because there may be hundreds
    /// of thousands of them.
    fn breathe(&mut self) -> Result<(), Killed>;
}
impl<S: Sys> Loader<S> for Cx<'_, S> {
    fn with<R>(&mut self, what: impl FnOnce(&mut At<'_, Top>, &Current<'_, S>) -> R) -> R {
        what(&mut self.at, &self.me)
    }
    fn breathe(&mut self) -> Result<(), Killed> {
        Cx::breathe(self)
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
    let stack = FirstStack::new(told, path, program, platform, random);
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
    let sp = put_stack(space, by, stack, strings)?;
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
fn breathe<S: Sys>(by: &mut impl Loader<S>) -> Result<(), StartError> {
    by.breathe().or(Err(StartError::Killed))
}
fn put_part<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    part: &Part<'_>,
) -> Result<(), StartError> {
    // A writable part that could never be there all at once isn't begun, as on Linux. What is smaller may start, and may
    // find no memory later.
    let writes = part.rights.is_some_and(|rights| rights.write) || wrong!(RefusesWhatIsOnlyRead);
    let too_big = part.pages.pages.0 > S::memory().frames.all().0;
    if writes && too_big && !wrong!(StartsWhatNeverFits) {
        return Err(StartError::NoMemory);
    }
    map(space, by, part.pages)?;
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
    by.with(|at, me| space.protect(at, me, part.pages, rights))
        .map_err(no_map)
}
/// Returns the program's `sp`.
fn put_stack<S: Sys, L: Loader<S>, F: Strings<L>>(
    space: &Space<S>,
    by: &mut L,
    stack: &FirstStack<'_>,
    strings: &mut F,
) -> Result<UserVa, F::Error> {
    let program = stack.program();
    let len = stack.len();
    let pages = len.checked_add(ROOM).map(|all| Pages(all.div_ceil(PAGE)));
    let range = pages.and_then(|pages| hole(program, pages));
    if wrong!(AStackAlwaysFits) {
        must(range, "there is always room for a stack");
    }
    let range = range.ok_or(StartError::NoMemory)?;
    map(space, by, range)?;
    let sp = range.end().checked_sub(len as u64).and_then(UserVa::new);
    let sp = sp.ok_or(StartError::NoMemory)?;
    stack.write(sp, &mut Moves { space, by, strings })?;
    let mut rights = program.stack();
    if wrong!(StackNeverRuns) {
        rights.execute = false;
    }
    if wrong!(StackAlwaysRuns) {
        rights.execute = true;
    }
    by.with(|at, me| space.protect(at, me, range, Some(rights)))
        .map_err(no_map)?;
    Ok(sp)
}
/// From wherever the strings are into the new space.
struct Moves<'a, S: Sys, L, F> {
    space: &'a Space<S>,
    by: &'a mut L,
    strings: &'a mut F,
}
impl<S: Sys, L: Loader<S>, F: Strings<L>> Ends for Moves<'_, S, L, F> {
    type Error = F::Error;
    /// Each string has a piece of its own at least, however short it is.
    fn next(&mut self, into: &mut [u8]) -> Result<usize, F::Error> {
        if !wrong!(StringsAreOneStretch) {
            breathe(self.by)?
        }
        self.strings.next(self.by, into)
    }
    fn put(&mut self, to: UserVa, piece: &Racy<'_>) -> Result<(), F::Error> {
        #[expect(
            clippy::disallowed_methods,
            reason = "we have just chosen where the first stack is"
        )]
        let to = UserRange::new(to.get(), piece.len()).ok_or(StartError::NoMemory)?;
        let mut to = Transfer::new(self.space, to);
        let done = self.by.with(|at, me| to.put(at, me, piece));
        Ok(done.map_err(no_page)?)
    }
}
/// New pages that can be written.
fn map<S: Sys>(
    space: &Space<S>,
    by: &mut impl Loader<S>,
    range: VaRange,
) -> Result<(), StartError> {
    let new = NewMapping {
        at: Some(range.start),
        pages: range.pages,
        rights: WRITE,
        what: Mapped::Private(None),
    };
    let done = by.with(|at, me| space.map(at, me, new).map(drop));
    done.map_err(no_map)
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
        by.with(|at, me| to.put(at, me, &copy)).map_err(no_page)?;
        if !wrong!(AProgramIsOneStretch) {
            breathe(by)?
        }
    }
    Ok(())
}
/// For the new space alone. That it has no memory is the new program's trouble, and never the old one's.
fn no_page(e: AccessError) -> StartError {
    match e {
        AccessError::Killed(_) => StartError::Killed,
        AccessError::NoMemory => StartError::NoMemory,
        AccessError::Fault { .. } => stop("a new program's own pages are there"),
    }
}
fn no_map(e: MapError) -> StartError {
    match e {
        MapError::NoMemory | MapError::NoRoom => StartError::NoMemory,
        MapError::Refused => StartError::BadProgram,
    }
}

/// The highest place for so many pages where the program has nothing, nor in the page below. There a program
/// that needs more finds a hole, and not one of its own parts.
fn hole(program: &Program<'_>, pages: Pages) -> Option<VaRange> {
    let apart = if wrong!(NoHoleBelow) { 0 } else { 1 };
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
