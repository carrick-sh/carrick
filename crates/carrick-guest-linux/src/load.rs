//! How a program gets into its space.
use crate::LinuxRegs;
use carrick_arch::{Arch, PAGE, Pages, Rights, UserVa, VaRange};
use carrick_linux_abi::{BadProgram, FirstStack, Part, Payload, Program, Word};
use carrick_mem::{
    AccessError, MapError, Mapped, NewMapping, Promise, Space, Sys, Transfer, UserRange, Where,
};
use carrick_sync::{At, Current, Top};
use carrick_wire::{Racy, StartError, check, must, stop, wrong};
use core::iter::once;

/// Where a program begins. Its other registers are zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub pc: UserVa,
    pub sp: UserVa,
}

/// What a program may use of its stack, beside what it finds there. On Linux that's 8 MiB. It was less here because all
/// of it had to be there from the start. Its pages come with the first touch now, so it can grow (#4669).
pub const ROOM: usize = 32 * PAGE;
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

/// Maps the program's parts and its first stack. `space` is new, and this CPU's user addresses mean it.
/// `random` is for this program alone, which can read it.
///
/// If it fails, some of that may be mapped already. It goes with the space.
///
/// Bare: `random` means nothing to anybody.
pub fn place<S: Sys>(
    space: &Space<S>,
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    what: &Payload<'_>,
    random: [u8; 16],
) -> Result<Start, StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let program = Program::parse(what.program, <S::A as Arch>::Regs::MACHINE);
    let program = program.map_err(refused)?;
    for part in program.parts() {
        put_part(space, at, me, &part)?;
    }
    let sp = put_stack(space, at, me, &program, what, random)?;
    space.begin_heap(at, me, behind(&program));
    let pc = program.entry;
    Ok(Start { pc, sp })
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
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    part: &Part<'_>,
) -> Result<(), StartError> {
    // Only we write to a part that the program can't write to, and only what is in its file.
    let writes = part.rights.is_some_and(|rights| rights.write) || wrong!(RefusesWhatIsOnlyRead);
    let promise = if writes && !wrong!(StartsWhatNeverFits) {
        Promise::Wanted
    } else {
        Promise::Waived
    };
    map(space, at, me, part.pages, promise)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "where a part goes comes from the program's file, and from no call"
    )]
    let to = UserRange::new(part.at.get(), part.bytes.len()).ok_or(StartError::BadProgram)?;
    put(&mut Transfer::new(space, to), at, me, part.bytes)?;
    let mut rights = part.rights;
    if wrong!(EveryPartRuns) {
        rights = rights.map(|r| Rights { execute: true, ..r });
    }
    if wrong!(NoRightsIsForgotten) {
        rights = rights.or(Some(WRITE));
    }
    (space.protect(at, me, part.pages, rights)).map_err(no_map)
}
/// Returns the program's `sp`.
///
/// Bare: `random` means nothing to anybody.
fn put_stack<S: Sys>(
    space: &Space<S>,
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    program: &Program<'_>,
    what: &Payload<'_>,
    random: [u8; 16],
) -> Result<UserVa, StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let platform = <S::A as Arch>::Regs::PLATFORM;
    let mut can = <S::A as Arch>::Regs::can();
    if wrong!(TheCpuCanDoNothing) {
        can = can.and(Some(Word::ZERO));
    }
    let stack = FirstStack::new(what, program, platform, can, random);
    let stack = stack.ok_or(StartError::NoMemory)?;
    let len = stack.len();
    let pages = len.checked_add(ROOM).map(|all| Pages(all.div_ceil(PAGE)));
    let range = pages.and_then(|pages| hole(program, pages));
    if wrong!(AStackAlwaysFits) {
        must(range, "there is always room for a stack");
    }
    let range = range.ok_or(StartError::NoMemory)?;
    map(space, at, me, range, Promise::Wanted)?;
    if !wrong!(NoGuardBelow) {
        keep_free(space, at, me, range.start)?
    }
    let sp = range.end().checked_sub(len as u64);
    let sp = sp.ok_or(StartError::NoMemory)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "we have just chosen where the first stack is"
    )]
    let to = UserRange::new(sp, len).ok_or(StartError::NoMemory)?;
    let sp = UserVa::new(sp).ok_or(StartError::NoMemory)?;
    let mut to = Transfer::new(space, to);
    stack.write(sp, |piece| put(&mut to, at, me, piece))?;
    check(to.left() == 0, "a first stack is as long as it says");
    let mut rights = program.stack();
    if wrong!(StackNeverRuns) {
        rights.execute = false;
    }
    if wrong!(StackAlwaysRuns) {
        rights.execute = true;
    }
    (space.protect(at, me, range, Some(rights))).map_err(no_map)?;
    Ok(sp)
}
/// New pages that can be written.
fn map<S: Sys>(
    space: &Space<S>,
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    range: VaRange,
    promise: Promise,
) -> Result<(), StartError> {
    let new = NewMapping {
        at: Where::Over(range.start),
        pages: range.pages,
        rights: Some(WRITE),
        promise,
        what: Mapped::Private(None),
    };
    space.map(at, me, new).map(drop).map_err(no_map)
}
/// [`GUARD`], below `end`. The program has nothing there: [`hole`] has looked.
fn keep_free<S: Sys>(
    space: &Space<S>,
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
    end: UserVa,
) -> Result<(), StartError> {
    let start = end.get().checked_sub((GUARD.0 * PAGE) as u64);
    let start = start.and_then(UserVa::new).ok_or(StartError::NoMemory)?;
    let new = NewMapping {
        at: Where::IfFree(start),
        pages: GUARD,
        rights: None,
        promise: Promise::Waived,
        what: Mapped::Reserved,
    };
    space.map(at, me, new).map(drop).map_err(no_map)
}
/// Bare: a part of the file or of the stack, which means something only to the program.
fn put<S: Sys>(
    to: &mut Transfer<'_, S>,
    at: &mut At<'_, Top>,
    me: &Current<'_, S>,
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
        to.put(at, me, &copy).map_err(|e| match e {
            AccessError::Killed(_) => StartError::Killed,
            AccessError::NoMemory => StartError::NoMemory,
            AccessError::Fault { .. } => stop("a new program's own pages are there"),
        })?;
    }
    Ok(())
}
fn no_map(e: MapError) -> StartError {
    match e {
        MapError::NoMemory | MapError::NoRoom => StartError::NoMemory,
        MapError::Refused | MapError::Taken => StartError::BadProgram,
    }
}

/// Where its heap begins: behind the highest of its parts, as on Linux. If that ends where the user half does, the heap can't
/// ever grow, wherever it begins.
fn behind(program: &Program<'_>) -> UserVa {
    let ends = program.parts().map(|part| part.pages.end());
    ends.max().and_then(UserVa::new).unwrap_or(UserVa::LOWEST)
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
