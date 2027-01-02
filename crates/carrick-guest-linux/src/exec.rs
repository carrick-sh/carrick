//! execve(2): a process becomes another program.
//!
//! All that can fail comes first, and none of it changes the old program. Linux finds mistakes in this order, and so does
//! this file:
//!
//! | What it looks at | What can be wrong |
//! |---|---|
//! | the path | EFAULT, ENAMETOOLONG, and an empty one is ENOENT |
//! | the file: is it there, and may anybody run it? | ENOENT, EACCES |
//! | both lists, up to their null pointers | EFAULT |
//! | how many strings there are, and how long the path is | E2BIG |
//! | the strings, from the environment's last back to the first argument | EFAULT, E2BIG |
//! | what is in the file | ENOEXEC, or EIO if the image is damaged there |
//! | who runs a script: `chain.rs` | E2BIG, then as for the file itself, and ELOOP |
//! | who loads the program: `chain.rs` | as for the file itself, but EIO if it's too short, and ELIBBAD if it's no program |
//! | memory for the new program, and whether the process may have so much | ENOMEM |
//! | code that the program could write to, in a process that gets no new code | EACCES |
//!
//! **Whose page has no memory?** If the new program's has none, that is ENOMEM, and the old one goes on. But a page of the
//! old one, with an argument in it, ends the old one, as in every call. [`AccessError::NoMemory`] is the same for both, so
//! [`Failed`] says which it was.
//!
//! **The strings are read twice:** first to see how long they are, and then to copy them, so nothing here ever holds all
//! of them. Whoever shares the program's memory can change them in between. Then the new program finds other strings, but
//! never more than were counted, and each of them ends: [`FirstStack`](carrick_linux_abi::FirstStack) sees to that.
//!
//! **Some files Linux takes, and then ends the program with SIGSEGV,** because by then it has let go of the old one. We
//! look at the whole file first, so here they are ENOEXEC, and the old program goes on. They are those with
//!
//! - a part that has more bytes in the file than in memory, that lies in the kernel's half or at address 0, or that has
//!   another place in its page than in the file's;
//! - no part at all, or an entry that lies outside the user half.
//!
//! Others are ENOEXEC here and run on Linux. [`Program`](carrick_linux_abi::Program)'s file lists them.
use crate::{
    LinuxRegs, Start, Strings, Text, TextList,
    about::{ItsProgram, OfTheMemory},
    args::{Texts, not_copied},
    arguments,
    chain::{Chain, Given, NotRun, Ran, WalkFrom, look_up},
    farewell::{Leaves, says_farewell},
    files::close_for_exec,
    linux::{Early, LinuxThread},
    load::{Loader, Steps, first_stack},
    memory::{self, Most},
    paths::{Location, Path, path_of, walk_end},
    signal,
};
use carrick_arch::{Arch, PAGE, UserRegs};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    BEHIND, Errno, FirstStack, LONGEST_PATH, Limit, Resource, ThreadName, Tid, Told,
};
use carrick_mem::{AccessError, Array, Ref, Space, Sys};
use carrick_wire::{StartError, index, must, stop, wrong};
use core::{ffi::CStr, mem, ops::Range};

arguments! {
    pub(crate) struct ExecveArgs {
        path: Text,
        args: TextList,
        env: TextList,
    }
}
/// execve(2). If it works, its answer is the 0 that the new program finds in that register.
pub(crate) fn execve<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ExecveArgs,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let New {
        space,
        start,
        name,
        its,
    } = new_program_for(cx, me, args)?;
    let before = me.about().its_memory(&mut cx.at, |its| *its);
    if !memory::has_only_old_code(&space, cx, before.new_code())? {
        return Err(Errno::EACCES.into());
    }
    let memory = new_memory(cx, me, &space, its)?;
    let sole = cx.narrow().map_err(|_| {
        if wrong!(AKilledExecKeepsItsNewSpace) {
            #[expect(clippy::mem_forget, reason = "that's the mistake")]
            core::mem::forget(space.clone());
        }
        Early::Dying
    })?;
    if wrong!(AloneNeedsMemory) && S::memory().frames.take(&mut cx.at).is_err() {
        cx.reopen(sole);
        return Err(Errno::ENOMEM.into());
    }
    // Nothing has changed so far, and from here on nothing fails.
    let member = &me.process.family.member;
    let too_early = wrong!(AFarewellUnderTheOldNumber);
    if too_early {
        says_farewell(me, &mut Leaves::ForAnotherProgram(cx, &sole))
    }
    let is_another = me.family.called.tid() != Tid::first_of(member.pid());
    if is_another && !wrong!(TheNewProgramHasItsThreadsNumber) {
        let named = member.gives_its_name_to(&mut cx.at, &sole, &me.family.called);
        must(
            named.ok(),
            "a thread that isn't in its process becomes another program",
        )
    } else {
        member.bump_birth_for_planted(&mut cx.at);
    }
    // The old memory hears of it under the new name, as on Linux *(record: `execve_shared`)*.
    if !wrong!(AnExecSaysNoFarewell) && !too_early {
        says_farewell(me, &mut Leaves::ForAnotherProgram(cx, &sole))
    }
    let old = cx.commit_space(&sole, space);
    me.begin_again(&mut cx.at, memory, before, name);
    if wrong!(AnExecForgetsItsAlert) {
        let _forgotten = cx.me.word().take_attention();
    }
    *cx.regs() = UserRegs::start(start.pc, start.sp);
    if !wrong!(OldVectorsStay) {
        cx.begin_extra()
    }
    if !wrong!(AnExecNeverReopens) {
        cx.reopen(sole)
    }
    let mut lent = old.leaves(&mut cx.at, &cx.me);
    if wrong!(AnExecGivesBackTooEarly)
        && let Some(lent) = lent.take()
    {
        lent.release(&mut cx.at)
    }
    // The process is whole again. So this may take its time, and whoever is killed here ends as in any other call.
    let closed = close_for_exec(cx, me);
    if let Some(lent) = lent {
        // A parent that has lent its memory goes on after this. By then the descriptors are closed for everybody.
        if !wrong!(AnExecDoesntDrainBeforeItsParent) {
            carrick_kernel::drain_here::<S>(&mut cx.at.lend())
        }
        lent.release(&mut cx.at)
    }
    closed
}
/// What Linux keeps with a memory, and here a personality does. Its page for handlers comes into the new space here too. This can fail, and
/// nothing after it can.
fn new_memory<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    space: &Space<S>,
    mut its: ItsProgram<S>,
) -> Result<Ref<OfTheMemory<S>>, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    if wrong!(ExecKeepsOldExe) {
        its.exe = me.about().exe(&mut cx.at)
    }
    let way_back = signal::maps(space, &mut Steps::new(cx, me)).map_err(not_started)?;
    let way_back = way_back.filter(|_| !wrong!(ANewProgramHasNoWayBack));
    let member = &me.process.family.member;
    let memory = member.new_memory(&mut cx.at, way_back, its);
    if memory.is_err() && wrong!(NoMemoryForItsWordEndsTheOld) {
        return Err(not_copied(cx, AccessError::NoMemory).into());
    }
    Ok(memory?)
}
/// A program that nobody runs yet.
struct New<S: Sys> {
    space: Ref<Space<S>>,
    start: Start,
    name: ThreadName,
    its: ItsProgram<S>,
}
/// Up to the new program in its own space. The old one doesn't change.
fn new_program_for<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ExecveArgs,
) -> Result<New<S>, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let path = path_of(cx, args.path.read())?.ok_or(Errno::ENOENT)?;
    let lists = Lists {
        args: args.args.read(),
        env: args.env.read(),
    };
    let stack = me.about().limit(&mut cx.at, Resource::Stack).soft;
    // There may be 6 MiB of strings, and they take three walks.
    let mut by = Steps::new(cx, me);
    if wrong!(ListsBeforeTheFile) {
        lists.measure(&mut by, path.text(), stack).map(drop)?
    }
    new_program_with_path(&mut by, me, &path, &lists, stack)
}
#[inline(never)]
fn new_program_with_path<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    path: &Path<S>,
    lists: &Lists,
    stack: Limit,
) -> Result<New<S>, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let from = me.process.paths.now(&mut by.cx.at);
    let file = file_at(by, me, &from, path)?;
    let given = lists.measure(by, path.text(), stack)?;
    if wrong!(ClosesTooEarly) {
        close_for_exec(by.cx, me)?
    }
    new_program(by, me, &from, file, path.text(), given, lists)
}
/// On a stack frame of its own, as its caller's is there for the whole way to the program.
#[inline(never)]
fn file_at<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    from: &Location<S>,
    path: &Path<S>,
) -> Result<Ran<S>, Early> {
    let mounts = me.process.paths.mounts(&mut by.cx.at);
    let start_from = WalkFrom {
        mounts: &mounts,
        location: from,
        at_files: &me.process.linux.at_files,
    };
    let file = look_up(by, &start_from, from.clone(), path);
    file.map_err(|why| walk_end(by.cx, me, why))
}
/// All of the new program, in a space that nobody runs in yet. If this process may not have so much memory, there is no such space at
/// all.
// In a function of its own, or `execve` would keep room for all of this on its stack until its end.
#[inline(never)]
fn new_program<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    from: &Location<S>,
    file: Ran<S>,
    path: &CStr,
    mut given: Given,
    lists: &Lists,
) -> Result<New<S>, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    // The caller's own strings. A script puts others before them, and then `given` counts those too.
    let own = given.told;
    let mounts = me.process.paths.mounts(&mut by.cx.at);
    let start_from = WalkFrom {
        mounts: &mounts,
        location: from,
        at_files: &me.process.linux.at_files,
    };
    // It's large. So it stays where it is: whoever takes it out of its `Result` has another copy of it on the kernel's stack.
    let mut chain = Chain::of(by, &start_from, file, path, &mut given);
    let chain = match chain {
        Ok(ref mut chain) => chain,
        Err(why) => return Err(not_run(by.cx, me, why)),
    };
    if wrong!(ANameComesTooEarly) {
        me.signals().set_name(&mut by.cx.at, chain.name)
    }
    let (space, start) = begin(by, me, chain, given.told, path, lists, own)?;
    let name = chain.name;
    let its = mem::take(&mut chain.loaded.its);
    Ok(New {
        space,
        start,
        name,
        its,
    })
}
/// The chain in a new space. `told` counts all strings of the new program, and `own` those of its caller.
///
/// On a stack frame of its own, so that looking for the files, which goes deep too, doesn't have it.
#[inline(never)]
fn begin<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    me: &LinuxThread<S>,
    chain: &Chain<S>,
    told: Told,
    path: &CStr,
    lists: &Lists,
    own: Told,
) -> Result<(Ref<Space<S>>, Start), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let program = chain.program().map_err(not_started)?;
    let stack = first_stack(by.cx, told, path, &program).map_err(not_started)?;
    let asked = fits(by.cx, me, chain, &stack);
    if wrong!(ItIsBroughtAllTheSame) {
        let _too_early = bring(by, chain, &stack, lists, own)?;
    }
    asked?;
    bring(by, chain, &stack, lists, own)
}
/// Whether this process may have so much memory: `RLIMIT_AS` and `RLIMIT_DATA`.
fn fits<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    chain: &Chain<S>,
    stack: &FirstStack<'_>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let all = chain.will_have(stack).map_err(not_started)?;
    if all.may_begin(Most::for_the_caller(cx, me)) {
        Ok(())
    } else {
        Err(Errno::ENOMEM.into())
    }
}
fn bring<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    chain: &Chain<S>,
    stack: &FirstStack<'_>,
    lists: &Lists,
    own: Told,
) -> Result<(Ref<Space<S>>, Start), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    if wrong!(AnExecTakesASpare) {
        drop(S::memory().frames.take(&mut by.cx.at)?)
    }
    let mut strings = Again::new(lists, own);
    strings.leaves_out(chain.takes_away());
    let tally = by.cx.process().container().tally().clone();
    let space = Space::new_for(&mut by.cx.at, &tally)?;
    let start = chain.enter(&space, by, stack, &mut strings);
    let start = start.map_err(|why| not_entered(by.cx, why))?;
    Ok((space, start))
}
fn not_run<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, why: NotRun) -> Early {
    match why {
        NotRun::Way(why) => walk_end(cx, me, why),
        NotRun::Program(why) => not_started(why),
    }
}
fn not_entered<S: Sys>(cx: &mut Cx<'_, S>, why: Failed) -> Early {
    match why {
        Failed::New(_) if wrong!(TheNewOnesNeedEndsTheOld) => {
            not_copied(cx, AccessError::NoMemory).into()
        }
        Failed::New(why) => not_started(why),
        Failed::Old(why) => not_copied(cx, why).into(),
    }
}
/// Why there is no new program, once its strings have been counted.
enum Failed {
    /// Something of the new program's own.
    New(StartError),
    /// Something in the memory of the old one.
    Old(AccessError),
}
impl From<StartError> for Failed {
    fn from(why: StartError) -> Failed {
        Failed::New(why)
    }
}
/// The old program goes on.
fn not_started(why: StartError) -> Early {
    match why {
        StartError::NoMemory => Errno::ENOMEM.into(),
        StartError::BadProgram | StartError::SharedPage => Errno::ENOEXEC.into(),
        StartError::Killed => Early::Dying,
        StartError::NotFound => Errno::ENOENT.into(),
        StartError::BadMount => stop("nothing is mounted for a new program"),
        StartError::NoPersonality => stop("a Linux program becomes a Linux program"),
    }
}

/// So much of a string crosses the kernel's own stack at once.
const PIECE: usize = 512;
const SHORT: &str = "at most as long as a piece";
/// `MAX_ARG_STRLEN`: how long one string may be, with its zero.
const LONGEST_STRING: usize = 128 << 10;

/// All of a path, and nothing behind its zero.
///
/// Bare: [`Path`](crate::paths::Path) is the type of it.
pub(crate) fn path<S: Sys>(cx: &mut Cx<'_, S>, mut from: Text) -> Result<Array<u8, S>, Early> {
    let mut path = Array::new();
    let mut piece = [0; PIECE];
    while path.len() < LONGEST_PATH {
        let left = LONGEST_PATH.saturating_sub(path.len()).min(PIECE);
        let into = must(piece.get_mut(..left), SHORT);
        let come = from.piece(&cx.space, &mut cx.at, &cx.me, into);
        let come = come.map_err(|why| not_copied(cx, why))?;
        path.reserve(&mut cx.at, come.len())?;
        for byte in come {
            must(path.push(*byte).ok(), "there is room for all that came");
            if *byte == 0 {
                return Ok(path);
            }
        }
    }
    Err(Errno::ENAMETOOLONG.into())
}
/// What the old program gives to the new one.
struct Lists {
    args: TextList,
    env: TextList,
}
impl Lists {
    /// How much there is, if it isn't too much.
    fn measure<S: Sys>(
        &self,
        by: &mut Steps<'_, '_, S>,
        path: &CStr,
        stack: Limit,
    ) -> Result<Given, Early> {
        let args = count(by, &self.args)?;
        let env = count(by, &self.env)?;
        // A program without any argument gets an empty one, and that counts like the others.
        let mut strings = args.max(1).saturating_add(env);
        if wrong!(NullsCount) {
            strings = strings.saturating_add(2)
        }
        let mut room = Room::under(stack);
        room.pointers(strings)?;
        room.bytes(path.to_bytes_with_nul().len())?;
        let before = room;
        // Of two mistakes Linux finds the one that comes later.
        if wrong!(ArgumentsBeforeTheRest) {
            Room { ..before }.strings(by, &self.args, args)?;
        }
        room.strings(by, &self.env, env)?;
        let first = room.strings(by, &self.args, args)?;
        let bytes = before.all.saturating_sub(room.all);
        if args == 0 && !wrong!(AnEmptyOneIsFree) {
            room.bytes(1)?
        }
        Ok(Given {
            told: Told { args, env, bytes },
            first,
            room: Some(room),
        })
    }
}
/// How much a new program may still get. All of it goes by the stack limit that the old one has set.
#[derive(Clone, Copy)]
pub(crate) struct Room {
    /// The strings, the path, and 8 bytes for each string: a quarter of the limit, but no less than 128 KiB and no more than
    /// 6 MiB.
    ///
    /// Bare: a count of bytes.
    all: usize,
    /// The strings, the path, and the 8 zeros behind them, and here the limit's whole pages count. The first one is always
    /// there. No man page says so, but real Linux does it. With a limit of 128 KiB or more it's never the first to be full.
    ///
    /// Bare: a count of bytes.
    behind: usize,
}
impl Room {
    const LEAST: u64 = 128 << 10;
    const MOST: u64 = 6 << 20;
    fn under(Limit(mut stack): Limit) -> Room {
        if wrong!(AnExecForgetsTheStackLimit) {
            stack = 8 << 20
        }
        const FIRST: u64 = PAGE as u64;
        let pages = stack.saturating_sub(stack % FIRST).max(FIRST);
        let most = |len: u64| index(len.min(Room::MOST));
        Room {
            all: most((stack / 4).max(Room::LEAST)),
            behind: most(pages).saturating_sub(BEHIND),
        }
    }
    /// Bare: a count of strings.
    fn pointers(&mut self, strings: usize) -> Result<(), Errno> {
        take(&mut self.all, strings.saturating_mul(size_of::<u64>()))
    }
    /// Bare: a count of bytes.
    pub(crate) fn bytes(&mut self, len: usize) -> Result<(), Errno> {
        if !wrong!(ASmallStackHoldsAll) {
            take(&mut self.behind, len)?
        }
        take(&mut self.all, len)
    }
    /// A string that was counted goes again.
    ///
    /// Bare: a count of bytes.
    pub(crate) fn gets_back(&mut self, len: usize) {
        self.behind = self.behind.saturating_add(len);
        self.all = self.all.saturating_add(len)
    }
    /// The first `n` strings of `list`, from the last of them to the first. Says how long that one is, with its zero.
    ///
    /// Bare: a count of strings, and one of bytes.
    fn strings<S: Sys>(
        &mut self,
        by: &mut Steps<'_, '_, S>,
        list: &TextList,
        n: usize,
    ) -> Result<usize, Early> {
        let (mut end, mut first) = (n, 0);
        while end > 0 {
            let start = end.saturating_sub(Texts::AT_ONCE);
            let some = some_of(by.cx, list, start..end)?;
            for text in some.each().rev() {
                first = length(by, text)?;
                self.bytes(first)?
            }
            end = start
        }
        Ok(first)
    }
}
/// Bare: two counts of bytes.
fn take(from: &mut usize, len: usize) -> Result<(), Errno> {
    *from = from.checked_sub(len).ok_or(Errno::E2BIG)?;
    Ok(())
}
/// Bare: which of them, counted from the list's first.
fn some_of<S: Sys>(
    cx: &mut Cx<'_, S>,
    list: &TextList,
    which: Range<usize>,
) -> Result<Texts, Early> {
    let some = list.some(&cx.space, &mut cx.at, &cx.me, which);
    Ok(some.map_err(|why| not_copied(cx, why))?)
}
/// How many strings a list has.
///
/// Bare: a count of strings.
fn count<S: Sys>(by: &mut Steps<'_, '_, S>, list: &TextList) -> Result<usize, Early> {
    let mut n = 0;
    loop {
        let which = list.in_one_page(n);
        let end = which.end;
        let some = some_of(by.cx, list, which)?;
        if let Some(more) = some.before_the_end() {
            return Ok(n.saturating_add(more));
        }
        n = end;
        if !wrong!(CountingIsOneStretch) {
            by.step().or(Err(Early::Dying))?
        }
    }
}
/// How long a string is, with its zero.
///
/// Bare: a count of bytes.
fn length<S: Sys>(by: &mut Steps<'_, '_, S>, mut text: Text) -> Result<usize, Early> {
    let mut piece = [0; PIECE];
    let mut len = 0usize;
    // Linux looks at no more bytes than these either: whatever is behind them, it's too long.
    while len < LONGEST_STRING {
        let left = LONGEST_STRING.saturating_sub(len).min(PIECE);
        let into = must(piece.get_mut(..left), SHORT);
        let Steps { cx, .. } = &mut *by;
        let come = text.piece(&cx.space, &mut cx.at, &cx.me, into);
        let come = come.map_err(|why| not_copied(cx, why))?;
        if !wrong!(MeasuringIsOneStretch) {
            by.step().or(Err(Early::Dying))?
        }
        if let Some(more) = with_its_zero(come) {
            return Ok(len.saturating_add(more));
        }
        len = len.saturating_add(come.len())
    }
    Err(Errno::E2BIG.into())
}
/// How much of a piece belongs to the string that ends there. `None` if it doesn't end yet.
///
/// Bare: a piece of a string, and a count of bytes.
fn with_its_zero(piece: &[u8]) -> Option<usize> {
    let before = piece.iter().position(|byte| *byte == 0)?;
    before.checked_add(1)
}

/// The same strings once more, and now from the first to the last.
struct Again<'a> {
    lists: &'a Lists,
    /// How many strings each list has. Whatever is behind those by now, nobody reads.
    told: Told,
    /// How many of them have begun, in both lists together.
    ///
    /// Bare: a count of strings.
    begun: usize,
    /// The one that hasn't ended yet.
    now: Option<Text>,
}
impl<'a> Again<'a> {
    fn new(lists: &'a Lists, told: Told) -> Again<'a> {
        Again {
            lists,
            told,
            begun: 0,
            now: None,
        }
    }
    /// The first so many arguments. A script takes one away.
    ///
    /// Bare: a count of strings.
    fn leaves_out(&mut self, args: usize) {
        self.begun = args.min(self.told.args)
    }
    /// `None` if there are no more.
    /// Never a part of its caller: the copy of the bytes goes deeper than this.
    #[inline(never)]
    fn begin<S: Sys>(&mut self, cx: &mut Cx<'_, S>) -> Result<Option<Text>, AccessError> {
        let (list, nth) = match self.begun.checked_sub(self.told.args) {
            None => (&self.lists.args, self.begun),
            Some(nth) if nth < self.told.env => (&self.lists.env, nth),
            Some(_) => return Ok(None),
        };
        let one = list.one(&cx.space, &mut cx.at, &cx.me, nth)?;
        self.begun = self.begun.saturating_add(1);
        Ok(Some(one))
    }
}
impl<S: Sys> Strings<Steps<'_, '_, S>> for Again<'_> {
    type Error = Failed;
    fn next(&mut self, by: &mut Steps<'_, '_, S>, into: &mut [u8]) -> Result<usize, Failed> {
        let Steps { cx, .. } = by;
        let now = match self.now.take() {
            Some(now) => Some(now),
            None => self.begin(cx).map_err(Failed::Old)?,
        };
        let Some(mut now) = now else { return Ok(0) };
        let come = now.piece(&cx.space, &mut cx.at, &cx.me, into);
        let come = come.map_err(Failed::Old)?;
        Ok(match with_its_zero(come) {
            Some(last) => last,
            None => {
                self.now = Some(now);
                come.len()
            }
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
