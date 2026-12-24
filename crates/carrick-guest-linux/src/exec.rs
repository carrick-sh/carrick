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
//! | what is in the file | ENOEXEC |
//! | memory for the new program | ENOMEM |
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
//! - no part at all, or an entry where nothing is or nothing may run.
use crate::{
    LinuxRegs, Start, Strings, Text, TextList,
    args::{Texts, not_copied},
    arguments,
    linux::{Early, LinuxThread},
    load::{first_stack, parse, place},
};
use carrick_arch::{Arch, PAGE, UserRegs};
use carrick_kernel::Cx;
use carrick_linux_abi::{Errno, File, Limit, Payload, Told};
use carrick_mem::{AccessError, Array, Bytes, Ref, Space, Sys};
use carrick_sync::{At, Current, Top};
use carrick_wire::{StartError, index, must, stop, wrong};
use core::ffi::CStr;

/// The files that came with the launch, which the first program and all its children can run. Slice 3 has a container's
/// own root instead.
///
/// They stay in the kernel's memory, once for the whole container, and go with the last process that could run them.
pub(crate) struct OfProcess<S: Sys> {
    /// `None` if no file has a path. Nobody could find one then, so they go as soon as the first program has started.
    launch: Option<Ref<Bytes<S>>>,
}
impl<S: Sys> OfProcess<S> {
    pub(crate) fn new(payload: &Payload<'_>, launch: &Ref<Bytes<S>>) -> OfProcess<S> {
        let found = payload.files().any(|file| !file.path.is_empty());
        let launch = found.then(|| launch.clone());
        OfProcess { launch }
    }
    fn files(&self) -> Option<Payload<'_>> {
        let payload = Payload::read(self.launch.as_ref()?);
        Some(must(payload, "a program has started from it"))
    }
}
/// The file that `path` leads to. Slice 3 has `Dir::lookup` in its place.
fn look_up<'a>(files: &Payload<'a>, path: &CStr) -> Result<File<'a>, Errno> {
    let mut found = files.files().filter(|file| file.path == path);
    let file = found.next().ok_or(Errno::ENOENT)?;
    if file.runs {
        Ok(file)
    } else {
        Err(Errno::EACCES)
    }
}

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
    let (space, start) = all_that_can_fail(cx, me, args)?;
    let sole = cx.narrow().or(Err(Early::Dying))?;
    // Nothing has changed so far, and from here on nothing fails.
    let old = cx.commit_space(&sole, space);
    me.process.files.open.close_for_exec(&mut cx.at);
    me.process.signal.reset(&mut cx.at);
    me.signal.reset(&mut cx.at);
    me.start.reset(&mut cx.at);
    *cx.regs() = UserRegs::start(start.pc, start.sp);
    if !wrong!(OldVectorsStay) {
        cx.extra(|extra| *extra = Default::default())
    }
    cx.reopen(sole);
    old.release(&mut cx.at);
    Ok(())
}
/// Up to the new program in its own space. The old one doesn't change.
fn all_that_can_fail<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ExecveArgs,
) -> Result<(Ref<Space<S>>, Start), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let path = path(cx, args.path.read())?;
    let path = text_of(&path);
    if path.is_empty() {
        return Err(Errno::ENOENT.into());
    }
    let files = me.process.exec.files().ok_or(Errno::ENOENT)?;
    let lists = Lists {
        args: args.args.read(),
        env: args.env.read(),
    };
    let most = Most::on(me.process.start.stack(&mut cx.at).soft);
    if wrong!(ListsBeforeTheFile) {
        lists.measure(cx, path, most)?;
    }
    let file = look_up(&files, path)?;
    let told = lists.measure(cx, path, most)?;
    if wrong!(ClosesTooEarly) {
        me.process.files.open.close_for_exec(&mut cx.at)
    }
    new_program(cx, &file, &lists, told)
}
/// All of the new program, in a space that nobody runs in yet.
fn new_program<S: Sys>(
    cx: &mut Cx<'_, S>,
    file: &File<'_>,
    lists: &Lists,
    told: Told,
) -> Result<(Ref<Space<S>>, Start), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let program = parse::<S>(file.bytes).map_err(not_started)?;
    let stack = first_stack(cx, told, file.path, &program).map_err(not_started)?;
    let space = Space::new(&mut cx.at).or(Err(Errno::ENOMEM))?;
    let mut strings = Again::new(&cx.space, lists, told);
    let start = place(&space, &mut cx.at, &cx.me, &stack, &mut strings);
    let start = start.map_err(|why| match why {
        Failed::New(_) if wrong!(TheNewOnesNeedEndsTheOld) => {
            not_copied(cx, AccessError::NoMemory).into()
        }
        Failed::New(why) => not_started(why),
        Failed::Old(why) => not_copied(cx, why).into(),
    })?;
    Ok((space, start))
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
        StartError::NoPersonality => stop("a Linux program becomes a Linux program"),
    }
}

/// So much of a string crosses the kernel's own stack at once.
const PIECE: usize = 512;
const SHORT: &str = "at most as long as a piece";
/// `PATH_MAX`: how long a path may be, with its zero.
const LONGEST_PATH: usize = 4096;
/// `MAX_ARG_STRLEN`: how long one string may be, with its zero.
const LONGEST_STRING: usize = 128 << 10;
/// How much a program may give to a new one whose stack may get so long.
#[derive(Clone, Copy)]
struct Most {
    /// All strings, the path, and 8 bytes for each string.
    ///
    /// Bare: a count of bytes.
    all: usize,
    /// All strings, the path, and 8 bytes once. For a short stack this is less.
    ///
    /// Bare: a count of bytes.
    strings: usize,
}
impl Most {
    fn on(stack: Limit) -> Most {
        let stack = index(stack.0);
        let quarter = if wrong!(TheFirstLimitHolds) {
            2 << 20
        } else {
            stack / 4
        };
        Most {
            all: quarter.clamp(LONGEST_STRING, 6 << 20),
            strings: stack.saturating_sub(stack % PAGE).max(PAGE),
        }
    }
}

/// All of a path, and nothing behind its zero.
///
/// Bare: [`text_of`] makes the type of it.
fn path<S: Sys>(cx: &mut Cx<'_, S>, mut from: Text) -> Result<Array<u8, S>, Early> {
    let mut path = Array::new();
    let mut piece = [0; PIECE];
    while path.len() < LONGEST_PATH {
        let left = LONGEST_PATH.saturating_sub(path.len()).min(PIECE);
        let into = must(piece.get_mut(..left), SHORT);
        let come = from.piece(&cx.space, &mut cx.at, &cx.me, into);
        let come = come.map_err(|why| not_copied(cx, why))?;
        path.reserve(&mut cx.at, come.len())
            .or(Err(Errno::ENOMEM))?;
        for byte in come {
            must(path.push(*byte).ok(), "there is room for all that came");
            if *byte == 0 {
                return Ok(path);
            }
        }
    }
    Err(Errno::ENAMETOOLONG.into())
}
/// Bare: what [`path`] has read.
fn text_of(path: &[u8]) -> &CStr {
    let text = CStr::from_bytes_with_nul(path);
    must(text.ok(), "it ends with its first zero")
}

/// What the old program gives to the new one.
struct Lists {
    args: TextList,
    env: TextList,
}
impl Lists {
    /// How much there is, if it isn't too much.
    fn measure<S: Sys>(&self, cx: &mut Cx<'_, S>, path: &CStr, most: Most) -> Result<Told, Early> {
        let args = count(cx, &self.args)?;
        let env = count(cx, &self.env)?;
        // A program without any argument gets an empty one, and that counts like the others.
        let mut pointers = args.max(1).saturating_add(env);
        if wrong!(NullsCount) {
            pointers = pointers.saturating_add(2)
        }
        let mut total = Total {
            strings: 0,
            others: path.to_bytes_with_nul().len(),
            pointers: pointers.saturating_mul(size_of::<u64>()),
            most,
        };
        total.add(0)?;
        // Of two mistakes Linux finds the one that comes later.
        if wrong!(ArgumentsBeforeTheRest) {
            let mut first = total;
            first.add_strings(cx, &self.args, args)?
        }
        total.add_strings(cx, &self.env, env)?;
        total.add_strings(cx, &self.args, args)?;
        let bytes = total.strings;
        if args == 0 && !wrong!(AnEmptyOneIsFree) {
            total.add(1)?
        }
        Ok(Told { args, env, bytes })
    }
}
/// How much there is so far, and never more than there may be.
#[derive(Clone, Copy)]
struct Total {
    /// Bare: a count of bytes.
    strings: usize,
    /// The path.
    ///
    /// Bare: a count of bytes.
    others: usize,
    /// All of them.
    ///
    /// Bare: a count of bytes.
    pointers: usize,
    most: Most,
}
impl Total {
    /// Another string.
    ///
    /// Bare: a count of bytes.
    fn add(&mut self, more: usize) -> Result<(), Errno> {
        self.strings = self.strings.saturating_add(more);
        let bytes = self.strings.saturating_add(self.others);
        let fits = bytes.saturating_add(self.pointers) <= self.most.all
            && bytes.saturating_add(size_of::<u64>()) <= self.most.strings;
        fits.then_some(()).ok_or(Errno::E2BIG)
    }
    /// The first `n` strings of `list`, from the last of them to the first.
    ///
    /// Bare: a count of strings.
    fn add_strings<S: Sys>(
        &mut self,
        cx: &mut Cx<'_, S>,
        list: &TextList,
        n: usize,
    ) -> Result<(), Early> {
        let mut end = n;
        while end > 0 {
            let start = end.saturating_sub(Texts::AT_ONCE);
            let some = list.some(&cx.space, &mut cx.at, &cx.me, start..end);
            let some = some.map_err(|why| not_copied(cx, why))?;
            for text in some.each().rev() {
                self.add(length(cx, text)?)?
            }
            end = start;
            cx.breathe().or(Err(Early::Dying))?
        }
        Ok(())
    }
}
/// How many strings a list has.
///
/// Bare: a count of strings.
fn count<S: Sys>(cx: &mut Cx<'_, S>, list: &TextList) -> Result<usize, Early> {
    let mut n = 0;
    loop {
        let which = list.in_one_page(n);
        let end = which.end;
        let some = list.some(&cx.space, &mut cx.at, &cx.me, which);
        let some = some.map_err(|why| not_copied(cx, why))?;
        if let Some(more) = some.before_the_end() {
            return Ok(n.saturating_add(more));
        }
        n = end;
        cx.breathe().or(Err(Early::Dying))?
    }
}
/// How long a string is, with its zero.
///
/// Bare: a count of bytes.
fn length<S: Sys>(cx: &mut Cx<'_, S>, mut text: Text) -> Result<usize, Early> {
    let mut piece = [0; PIECE];
    let mut len = 0usize;
    // Linux looks at no more bytes than these either: whatever is behind them, it's too long.
    while len < LONGEST_STRING {
        let left = LONGEST_STRING.saturating_sub(len).min(PIECE);
        let into = must(piece.get_mut(..left), SHORT);
        let come = text.piece(&cx.space, &mut cx.at, &cx.me, into);
        let come = come.map_err(|why| not_copied(cx, why))?;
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
struct Again<'a, S: Sys> {
    space: &'a Space<S>,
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
impl<'a, S: Sys> Again<'a, S> {
    fn new(space: &'a Space<S>, lists: &'a Lists, told: Told) -> Again<'a, S> {
        Again {
            space,
            lists,
            told,
            begun: 0,
            now: None,
        }
    }
    /// `None` if there are no more.
    fn begin(
        &mut self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
    ) -> Result<Option<Text>, AccessError> {
        let (list, nth) = match self.begun.checked_sub(self.told.args) {
            None => (&self.lists.args, self.begun),
            Some(nth) if nth < self.told.env => (&self.lists.env, nth),
            Some(_) => return Ok(None),
        };
        let one = list.some(self.space, at, me, nth..nth.saturating_add(1))?;
        self.begun = self.begun.saturating_add(1);
        Ok(one.each().next())
    }
}
impl<S: Sys> Strings<S> for Again<'_, S> {
    type Error = Failed;
    fn next(
        &mut self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        into: &mut [u8],
    ) -> Result<usize, Failed> {
        let now = match self.now.take() {
            Some(now) => Some(now),
            None => self.begin(at, me).map_err(Failed::Old)?,
        };
        let Some(mut now) = now else { return Ok(0) };
        let come = now.piece(self.space, at, me, into).map_err(Failed::Old)?;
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
mod tests;
