//! From the file that somebody wants to run to the program that runs then.
//!
//! That may take several files. A script's first line names the one that runs it: execve(2), "Interpreter scripts". And a program
//! may name one that loads it, such as `ld.so`: elf(5), `PT_INTERP`. Whoever has no permission to run one of them can't run the
//! first one either.
//!
//! All of this happens before the old program is gone, and nothing here changes it. It holds no lock from one file to the next.
use crate::{
    LinuxRegs, Start, Strings,
    about::ItsProgram,
    at_file::{AtFiles, Running},
    exec::Room,
    load::{Loader, Opened, Steps, first_stack, piece, place, will_have},
    memory::Counted,
    node::{Mounts, Node},
    paths::{
        self, Found, Last, Location, Path, There, WalkEnd, build_way, walk, walk_with_its_step,
    },
    signal,
};
use carrick_arch::Arch;
use carrick_elf::{FileHeader, FileRange};
use carrick_files::Kind;
use carrick_linux_abi::{
    Errno, FirstStack, Program, Programs, Script, ThreadName, Told, Wanted, path_of_interpreter,
};
use carrick_mem::{Array, Ref, Space, Sys};
use carrick_wire::{StartError, must, wrong};
use core::{ffi::CStr, iter::once};

/// So many scripts can run each other, and with one more it's ELOOP. execve(2) says four, and Linux 6.12 takes five. A test of
/// `carrick-linux-abi` asks it.
const MOST_SCRIPTS: usize = 5;

/// Why a file doesn't run.
pub(crate) enum NotRun {
    /// One that it needs isn't there, or may not be run, or isn't what it should be.
    Way(WalkEnd),
    /// The program itself is none that we can run.
    Program(StartError),
}
impl<E: Into<WalkEnd>> From<E> for NotRun {
    fn from(why: E) -> NotRun {
        NotRun::Way(why.into())
    }
}
/// A resolved executable file. Nobody can write to it for as long as this is there.
pub(crate) struct Ran<S: Sys> {
    pub(crate) file: Node<S>,
    pub(crate) its: ItsProgram<S>,
}
/// What a path leads to, if it may be run.
pub(crate) fn look_up<S: Sys>(
    by: &mut impl Loader<S>,
    at: &WalkFrom<'_, S>,
    from: Location<S>,
    path: &Path<S>,
) -> Result<Ran<S>, WalkEnd> {
    let mounts = at.mounts;
    let root = from.root.clone();
    let mut step = None;
    // What the walk found has left the stack by the time that somebody writes its path down: that goes deep (#6012).
    let (file, runs) = {
        let found = walk_with_its_step(by, mounts, from, path, Last::Follow, &mut step);
        runs(by, at, found)?
    };
    let exe = step.map(|step| build_way(by, mounts, root, step));
    let its = ItsProgram {
        exe: exe.transpose()?,
        runs,
    };
    Ok(Ran { file, its })
}
/// The file that a walk has found, if it may run, and who keeps it from being written.
type Runs<S> = (Node<S>, Option<Ref<Running<S>>>);
#[inline(never)]
fn runs<S: Sys>(
    by: &mut impl Loader<S>,
    WalkFrom {
        mounts, at_files, ..
    }: &WalkFrom<'_, S>,
    found: Result<Found<S>, WalkEnd>,
) -> Result<Runs<S>, WalkEnd> {
    let found = found?;
    // Only a file that may run counts: whoever wants to write to it would hear ETXTBSY of a start that is refused anyway.
    #[cfg(carrick_planted)]
    if wrong!(ARefusedStartCounts)
        && let paths::To::There(there) = &found.to
    {
        there.place.node().is_run(by, at_files)?;
    }
    let file = may_run(mounts, found)?;
    let runs = file.is_run(by, at_files)?;
    Ok((file, runs))
}
/// Whatever isn't a file is EACCES, and so is a file in a mount from which no program may run: execve(2).
#[inline(never)]
fn may_run<S: Sys>(mounts: &Mounts<S>, found: Found<S>) -> Result<Node<S>, Errno> {
    let There { place, attr } = found.there()?;
    if attr.kind != Kind::File && !wrong!(AFolderIsRun) {
        return Err(Errno::EACCES);
    }
    paths::may(paths::Who::Root, &attr, Wanted::RUN)?;
    if mounts.programs(&place) == Programs::NeverRun && !wrong!(AnyMountRunsPrograms) {
        return Err(Errno::EACCES);
    }
    Ok(place.into_node())
}
/// Where a chain's paths start from: the container's mount table and the caller's root/cwd. And where a file's note comes from.
pub(crate) struct WalkFrom<'a, S: Sys> {
    pub(crate) mounts: &'a Mounts<S>,
    pub(crate) location: &'a Location<S>,
    pub(crate) at_files: &'static AtFiles<S>,
}
impl<S: Sys> WalkFrom<'_, S> {
    fn of_an_interpreter(&self) -> Location<S> {
        let mut from = self.location.clone();
        if wrong!(AnInterpreterIsFromTheRoot) {
            from.folder = from.root.clone()
        }
        from
    }
}

/// The same for a path that comes from a file, such as a script's first line.
fn interpreter_at<S: Sys>(
    by: &mut impl Loader<S>,
    from: &WalkFrom<'_, S>,
    path: &Path<S>,
) -> Result<Ran<S>, WalkEnd> {
    if wrong!(AnyInterpreterWillDo) {
        return any_interpreter(by, from, path);
    }
    look_up(by, from, from.of_an_interpreter(), path)
}
/// A path that comes from a file. An empty one is EACCES, because it leads to the folder where the caller is.
///
/// Bare: a path without a zero.
#[inline(never)]
fn a_path<S: Sys>(by: &mut impl Loader<S>, path: &[u8]) -> Result<Path<S>, WalkEnd> {
    let path = by.with(|at, _| Path::of(at, &[path]))?;
    Ok(path.ok_or(Errno::EACCES)?)
}
#[inline(never)]
fn any_interpreter<S: Sys>(
    by: &mut impl Loader<S>,
    from: &WalkFrom<'_, S>,
    path: &Path<S>,
) -> Result<Ran<S>, WalkEnd> {
    Ok(Ran {
        file: walk(
            by,
            from.mounts,
            from.of_an_interpreter(),
            path,
            Last::Follow,
        )?
        .there()?
        .place
        .into_node(),
        its: ItsProgram::default(),
    })
}

/// The strings that a new program gets from whoever starts it.
pub(crate) struct Given {
    pub(crate) told: Told,
    /// How long the first argument is, with its zero. 0 if there is none.
    ///
    /// Bare: a count of bytes.
    pub(crate) first: usize,
    /// How much more there may be. `None` for a launch: that is an embedder's, and only memory limits it.
    pub(crate) room: Option<Room>,
}
impl Given {
    /// Bare: a count of bytes.
    fn takes(&mut self, len: usize) -> Result<(), Errno> {
        match &mut self.room {
            Some(room) if !wrong!(AScriptsStringsAreFree) => room.bytes(len),
            Some(_) | None => Ok(()),
        }
    }
}
/// What is in a file that somebody wants to run.
enum Read<S: Sys> {
    Program(Opened<S>),
    /// A script, and this is the path of the one that runs it.
    ScriptOf(Path<S>),
}
/// What a script puts in the place of its caller's first argument: the interpreter, the argument in its first line if there is
/// one, and its own path. If the interpreter is a script too, what that puts there comes before all this.
struct Front<S: Sys> {
    /// Each with its zero. Backwards for as long as it grows.
    ///
    /// Bare: strings for a program's stack.
    texts: Array<u8, S>,
    /// Bare: a count of strings.
    count: usize,
}
/// What `Front::open_all` loaded: what its memory knows of it, the program, and any PT_INTERP.
pub(crate) struct Loaded<S: Sys> {
    pub(crate) its: ItsProgram<S>,
    program: Opened<S>,
    interpreter: Option<Interpreter<S>>,
}
/// One that loads a program. Nobody can write to it until that has started. Then anybody may *(record: `busy_parts`)*.
struct Interpreter<S: Sys> {
    opened: Opened<S>,
    _runs: Option<Ref<Running<S>>>,
}

impl<S: Sys> Front<S>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    #[inline(never)]
    fn open_all(
        &mut self,
        by: &mut impl Loader<S>,
        from: &WalkFrom<'_, S>,
        ran: Ran<S>,
        path: &CStr,
        given: &mut Given,
    ) -> Result<Loaded<S>, NotRun> {
        let Ran { mut file, its } = ran;
        // It's large, and stays where the caller wants it: a `?` would have a copy of its own here (#6012).
        let mut loaded = self.up_to_a_program(by, from, &mut file, its, path, given);
        if let Ok(it) = &mut loaded {
            finds_its_loader(by, from, &file, it)?
        }
        loaded
    }
    /// The first file on the way that is no script. Nobody has asked yet who loads it. `file` is that one in the end.
    #[inline(never)]
    fn up_to_a_program(
        &mut self,
        by: &mut impl Loader<S>,
        from: &WalkFrom<'_, S>,
        file: &mut Node<S>,
        mut its: ItsProgram<S>,
        path: &CStr,
        given: &mut Given,
    ) -> Result<Loaded<S>, NotRun> {
        let mut scripts = 0usize;
        loop {
            let most = MOST_SCRIPTS.saturating_add(usize::from(wrong!(SixScripts)));
            if scripts > most {
                return Err(Errno::ELOOP.into());
            }
            let own = (scripts == 0).then_some(path);
            let interpreter = match self.reads(by, file, own, given)? {
                Read::Program(program) => {
                    return Ok(Loaded {
                        its,
                        program,
                        interpreter: None,
                    });
                }
                Read::ScriptOf(interpreter) => interpreter,
            };
            if wrong!(NobodyLooksBehindTheSixth) && scripts == MOST_SCRIPTS {
                return Err(Errno::ELOOP.into());
            }
            let next = interpreter_at(by, from, &interpreter)?;
            *file = next.file;
            its = next.its;
            scripts = scripts.saturating_add(1);
        }
    }
    /// What is in one file of the way. If that is a script, what it puts in front is there after this. `own` is the path of the first file.
    ///
    /// All of this has left the stack by the time that somebody looks for the next file: that goes deep (#6012).
    #[inline(never)]
    fn reads(
        &mut self,
        by: &mut impl Loader<S>,
        file: &Node<S>,
        own: Option<&CStr>,
        given: &mut Given,
    ) -> Result<Read<S>, NotRun> {
        let opened = Opened::read_node(by, file)?;
        let Some(script) = Script::read(opened.head())? else {
            return Ok(Read::Program(opened));
        };
        if let Some(path) = own {
            // Without any argument there is an empty one, and that counts.
            if let Some(room) = &mut given.room {
                room.gets_back(given.first.max(1))
            }
            self.puts(by, given, path.to_bytes())?;
        }
        self.runs(by, given, &script)?;
        Ok(Read::ScriptOf(a_path(by, script.interpreter)?))
    }
    /// What the program gets is this, and then what is left of the caller's strings.
    fn replaces(&mut self, given: &mut Given) {
        self.texts.reverse();
        let Told { args, bytes, .. } = &mut given.told;
        if self.count > 0 && !wrong!(AScriptKeepsItsFirstArgument) {
            *args = args.saturating_sub(1);
            *bytes = bytes.saturating_sub(given.first)
        }
        *args = args.saturating_add(self.count);
        *bytes = bytes.saturating_add(self.texts.len())
    }
    /// Who runs the script, if there is one. For the planted mistake below.
    fn first(&self) -> Option<&CStr> {
        CStr::from_bytes_until_nul(&self.texts).ok()
    }
    /// What a script's first line says.
    fn runs(
        &mut self,
        by: &mut impl Loader<S>,
        given: &mut Given,
        script: &Script<'_>,
    ) -> Result<(), WalkEnd> {
        if let Some(argument) = script.argument {
            self.puts(by, given, argument)?;
        }
        self.puts(by, given, script.interpreter)
    }
    /// Before all that is there. Takes a string without its zero.
    ///
    /// Bare: a path, or a string for a program.
    fn puts(
        &mut self,
        by: &mut impl Loader<S>,
        given: &mut Given,
        text: &[u8],
    ) -> Result<(), WalkEnd> {
        let len = text.len().saturating_add(1);
        given.takes(len)?;
        by.with(|at, _| self.texts.reserve(at, len))?;
        for byte in once(&0).chain(text.iter().rev()) {
            must(self.texts.push(*byte).ok(), "there is room for all of it")
        }
        self.count = self.count.saturating_add(1);
        Ok(())
    }
}
/// The files that run, and what they add to the arguments.
pub(crate) struct Chain<S: Sys> {
    /// What the thread is called that runs all this. A script has a name of its own, and not that of whoever runs it.
    pub(crate) name: ThreadName,
    pub(crate) loaded: Loaded<S>,
    front: Front<S>,
}
impl<S: Sys> Chain<S>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    /// `ran` is what `path` leads to, and `from` is where the caller is. Every other path begins there too.
    ///
    /// `given` changes if the file is a script: its first argument goes, and others come. They count against the same limit, and
    /// Linux looks at that before it looks for the interpreter.
    pub(crate) fn of(
        by: &mut impl Loader<S>,
        from: &WalkFrom<'_, S>,
        ran: Ran<S>,
        path: &CStr,
        given: &mut Given,
    ) -> Result<Chain<S>, NotRun> {
        let mut front = Front {
            texts: Array::new(),
            count: 0,
        };
        let loaded = front.open_all(by, from, ran, path, given)?;
        front.replaces(given);
        let mut name = ThreadName::of_program(path);
        if wrong!(AScriptIsCalledAsWhoRunsIt)
            && let Some(first) = front.first()
        {
            name = ThreadName::of_program(first)
        }
        Ok(Chain {
            name,
            loaded,
            front,
        })
    }
    /// How many of the caller's arguments a script takes away: 1 at most.
    ///
    /// Bare: a count of strings.
    pub(crate) fn takes_away(&self) -> usize {
        usize::from(self.front.count > 0 && !wrong!(AScriptKeepsItsFirstArgument))
    }
    /// The program at the end of it, for its [first stack](crate::load::first_stack).
    pub(crate) fn program(&self) -> Result<Program<'_>, StartError> {
        self.loaded.program.program()
    }
    /// What the limits will count of it all.
    pub(crate) fn will_have(&self, stack: &FirstStack<'_>) -> Result<Counted, StartError> {
        let interpreter = self.loaded.interpreter.as_ref().map(|its| &its.opened);
        let its = interpreter.map(Opened::program).transpose()?;
        let mut all = will_have(stack, its.as_ref())?;
        signal::counts::<S>(&mut all);
        Ok(all)
    }
    /// Puts it all into a new space. `rest` are the caller's strings, but for those that a script
    /// [takes away](Chain::takes_away).
    pub(crate) fn enter<'a, 'b, F: Strings<Steps<'a, 'b, S>>>(
        &self,
        space: &Space<S>,
        by: &mut Steps<'a, 'b, S>,
        stack: &FirstStack<'_>,
        rest: &mut F,
    ) -> Result<Start, F::Error> {
        let interpreter = self.loaded.interpreter.as_ref().map(|its| &its.opened);
        let mut strings = Both {
            front: &self.front.texts,
            rest,
        };
        let object = &self.loaded.program.object;
        place(space, by, object, interpreter, stack, &mut strings)
    }
}
/// The first program of a container, which nobody has to ask whether it fits.
///
/// It has a frame of its own: its caller's is one of the largest that there are.
#[inline(never)]
pub(crate) fn begin<'a, 'b, S: Sys, F: Strings<Steps<'a, 'b, S>>>(
    chain: &Chain<S>,
    space: &Space<S>,
    by: &mut Steps<'a, 'b, S>,
    told: Told,
    path: &CStr,
    rest: &mut F,
) -> Result<Start, F::Error>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let program = chain.program()?;
    let stack = first_stack(by.cx, told, path, &program)?;
    chain.enter(space, by, &stack, rest)
}
/// On a stack frame of its own, beside the one that looks for the program itself.
#[inline(never)]
fn finds_its_loader<S: Sys>(
    by: &mut impl Loader<S>,
    from: &WalkFrom<'_, S>,
    file: &Node<S>,
    its: &mut Loaded<S>,
) -> Result<(), NotRun>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    its.interpreter = loads(by, from, file, &its.program)?;
    Ok(())
}
/// Another program that has to load this one, if it says so.
fn loads<S: Sys>(
    by: &mut impl Loader<S>,
    from: &WalkFrom<'_, S>,
    node: &Node<S>,
    file: &Opened<S>,
) -> Result<Option<Interpreter<S>>, NotRun>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let Some(there) = named_by(file)? else {
        return Ok(None);
    };
    let (file, runs) = at_this_place(by, from, node, there)?;
    let other = Opened::read_node(by, &file)?;
    if other.head().len() < size_of::<FileHeader>() {
        return Err(Errno::EIO.into());
    }
    // If it wants an interpreter too, nobody looks at that.
    let program = other.program().or(Err(Errno::ELIBBAD))?;
    if wrong!(AnInterpreterStartsInItsCode) && !starts_in_its_code(&program) {
        return Err(Errno::ELIBBAD.into());
    }
    Ok(Some(Interpreter {
        opened: other,
        _runs: runs,
    }))
}
/// The one whose path stands there in the program's file. Nobody asks later by which path it came, so that isn't written down.
#[inline(never)]
fn at_this_place<S: Sys>(
    by: &mut impl Loader<S>,
    from: &WalkFrom<'_, S>,
    node: &Node<S>,
    there: FileRange,
) -> Result<Runs<S>, NotRun> {
    let path = path_at(by, node, there)?;
    if wrong!(AnyInterpreterWillDo) {
        let any = any_interpreter(by, from, &path)?;
        return Ok((any.file, None));
    }
    let found = walk(
        by,
        from.mounts,
        from.of_an_interpreter(),
        &path,
        Last::Follow,
    );
    Ok(runs(by, from, found)?)
}
#[inline(never)]
fn path_at<S: Sys>(
    by: &mut impl Loader<S>,
    node: &Node<S>,
    there: FileRange,
) -> Result<Path<S>, NotRun> {
    let mut path = Array::new();
    piece(by, node, there, &mut path)?;
    Ok(a_path(by, path_of_interpreter(&path)?)?)
}
/// Nobody has to care, as on Linux.
fn starts_in_its_code(program: &Program<'_>) -> bool {
    program.parts().any(|part| {
        let there = part.pages.start.get()..part.pages.end();
        part.rights.is_some_and(|rights| rights.execute) && there.contains(&program.entry.get())
    })
}
/// Where a program says which one loads it.
fn named_by<S: Sys>(file: &Opened<S>) -> Result<Option<FileRange>, NotRun>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let program = file.program().map_err(NotRun::Program)?;
    Ok(program.interpreter()?)
}
/// What a script puts in front, and then what its caller has given.
struct Both<'a, F> {
    /// Bare: strings, each with its zero.
    front: &'a [u8],
    rest: &'a mut F,
}
impl<L, F: Strings<L>> Strings<L> for Both<'_, F> {
    type Error = F::Error;
    fn next(&mut self, by: &mut L, into: &mut [u8]) -> Result<usize, F::Error> {
        if self.front.is_empty() {
            return self.rest.next(by, into);
        }
        let n = into.len().min(self.front.len());
        let (now, later) = self.front.split_at_checked(n).unwrap_or((self.front, &[]));
        must(into.get_mut(..n), "at most all of it").copy_from_slice(now);
        self.front = later;
        Ok(n)
    }
}

#[cfg(test)]
mod tests;
