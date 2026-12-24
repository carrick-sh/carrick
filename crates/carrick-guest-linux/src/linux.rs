//! What the kernel knows of Linux: how a program starts, what its calls do, and how it ends.
use crate::{
    Brought, LinuxRegs,
    descriptors::OpenFile,
    door, exec,
    family::{Families, Member},
    files,
    load::{Opened, Start, Steps, first_stack, place},
    memory,
    paths::{self, Last, Path, WalkEnd, walk},
    pipe::{self, Pipes},
    process,
    regs::Heard,
    signal, start,
};
use carrick_arch::{Arch, UserFault, UserRegs};
use carrick_files::{FileEnd, Node};
use carrick_kernel::*;
use carrick_linux_abi::{Errno, Features, First, LINUX, Payload, Program, Signal, Status};
use carrick_mem::{MemObject, NoMemory, Pool, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{Alerts, At, Drain, Top};
use carrick_wire::{Doing, End, PersonalityName, StartError, must, wrong};
use core::fmt::Write;

/// For one kernel. `door` has its calls, and those that nobody has written yet answer ENOSYS.
pub struct Linux<S: Sys> {
    families: Families<S>,
    threads: Pool<LinuxThread<S>>,
    processes: Pool<LinuxProcess<S>>,
    pub(crate) files: Pool<OpenFile<S>>,
    pub(crate) pipes: Pipes<S>,
}
impl<S: Sys> Default for Linux<S> {
    fn default() -> Self {
        Linux {
            families: Families::new(),
            threads: Pool::new::<S>(),
            processes: Pool::new::<S>(),
            files: Pool::new::<S>(),
            pipes: Pipes::default(),
        }
    }
}
impl<S: Sys> Linux<S> {
    fn roles(
        &'static self,
        at: &mut At<'_, Top>,
        process: Ref<LinuxProcess<S>>,
        thread: impl FnOnce(Ref<LinuxProcess<S>>) -> LinuxThread<S>,
    ) -> Result<Roles<S>, NoMemory>
    where
        <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
    {
        let thread = Ref::new(at, &self.threads, thread(process.clone()))?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<S>),
            thread: as_dyn!(thread, dyn ThreadRole<S>),
        })
    }
}
impl<S: Sys> LinuxThread<S> {
    /// Its process's, and its own among them.
    pub(crate) fn signals(&self) -> &signal::OfProcess<S> {
        &self.process.family.member.signals
    }
    /// What a child of this process starts with, which `member` will be in its family. Whoever gives a part something that a
    /// fork doesn't just copy says here what becomes of it: its `clone` no longer builds then, or isn't enough.
    pub(crate) fn copy(
        &self,
        at: &mut At<'_, Top>,
        member: &Ref<Member<S>>,
    ) -> Result<Roles<S>, NoMemory>
    where
        <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
    {
        let LinuxProcess {
            linux,
            features,
            family: _,
            files,
            pipe,
            paths,
            memory,
            start,
        } = &*self.process;
        let features = if wrong!(AChildGetsEverything) {
            Features::default()
        } else {
            *features
        };
        let files = if wrong!(AChildStartsWithThree) {
            files::OfProcess::first(at, &linux.files, &[None, None, None])?
        } else {
            files.copy(at)?
        };
        if wrong!(AChildOpensItsOwn) {
            files.opens_its_own_input(at, &linux.files)?
        }
        let process = LinuxProcess {
            linux,
            features,
            family: process::OfProcess {
                member: member.clone(),
            },
            files,
            pipe: pipe.clone(),
            paths: paths.copy(at),
            memory: memory.clone(),
            start: start.copy(at),
        };
        let (signal, start) = (self.signal.copy(at), self.start.for_a_child(at));
        let thread = |process| LinuxThread {
            process,
            family: self.family.clone(),
            files: self.files.clone(),
            pipe: self.pipe.clone(),
            memory: self.memory.clone(),
            signal,
            start,
        };
        let process = Ref::new(at, &linux.processes, process)?;
        linux.roles(at, process, thread)
    }
    /// The process becomes another program: execve(2). Nobody else is in it any more. Whoever gives a part something that the
    /// next program must not find says here what becomes of it.
    pub(crate) fn begin_again(&self, at: &mut At<'_, Top>) {
        let LinuxThread {
            process,
            family: _,
            files: _,
            pipe: _,
            memory: _,
            signal: its_signals,
            start: its_start,
        } = self;
        let LinuxProcess {
            linux: _,
            features: _,
            family: process::OfProcess { member },
            files,
            pipe: _,
            // Nor does the folder that it's in: execve(2).
            paths: _,
            memory: _,
            // Its limits stay: getrlimit(2).
            start: _,
        } = &**process;
        files.open.close_for_exec(at);
        member.signals.begin_again(at);
        its_signals.begin_again(at);
        its_start.begin_again(at)
    }
}
impl<S: Sys> Personality<S> for Linux<S>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    fn name(&self) -> PersonalityName {
        LINUX
    }
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let payload = Payload::read(&what.payload).ok_or(StartError::BadProgram)?;
        let features = if wrong!(TheSetGetsLost) {
            Features::default()
        } else {
            payload.first().features
        };
        // A program is a file of an image, and so is all that it can see. The host has written it. If it's no image, that is no
        // program either.
        let image = what.image.ok_or(StartError::BadProgram)?;
        let root = Node::root_of(image).or(Err(StartError::BadProgram))?;
        let process = LinuxProcess {
            linux: self,
            features,
            family: process::OfProcess {
                member: self.families.first(at)?,
            },
            files: files::OfProcess::first(at, &self.files, &what.stdio)?,
            pipe: Default::default(),
            paths: paths::OfProcess::new(root),
            memory: Default::default(),
            start: Default::default(),
        };
        let thread = |process| LinuxThread {
            process,
            family: Default::default(),
            files: Default::default(),
            pipe: Default::default(),
            memory: Default::default(),
            signal: Default::default(),
            start: Default::default(),
        };
        let process = Ref::new(at, &self.processes, process)?;
        // Only now, because if the launch fails, the process's own last act takes it back.
        Member::begins(&process.family.member, at);
        Ok(self.roles(at, process, thread)?)
    }
    /// Only threads wait for a pipe, and the kernel asks each of those by itself. No object of Linux's waits yet.
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}

/// Puts a launch's program and its first stack into the space that the thread already has. What describes that stack is
/// large, so it's in a frame of its own here.
fn first_program<S: Sys>(
    cx: &mut Cx<'_, S>,
    payload: &Payload<'_>,
    file: &Ref<MemObject<S>>,
    program: &Program<'_>,
) -> Result<Start, StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let stack = first_stack(cx, payload.told(), payload.first().path, program)?;
    let mut strings = Brought(payload.strings());
    let space = cx.space.share();
    place(&space, &mut Steps::new(cx), file, &stack, &mut strings)
}
/// The first program's file. It's the same walk as an `execve` takes, and whatever that would refuse is no program.
///
/// Its path has a slash at the beginning, and it begins in the root. The rest of 3.6 (`docs/design/SLICE3.md`) brings the
/// others: a folder to begin in, and a name that is looked for in `PATH`.
fn first_file<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    payload: &Payload<'_>,
) -> Result<Opened<S>, StartError>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let First { path, folder, .. } = payload.first();
    let path = Path::of_launch(&mut cx.at, path).or(Err(StartError::NoMemory))?;
    let path = path.filter(|path| path.is_absolute() && folder == c"/");
    let path = path.ok_or(StartError::BadProgram)?;
    let from = me.process.paths.now(&mut cx.at);
    let mut by = Steps::new(cx);
    let found = walk(&mut by, from, &path, Last::Follow).map_err(no_file)?;
    let file = found.there().and_then(exec::may_run);
    let file = file.or(Err(StartError::BadProgram))?;
    Opened::read(&mut by, &file).map_err(|why| no_file(why.into()))
}
fn no_file(why: WalkEnd) -> StartError {
    match why {
        WalkEnd::Refused(Errno::ENOMEM) | WalkEnd::File(FileEnd::NoMemory) => StartError::NoMemory,
        WalkEnd::Killed | WalkEnd::File(FileEnd::Ended(_)) => StartError::Killed,
        WalkEnd::Refused(_) | WalkEnd::File(FileEnd::Damaged | FileEnd::OtherKind) => {
            StartError::BadProgram
        }
    }
}

/// Why a call returned early.
pub(crate) enum Early {
    Refused(Errno),
    /// Nobody has written this call yet, or this case of it, such as a flag. The door counts it as an unknown call,
    /// and answers ENOSYS.
    Unwritten,
    /// The thread gets no answer, because nobody will read it.
    Dying,
}
impl From<Errno> for Early {
    fn from(why: Errno) -> Self {
        Early::Refused(why)
    }
}

/// Each family of calls has a part of its own, and `OfThread` in its file says what that is.
pub(crate) struct LinuxThread<S: Sys> {
    pub(crate) process: Ref<LinuxProcess<S>>,
    pub(crate) family: process::OfThread,
    pub(crate) files: files::OfThread,
    pub(crate) pipe: pipe::OfThread,
    pub(crate) memory: memory::OfThread,
    pub(crate) signal: signal::OfThread<S>,
    pub(crate) start: start::OfThread<S>,
}
impl<S: Sys> Pooled for LinuxThread<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ThreadRole<S> for LinuxThread<S>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    fn begins(&self, cx: &mut Cx<'_, S>) {
        let (process, thread) = (cx.process().clone(), cx.thread().clone());
        let member = &self.process.family.member;
        member.runs_on(&mut cx.at, Forked { process, thread })
    }
    fn load(&self, cx: &mut Cx<'_, S>, what: &Launch<S>) -> Result<(), StartError> {
        let payload = Payload::read(&what.payload).ok_or(StartError::BadProgram)?;
        let opened = first_file(cx, self, &payload)?;
        let start = first_program(cx, &payload, &opened.object, &opened.program()?)?;
        *cx.regs() = UserRegs::start(start.pc, start.sp);
        Ok(())
    }
    /// Linux doesn't look at the number in an arm64 program's `svc`.
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        S::is_about(Doing::Call(cx.regs().number()));
        door::enter(cx, self)
    }
    /// Each of these signals ends the program. A question to the CPU that Linux answers is none.
    fn trouble(&self, cx: &mut Cx<'_, S>, t: Trouble) {
        if let Trouble::Cpu(UserFault::ReadsId(asks)) = t
            && cx.regs().hears(asks) == Heard::Answer
        {
            return;
        }
        signal::by_mistake(cx, self, signal(t))
    }
    fn attention(&self, cx: &mut Cx<'_, S>, _: Alerts) {
        signal::look(cx, self)
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}
/// What Linux calls a mistake. On both CPUs `asks` makes each of them, in `carrick-ladder/tests/linux.rs`.
fn signal(t: Trouble) -> Signal {
    match t {
        Trouble::Memory { .. } => Signal::SIGSEGV,
        // mmap(2), "SIGBUS".
        Trouble::PastTheEnd { .. } => Signal::SIGBUS,
        Trouble::Cpu(fault) => match fault {
            UserFault::Undefined | UserFault::ReadsId(_) => Signal::SIGILL,
            UserFault::Breakpoint | UserFault::Step => Signal::SIGTRAP,
            UserFault::Divide | UserFault::Float => Signal::SIGFPE,
            UserFault::GeneralProtection | UserFault::OutOfReach { .. } => Signal::SIGSEGV,
            UserFault::Stack | UserFault::Unaligned { .. } => Signal::SIGBUS,
        },
    }
}

/// Each family of calls has a part of its own, and `OfProcess` in its file says what that is.
pub(crate) struct LinuxProcess<S: Sys> {
    pub(crate) linux: &'static Linux<S>,
    /// What it has of Linux. Nobody changes it: not `execve`, and a child gets the same.
    pub(crate) features: Features,
    pub(crate) family: process::OfProcess<S>,
    pub(crate) files: files::OfProcess<S>,
    pub(crate) pipe: pipe::OfProcess,
    pub(crate) paths: paths::OfProcess<S>,
    pub(crate) memory: memory::OfProcess,
    pub(crate) start: start::OfProcess<S>,
}
impl<S: Sys> Pooled for LinuxProcess<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        Member::never_ran(&self.family.member, at)
    }
}
impl<S: Sys> ProcessRole<S> for LinuxProcess<S> {
    fn ending(&self, last: &mut LastOut<'_, S>, end: End) {
        let how = must(
            Status::try_from(end).ok(),
            "no Linux process ends like that",
        );
        let (member, mut at) = (&self.family.member, last.at());
        let somebody_hears = member.parent(&mut at).is_some();
        if wrong!(StatusBeforeTheFiles) {
            member.leaves(&mut at, how)
        }
        if !wrong!(AnEndLeavesFilesOpen) {
            self.files.open.close_all(&mut at)
        }
        // Whoever hears of its end may do something at once that others see. By then its files are closed for them too, the host
        // included. Without a parent nobody hears, and the kernel does this together with the rest.
        if somebody_hears && !wrong!(ClosesAfterTheStatus) {
            drain_here::<S>(&mut at)
        }
        if !wrong!(StatusBeforeTheFiles) {
            member.leaves(&mut at, how)
        }
    }
    #[expect(clippy::todo, reason = "slice 5: signals")]
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {
        todo!("slice 5: SIGINT and SIGTERM")
    }
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, out: &mut StallReport) {
        // A report that is full has no room to say so.
        let (Ok(()) | Err(_)) = out.write_str("a Linux process");
    }
}
