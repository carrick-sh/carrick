//! What the kernel knows of Linux: how a program starts, what its calls do, and how it ends.
use crate::{
    LinuxRegs, descriptors::OpenFile, door, family, files, memory, pipe, place, signal, start,
};
use carrick_arch::{Arch, UserFault, UserRegs};
use carrick_kernel::*;
use carrick_linux_abi::{Errno, Features, LINUX, Payload, Signal, Status};
use carrick_mem::{Pool, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{Alerts, At, Drain, Top};
use carrick_wire::{Count, End, PersonalityName, StartError, stop, wrong};
use core::fmt::Write;

/// For one kernel. `door` has its calls, and those that nobody has written yet answer ENOSYS.
pub struct Linux<S: Sys> {
    threads: Pool<LinuxThread<S>>,
    processes: Pool<LinuxProcess<S>>,
    files: Pool<OpenFile<S>>,
}
impl<S: Sys> Default for Linux<S> {
    fn default() -> Self {
        Linux {
            threads: Pool::new::<S>(),
            processes: Pool::new::<S>(),
            files: Pool::new::<S>(),
        }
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
            payload.features
        };
        let process = LinuxProcess {
            features,
            family: Default::default(),
            files: files::OfProcess::first(at, &self.files, &what.stdio)?,
            pipe: Default::default(),
            memory: Default::default(),
            signal: signal::OfProcess::new(at)?,
            start: Default::default(),
        };
        let process = Ref::new(at, &self.processes, process)?;
        let thread = LinuxThread {
            process: process.clone(),
            family: Default::default(),
            files: Default::default(),
            pipe: Default::default(),
            memory: Default::default(),
            signal: Default::default(),
            start: Default::default(),
        };
        let thread = Ref::new(at, &self.threads, thread)?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<S>),
            thread: as_dyn!(thread, dyn ThreadRole<S>),
        })
    }
    fn load(&self, cx: &mut Cx<'_, S>, what: &Launch<S>) -> Result<(), StartError> {
        let payload = Payload::read(&what.payload).ok_or(StartError::BadProgram)?;
        let mut random = [0; 16];
        cx.kernel().random(&mut cx.at, &mut random);
        if wrong!(HalfOfThemAreZero) {
            random.iter_mut().skip(8).for_each(|byte| *byte = 0)
        }
        let start = place(&cx.space, &mut cx.at, &cx.me, &payload, random)?;
        *cx.regs() = UserRegs::start(start.pc, start.sp);
        Ok(())
    }
    /// Nothing of Linux's own waits yet: neither a pipe nor a timer.
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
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
#[expect(dead_code, reason = "slice 2: whoever writes a family fills its part")]
pub(crate) struct LinuxThread<S: Sys> {
    pub(crate) process: Ref<LinuxProcess<S>>,
    pub(crate) family: family::OfThread,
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
    /// Linux doesn't look at the number in an arm64 program's `svc`.
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        door::enter(cx, self)
    }
    /// Each of these signals ends the program: signal(7). It doesn't help to ignore one that comes from a fault, or to hold
    /// it back. If the program has a handler, Linux runs that, and nobody has written it before slice 5. So the program ends
    /// all the same, and it's counted.
    fn trouble(&self, cx: &mut Cx<'_, S>, t: Trouble) {
        let signal = signal(t);
        if signal::has_handler(cx, self, signal) && !wrong!(AHandlerIsForgotten) {
            S::count(Count::UnknownCall)
        }
        cx.end_process(Status::Signalled(signal).into())
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        stop("nobody posts an alert to a Linux thread yet")
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}
/// What Linux calls a mistake. On both CPUs `asks` makes each of them, in `carrick-ladder/tests/linux.rs`.
fn signal(t: Trouble) -> Signal {
    match t {
        Trouble::Memory { .. } => Signal::SIGSEGV,
        Trouble::Cpu(fault) => match fault {
            UserFault::Undefined => Signal::SIGILL,
            UserFault::Breakpoint | UserFault::Step => Signal::SIGTRAP,
            UserFault::Divide | UserFault::Float => Signal::SIGFPE,
            UserFault::GeneralProtection | UserFault::OutOfReach { .. } => Signal::SIGSEGV,
            UserFault::Stack | UserFault::Unaligned { .. } => Signal::SIGBUS,
        },
    }
}

/// Each family of calls has a part of its own, and `OfProcess` in its file says what that is.
#[expect(dead_code, reason = "slice 2: whoever writes a family fills its part")]
pub(crate) struct LinuxProcess<S: Sys> {
    /// What it has of Linux. Nobody changes it: not `execve`, and a child gets the same.
    pub(crate) features: Features,
    pub(crate) family: family::OfProcess,
    pub(crate) files: files::OfProcess<S>,
    pub(crate) pipe: pipe::OfProcess,
    pub(crate) memory: memory::OfProcess,
    pub(crate) signal: signal::OfProcess<S>,
    pub(crate) start: start::OfProcess<S>,
}
impl<S: Sys> Pooled for LinuxProcess<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ProcessRole<S> for LinuxProcess<S> {
    fn ending(&self, last: &mut LastOut<'_, S>, _: End) {
        if !wrong!(AnEndLeavesFilesOpen) {
            self.files.open.close_all(&mut last.at())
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
