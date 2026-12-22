#![no_std]
#![forbid(unsafe_code)]
use carrick_arch::{Arch, UserRegs};
use carrick_kernel::*;
use carrick_linux_abi::*;
use carrick_mem::*;
use carrick_sync::{Alerts, At, Drain, Ended, Top, Until};
use carrick_wire::{Count, End, How, PersonalityName, StartError};

mod door {
    use super::*;
    /// One argument, as the program left it. No method returns the number.
    #[derive(Clone, Copy)]
    pub struct Arg(u64);
    impl Arg {
        pub const fn new(register: u64) -> Arg {
            Arg(register)
        }
        pub(crate) fn fd(self) -> Result<Fd, Errno> {
            Fd::new(self.0).ok_or(Errno::EBADF)
        }
        pub(crate) fn buffer(self, len: Arg) -> Result<UserRange, Errno> {
            UserRange::new(self.0, carrick_wire::index(len.0)).ok_or(Errno::EFAULT)
        }
        pub(crate) fn exit_code(self) -> ExitCode {
            ExitCode(carrick_wire::low_byte(self.0))
        }
    }
}
pub use door::Arg;
pub trait LinuxRegs: UserRegs {
    fn call(&self) -> (Call, [Arg; 6]);
    fn answer(&mut self, a: Answer);
}
pub struct Linux<S: Sys> {
    threads: Pool<LinuxThread<S>>,
    processes: Pool<LinuxProcess<S>>,
}
struct LinuxThread<S: Sys> {
    process: Ref<LinuxProcess<S>>,
}
struct LinuxProcess<S: Sys> {
    stdio: [Option<Ref<Stream<S>>>; 3],
}
impl<S: Sys> Pooled for LinuxThread<S> { fn last(&mut self, _: &mut At<'_, Drain>) {} }
impl<S: Sys> Pooled for LinuxProcess<S> { fn last(&mut self, _: &mut At<'_, Drain>) {} }
/// Why a call has no answer yet: it failed, or its thread is dying and nobody will read one.
enum Early { Failed(Errno), Dying }
impl From<Errno> for Early { fn from(e: Errno) -> Early { Early::Failed(e) } }
impl From<StreamEnd> for Early {
    fn from(e: StreamEnd) -> Early {
        match e {
            StreamEnd::Ended(Ended::Killed(_) | Ended::Attention(_) | Ended::TimedOut) => Early::Dying,
            StreamEnd::Fault => Early::Failed(Errno::EFAULT),
            StreamEnd::Host(_) => Early::Failed(Errno::EBADF),
        }
    }
}
impl<S: Sys> LinuxThread<S> {
    fn write(&self, cx: &mut Cx<'_, S>, to: Fd, from: UserRange) -> Result<usize, Early> {
        let stream = [Fd::new(0), Fd::new(1), Fd::new(2)].into_iter().zip(&self.process.stdio).find(|(fd, _)| *fd == Some(to));
        let stream = stream.and_then(|(_, s)| s.as_ref()).ok_or(Errno::EBADF)?;
        let mut from = Transfer::new(&cx.space, from);
        Ok(stream.write(&mut cx.at, &cx.me, &mut from, Until::default())?)
    }
}
impl<S: Sys> ThreadRole<S> for LinuxThread<S>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let (call, [a, b, c, ..]) = cx.regs().call();
        let answer = match call {
            Call::Write => a.fd().and_then(|fd| Ok((fd, b.buffer(c)?))).map_err(Early::from).and_then(|(fd, from)| self.write(cx, fd, from)),
            Call::ExitGroup => return cx.end_process(End { how: How::Exited, code: a.exit_code().0.into() }),
            Call::Unknown(_) => {
                S::count(Count::UnknownCall);
                Err(Early::Failed(Errno::ENOSYS))
            }
        };
        match answer {
            Ok(n) => cx.regs().answer(n.into()),
            Err(Early::Failed(e)) => cx.regs().answer(e.into()),
            Err(Early::Dying) => {}
        }
    }
    fn trouble(&self, cx: &mut Cx<'_, S>, _: Trouble) { cx.end_process(End { how: How::Faulted, code: 11 }) }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {}
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}
