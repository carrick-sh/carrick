//! Where each call goes (DOOR): to a function in the file of its family. That gets the arguments that are declared above
//! it, and hasn't read them yet. So whoever writes a call needs nothing from this file.
//!
//! A call of a feature that the program hasn't got goes nowhere, whether or not anybody has written it.
use crate::{
    Arguments, LinuxRegs,
    args::Passed,
    exec, files,
    linux::{Early, LinuxThread},
    memory, pipe, process, signal, start, write,
};
use carrick_arch::Arch;
use carrick_kernel::Cx;
use carrick_linux_abi::{Answer, Call, Errno, Feature};
use carrick_mem::Sys;
use carrick_wire::{Count, wrong};

pub(crate) fn enter<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>)
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    // As on a Linux that was built without it: unimplemented(2). It's no gap in carrick, so nobody counts it.
    if cx.regs().feature().is_some_and(|its| is_off(me, its)) {
        return cx.regs().answer(Errno::ENOSYS.into());
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "the one time that a call's registers are read"
    )]
    let (call, all) = cx.regs().call();
    let answer = match go(cx, me, call, &Passed::new(all)) {
        Ok(answer) => answer,
        Err(Early::Refused(why)) => why.into(),
        Err(Early::Unwritten) => {
            if !wrong!(UnknownCallNotCounted) {
                S::count(Count::UnknownCall)
            }
            Errno::ENOSYS.into()
        }
        Err(Early::Dying) => return,
    };
    cx.regs().answer(answer)
}
/// To the function of this call. If one more arm is too much for `clippy::large_stack_frames`, move a file's calls into a `match`
/// of their own, and leave the limit in `clippy.toml` alone. The lint adds up what each arm has on the stack, though only one of
/// them ever runs.
#[inline]
fn go<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    call: Call,
    passed: &Passed,
) -> Result<Answer, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    if wrong!(ACallGetsLost) && call == Call::Dup3 {
        return Err(Early::Unwritten);
    }
    match call {
        Call::Clone => passed.to(cx, me, process::clone),
        Call::Fork => answer(process::fork(cx, me)),
        Call::Execve => passed.to(cx, me, exec::execve),
        Call::Wait4 => passed.to(cx, me, process::wait4),
        Call::Waitid => passed.to(cx, me, process::waitid),
        Call::Exit => passed.to(cx, me, process::exit),
        Call::Getpid => answer(process::getpid(cx, me)),
        Call::Getppid => answer(process::getppid(cx, me)),
        Call::Gettid => answer(process::gettid(cx, me)),
        Call::Setpgid => passed.to(cx, me, process::setpgid),
        Call::Getpgid => passed.to(cx, me, process::getpgid),
        Call::Getpgrp => answer(process::getpgrp(cx, me)),
        Call::Setsid => answer(process::setsid(cx, me)),
        Call::Getsid => passed.to(cx, me, process::getsid),
        Call::SchedYield => answer(process::sched_yield(cx, me)),

        Call::Read => passed.to(cx, me, files::read),
        Call::Readv => passed.to(cx, me, files::readv),
        Call::Writev => passed.to(cx, me, write::writev),
        Call::Close => passed.to(cx, me, files::close),
        Call::CloseRange => passed.to(cx, me, files::close_range),
        Call::Fstat => passed.to(cx, me, files::fstat),
        Call::Dup => passed.to(cx, me, files::dup),
        Call::Dup2 => passed.to(cx, me, files::dup2),
        Call::Dup3 => passed.to(cx, me, files::dup3),
        Call::Fcntl => passed.to(cx, me, files::fcntl),
        Call::Poll => passed.to(cx, me, files::poll),
        Call::Ppoll => passed.to(cx, me, files::ppoll),
        Call::Umask => passed.to(cx, me, files::umask),

        Call::Pipe => passed.to(cx, me, pipe::pipe),
        Call::Pipe2 => passed.to(cx, me, pipe::pipe2),

        Call::Brk => passed.to(cx, me, memory::brk),
        Call::Mmap => passed.to(cx, me, memory::mmap),
        Call::Munmap => passed.to(cx, me, memory::munmap),
        Call::Mprotect => passed.to(cx, me, memory::mprotect),

        Call::Kill => passed.to(cx, me, signal::kill),
        Call::Tkill => passed.to(cx, me, signal::tkill),
        Call::Tgkill => passed.to(cx, me, signal::tgkill),
        Call::RtSigaction => passed.to(cx, me, signal::rt_sigaction),
        Call::RtSigprocmask => passed.to(cx, me, signal::rt_sigprocmask),
        Call::RtSigpending => passed.to(cx, me, signal::rt_sigpending),
        Call::Sigaltstack => passed.to(cx, me, signal::sigaltstack),

        Call::ArchPrctl => passed.to(cx, me, start::arch_prctl),
        Call::Prctl => passed.to(cx, me, start::prctl),
        Call::SetTidAddress => passed.to(cx, me, start::set_tid_address),
        Call::SetRobustList => passed.to(cx, me, start::set_robust_list),
        Call::GetRobustList => passed.to(cx, me, start::get_robust_list),
        Call::Rseq => passed.to(cx, me, start::rseq),
        Call::Prlimit64 => passed.to(cx, me, start::prlimit64),
        Call::Getrandom => passed.to(cx, me, start::getrandom),
        Call::Uname => passed.to(cx, me, start::uname),

        Call::Write => passed.to(cx, me, write::write),
        Call::ExitGroup => passed.to(cx, me, process::exit_group),
        Call::Unknown(_) => Err(Early::Unwritten),
    }
}
#[inline]
fn is_off<S: Sys>(me: &LinuxThread<S>, feature: Feature) -> bool {
    let forgotten = wrong!(RseqStaysReachable) && feature == Feature::Rseq;
    !me.process.features.has(feature) && !forgotten
}
impl Passed {
    /// Whatever has to be asked of every call before anybody reads an argument is asked here.
    #[inline]
    fn to<S: Sys, A: Arguments, T: Into<Answer>>(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        call: impl FnOnce(&mut Cx<'_, S>, &LinuxThread<S>, A) -> Result<T, Early>,
    ) -> Result<Answer, Early> {
        answer(call(cx, me, self.declared()))
    }
}
fn answer(got: Result<impl Into<Answer>, Early>) -> Result<Answer, Early> {
    got.map(Into::into)
}
