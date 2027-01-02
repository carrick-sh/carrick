//! Where each call goes (DOOR): to a function in the file of its family. That gets the arguments that are declared above
//! it, and hasn't read them yet. So whoever writes a call needs nothing from this file.
//!
//! A call of a feature that the program hasn't got goes nowhere, whether or not anybody has written it.
use crate::{
    Arguments, LinuxRegs,
    args::Passed,
    attributes, change, clock, epoll, eventfd, exec, file_systems, files, folders, futex, links,
    linux::{Early, LinuxThread},
    machine, memory, moves, names, open,
    paths::{self, Last},
    pidfd, pipe, polls, prctl, process, read, rseq, signal, signalfd, sleep, sockets, start,
    timers, turns, usage, users, write, write_file, xattr,
};
use carrick_arch::Arch;
use carrick_files::SyncLevel;
use carrick_kernel::{Cx, Kill};
use carrick_linux_abi::{Answer, Call, Errno, Feature};
use carrick_mem::Sys;
use carrick_wire::{Noted, wrong};

pub(crate) fn enter<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>)
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    if wrong!(TheChildWritesTooLate) {
        process::begins(cx, me)
    }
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
        Err(Early::NoMemory(why) | Early::Refused(why @ Errno::ENOMEM)) => {
            return lacks_memory(cx, why);
        }
        Err(Early::Refused(why)) => why.into(),
        Err(Early::Unwritten) => {
            if wrong!(NobodySaysWhichCallIsMissing) {
                S::count(carrick_wire::Count::UnknownCall)
            } else if !wrong!(UnknownCallNotCounted) {
                carrick_kernel::lacks::<S>(cx.regs().number())
            }
            Errno::ENOSYS.into()
        }
        Err(Early::Dying) => {
            // It may have lacked memory. A test wants to know why nobody hears of that.
            if !wrong!(NobodySaysThatACallDied) {
                S::notes(Noted::EndedBefore)
            }
            return;
        }
        Err(Early::Moved) => return,
        Err(Early::Again) => {
            if wrong!(ACallIsMadeAgainAfterItsAnswer) {
                cx.regs().answer(Errno::EINTR.into());
            }
            if !wrong!(ACallIsntMadeAgain) {
                cx.regs().again()
            }
            return;
        }
    };
    S::notes(Noted::Answered);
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
        Call::Clone => passed.to(|args| process::clone(cx, me, args)),
        Call::Clone3 => passed.to(|args| process::clone3(cx, me, args)),
        Call::Fork => answer(process::fork(cx, me)),
        Call::Vfork => answer(process::vfork(cx, me)),
        Call::Execve => passed.to(|args| exec::execve(cx, me, args)),
        Call::Wait4 => passed.to(|args| process::wait4(cx, me, args)),
        Call::Waitid => passed.to(|args| process::waitid(cx, me, args)),
        Call::Exit => passed.to(|args| process::exit(cx, me, args)),
        Call::Getpid => answer(process::getpid(cx, me)),
        Call::Getppid => answer(process::getppid(cx, me)),
        Call::Gettid => answer(process::gettid(cx, me)),
        Call::Setpgid | Call::Getpgid | Call::Getpgrp | Call::Setsid | Call::Getsid => {
            about_groups(cx, me, call, passed)
        }
        Call::SchedYield => answer(process::sched_yield(cx, me)),

        Call::Read => passed.to(|args| files::read(cx, me, args)),
        Call::Readv => passed.to(|args| files::readv(cx, me, args)),
        Call::Writev => passed.to(|args| write::writev(cx, me, args)),
        Call::Close => passed.to(|args| files::close(cx, me, args)),
        Call::CloseRange => passed.to(|args| files::close_range(cx, me, args)),
        Call::Dup => passed.to(|args| files::dup(cx, me, args)),
        Call::Dup2 => passed.to(|args| files::dup2(cx, me, args)),
        Call::Dup3 => passed.to(|args| files::dup3(cx, me, args)),
        Call::Fcntl => passed.to(|args| files::fcntl(cx, me, args)),
        Call::Poll => passed.to(|args| polls::poll(cx, me, args)),
        Call::Ppoll => passed.to(|args| polls::ppoll(cx, me, args)),
        Call::Umask => passed.to(|args| paths::umask(cx, me, args)),

        Call::Pipe => passed.to(|args| pipe::pipe(cx, me, args)),
        Call::Pipe2 => passed.to(|args| pipe::pipe2(cx, me, args)),

        Call::Open
        | Call::Openat
        | Call::Chdir
        | Call::Fchdir
        | Call::Getcwd
        | Call::Readlink
        | Call::Readlinkat
        | Call::Lseek
        | Call::Pread64 => to_a_file(cx, me, call, passed),
        Call::Creat
        | Call::Mkdir
        | Call::Mkdirat
        | Call::Mknod
        | Call::Mknodat
        | Call::Rmdir
        | Call::Unlink
        | Call::Unlinkat
        | Call::Symlink
        | Call::Symlinkat
        | Call::Link
        | Call::Linkat
        | Call::Rename
        | Call::Renameat
        | Call::Renameat2
        | Call::Chmod
        | Call::Fchmod
        | Call::Fchmodat
        | Call::Fchmodat2
        | Call::Chown
        | Call::Fchown
        | Call::Lchown
        | Call::Fchownat
        | Call::Utime
        | Call::Utimes
        | Call::Futimesat
        | Call::Utimensat
        | Call::Pwrite64
        | Call::Truncate
        | Call::Ftruncate
        | Call::Fsync
        | Call::Fdatasync
        | Call::Sync
        | Call::Setxattr
        | Call::Lsetxattr
        | Call::Fsetxattr
        | Call::Getxattr
        | Call::Lgetxattr
        | Call::Fgetxattr
        | Call::Listxattr
        | Call::Llistxattr
        | Call::Flistxattr
        | Call::Removexattr
        | Call::Lremovexattr
        | Call::Fremovexattr => changes_a_file(cx, me, call, passed),
        Call::Stat
        | Call::Lstat
        | Call::Fstat
        | Call::Newfstatat
        | Call::Statx
        | Call::Access
        | Call::Faccessat
        | Call::Faccessat2
        | Call::Getdents64
        | Call::Statfs
        | Call::Fstatfs
        | Call::Ioctl
        | Call::Fadvise64 => about_a_file(cx, me, call, passed),

        Call::Brk
        | Call::Mmap
        | Call::Munmap
        | Call::Mprotect
        | Call::Mremap
        | Call::Madvise
        | Call::Mincore => to_memory(cx, me, call, passed),

        Call::Kill => passed.to(|args| signal::kill(cx, me, args)),
        Call::Tkill => passed.to(|args| signal::tkill(&mut cx.at, &me.process.family.member, args)),
        Call::Tgkill => {
            passed.to(|args| signal::tgkill(&mut cx.at, &me.process.family.member, args))
        }
        Call::RtSigaction => passed.to(|args| signal::rt_sigaction(cx, me, args)),
        Call::RtSigprocmask => passed.to(|args| signal::rt_sigprocmask(cx, me, args)),
        Call::RtSigreturn => Err(signal::rt_sigreturn(cx, me)),
        Call::RtSigsuspend => passed.to(|args| signal::rt_sigsuspend(cx, me, args)),
        Call::Pause => answer(signal::pause(cx, me)),
        Call::RtSigpending => passed.to(|args| signal::rt_sigpending(cx, me, args)),
        Call::Sigaltstack => passed.to(|args| signal::sigaltstack(cx, me, args)),

        Call::RtSigtimedwait => passed.to(|args| signal::queue::rt_sigtimedwait(cx, me, args)),
        Call::RtSigqueueinfo => passed.to(|args| signal::queue::rt_sigqueueinfo(cx, me, args)),
        Call::RtTgsigqueueinfo => passed.to(|args| signal::queue::rt_tgsigqueueinfo(cx, me, args)),
        Call::Select
        | Call::Pselect6
        | Call::Eventfd
        | Call::Eventfd2
        | Call::EpollCreate
        | Call::EpollCreate1
        | Call::EpollCtl
        | Call::EpollWait
        | Call::EpollPwait
        | Call::EpollPwait2
        | Call::Signalfd
        | Call::Signalfd4
        | Call::PidfdOpen
        | Call::PidfdSendSignal => to_wait_for(cx, me, call, passed),

        Call::ArchPrctl
        | Call::Prctl
        | Call::SetTidAddress
        | Call::Futex
        | Call::SetRobustList
        | Call::GetRobustList
        | Call::Rseq
        | Call::Prlimit64
        | Call::Getrandom
        | Call::Uname => before_main(cx, me, call, passed),
        Call::Getuid
        | Call::Geteuid
        | Call::Getgid
        | Call::Getegid
        | Call::Setuid
        | Call::Setgid
        | Call::Getgroups
        | Call::SchedSetaffinity
        | Call::SchedGetaffinity
        | Call::Getcpu
        | Call::Getrusage
        | Call::Sysinfo => who_and_where(cx, me, call, passed),

        Call::Socket
        | Call::Bind
        | Call::Listen
        | Call::Accept
        | Call::Accept4
        | Call::Connect
        | Call::Getsockname
        | Call::Getpeername
        | Call::Setsockopt
        | Call::Getsockopt
        | Call::Sendto
        | Call::Recvfrom
        | Call::Shutdown => to_a_socket(cx, me, call, passed),

        Call::ClockGettime
        | Call::ClockGetres
        | Call::Gettimeofday
        | Call::Time
        | Call::Nanosleep
        | Call::ClockNanosleep
        | Call::RestartSyscall
        | Call::Alarm
        | Call::Setitimer
        | Call::Getitimer
        | Call::TimerfdCreate
        | Call::TimerfdSettime
        | Call::TimerfdGettime
        | Call::Times => about_time(cx, me, call, passed),

        Call::Write => passed.to(|args| write::write(cx, me, args)),
        Call::ExitGroup => passed.to(|args| process::exit_group(cx, me, args)),
        Call::Unknown(_) => Err(Early::Unwritten),
    }
}
/// The calls of `clock.rs`, `sleep.rs` and `timers.rs`, and one of `usage.rs`. They aren't in [`go`] for the same reason as those of [`before_main`], and the same test
/// notices one that is missing.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`go` names every call, and sends only these"
)]
fn about_time<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    call: Call,
    passed: &Passed,
) -> Result<Answer, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    match call {
        Call::ClockGettime => passed.to(|args| clock::clock_gettime(cx, me, args)),
        Call::ClockGetres => passed.to(|args| clock::clock_getres(cx, me, args)),
        Call::Gettimeofday => passed.to(|args| clock::gettimeofday(cx, me, args)),
        Call::Time => passed.to(|args| clock::time(cx, me, args)),
        Call::Nanosleep => passed.to(|args| sleep::nanosleep(cx, me, args)),
        Call::ClockNanosleep => passed.to(|args| sleep::clock_nanosleep(cx, me, args)),
        Call::RestartSyscall => answer(sleep::restart_syscall()),
        Call::Alarm => passed.to(|args| timers::alarm(cx, me, args)),
        Call::Setitimer => passed.to(|args| timers::setitimer(cx, me, args)),
        Call::Getitimer => passed.to(|args| timers::getitimer(cx, me, args)),
        Call::TimerfdCreate => passed.to(|args| timers::timerfd_create(cx, me, args)),
        Call::TimerfdSettime => passed.to(|args| timers::timerfd_settime(cx, me, args)),
        Call::TimerfdGettime => passed.to(|args| timers::timerfd_gettime(cx, me, args)),
        Call::Times => passed.to(|args| usage::times(cx, me, args)),
        _ => Err(Early::Unwritten),
    }
}
/// The calls of `eventfd.rs`, `epoll.rs`, `signalfd.rs` and `pidfd.rs`, and two of `files.rs`: waiting for many descriptors, and what
/// can be waited for beside a pipe.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`go` names every call, and sends only these"
)]
fn to_wait_for<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    call: Call,
    passed: &Passed,
) -> Result<Answer, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    match call {
        Call::Select => passed.to(|args| polls::select(cx, me, args)),
        Call::Pselect6 => passed.to(|args| polls::pselect6(cx, me, args)),
        Call::Eventfd => passed.to(|args| eventfd::eventfd(cx, me, args)),
        Call::Eventfd2 => passed.to(|args| eventfd::eventfd2(cx, me, args)),
        Call::EpollCreate => passed.to(|args| epoll::epoll_create(cx, me, args)),
        Call::EpollCreate1 => passed.to(|args| epoll::epoll_create1(cx, me, args)),
        Call::EpollCtl => passed.to(|args| epoll::epoll_ctl(cx, me, args)),
        Call::EpollWait => passed.to(|args| epoll::epoll_wait(cx, me, args)),
        Call::EpollPwait => passed.to(|args| epoll::epoll_pwait(cx, me, args)),
        Call::EpollPwait2 => passed.to(|args| epoll::epoll_pwait2(cx, me, args)),
        Call::Signalfd => passed.to(|args| signalfd::signalfd(cx, me, args)),
        Call::Signalfd4 => passed.to(|args| signalfd::signalfd4(cx, me, args)),
        Call::PidfdOpen => passed.to(|args| pidfd::pidfd_open(cx, me, args)),
        Call::PidfdSendSignal => passed.to(|args| pidfd::pidfd_send_signal(cx, me, args)),
        _ => Err(Early::Unwritten),
    }
}
/// The calls of `open.rs` and `read.rs`. They aren't in [`go`] for the same reason as those of [`before_main`], and the same test
/// notices one that is missing.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`go` names every call, and sends only these"
)]
fn to_a_file<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    call: Call,
    passed: &Passed,
) -> Result<Answer, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    match call {
        Call::Open => passed.to(|args| open::open(cx, me, args)),
        Call::Openat => passed.to(|args| open::openat(cx, me, args)),
        Call::Chdir => passed.to(|args| open::chdir(cx, me, args)),
        Call::Fchdir => passed.to(|args| open::fchdir(cx, me, args)),
        Call::Getcwd => passed.to(|args| open::getcwd(cx, me, args)),
        Call::Readlink => passed.to(|args| open::readlink(cx, me, args)),
        Call::Readlinkat => passed.to(|args| open::readlinkat(cx, me, args)),
        Call::Lseek => passed.to(|args| read::lseek(cx, me, args)),
        Call::Pread64 => passed.to(|args| read::pread64(cx, me, args)),
        _ => Err(Early::Unwritten),
    }
}
/// The calls of `names.rs` and `change.rs`, and `creat`.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`go` names every call, and sends only these"
)]
fn changes_a_file<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    call: Call,
    passed: &Passed,
) -> Result<Answer, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    match call {
        Call::Creat => passed.to(|args| open::creat(cx, me, args)),
        Call::Mkdir => passed.to(|args| names::mkdir(cx, me, args)),
        Call::Mkdirat => passed.to(|args| names::mkdirat(cx, me, args)),
        Call::Mknod => passed.to(|args| names::mknod(cx, me, args)),
        Call::Mknodat => passed.to(|args| names::mknodat(cx, me, args)),
        Call::Rmdir => passed.to(|args| names::rmdir(cx, me, args)),
        Call::Unlink => passed.to(|args| names::unlink(cx, me, args)),
        Call::Unlinkat => passed.to(|args| names::unlinkat(cx, me, args)),
        Call::Symlink => passed.to(|args| links::symlink(cx, me, args)),
        Call::Symlinkat => passed.to(|args| links::symlinkat(cx, me, args)),
        Call::Link => passed.to(|args| links::link(cx, me, args)),
        Call::Linkat => passed.to(|args| links::linkat(cx, me, args)),
        Call::Rename => passed.to(|args| moves::rename(cx, me, args)),
        Call::Renameat => passed.to(|args| moves::renameat(cx, me, args)),
        Call::Renameat2 => passed.to(|args| moves::renameat2(cx, me, args)),
        Call::Chmod => passed.to(|args| change::chmod(cx, me, args)),
        Call::Fchmod => passed.to(|args| change::fchmod(cx, me, args)),
        Call::Fchmodat => passed.to(|args| change::fchmodat(cx, me, args)),
        Call::Fchmodat2 => passed.to(|args| change::fchmodat2(cx, me, args)),
        Call::Chown => passed.to(|args| change::chown(cx, me, args)),
        Call::Fchown => passed.to(|args| change::fchown(cx, me, args)),
        Call::Lchown => passed.to(|args| change::lchown(cx, me, args)),
        Call::Fchownat => passed.to(|args| change::fchownat(cx, me, args)),
        Call::Utime => passed.to(|args| change::utime(cx, me, args)),
        Call::Utimes => passed.to(|args| change::utimes(cx, me, args)),
        Call::Futimesat => passed.to(|args| change::futimesat(cx, me, args)),
        Call::Utimensat => passed.to(|args| change::utimensat(cx, me, args)),
        Call::Pwrite64 => passed.to(|args| write_file::pwrite64(cx, me, args)),
        Call::Truncate => passed.to(|args| write_file::truncate(cx, me, args)),
        Call::Ftruncate => passed.to(|args| write_file::ftruncate(cx, me, args)),
        Call::Fsync => {
            passed.to(|args| write_file::fsync(cx, me, args, SyncLevel::DataAndAttributes))
        }
        Call::Fdatasync => passed.to(|args| write_file::fsync(cx, me, args, SyncLevel::Data)),
        Call::Sync => answer(change::sync()),
        Call::Setxattr => passed.to(|args| xattr::sets(cx, me, args, Last::Follow)),
        Call::Lsetxattr => passed.to(|args| xattr::sets(cx, me, args, Last::Itself)),
        Call::Fsetxattr => passed.to(|args| xattr::fsetxattr(cx, me, args)),
        Call::Getxattr => passed.to(|args| xattr::gets(cx, me, args, Last::Follow)),
        Call::Lgetxattr => passed.to(|args| xattr::gets(cx, me, args, Last::Itself)),
        Call::Fgetxattr => passed.to(|args| xattr::fgetxattr(cx, me, args)),
        Call::Listxattr => passed.to(|args| xattr::lists(cx, me, args, Last::Follow)),
        Call::Llistxattr => passed.to(|args| xattr::lists(cx, me, args, Last::Itself)),
        Call::Flistxattr => passed.to(|args| xattr::flistxattr(cx, me, args)),
        Call::Removexattr => passed.to(|args| xattr::removes(cx, me, args, Last::Follow)),
        Call::Lremovexattr => passed.to(|args| xattr::removes(cx, me, args, Last::Itself)),
        Call::Fremovexattr => passed.to(|args| xattr::fremovexattr(cx, me, args)),
        _ => Err(Early::Unwritten),
    }
}
/// The calls of `attributes.rs`, `folders.rs` and `file_systems.rs`, and two of `files.rs` that move no bytes either.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`go` names every call, and sends only these"
)]
fn about_a_file<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    call: Call,
    passed: &Passed,
) -> Result<Answer, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    match call {
        Call::Stat => passed.to(|args| attributes::stat(cx, me, args)),
        Call::Lstat => passed.to(|args| attributes::lstat(cx, me, args)),
        Call::Fstat => passed.to(|args| attributes::fstat(cx, me, args)),
        Call::Newfstatat => passed.to(|args| attributes::newfstatat(cx, me, args)),
        Call::Statx => passed.to(|args| attributes::statx(cx, me, args)),
        Call::Access => passed.to(|args| attributes::access(cx, me, args)),
        Call::Faccessat => passed.to(|args| attributes::faccessat(cx, me, args)),
        Call::Faccessat2 => passed.to(|args| attributes::faccessat2(cx, me, args)),
        Call::Getdents64 => passed.to(|args| folders::getdents64(cx, me, args)),
        Call::Statfs => passed.to(|args| file_systems::statfs(cx, me, args)),
        Call::Fstatfs => passed.to(|args| file_systems::fstatfs(cx, me, args)),
        Call::Ioctl => passed.to(|args| files::ioctl(cx, me, args)),
        Call::Fadvise64 => passed.to(|args| files::fadvise64(cx, me, args)),
        _ => Err(Early::Unwritten),
    }
}
/// The calls of `start.rs`. They aren't in [`go`], because one more arm there was too much for its stack. If one is missing here,
/// `a_call_that_works_is_no_gap` says so.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`go` sends only these here, and has every call by name"
)]
fn before_main<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    call: Call,
    passed: &Passed,
) -> Result<Answer, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    match call {
        Call::ArchPrctl => passed.to(|args| start::arch_prctl(cx, me, args)),
        Call::SetTidAddress => passed.to(|args| start::set_tid_address(cx, me, args)),
        Call::Futex => passed.to(|args| futex::futex(cx, me, args)),
        Call::SetRobustList => passed.to(|args| start::set_robust_list(cx, me, args)),
        Call::GetRobustList => passed.to(|args| start::get_robust_list(cx, me, args)),
        Call::Rseq => passed.to(|args| rseq::rseq(cx, me, args)),
        Call::Prctl => passed.to(|args| prctl::prctl(cx, me, args)),
        Call::Prlimit64 => passed.to(|args| start::prlimit64(cx, me, args)),
        Call::Getrandom => passed.to(|args| start::getrandom(cx, me, args)),
        Call::Uname => passed.to(|args| start::uname(cx, me, args)),
        _ => Err(Early::Unwritten),
    }
}
/// The calls of `memory.rs`.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`go` names every call, and sends only these"
)]
fn to_memory<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    call: Call,
    passed: &Passed,
) -> Result<Answer, Early>
where
    <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
{
    match call {
        Call::Brk => passed.to(|args| memory::brk(cx, me, args)),
        Call::Mmap => passed.to(|args| memory::mmap(cx, me, args)),
        Call::Munmap => passed.to(|args| memory::munmap(cx, me, args)),
        Call::Mprotect => passed.to(|args| memory::mprotect(cx, me, args)),
        Call::Mremap => passed.to(|args| memory::mremap(cx, me, args)),
        Call::Madvise => passed.to(|args| memory::advice::madvise(cx, me, args)),
        Call::Mincore => passed.to(|args| memory::mincore::mincore(cx, me, args)),
        _ => Err(Early::Unwritten),
    }
}
/// Groups of processes and sessions, for the same reason.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`go` names every call, and sends only these"
)]
fn about_groups<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    call: Call,
    passed: &Passed,
) -> Result<Answer, Early> {
    match call {
        Call::Setpgid => passed.to(|args| process::setpgid(cx, me, args)),
        Call::Getpgid => passed.to(|args| process::getpgid(cx, me, args)),
        Call::Getpgrp => answer(process::getpgrp(cx, me)),
        Call::Setsid => answer(process::setsid(cx, me)),
        Call::Getsid => passed.to(|args| process::getsid(cx, me, args)),
        _ => Err(Early::Unwritten),
    }
}
/// The calls of `sockets.rs`, for the same reason.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`go` names every call, and sends only these"
)]
fn to_a_socket<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    call: Call,
    passed: &Passed,
) -> Result<Answer, Early> {
    match call {
        Call::Socket => passed.to(|args| sockets::socket(cx, me, args)),
        Call::Bind => passed.to(|args| sockets::bind(cx, me, args)),
        Call::Listen => passed.to(|args| sockets::listen(cx, me, args)),
        Call::Accept => passed.to(|args| sockets::accept(cx, me, args)),
        Call::Accept4 => passed.to(|args| sockets::accept4(cx, me, args)),
        Call::Connect => passed.to(|args| sockets::connect(cx, me, args)),
        Call::Getsockname => passed.to(|args| sockets::getsockname(cx, me, args)),
        Call::Getpeername => passed.to(|args| sockets::getpeername(cx, me, args)),
        Call::Setsockopt => passed.to(|args| sockets::setsockopt(cx, me, args)),
        Call::Getsockopt => passed.to(|args| sockets::getsockopt(cx, me, args)),
        Call::Sendto => passed.to(|args| sockets::sendto(cx, me, args)),
        Call::Recvfrom => passed.to(|args| sockets::recvfrom(cx, me, args)),
        Call::Shutdown => passed.to(|args| sockets::shutdown(cx, me, args)),
        _ => Err(Early::Unwritten),
    }
}
/// The calls of `users.rs` and `machine.rs`, for the same reason.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "`go` sends only these here, and has every call by name"
)]
fn who_and_where<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    call: Call,
    passed: &Passed,
) -> Result<Answer, Early> {
    match call {
        Call::Getuid | Call::Geteuid => answer(users::getuid()),
        Call::Getgid | Call::Getegid => answer(users::getgid()),
        Call::Setuid => passed.to(users::setuid),
        Call::Setgid => passed.to(users::setgid),
        Call::Getgroups => passed.to(|args| users::getgroups(cx, args)),
        Call::SchedSetaffinity => passed.to(|args| turns::sched_setaffinity(cx, me, args)),
        Call::SchedGetaffinity => passed.to(|args| turns::sched_getaffinity(cx, me, args)),
        Call::Getcpu => passed.to(|args| turns::getcpu(cx, me, args)),
        Call::Getrusage => passed.to(|args| usage::getrusage(cx, me, args)),
        Call::Sysinfo => passed.to(|args| machine::sysinfo(cx, me, args)),
        _ => Err(Early::Unwritten),
    }
}
/// There was no memory for it. The program hears that by the word that this call has for it, and a test wants to know it too.
fn lacks_memory<S: Sys>(cx: &mut Cx<'_, S>, why: Errno)
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    if wrong!(NoMemoryEndsWhoeverAsks) {
        return cx.process().end(&mut cx.at, Kill::OutOfMemory);
    }
    S::notes(Noted::Refused);
    cx.regs().answer(why.into())
}
#[inline]
fn is_off<S: Sys>(me: &LinuxThread<S>, feature: Feature) -> bool {
    let forgotten = wrong!(PtraceStaysReachable) && feature == Feature::Ptrace;
    !me.process.features.has(feature) && !forgotten
}
impl Passed {
    /// Whatever has to be asked of every call before anybody reads an argument is asked here.
    // Every call stands on the door's frame. If the compiler put some of them into it, their room would be there beneath each other one too.
    #[inline(never)]
    fn to<A: Arguments, T: Into<Answer>>(
        &self,
        call: impl FnOnce(A) -> Result<T, Early>,
    ) -> Result<Answer, Early> {
        answer(call(self.declared()))
    }
}
fn answer(got: Result<impl Into<Answer>, Early>) -> Result<Answer, Early> {
    got.map(Into::into)
}
