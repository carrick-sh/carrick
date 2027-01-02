//! Where each call goes (DOOR): to a function in the file of its family. That gets the arguments that are declared above
//! it, and hasn't read them yet. So whoever writes a call needs nothing from this file.
//!
//! A call of a feature that the program hasn't got goes nowhere, whether or not anybody has written it.
//!
//! Each module import and each call arm inside its group stands on its own alphabetically sorted line so concurrent
//! changes adding different calls touch different lines (`tests/door.rs` enforces the order).
use crate::Arguments;
use crate::LinuxRegs;
use crate::args::Passed;
use crate::attributes;
use crate::change;
use crate::clock;
use crate::epoll;
use crate::eventfd;
use crate::exec;
use crate::file_systems;
use crate::files;
use crate::folders;
use crate::futex;
use crate::links;
use crate::linux::Early;
use crate::linux::LinuxThread;
use crate::machine;
use crate::memory;
use crate::moves;
use crate::names;
use crate::open;
use crate::paths;
use crate::paths::Last;
use crate::pidfd;
use crate::pipe;
use crate::polls;
use crate::prctl;
use crate::process;
use crate::read;
use crate::rseq;
use crate::signal;
use crate::signalfd;
use crate::sleep;
use crate::sockets;
use crate::start;
use crate::timers;
use crate::turns;
use crate::usage;
use crate::users;
use crate::write;
use crate::write_file;
use crate::xattr;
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

/// Generates [`go`] and one helper per call group so every `Call::*` appears once, on its own sorted line,
/// while keeping each group in its own stack frame for `clippy::large_stack_frames` and `large-frames`.
macro_rules! door_dispatch {
    (
        direct($cx:ident, $me:ident, $passed:ident) {
            $(Call::$direct_call:ident => $direct_body:expr $(,)?)+
        }
        $(
            $(#[$doc:meta])*
            group $group:ident($gcx:ident, $gme:ident, $gpassed:ident) {
                $(Call::$gcall:ident => $gbody:expr $(,)?)+
            }
        )+
    ) => {
        /// To the function of this call. If one more arm is too much for `clippy::large_stack_frames`, move a file's calls into a group
        /// of their own, and leave the limit in `clippy.toml` alone. The lint adds up what each arm has on the stack, though only one of
        /// them ever runs.
        #[inline]
        fn go<S: Sys>(
            $cx: &mut Cx<'_, S>,
            $me: &LinuxThread<S>,
            call: Call,
            $passed: &Passed,
        ) -> Result<Answer, Early>
        where
            <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
        {
            if wrong!(ACallGetsLost) && call == Call::Dup3 {
                return Err(Early::Unwritten);
            }
            match call {
                $(Call::$direct_call => $direct_body,)+
                $($(Call::$gcall)|+ => $group($cx, $me, call, $passed),)+
                Call::Unknown(_) => Err(Early::Unwritten),
            }
        }

        $(
            $(#[$doc])*
            fn $group<S: Sys>(
                $gcx: &mut Cx<'_, S>,
                $gme: &LinuxThread<S>,
                call: Call,
                $gpassed: &Passed,
            ) -> Result<Answer, Early>
            where
                <S::A as Arch>::Regs: LinuxRegs<Extra = <S::A as Arch>::Extra>,
            {
                match call {
                    $(Call::$gcall => $gbody,)+
                    _ => Err(Early::Unwritten),
                }
            }
        )+
    };
}

door_dispatch! {
    direct(cx, me, passed) {
        Call::Clone => passed.to(|args| process::clone(cx, me, args)),
        Call::Clone3 => passed.to(|args| process::clone3(cx, me, args)),
        Call::Close => passed.to(|args| files::close(cx, me, args)),
        Call::CloseRange => passed.to(|args| files::close_range(cx, me, args)),
        Call::Dup => passed.to(|args| files::dup(cx, me, args)),
        Call::Dup2 => passed.to(|args| files::dup2(cx, me, args)),
        Call::Dup3 => passed.to(|args| files::dup3(cx, me, args)),
        Call::Execve => passed.to(|args| exec::execve(cx, me, args)),
        Call::Exit => passed.to(|args| process::exit(cx, me, args)),
        Call::ExitGroup => passed.to(|args| process::exit_group(cx, me, args)),
        Call::Fcntl => passed.to(|args| files::fcntl(cx, me, args)),
        Call::Fork => answer(process::fork(cx, me)),
        Call::Getpid => answer(process::getpid(cx, me)),
        Call::Getppid => answer(process::getppid(cx, me)),
        Call::Gettid => answer(process::gettid(cx, me)),
        Call::Kill => passed.to(|args| signal::kill(cx, me, args)),
        Call::Pause => answer(signal::pause(cx, me)),
        Call::Pipe => passed.to(|args| pipe::pipe(cx, me, args)),
        Call::Pipe2 => passed.to(|args| pipe::pipe2(cx, me, args)),
        Call::Poll => passed.to(|args| polls::poll(cx, me, args)),
        Call::Ppoll => passed.to(|args| polls::ppoll(cx, me, args)),
        Call::Read => passed.to(|args| files::read(cx, me, args)),
        Call::Readv => passed.to(|args| files::readv(cx, me, args)),
        Call::RtSigaction => passed.to(|args| signal::rt_sigaction(cx, me, args)),
        Call::RtSigpending => passed.to(|args| signal::rt_sigpending(cx, me, args)),
        Call::RtSigprocmask => passed.to(|args| signal::rt_sigprocmask(cx, me, args)),
        Call::RtSigqueueinfo => passed.to(|args| signal::queue::rt_sigqueueinfo(cx, me, args)),
        Call::RtSigreturn => Err(signal::rt_sigreturn(cx, me)),
        Call::RtSigsuspend => passed.to(|args| signal::rt_sigsuspend(cx, me, args)),
        Call::RtSigtimedwait => passed.to(|args| signal::queue::rt_sigtimedwait(cx, me, args)),
        Call::RtTgsigqueueinfo => passed.to(|args| signal::queue::rt_tgsigqueueinfo(cx, me, args)),
        Call::SchedYield => answer(process::sched_yield(cx, me)),
        Call::Sigaltstack => passed.to(|args| signal::sigaltstack(cx, me, args)),
        Call::Tgkill => passed.to(|args| signal::tgkill(&mut cx.at, &me.process.family.member, args)),
        Call::Tkill => passed.to(|args| signal::tkill(&mut cx.at, &me.process.family.member, args)),
        Call::Umask => passed.to(|args| paths::umask(cx, me, args)),
        Call::Vfork => answer(process::vfork(cx, me)),
        Call::Wait4 => passed.to(|args| process::wait4(cx, me, args)),
        Call::Waitid => passed.to(|args| process::waitid(cx, me, args)),
        Call::Write => passed.to(|args| write::write(cx, me, args)),
        Call::Writev => passed.to(|args| write::writev(cx, me, args)),
    }

    /// The calls of `attributes.rs`, `folders.rs` and `file_systems.rs`, and two of `files.rs` that move no bytes either.
    group about_a_file(cx, me, passed) {
        Call::Access => passed.to(|args| attributes::access(cx, me, args)),
        Call::Faccessat => passed.to(|args| attributes::faccessat(cx, me, args)),
        Call::Faccessat2 => passed.to(|args| attributes::faccessat2(cx, me, args)),
        Call::Fadvise64 => passed.to(|args| files::fadvise64(cx, me, args)),
        Call::Fstat => passed.to(|args| attributes::fstat(cx, me, args)),
        Call::Fstatfs => passed.to(|args| file_systems::fstatfs(cx, me, args)),
        Call::Getdents64 => passed.to(|args| folders::getdents64(cx, me, args)),
        Call::Ioctl => passed.to(|args| files::ioctl(cx, me, args)),
        Call::Lstat => passed.to(|args| attributes::lstat(cx, me, args)),
        Call::Newfstatat => passed.to(|args| attributes::newfstatat(cx, me, args)),
        Call::Stat => passed.to(|args| attributes::stat(cx, me, args)),
        Call::Statfs => passed.to(|args| file_systems::statfs(cx, me, args)),
        Call::Statx => passed.to(|args| attributes::statx(cx, me, args)),
    }

    /// Groups of processes and sessions.
    group about_groups(cx, me, passed) {
        Call::Getpgid => passed.to(|args| process::getpgid(cx, me, args)),
        Call::Getpgrp => answer(process::getpgrp(cx, me)),
        Call::Getsid => passed.to(|args| process::getsid(cx, me, args)),
        Call::Setpgid => passed.to(|args| process::setpgid(cx, me, args)),
        Call::Setsid => answer(process::setsid(cx, me)),
    }

    /// The calls of `clock.rs`, `sleep.rs` and `timers.rs`, and one of `usage.rs`.
    group about_time(cx, me, passed) {
        Call::Alarm => passed.to(|args| timers::alarm(cx, me, args)),
        Call::ClockGetres => passed.to(|args| clock::clock_getres(cx, me, args)),
        Call::ClockGettime => passed.to(|args| clock::clock_gettime(cx, me, args)),
        Call::ClockNanosleep => passed.to(|args| sleep::clock_nanosleep(cx, me, args)),
        Call::Getitimer => passed.to(|args| timers::getitimer(cx, me, args)),
        Call::Gettimeofday => passed.to(|args| clock::gettimeofday(cx, me, args)),
        Call::Nanosleep => passed.to(|args| sleep::nanosleep(cx, me, args)),
        Call::RestartSyscall => answer(sleep::restart_syscall()),
        Call::Setitimer => passed.to(|args| timers::setitimer(cx, me, args)),
        Call::Time => passed.to(|args| clock::time(cx, me, args)),
        Call::TimerfdCreate => passed.to(|args| timers::timerfd_create(cx, me, args)),
        Call::TimerfdGettime => passed.to(|args| timers::timerfd_gettime(cx, me, args)),
        Call::TimerfdSettime => passed.to(|args| timers::timerfd_settime(cx, me, args)),
        Call::Times => passed.to(|args| usage::times(cx, me, args)),
    }

    /// The calls of `xattr.rs`.
    group attributes_of_a_file(cx, me, passed) {
        Call::Fgetxattr => passed.to(|args| xattr::fgetxattr(cx, me, args)),
        Call::Flistxattr => passed.to(|args| xattr::flistxattr(cx, me, args)),
        Call::Fremovexattr => passed.to(|args| xattr::fremovexattr(cx, me, args)),
        Call::Fsetxattr => passed.to(|args| xattr::fsetxattr(cx, me, args)),
        Call::Getxattr => passed.to(|args| xattr::gets(cx, me, args, Last::Follow)),
        Call::Lgetxattr => passed.to(|args| xattr::gets(cx, me, args, Last::Itself)),
        Call::Listxattr => passed.to(|args| xattr::lists(cx, me, args, Last::Follow)),
        Call::Llistxattr => passed.to(|args| xattr::lists(cx, me, args, Last::Itself)),
        Call::Lremovexattr => passed.to(|args| xattr::removes(cx, me, args, Last::Itself)),
        Call::Lsetxattr => passed.to(|args| xattr::sets(cx, me, args, Last::Itself)),
        Call::Removexattr => passed.to(|args| xattr::removes(cx, me, args, Last::Follow)),
        Call::Setxattr => passed.to(|args| xattr::sets(cx, me, args, Last::Follow)),
    }

    /// The calls of `start.rs`, `futex.rs`, `rseq.rs`, and `prctl.rs`.
    group before_main(cx, me, passed) {
        Call::ArchPrctl => passed.to(|args| start::arch_prctl(cx, me, args)),
        Call::Futex => passed.to(|args| futex::futex(cx, me, args)),
        Call::GetRobustList => passed.to(|args| start::get_robust_list(cx, me, args)),
        Call::Getrandom => passed.to(|args| start::getrandom(cx, me, args)),
        Call::Prctl => passed.to(|args| prctl::prctl(cx, me, args)),
        Call::Prlimit64 => passed.to(|args| start::prlimit64(cx, me, args)),
        Call::Rseq => passed.to(|args| rseq::rseq(cx, me, args)),
        Call::SetRobustList => passed.to(|args| start::set_robust_list(cx, me, args)),
        Call::SetTidAddress => passed.to(|args| start::set_tid_address(cx, me, args)),
        Call::Uname => passed.to(|args| start::uname(cx, me, args)),
    }

    /// The calls of `names.rs`, `change.rs`, `links.rs`, `moves.rs`, and `creat`.
    group changes_a_file(cx, me, passed) {
        Call::Chmod => passed.to(|args| change::chmod(cx, me, args)),
        Call::Chown => passed.to(|args| change::chown(cx, me, args)),
        Call::Creat => passed.to(|args| open::creat(cx, me, args)),
        Call::Fchmod => passed.to(|args| change::fchmod(cx, me, args)),
        Call::Fchmodat => passed.to(|args| change::fchmodat(cx, me, args)),
        Call::Fchmodat2 => passed.to(|args| change::fchmodat2(cx, me, args)),
        Call::Fchown => passed.to(|args| change::fchown(cx, me, args)),
        Call::Fchownat => passed.to(|args| change::fchownat(cx, me, args)),
        Call::Fdatasync => passed.to(|args| write_file::fsync(cx, me, args, SyncLevel::Data)),
        Call::Fsync => {
            passed.to(|args| write_file::fsync(cx, me, args, SyncLevel::DataAndAttributes))
        }
        Call::Ftruncate => passed.to(|args| write_file::ftruncate(cx, me, args)),
        Call::Futimesat => passed.to(|args| change::futimesat(cx, me, args)),
        Call::Lchown => passed.to(|args| change::lchown(cx, me, args)),
        Call::Link => passed.to(|args| links::link(cx, me, args)),
        Call::Linkat => passed.to(|args| links::linkat(cx, me, args)),
        Call::Mkdir => passed.to(|args| names::mkdir(cx, me, args)),
        Call::Mkdirat => passed.to(|args| names::mkdirat(cx, me, args)),
        Call::Mknod => passed.to(|args| names::mknod(cx, me, args)),
        Call::Mknodat => passed.to(|args| names::mknodat(cx, me, args)),
        Call::Pwrite64 => passed.to(|args| write_file::pwrite64(cx, me, args)),
        Call::Rename => passed.to(|args| moves::rename(cx, me, args)),
        Call::Renameat => passed.to(|args| moves::renameat(cx, me, args)),
        Call::Renameat2 => passed.to(|args| moves::renameat2(cx, me, args)),
        Call::Rmdir => passed.to(|args| names::rmdir(cx, me, args)),
        Call::Symlink => passed.to(|args| links::symlink(cx, me, args)),
        Call::Symlinkat => passed.to(|args| links::symlinkat(cx, me, args)),
        Call::Sync => answer(change::sync()),
        Call::Truncate => passed.to(|args| write_file::truncate(cx, me, args)),
        Call::Unlink => passed.to(|args| names::unlink(cx, me, args)),
        Call::Unlinkat => passed.to(|args| names::unlinkat(cx, me, args)),
        Call::Utime => passed.to(|args| change::utime(cx, me, args)),
        Call::Utimensat => passed.to(|args| change::utimensat(cx, me, args)),
        Call::Utimes => passed.to(|args| change::utimes(cx, me, args)),
    }

    /// The calls of `open.rs` and `read.rs`.
    group to_a_file(cx, me, passed) {
        Call::Chdir => passed.to(|args| open::chdir(cx, me, args)),
        Call::Fchdir => passed.to(|args| open::fchdir(cx, me, args)),
        Call::Getcwd => passed.to(|args| open::getcwd(cx, me, args)),
        Call::Lseek => passed.to(|args| read::lseek(cx, me, args)),
        Call::Open => passed.to(|args| open::open(cx, me, args)),
        Call::Openat => passed.to(|args| open::openat(cx, me, args)),
        Call::Pread64 => passed.to(|args| read::pread64(cx, me, args)),
        Call::Readlink => passed.to(|args| open::readlink(cx, me, args)),
        Call::Readlinkat => passed.to(|args| open::readlinkat(cx, me, args)),
    }

    /// The calls of `sockets.rs`.
    group to_a_socket(cx, me, passed) {
        Call::Accept => passed.to(|args| sockets::accept(cx, me, args)),
        Call::Accept4 => passed.to(|args| sockets::accept4(cx, me, args)),
        Call::Bind => passed.to(|args| sockets::bind(cx, me, args)),
        Call::Connect => passed.to(|args| sockets::connect(cx, me, args)),
        Call::Getpeername => passed.to(|args| sockets::getpeername(cx, me, args)),
        Call::Getsockname => passed.to(|args| sockets::getsockname(cx, me, args)),
        Call::Getsockopt => passed.to(|args| sockets::getsockopt(cx, me, args)),
        Call::Listen => passed.to(|args| sockets::listen(cx, me, args)),
        Call::Recvfrom => passed.to(|args| sockets::recvfrom(cx, me, args)),
        Call::Sendto => passed.to(|args| sockets::sendto(cx, me, args)),
        Call::Setsockopt => passed.to(|args| sockets::setsockopt(cx, me, args)),
        Call::Shutdown => passed.to(|args| sockets::shutdown(cx, me, args)),
        Call::Socket => passed.to(|args| sockets::socket(cx, me, args)),
    }

    /// The calls of `memory.rs`.
    group to_memory(cx, me, passed) {
        Call::Brk => passed.to(|args| memory::brk(cx, me, args)),
        Call::Madvise => passed.to(|args| memory::advice::madvise(cx, me, args)),
        Call::Mincore => passed.to(|args| memory::mincore::mincore(cx, me, args)),
        Call::Mmap => passed.to(|args| memory::mmap(cx, me, args)),
        Call::Mprotect => passed.to(|args| memory::mprotect(cx, me, args)),
        Call::Mremap => passed.to(|args| memory::mremap(cx, me, args)),
        Call::Munmap => passed.to(|args| memory::munmap(cx, me, args)),
    }

    /// The calls of `eventfd.rs`, `epoll.rs`, `signalfd.rs` and `pidfd.rs`, and `select`/`pselect6`.
    group to_wait_for(cx, me, passed) {
        Call::EpollCreate => passed.to(|args| epoll::epoll_create(cx, me, args)),
        Call::EpollCreate1 => passed.to(|args| epoll::epoll_create1(cx, me, args)),
        Call::EpollCtl => passed.to(|args| epoll::epoll_ctl(cx, me, args)),
        Call::EpollPwait => passed.to(|args| epoll::epoll_pwait(cx, me, args)),
        Call::EpollPwait2 => passed.to(|args| epoll::epoll_pwait2(cx, me, args)),
        Call::EpollWait => passed.to(|args| epoll::epoll_wait(cx, me, args)),
        Call::Eventfd => passed.to(|args| eventfd::eventfd(cx, me, args)),
        Call::Eventfd2 => passed.to(|args| eventfd::eventfd2(cx, me, args)),
        Call::PidfdOpen => passed.to(|args| pidfd::pidfd_open(cx, me, args)),
        Call::PidfdSendSignal => passed.to(|args| pidfd::pidfd_send_signal(cx, me, args)),
        Call::Pselect6 => passed.to(|args| polls::pselect6(cx, me, args)),
        Call::Select => passed.to(|args| polls::select(cx, me, args)),
        Call::Signalfd => passed.to(|args| signalfd::signalfd(cx, me, args)),
        Call::Signalfd4 => passed.to(|args| signalfd::signalfd4(cx, me, args)),
    }

    /// The calls of `users.rs`, `turns.rs`, `usage.rs`, and `machine.rs`.
    group who_and_where(cx, me, passed) {
        Call::Getcpu => passed.to(|args| turns::getcpu(cx, me, args)),
        Call::Getegid => answer(users::getgid()),
        Call::Geteuid => answer(users::getuid()),
        Call::Getgid => answer(users::getgid()),
        Call::Getgroups => passed.to(|args| users::getgroups(cx, args)),
        Call::Getrusage => passed.to(|args| usage::getrusage(cx, me, args)),
        Call::Getuid => answer(users::getuid()),
        Call::SchedGetaffinity => passed.to(|args| turns::sched_getaffinity(cx, me, args)),
        Call::SchedSetaffinity => passed.to(|args| turns::sched_setaffinity(cx, me, args)),
        Call::Setgid => passed.to(users::setgid),
        Call::Setuid => passed.to(users::setuid),
        Call::Sysinfo => passed.to(|args| machine::sysinfo(cx, me, args)),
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
