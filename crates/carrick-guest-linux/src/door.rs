//! Where a program's numbers become something. Behind this file nobody sees one.
//!
//! And where each call goes (DOOR): to a function in the file of its family. That gets all six arguments, and says in
//! its own first line what they are. So whoever writes a call needs nothing from this file.
use crate::{
    LinuxRegs, family, files,
    linux::{Early, LinuxThread},
    memory, pipe, signal, start,
    write::write,
};
use carrick_arch::{Arch, UserVa};
use carrick_kernel::{Cx, Kill};
use carrick_linux_abi::{
    Answer, ByteCount, Call, Errno, ExitCode, Fd, FromArg, Iovec, Many, PollFd, Rlimit, Status,
    Word,
};
use carrick_mem::{Sys, UserRange};
use carrick_wire::{Count, Cursor, Record, bytes_of, index, low_half, must, wrong};

pub(crate) fn enter<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>)
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let (call, args) = cx.regs().call();
    let answer = match call {
        Call::Clone => answer(family::clone(cx, me, &args)),
        Call::Fork => answer(family::fork(cx, me)),
        Call::Wait4 => answer(family::wait4(cx, me, &args)),
        Call::Waitid => answer(family::waitid(cx, me, &args)),
        Call::Exit => answer(family::exit(cx, me, &args)),
        Call::Getpid => answer(family::getpid(cx, me)),
        Call::Getppid => answer(family::getppid(cx, me)),
        Call::Gettid => answer(family::gettid(cx, me)),
        Call::SchedYield => answer(family::sched_yield(cx, me)),

        Call::Read => answer(files::read(cx, me, &args)),
        Call::Writev => answer(files::writev(cx, me, &args)),
        Call::Close => answer(files::close(cx, me, &args)),
        Call::Fstat => answer(files::fstat(cx, me, &args)),
        Call::Dup => answer(files::dup(cx, me, &args)),
        Call::Dup2 => answer(files::dup2(cx, me, &args)),
        Call::Dup3 => answer(files::dup3(cx, me, &args)),
        Call::Fcntl => answer(files::fcntl(cx, me, &args)),
        Call::Poll => answer(files::poll(cx, me, &args)),
        Call::Ppoll => answer(files::ppoll(cx, me, &args)),
        Call::Umask => answer(files::umask(cx, me, &args)),

        Call::Pipe => answer(pipe::pipe(cx, me, &args)),
        Call::Pipe2 => answer(pipe::pipe2(cx, me, &args)),

        Call::Brk => answer(memory::brk(cx, me, &args)),
        Call::Mmap => answer(memory::mmap(cx, me, &args)),
        Call::Munmap => answer(memory::munmap(cx, me, &args)),
        Call::Mprotect => answer(memory::mprotect(cx, me, &args)),

        Call::Kill => answer(signal::kill(cx, me, &args)),
        Call::Tkill => answer(signal::tkill(cx, me, &args)),
        Call::RtSigaction => answer(signal::rt_sigaction(cx, me, &args)),
        Call::RtSigprocmask => answer(signal::rt_sigprocmask(cx, me, &args)),
        Call::Sigaltstack => answer(signal::sigaltstack(cx, me, &args)),

        Call::ArchPrctl => answer(start::arch_prctl(cx, me, &args)),
        Call::SetTidAddress => answer(start::set_tid_address(cx, me, &args)),
        Call::SetRobustList => answer(start::set_robust_list(cx, me, &args)),
        Call::GetRobustList => answer(start::get_robust_list(cx, me, &args)),
        Call::Rseq => answer(start::rseq(cx, me, &args)),
        Call::Prlimit64 => answer(start::prlimit64(cx, me, &args)),
        Call::Getrandom => answer(start::getrandom(cx, me, &args)),
        Call::Uname => answer(start::uname(cx, me, &args)),

        Call::Write => {
            let [fd, from, len, ..] = args;
            answer(write(cx, &me.process, fd, from, len))
        }
        Call::ExitGroup => {
            let [code, ..] = args;
            return cx.end_process(Status::Exited(code.exit_code()).into());
        }
        Call::Unknown(_) => Err(Early::Unwritten),
    };
    let answer = match answer {
        Ok(answer) => answer,
        Err(Early::Refused(why)) => why.into(),
        Err(Early::Unwritten) => {
            if !wrong!(UnknownCallNotCounted) {
                S::count(Count::UnknownCall)
            }
            Errno::ENOSYS.into()
        }
        Err(Early::OutOfMemory) => return cx.process().end(&mut cx.at, Kill::OutOfMemory),
        Err(Early::Dying) => return,
    };
    cx.regs().answer(answer)
}
fn answer(got: Result<impl Into<Answer>, Early>) -> Result<Answer, Early> {
    got.map(Into::into)
}

/// What a program passed to a call. Any number at all, until somebody says what it's meant to be.
#[derive(Clone, Copy)]
pub struct Arg(u64);
impl Arg {
    pub(crate) const fn new(n: u64) -> Arg {
        Arg(n)
    }
    /// Whatever has a type in `carrick-linux-abi`: a process, a signal, flags. If the number means nothing there,
    /// Linux answers with an error, and which one that is depends on the call.
    pub fn read<T: FromArg>(self, or: Errno) -> Result<T, Errno> {
        T::from_arg(self.0).ok_or(or)
    }
    /// A descriptor that may be open. Linux looks at the low half only.
    pub fn fd(self) -> Result<Fd, Errno> {
        self.read(Errno::EBADF)
    }
    /// `len` bytes from here on, all in the user half. Whether anything is there is for whoever copies them.
    ///
    /// Without any bytes the address still has to be in the user half, or just behind it.
    fn range(self, len: u64) -> Result<UserRange, Errno> {
        UserRange::new(self.0, index(len)).ok_or(Errno::EFAULT)
    }
    /// What read(2) and write(2) are given, and no other call: all of `len` counts, although they never move more than
    /// [`ByteCount::MAX`]. So a negative length is EFAULT.
    pub fn buffer_of_read_or_write(self, len: Arg) -> Result<UserRange, Errno> {
        self.range(len.0)
    }
    /// What getrandom(2) is given: at most [`ByteCount::MAX`] bytes, and only those have to be in the user half. A
    /// negative length is a very long one.
    pub fn buffer_of_getrandom(self, len: Arg) -> Result<UserRange, Errno> {
        let most = if wrong!(GetrandomTakesAllOfItsLength) {
            len.0
        } else {
            len.0.min(ByteCount::MAX as u64)
        };
        self.range(most)
    }
    /// The same for a record. `None` is a null pointer, which is an error for some calls, and others then leave the
    /// record out.
    pub fn record<T: Record>(self) -> Result<Option<UserRange>, Errno> {
        if self.0 == 0 {
            return Ok(None);
        }
        self.range(size_of::<T>() as u64).map(Some)
    }
    /// Where the list of writev(2) is: so many [`Iovec`]s, one behind the other. [`pieces_of_writev`] is for what's in it.
    /// More than 1024 are EINVAL, wherever they are. And if there are none, nobody looks at the address.
    pub fn pieces(self, count: Arg) -> Result<UserRange, Errno> {
        let count = count.read::<Many>(Errno::EINVAL)?;
        let count = count.up_to(Many::MOST_PIECES).ok_or(Errno::EINVAL)?;
        if count.is_none() && !wrong!(NoPiecesNeedAPlace) {
            return Arg(0).range(0);
        }
        self.range(count.bytes_of::<Iovec>() as u64)
    }
    /// What poll(2) and ppoll(2) are asked: so many [`PollFd`]s. More than the process may have open (the soft
    /// `RLIMIT_NOFILE`) are EINVAL, wherever they are. Unlike in `writev`, a bad address is EFAULT with none too.
    ///
    /// It wants both limits, and takes the right one itself.
    pub fn polled(self, count: Arg, open_files: Rlimit) -> Result<UserRange, Errno> {
        let may_be_open = if wrong!(PollGoesByTheHardLimit) {
            open_files.hard
        } else {
            open_files.soft
        };
        let count = count.read::<Many>(Errno::EINVAL)?;
        let count = count.up_to(may_be_open).ok_or(Errno::EINVAL)?;
        self.range(count.bytes_of::<PollFd>() as u64)
    }
    /// Some calls want to hear how long a record is, and answer EINVAL to any other length than ours.
    pub fn is_length_of<T: Record>(self) -> Result<(), Errno> {
        if self.0 == size_of::<T>() as u64 {
            Ok(())
        } else {
            Err(Errno::EINVAL)
        }
    }
    /// `None` if it's outside the user half. Whether anything is there is for somebody else.
    ///
    /// Some calls only keep an address, and look at it later or never: `set_robust_list`, and the `tls` of `clone`. Linux
    /// takes any number there and gives the same one back, so that is a [`word`](Arg::word).
    pub fn address(self) -> Option<UserVa> {
        if wrong!(HalfOfAnAddress) {
            return UserVa::new(low_half(self.0).into());
        }
        UserVa::new(self.0)
    }
    /// As it came, all 64 bits. It can be kept and given back to the program, but it isn't a number to work with.
    pub fn word(self) -> Word {
        Word::from(self.0)
    }
    pub fn exit_code(self) -> ExitCode {
        ExitCode::from_arg(self.0)
    }
}
/// The bytes that writev(2) writes, piece by piece, and no more than [`ByteCount::MAX`] of them.
///
/// **Never put the list on the stack.** It's up to 16 KiB, as much as a whole kernel stack. Copy it into a
/// `carrick_mem::Array`, which takes its memory from the heap. And don't pass it in parts: Linux looks at all of it
/// before anything moves.
///
/// 1. A negative length anywhere is EINVAL, whatever is wrong with an address.
/// 2. Then each piece has to be in the user half with all of its length, or it's EFAULT. That goes for those behind the
///    last byte that will move, too. Only a piece without company is cut first, as in `getrandom`.
pub fn pieces_of_writev(all: &[Iovec]) -> Result<impl Iterator<Item = UserRange>, Errno> {
    let len_of = |piece: &Iovec| Arg::from(piece.len).0;
    let negative = |piece: &Iovec| len_of(piece).cast_signed() < 0;
    if all.iter().any(negative) && !wrong!(ANegativePieceIsAFault) {
        return Err(Errno::EINVAL);
    }
    if let [one] = all {
        Arg::from(one.base).buffer_of_getrandom(one.len.into())?;
    } else {
        for piece in all {
            Arg::from(piece.base).range(len_of(piece))?;
        }
    }
    let mut left = ByteCount::MAX as u64;
    Ok(all.iter().map(move |piece| {
        let len = len_of(piece).min(left);
        if !wrong!(PiecesHaveNoLimitTogether) {
            left = left.saturating_sub(len)
        }
        let part = Arg::from(piece.base).range(len).ok();
        must(part, "the whole piece is in the user half")
    }))
}
/// What a program left in its memory, as if it had come in a register. It's no better than that. And what a length means
/// there depends on the call too.
impl From<Word> for Arg {
    fn from(word: Word) -> Arg {
        let number = Cursor::new(bytes_of(&word)).take();
        Arg(must(number, "both are 8 bytes long"))
    }
}

/// Nobody gets the number back:
/// ```compile_fail,E0616
/// fn f(arg: carrick_guest_linux::Arg) -> u64 { arg.0 }
/// ```
/// ```compile_fail,E0277
/// use carrick_linux_abi::Errno;
/// fn f(arg: carrick_guest_linux::Arg) -> Result<u64, Errno> { arg.read(Errno::EINVAL) }
/// ```
/// Not on the way through a [`Word`] either, whether it came in a register or from memory:
/// ```compile_fail,E0599
/// fn f(arg: carrick_guest_linux::Arg) -> u64 { arg.word().get() }
/// ```
/// ```compile_fail,E0616
/// fn f(piece: carrick_linux_abi::Iovec) -> u64 { piece.len.0 }
/// ```
/// ```compile_fail,E0277
/// fn f(piece: carrick_linux_abi::Iovec) -> u64 { piece.len.into() }
/// ```
/// `poll` goes by the soft limit, so nobody can pass it the hard one:
/// ```compile_fail,E0308
/// use carrick_guest_linux::Arg;
/// fn f(at: Arg, count: Arg, open: carrick_linux_abi::Rlimit) -> bool { at.polled(count, open.hard).is_ok() }
/// ```
/// Nor can it be printed or compared:
/// ```compile_fail,E0277
/// fn f(arg: carrick_guest_linux::Arg) -> String { format!("{arg:?}") }
/// ```
/// ```compile_fail,E0369
/// fn f(a: carrick_guest_linux::Arg, b: carrick_guest_linux::Arg) -> bool { a == b }
/// ```
/// It becomes what a call wants, or an error:
/// ```
/// use carrick_linux_abi::{Errno, Fd, Whom};
/// fn f(arg: carrick_guest_linux::Arg) -> Result<Fd, Errno> { arg.fd() }
/// fn g(arg: carrick_guest_linux::Arg) -> Result<Whom, Errno> { arg.read(Errno::ESRCH) }
/// ```
#[cfg(doctest)]
mod an_argument_has_no_number {}
