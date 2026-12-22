//! Linux system call numbers, user-space bounds, write count limit and return encoding.

use crate::Errno;

/// A Linux system call understood in slice 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Write,
    ExitGroup,
    Unknown(u32),
}

/// System call numbers, ELF machine and user-space bound for x86-64 Linux.
pub mod x86_64 {
    use super::Call;

    pub const ELF_MACHINE: u32 = 62;
    pub const SYS_WRITE: u32 = 1;
    pub const SYS_EXIT_GROUP: u32 = 231;
    /// Highest address accepted by zero-length `write` on Linux x86-64 (one page below `2^47`):
    /// `edges` observed `write(1, 0x7fff_ffff_f000, 0) == 0` and
    /// `write(1, 0x7fff_ffff_ffff, 0) == -EFAULT` on Linux 6.12.115.
    pub const USER_END: u64 = 0x0000_7fff_ffff_f000;

    /// Converts `rax` into a [`Call`] using its low 32 bits.
    ///
    /// Verified on Linux 6.12.115 (x86-64): `rax = 1 | (1 << 32)` and `1 | (1 << 63)` both execute
    /// `write`, while `1 | (1 << 31)` returns `-ENOSYS`.
    pub const fn call(number: u64) -> Call {
        let low = (number & 0xffff_ffff) as u32;
        match low {
            SYS_WRITE => Call::Write,
            SYS_EXIT_GROUP => Call::ExitGroup,
            other => Call::Unknown(other),
        }
    }
}

/// System call numbers, ELF machine and user-space bound for AArch64 Linux.
pub mod aarch64 {
    use super::Call;

    pub const ELF_MACHINE: u32 = 183;
    pub const SYS_WRITE: u32 = 64;
    pub const SYS_EXIT_GROUP: u32 = 94;
    /// End of user space (`2^48`) on Linux arm64: `edges` observed `write(1, 1 << 48, 0) == 0`
    /// and `write(1, 1 << 49, 0) == -EFAULT` on Linux 7.0.0-1020-azure (`ubuntu-24.04-arm`).
    pub const USER_END: u64 = 0x0001_0000_0000_0000;

    /// Converts `x8` into a [`Call`] using its low 32 bits.
    ///
    /// Verified on real Linux (`ubuntu-24.04-arm`, `native-arm64`): `x8 = 64 | (1 << 32)` executes
    /// `write`, while `64 | (1 << 31)` returns `-ENOSYS`.
    pub const fn call(number: u64) -> Call {
        let low = (number & 0xffff_ffff) as u32;
        match low {
            SYS_WRITE => Call::Write,
            SYS_EXIT_GROUP => Call::ExitGroup,
            other => Call::Unknown(other),
        }
    }
}

/// A byte count for one `write` call, bounded at Linux's `0x7fff_f000` limit so a success can
/// never collide with a negated [`Errno`].
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WriteCount(u32);

impl WriteCount {
    pub const MAX: usize = 0x7fff_f000;

    /// Returns `None` if `count` exceeds [`Self::MAX`].
    pub const fn new(count: usize) -> Option<WriteCount> {
        if count <= Self::MAX {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "bounded to 0..=0x7fff_f000 above"
            )]
            Some(WriteCount(count as u32))
        } else {
            None
        }
    }

    /// Caps `count` at [`Self::MAX`], matching Linux `write`.
    pub const fn capped(count: usize) -> WriteCount {
        if count > Self::MAX {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "Self::MAX is 0x7fff_f000, which fits in u32"
            )]
            WriteCount(Self::MAX as u32)
        } else {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "bounded to <= 0x7fff_f000 above"
            )]
            WriteCount(count as u32)
        }
    }

    pub const fn get(self) -> usize {
        self.0 as usize
    }
}

/// The return value of a Linux system call.
///
/// Cannot be constructed directly:
/// ```compile_fail,E0423
/// let _ = carrick_linux_abi::Answer(0);
/// ```
///
/// Cannot be constructed from an unbounded `usize`:
/// ```compile_fail,E0277
/// let _ = carrick_linux_abi::Answer::from(usize::MAX);
/// ```
///
/// The only minus sign in this crate is inside [`Answer::register`] (NUMBER).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer(AnswerInner);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AnswerInner {
    Ok(WriteCount),
    Err(Errno),
}

impl Answer {
    /// Encodes the answer for the syscall return register (`rax` on x86-64, `x0` on arm64).
    /// Errors are negated (`-errno`).
    pub const fn register(self) -> u64 {
        match self.0 {
            AnswerInner::Ok(count) => count.get() as u64,
            AnswerInner::Err(errno) => {
                #[expect(
                    clippy::cast_sign_loss,
                    reason = "two's-complement encoding of -errno for the Linux syscall register"
                )]
                let raw = (-(errno.code() as i64)) as u64;
                raw
            }
        }
    }
}

impl From<WriteCount> for Answer {
    fn from(count: WriteCount) -> Self {
        Answer(AnswerInner::Ok(count))
    }
}

impl From<Errno> for Answer {
    fn from(e: Errno) -> Self {
        Answer(AnswerInner::Err(e))
    }
}
