//! Linux system call numbers and return encoding.

use crate::Errno;

/// A Linux system call understood in slice 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Write,
    ExitGroup,
    Unknown(u32),
}

/// System call numbers and machine identifier for x86-64 Linux.
pub mod x86_64 {
    use super::Call;

    pub const ELF_MACHINE: u32 = 62;
    pub const SYS_WRITE: u32 = 1;
    pub const SYS_EXIT_GROUP: u32 = 231;

    /// Converts `rax` into a [`Call`] using its low 32 bits.
    ///
    /// Verified on Linux 6.12.115 (x86-64): `rax = 1 | (1 << 32)` and `1 | (1 << 63)` both execute
    /// `write` and return `1`, while `1 | (1 << 31)` returns `-ENOSYS`.
    pub const fn call(number: u64) -> Call {
        let [b0, b1, b2, b3, ..] = number.to_le_bytes();
        let low = u32::from_le_bytes([b0, b1, b2, b3]);
        match low {
            SYS_WRITE => Call::Write,
            SYS_EXIT_GROUP => Call::ExitGroup,
            other => Call::Unknown(other),
        }
    }
}

/// System call numbers and machine identifier for AArch64 Linux.
pub mod aarch64 {
    use super::Call;

    pub const ELF_MACHINE: u32 = 183;
    pub const SYS_WRITE: u32 = 64;
    pub const SYS_EXIT_GROUP: u32 = 94;

    /// Converts `x8` into a [`Call`] using its low 32 bits.
    ///
    /// To be verified against real Linux on `ubuntu-24.04-arm` in 1.6a (`edges`).
    pub const fn call(number: u64) -> Call {
        let [b0, b1, b2, b3, ..] = number.to_le_bytes();
        let low = u32::from_le_bytes([b0, b1, b2, b3]);
        match low {
            SYS_WRITE => Call::Write,
            SYS_EXIT_GROUP => Call::ExitGroup,
            other => Call::Unknown(other),
        }
    }
}

/// The return value of a Linux system call.
///
/// The only minus sign in this crate is inside [`Answer::register`] (NUMBER).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Ok(usize),
    Err(Errno),
}

impl Answer {
    /// Encodes the answer for the syscall return register (`rax` on x86-64, `x0` on arm64).
    /// Errors are negated (`-errno`).
    pub const fn register(self) -> u64 {
        const _: () = assert!(size_of::<usize>() == size_of::<u64>());
        match self {
            Answer::Ok(n) => n as u64,
            Answer::Err(errno) => {
                #[expect(
                    clippy::arithmetic_side_effects,
                    reason = "Errno codes are small positive u16 values, so negation cannot overflow i64"
                )]
                let neg = -(errno.code() as i64);
                u64::from_ne_bytes(neg.to_ne_bytes())
            }
        }
    }
}

impl From<usize> for Answer {
    fn from(n: usize) -> Self {
        Answer::Ok(n)
    }
}

impl From<Errno> for Answer {
    fn from(e: Errno) -> Self {
        Answer::Err(e)
    }
}
