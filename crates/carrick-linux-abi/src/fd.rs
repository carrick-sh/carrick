//! Linux file descriptors, checked once at the syscall door, and how a file is open.
use crate::{Answer, Cpu, FromArg, call::only_here::OnlyHere};
use carrick_wire::{low_half, record};
use core::marker::PhantomData;

/// A non-negative Linux file descriptor.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fd(u32);

impl Fd {
    pub const STDIN: Fd = Fd(0);
    pub const STDOUT: Fd = Fd(1);
    pub const STDERR: Fd = Fd(2);

    /// Converts a raw syscall argument into an [`Fd`].
    ///
    /// Linux reads the low 32 bits as a signed C `int`; negative values return `None`.
    pub const fn new(raw: u64) -> Option<Fd> {
        let low = (raw & 0xffff_ffff) as u32;
        if low > i32::MAX as u32 {
            return None;
        }
        Some(Fd(low))
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}
impl OnlyHere for Fd {}
impl FromArg for Fd {
    fn from_arg(raw: u64) -> Option<Fd> {
        Fd::new(raw)
    }
}

record! {
    /// A descriptor in a program's memory. A program may have written any number there.
    pub struct FdWord(u32);
}
impl FdWord {
    /// `None` if it's negative. poll(2) leaves such an entry out.
    pub fn fd(self) -> Option<Fd> {
        Fd::new(self.0.into())
    }
}
impl From<Fd> for FdWord {
    fn from(fd: Fd) -> FdWord {
        FdWord(fd.0)
    }
}

/// How a file is open: open(2), pipe2(2), dup3(2), and `F_GETFL` and `F_SETFL` in fcntl(2).
///
/// It has the numbers of the program's own CPU, because two of them aren't the same on both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenFlags<C: Cpu>(u32, PhantomData<C>);
impl<C: Cpu> OpenFlags<C> {
    /// For reading only, which is no flag at all.
    pub const RDONLY: Self = Self::of(0);
    pub const WRONLY: Self = Self::of(1);
    pub const RDWR: Self = Self::of(2);
    pub const APPEND: Self = Self::of(0o2000);
    pub const NONBLOCK: Self = Self::of(0o4000);
    /// For a pipe: each write is a packet.
    pub const DIRECT: Self = Self::of(C::O_DIRECT);
    /// Linux sets it whenever a 64-bit program opens a file, and `F_GETFL` shows it. A pipe hasn't got it.
    pub const LARGEFILE: Self = Self::of(C::O_LARGEFILE);
    pub const CLOEXEC: Self = Self::of(0o2000000);

    const fn of(bits: u32) -> Self {
        OpenFlags(bits, PhantomData)
    }
    /// Whether all of these are set.
    pub const fn has(self, all: Self) -> bool {
        self.0 & all.0 == all.0
    }
    pub const fn with(self, more: Self) -> Self {
        Self::of(self.0 | more.0)
    }
    pub const fn without(self, others: Self) -> Self {
        Self::of(self.0 & !others.0)
    }
}
impl<C: Cpu> OnlyHere for OpenFlags<C> {}
impl<C: Cpu> FromArg for OpenFlags<C> {
    /// Any bits. Which ones it takes is for each call to say.
    fn from_arg(raw: u64) -> Option<Self> {
        Some(Self::of(low_half(raw)))
    }
}
/// `F_GETFL`.
impl<C: Cpu> From<OpenFlags<C>> for Answer {
    fn from(flags: OpenFlags<C>) -> Answer {
        Answer::number(flags.0)
    }
}
