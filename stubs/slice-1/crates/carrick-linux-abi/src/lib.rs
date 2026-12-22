#![no_std]
use carrick_arch::{Rights, UserVa};
use carrick_elf::{BadElf, Elf, FileKind, Machine, SegmentFlags, SegmentKind};
use carrick_wire::{Cursor, Writer, index, low_half, record};
use core::{ffi::CStr, num::NonZeroU16};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Errno(NonZeroU16);
impl Errno {
    pub const EBADF: Errno = Errno(NonZeroU16::new(9).unwrap());
    pub const EFAULT: Errno = Errno(NonZeroU16::new(14).unwrap());
    pub const ENOSYS: Errno = Errno(NonZeroU16::new(38).unwrap());
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fd(u32);
impl Fd {
    /// A call looks at the low half, as a signed number.
    pub const fn new(raw: u64) -> Option<Fd> {
        match low_half(raw) {
            n if n <= i32::MAX.cast_unsigned() => Some(Fd(n)),
            _ => None,
        }
    }
}
/// What goes back into the register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer(u64);
impl Answer {
    pub const fn register(self) -> u64 {
        self.0
    }
}
impl From<usize> for Answer {
    fn from(n: usize) -> Answer {
        Answer(n as u64)
    }
}
impl From<Errno> for Answer {
    fn from(e: Errno) -> Answer {
        Answer(u64::from(e.0.get()).wrapping_neg())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitCode(pub u8);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Write,
    ExitGroup,
    Unknown(u32),
}

record! {
    struct Head {
        args: u32,
        env: u32,
        program_len: u64,
    }
}
/// What a launch carries for Linux: the head, then the arguments and the environment, each with its zero,
/// and then the program.
#[derive(Clone, Copy)]
pub struct Payload<'a> {
    strings: Cursor<'a>,
    args: u32,
    env: u32,
    pub program: &'a [u8],
}
impl<'a> Payload<'a> {
    pub fn read(from: &'a [u8]) -> Option<Payload<'a>> {
        let mut at = Cursor::new(from);
        let head: Head = at.take()?;
        let strings = at;
        for _ in 0..u64::from(head.args) + u64::from(head.env) {
            at.text()?;
        }
        let program = at.bytes(index(head.program_len))?;
        at.is_empty().then_some(Payload { strings, args: head.args, env: head.env, program })
    }
    pub fn args(&self) -> impl Iterator<Item = &'a CStr> + use<'a> {
        texts(self.strings, self.args)
    }
    pub fn env(&self) -> impl Iterator<Item = &'a CStr> + use<'a> {
        let mut at = self.strings;
        texts_from(&mut at, self.args).for_each(drop);
        texts(at, self.env)
    }
    /// How much it wrote, or `None` if there's no room.
    pub fn write(args: &[&CStr], env: &[&CStr], program: &[u8], into: &mut [u8]) -> Option<usize> {
        let mut to = Writer::new(into);
        to.put(&Head { args: args.len().try_into().ok()?, env: env.len().try_into().ok()?, program_len: program.len() as u64 })?;
        for text in args.iter().chain(env) {
            to.text(text)?;
        }
        to.bytes(program)?;
        Some(to.len())
    }
}
fn texts<'a>(mut from: Cursor<'a>, n: u32) -> impl Iterator<Item = &'a CStr> + use<'a> {
    (0..n).map_while(move |_| from.text())
}
fn texts_from<'a, 'c>(from: &'c mut Cursor<'a>, n: u32) -> impl Iterator<Item = &'a CStr> + use<'a, 'c> {
    (0..n).map_while(move |_| from.text())
}

/// What Linux makes of a file: here only programs that say where they go and need no other.
pub struct Program<'a> {
    pub entry: UserVa,
    elf: Elf<'a>,
}
pub struct Part<'a> {
    pub at: UserVa,
    pub bytes: &'a [u8],
    pub len: u64,
    pub rights: Rights,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadProgram {
    Elf(BadElf),
    NotStatic,
    BadPart,
}
impl<'a> Program<'a> {
    pub fn parse(file: &'a [u8], ours: Machine) -> Result<Program<'a>, BadProgram> {
        let elf = Elf::parse(file, ours).map_err(BadProgram::Elf)?;
        let moves = elf.segments().any(|s| [SegmentKind::DYNAMIC, SegmentKind::INTERPRETER].contains(&s.kind));
        if elf.header().kind != FileKind::FIXED || moves {
            return Err(BadProgram::NotStatic);
        }
        let entry = UserVa::new(elf.header().entry.0).ok_or(BadProgram::BadPart)?;
        Ok(Program { entry, elf })
    }
    pub fn parts(&self) -> impl Iterator<Item = Option<Part<'a>>> {
        self.elf.segments().filter(|s| s.kind == SegmentKind::LOAD).map(|s| {
            Some(Part {
                at: UserVa::new(s.address.0)?,
                bytes: self.elf.contents(&s)?,
                len: s.memory_len,
                rights: Rights { write: s.flags.has(SegmentFlags::WRITE), execute: s.flags.has(SegmentFlags::EXECUTE) },
            })
        })
    }
}
