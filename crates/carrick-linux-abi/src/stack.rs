//! What a program finds on its stack when it starts.
//!
//! From `sp` on, as in the x86-64 psABI (3.4.1, "Initial Stack and Register State"):
//!
//! | | |
//! |---|---|
//! | how many arguments | 8 bytes |
//! | where each of them is, and a zero | 8 bytes each |
//! | where each string of the environment is, and a zero | 8 bytes each |
//! | the auxiliary vector, up to [`AuxKey::NULL`] | 16 bytes each |
//! | zeros, so that `sp` is a multiple of 16 | |
//! | 16 random bytes, and the platform's name | |
//! | the arguments and the environment, each with its zero | |
//!
//! `sp` is a multiple of 16, as both the psABI and arm64's AAPCS64 (6.4.5.1) want it. No document has the
//! table for arm64. `tests/stack.rs` asks real Linux on both CPUs, and it is the same.
//!
//! Without arguments, a program still gets one, and that is empty. So it is on Linux, and `tests/stack.rs`
//! shows it. How long a string may be isn't decided here. Linux's `execve` takes 128 KiB, and that is a rule
//! for a program that starts another one.
use crate::{Payload, Program, Word};
use carrick_arch::{PAGE, UserVa};
use carrick_elf::Segment;
use carrick_wire::{bytes_of, must, record, wrong};
use core::ffi::CStr;

record! {
    /// What an entry of the auxiliary vector is about. getauxval(3) and the psABI (3.4.3) have them all.
    pub struct AuxKey(pub u64);
}
record! {
    pub struct Aux {
        pub key: AuxKey,
        /// What it is depends on the key.
        pub value: Word,
    }
}
impl AuxKey {
    /// The last entry.
    pub const NULL: AuxKey = AuxKey(0);
    /// Where the program finds its own segments' headers, how long each is, and how many there are.
    pub const PHDR: AuxKey = AuxKey(3);
    pub const PHENT: AuxKey = AuxKey(4);
    pub const PHNUM: AuxKey = AuxKey(5);
    pub const PAGESZ: AuxKey = AuxKey(6);
    /// Where the interpreter is.
    pub const BASE: AuxKey = AuxKey(7);
    pub const FLAGS: AuxKey = AuxKey(8);
    pub const ENTRY: AuxKey = AuxKey(9);
    pub const UID: AuxKey = AuxKey(11);
    pub const EUID: AuxKey = AuxKey(12);
    pub const GID: AuxKey = AuxKey(13);
    pub const EGID: AuxKey = AuxKey(14);
    /// Where the CPU's name is.
    pub const PLATFORM: AuxKey = AuxKey(15);
    /// What the CPU can do: [`CpuCan`].
    pub const HWCAP: AuxKey = AuxKey(16);
    /// How many of the units of times(2) are a second.
    pub const CLKTCK: AuxKey = AuxKey(17);
    /// Whether the program has rights that its user hasn't.
    pub const SECURE: AuxKey = AuxKey(23);
    /// Where 16 random bytes are.
    pub const RANDOM: AuxKey = AuxKey(25);
    pub const HWCAP2: AuxKey = AuxKey(26);
}

/// What a program is told that the CPU can do. What each bit means depends on the CPU. Whatever is `None` is left out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuCan {
    /// `AT_HWCAP`.
    pub first: Option<Word>,
    /// `AT_HWCAP2`.
    pub second: Option<Word>,
}
impl CpuCan {
    fn entries(self) -> impl Iterator<Item = Aux> {
        let all = [(AuxKey::HWCAP, self.first), (AuxKey::HWCAP2, self.second)];
        let entry = |(key, value): (AuxKey, Option<Word>)| value.map(|value| Aux { key, value });
        all.into_iter().filter_map(entry)
    }
}
/// Every program is root's, until there are users (`DESIGN.md`, slice 3).
const ROOT: Word = Word::ZERO;
const CLOCK_TICKS: Word = Word(100);

/// All of it, for one program. The caller chooses the place.
///
/// Linux also says which file the program came from (`AT_EXECFN`), where the vDSO is, how much room a signal needs, how
/// large the area of `rseq` is, and more of what the CPU can do (`AT_HWCAP3` and up, and on x86-64 `AT_HWCAP2`). We don't
/// yet: a program that finds no such entry does without.
#[derive(Clone, Copy)]
pub struct FirstStack<'a> {
    payload: &'a Payload<'a>,
    program: &'a Program<'a>,
    platform: &'static CStr,
    can: CpuCan,
    /// Bare: bytes that mean nothing to anybody.
    random: [u8; 16],
    /// From `sp` to the end.
    ///
    /// Bare: a count of bytes.
    len: usize,
    /// How many of these are zeros in front of the random bytes.
    ///
    /// Bare: a count of bytes.
    zeros: usize,
    /// And how many are the payload's strings.
    ///
    /// Bare: a count of bytes.
    strings: usize,
}
impl<'a> FirstStack<'a> {
    /// `platform` is the CPU's name, and `can` what it can do. `random` is for this program alone. `None` if it's all longer
    /// than a number can say.
    ///
    /// Bare: `random` means nothing to anybody.
    pub fn new(
        payload: &'a Payload<'a>,
        program: &'a Program<'a>,
        platform: &'static CStr,
        can: CpuCan,
        random: [u8; 16],
    ) -> Option<FirstStack<'a>> {
        // How many arguments there are, and the two zeros.
        let (mut words, mut strings) = (3usize, 0usize);
        for text in strings_of(payload) {
            words = words.checked_add(1)?;
            strings = strings.checked_add(text.to_bytes_with_nul().len())?;
        }
        let used = [
            words.checked_mul(size_of::<u64>())?,
            size_of::<[Aux; ENTRIES]>(),
            can.entries().count().checked_mul(size_of::<Aux>())?,
            random.len(),
            platform.to_bytes_with_nul().len(),
            strings,
        ];
        let used = used.into_iter().try_fold(0, usize::checked_add)?;
        let len = used.checked_next_multiple_of(16)?;
        Some(FirstStack {
            payload,
            program,
            platform,
            can,
            random,
            len,
            zeros: len.checked_sub(used)?,
            strings,
        })
    }
    /// How many bytes there are. A multiple of 16.
    ///
    /// Bare: a count of bytes.
    #[expect(clippy::len_without_is_empty, reason = "it never is")]
    pub fn len(&self) -> usize {
        self.len
    }
    /// Passes all of it to `to`, piece by piece and in order. It is meant for the [`len`](Self::len) bytes
    /// from `sp` on, which are in the user half.
    ///
    /// Bare: bytes for the program's memory, where all of this ends.
    pub fn write<E>(
        &self,
        sp: UserVa,
        mut to: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        // No sum here can be too large, because all of this is in the user half.
        let end = sp.get().saturating_add(self.len as u64);
        let first = end.saturating_sub(self.strings as u64);
        let platform = self.platform.to_bytes_with_nul();
        let platform_at = first.saturating_sub(platform.len() as u64);
        let random_at = platform_at.saturating_sub(self.random.len() as u64);

        to(bytes_of(&(args(self.payload).count() as u64)))?;
        self.lists(Word(first), &mut to)?;
        for entry in self.can.entries() {
            to(bytes_of(&entry))?;
        }
        for (key, value) in &self.about(Word(random_at), Word(platform_at)) {
            let (key, value) = (*key, *value);
            to(bytes_of(&Aux { key, value }))?;
        }
        to(zeros(self.zeros))?;
        to(&self.random)?;
        to(platform)?;
        strings_of(self.payload).try_for_each(|text| to(text.to_bytes_with_nul()))
    }
    /// Where each string is, if they begin at `first`.
    ///
    /// Bare: bytes for the program's memory.
    fn lists<E>(&self, first: Word, to: &mut impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> {
        let mut next = first.0;
        let mut place = |text: &CStr| {
            let here = next;
            next = next.saturating_add(text.to_bytes_with_nul().len() as u64);
            here
        };
        for text in args(self.payload) {
            to(bytes_of(&place(text)))?;
        }
        // Each list ends with a zero.
        to(&[0; 8])?;
        for text in self.payload.env() {
            to(bytes_of(&place(text)))?;
        }
        to(&[0; 8])
    }
    /// The auxiliary vector, but for what the CPU can do.
    fn about(&self, random_at: Word, platform_at: Word) -> [(AuxKey, Word); ENTRIES] {
        let (mut headers, count) = self.program.headers();
        if wrong!(NoProgramHeaders) {
            headers = None;
        }
        [
            // A program whose headers aren't in memory is told 0.
            (AuxKey::PHDR, headers.map_or(Word::ZERO, Word::from)),
            (AuxKey::PHENT, Word(size_of::<Segment>() as u64)),
            (AuxKey::PHNUM, Word(count.into())),
            (AuxKey::PAGESZ, Word(PAGE as u64)),
            (AuxKey::BASE, Word::ZERO),
            (AuxKey::FLAGS, Word::ZERO),
            (AuxKey::ENTRY, self.program.entry.into()),
            (AuxKey::UID, ROOT),
            (AuxKey::EUID, ROOT),
            (AuxKey::GID, ROOT),
            (AuxKey::EGID, ROOT),
            (AuxKey::SECURE, Word::ZERO),
            (AuxKey::CLKTCK, CLOCK_TICKS),
            (AuxKey::RANDOM, random_at),
            (AuxKey::PLATFORM, platform_at),
            (AuxKey::NULL, Word::ZERO),
        ]
    }
}
const ENTRIES: usize = 16;
/// Those of the payload, or an empty one.
fn args<'a>(payload: &Payload<'a>) -> impl Iterator<Item = &'a CStr> + use<'a> {
    let none = payload.args().next().is_none();
    payload.args().chain(none.then_some(c""))
}
fn strings_of<'a>(payload: &Payload<'a>) -> impl Iterator<Item = &'a CStr> + use<'a> {
    args(payload).chain(payload.env())
}
/// Fills up to a whole 16 bytes.
///
/// Bare: a count of bytes, and as many zeros.
fn zeros(len: usize) -> &'static [u8] {
    must([0; 16].get(..len), "they only fill up 16 bytes")
}
