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
use crate::{Payload, Program};
use carrick_arch::{PAGE, UserVa};
use carrick_elf::Segment;
use carrick_wire::{bytes_of, record};
use core::ffi::CStr;

record! {
    /// What an entry of the auxiliary vector is about. getauxval(3) and the psABI (3.4.3) have them all.
    pub struct AuxKey(pub u64);
}
record! {
    pub struct Aux {
        pub key: AuxKey,
        pub value: u64,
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
    /// How many of the units of times(2) are a second.
    pub const CLKTCK: AuxKey = AuxKey(17);
    /// Whether the program has rights that its user hasn't.
    pub const SECURE: AuxKey = AuxKey(23);
    /// Where 16 random bytes are.
    pub const RANDOM: AuxKey = AuxKey(25);
}
/// Every program is root's, until there are users (`DESIGN.md`, slice 3).
const ROOT: u64 = 0;
const CLOCK_TICKS: u64 = 100;

/// All of it, for one program. The caller chooses the place.
///
/// Linux also says what the CPU can do (`AT_HWCAP`, `AT_HWCAP2`), which file the program came from
/// (`AT_EXECFN`), where the vDSO is, how much room a signal needs, and how large the area of `rseq` is. We
/// don't yet: a program that finds no such entry does without.
#[derive(Clone, Copy)]
pub struct FirstStack<'a> {
    payload: &'a Payload<'a>,
    program: &'a Program<'a>,
    platform: &'static CStr,
    random: [u8; 16],
    /// Bytes from `sp` to the end.
    len: usize,
    /// Of these, how many are zeros in front of the random bytes, and how many are the payload's strings.
    zeros: usize,
    strings: usize,
}
impl<'a> FirstStack<'a> {
    /// `random` is for this program alone. `None` if it's all longer than a number can say.
    pub fn new(
        payload: &'a Payload<'a>,
        program: &'a Program<'a>,
        platform: &'static CStr,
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
            random,
            len,
            zeros: len.checked_sub(used)?,
            strings,
        })
    }
    /// How many bytes there are. A multiple of 16.
    #[expect(clippy::len_without_is_empty, reason = "it never is")]
    pub fn len(&self) -> usize {
        self.len
    }
    /// Passes all of it to `to`, piece by piece and in order. It is meant for the [`len`](Self::len) bytes
    /// from `sp` on, which are in the user half.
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
        self.lists(first, &mut to)?;
        for (key, value) in self.about(random_at, platform_at) {
            to(bytes_of(&Aux { key, value }))?;
        }
        (0..self.zeros).try_for_each(|_| to(&[0]))?;
        to(&self.random)?;
        to(platform)?;
        strings_of(self.payload).try_for_each(|text| to(text.to_bytes_with_nul()))
    }
    /// Where each string is, if they begin at `first`.
    fn lists<E>(&self, first: u64, to: &mut impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> {
        let mut next = first;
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
    /// The auxiliary vector.
    fn about(&self, random_at: u64, platform_at: u64) -> [(AuxKey, u64); ENTRIES] {
        let (headers, count) = self.program.headers();
        [
            // A program whose headers aren't in memory is told 0.
            (AuxKey::PHDR, headers.map_or(0, UserVa::get)),
            (AuxKey::PHENT, size_of::<Segment>() as u64),
            (AuxKey::PHNUM, count.into()),
            (AuxKey::PAGESZ, PAGE as u64),
            (AuxKey::BASE, 0),
            (AuxKey::FLAGS, 0),
            (AuxKey::ENTRY, self.program.entry.get()),
            (AuxKey::UID, ROOT),
            (AuxKey::EUID, ROOT),
            (AuxKey::GID, ROOT),
            (AuxKey::EGID, ROOT),
            (AuxKey::SECURE, 0),
            (AuxKey::CLKTCK, CLOCK_TICKS),
            (AuxKey::RANDOM, random_at),
            (AuxKey::PLATFORM, platform_at),
            (AuxKey::NULL, 0),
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
