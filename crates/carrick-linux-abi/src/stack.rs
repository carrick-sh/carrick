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
//! | the path of the program's file, with its zero | |
//! | zeros | 8 bytes |
//!
//! There is no gap between any two of the strings, because some programs write a new title over all of them.
//!
//! `sp` is a multiple of 16, as both the psABI and arm64's AAPCS64 (6.4.5.1) want it. No document has the
//! table for arm64. `tests/stack.rs` asks real Linux on both CPUs, and it is the same.
//!
//! Without arguments, a program still gets one, and that is empty. So it is on Linux, and `tests/stack.rs`
//! shows it. How long a string may be isn't decided here. That is a rule for a program that starts another one.
use crate::{Program, Told, Word};
use carrick_arch::{PAGE, UserVa};
use carrick_elf::Segment;
use carrick_wire::{Racy, must, record, sent, sent_from, wrong};
use core::{ffi::CStr, mem};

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
    /// How far the interpreter has been moved. So this is where it is, if its file begins with address 0.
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
    /// Where the path of the program's file is, just as whoever started it wrote it.
    pub const EXECFN: AuxKey = AuxKey(31);
    /// Minimum stack size needed to deliver a signal frame: `AT_MINSIGSTKSZ`.
    pub const MINSIGSTKSZ: AuxKey = AuxKey(51);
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

/// So much crosses the kernel's own stack at once. That is small.
const PIECE: usize = 512;
const SHORT: &str = "at most as long as a piece";
/// Where the strings come from, and where all of a first stack goes.
pub trait Ends {
    type Error;
    /// The next bytes of the arguments and the environment, one string behind the other, each with its zero. Says how
    /// many it has put there. 0 means that no more will come.
    ///
    /// Bare: a piece of the program's strings, and a count of bytes.
    fn next(&mut self, into: &mut [u8]) -> Result<usize, Self::Error>;
    fn put(&mut self, to: UserVa, piece: &Racy<'_>) -> Result<(), Self::Error>;
}

/// All of it, for one program. The caller chooses the place.
///
/// Linux also says where the vDSO is, how much room a signal needs, how large the area of `rseq` is, and more of what the
/// CPU can do (`AT_HWCAP3` and up, and on x86-64 `AT_HWCAP2`). We don't yet: a program that finds no such entry does
/// without.
#[derive(Clone, Copy)]
pub struct FirstStack<'a> {
    /// With one argument at least.
    told: Told,
    /// Nobody gave it an argument.
    has_none: bool,
    path: &'a CStr,
    program: &'a Program<'a>,
    platform: &'static CStr,
    can: CpuCan,
    min_sig_stack: Word,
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
}
impl<'a> FirstStack<'a> {
    /// `path` is the file's, `platform` the CPU's name, and `can` what it can do. `random` is for this program alone. `None`
    /// if it's all longer than a number can say.
    ///
    /// Bare: `random` means nothing to anybody.
    pub fn new(
        told: Told,
        path: &'a CStr,
        program: &'a Program<'a>,
        platform: &'static CStr,
        can: CpuCan,
        min_sig_stack: Word,
        random: [u8; 16],
    ) -> Option<FirstStack<'a>> {
        let has_none = told.args == 0;
        let told = if has_none {
            Told {
                args: 1,
                bytes: told.bytes.checked_add(1)?,
                ..told
            }
        } else {
            told
        };
        // How many arguments there are, and the two zeros.
        let words = [told.args, told.env, 3];
        let words = words.into_iter().try_fold(0, usize::checked_add)?;
        let used = [
            words.checked_mul(size_of::<u64>())?,
            size_of::<[Aux; ENTRIES]>(),
            can.entries().count().checked_mul(size_of::<Aux>())?,
            random.len(),
            platform.to_bytes_with_nul().len(),
            told.bytes,
            path.to_bytes_with_nul().len(),
            BEHIND,
        ];
        let used = used.into_iter().try_fold(0, usize::checked_add)?;
        let len = used.checked_next_multiple_of(16)?;
        Some(FirstStack {
            told,
            has_none,
            path,
            program,
            platform,
            can,
            min_sig_stack,
            random,
            len,
            zeros: len.checked_sub(used)?,
        })
    }
    /// Whose it is.
    pub fn program(&self) -> &'a Program<'a> {
        self.program
    }
    /// How many bytes there are. A multiple of 16.
    ///
    /// Bare: a count of bytes.
    #[expect(clippy::len_without_is_empty, reason = "it never is")]
    pub fn len(&self) -> usize {
        self.len
    }
    /// How many of these are strings, with what is behind them: the file's path and all that the program is [told](Told). They are at
    /// the end.
    ///
    /// Bare: a count of bytes.
    pub fn strings(&self) -> usize {
        let path = self.path.to_bytes_with_nul().len();
        [self.told.bytes, path]
            .into_iter()
            .fold(BEHIND, usize::saturating_add)
    }
    /// Writes all of the [`len`](Self::len) bytes from `sp` on, which are in the user half. `base` is how far the program's
    /// interpreter has been moved, and 0 without one.
    ///
    /// The strings may come from a program that changes them meanwhile. Whatever comes, this writes nowhere else, and
    /// each pointer leads to a string that ends. If fewer bytes come than were [told](Told), the rest is zeros.
    pub fn write<E: Ends>(&self, sp: UserVa, base: Word, ends: &mut E) -> Result<(), E::Error> {
        // From the end down. What doesn't depend on the strings' lengths comes first.
        let mut place = End(sp.get().saturating_add(self.len as u64));
        let path = self.path.to_bytes_with_nul();
        let behind = place.down(BEHIND);
        let path_at = place.down(path.len());
        let strings_at = place.down(self.told.bytes);
        let platform = self.platform.to_bytes_with_nul();
        let platform_at = place.down(platform.len());
        let random_at = place.down(self.random.len());
        let zeros_at = place.down(self.zeros);
        let about_at = place.down(size_of::<[Aux; ENTRIES]>());

        put_record(ends, sp, self.told.args as u64)?;
        let lists_at = after(sp, size_of::<u64>());
        self.write_strings(ends, lists_at, strings_at)?;
        self.can_do(ends, place)?;
        self.about(ends, about_at, base, [random_at, platform_at, path_at])?;
        // Whoever made the space may have left nothing there, but nobody promises that.
        put_bytes(
            ends,
            zeros_at,
            must([0; 16].get(..self.zeros), "they only fill up 16 bytes"),
        )?;
        put_bytes(ends, random_at, &self.random)?;
        put_bytes(ends, platform_at, platform)?;
        put_bytes(ends, path_at, path)?;
        put_bytes(ends, behind, &[0; BEHIND])
    }
    /// The strings themselves, and the two lists of where each is.
    ///
    /// Never a part of its caller, which has a piece of its own for the short ones, and the two would be on the kernel's stack at once.
    #[inline(never)]
    fn write_strings<E: Ends>(
        &self,
        ends: &mut E,
        lists_at: UserVa,
        at: UserVa,
    ) -> Result<(), E::Error> {
        let mut lists = Lists::new(lists_at, self.told);
        let mut piece = [0; PIECE];
        let mut left = self.told.bytes;
        let mut at = at;
        let mut comes_first = self.has_none;
        let mut begins = true;
        while left > 0 {
            let most = left.min(PIECE);
            let piece = must(piece.get_mut(..most), SHORT);
            let come = if mem::take(&mut comes_first) {
                piece.fill(0);
                1
            } else {
                ends.next(piece)?.min(most)
            };
            let n = if come == 0 {
                piece.fill(0);
                most
            } else {
                come
            };
            let bytes = must(piece.get_mut(..n), SHORT);
            lists.find(ends, at, bytes, &mut begins)?;
            ends.put(at, &Racy::of(bytes))?;
            left = left.saturating_sub(n);
            if left > 0 {
                at = after(at, n)
            }
        }
        // `at` is in the last piece, and there are zeros behind it at the latest.
        lists.finish(ends, at)
    }
    /// What the CPU can do: the beginning of the auxiliary vector, below `place`.
    #[inline(never)]
    fn can_do<E: Ends>(&self, ends: &mut E, mut place: End) -> Result<(), E::Error> {
        for entry in self.can.entries() {
            put_record(ends, place.down(size_of::<Aux>()), entry)?;
        }
        Ok(())
    }
    /// The rest of it. It names the places of the random bytes, of the platform's name and of the path.
    ///
    /// Neither of the two is a part of [`write`](Self::write): what they make would be on the kernel's stack while the strings come.
    #[inline(never)]
    fn about<E: Ends>(
        &self,
        ends: &mut E,
        to: UserVa,
        base: Word,
        [random_at, platform_at, path_at]: [UserVa; 3],
    ) -> Result<(), E::Error> {
        let (mut headers, count) = self.program.headers();
        if wrong!(NoProgramHeaders) {
            headers = None;
        }
        let entries: [_; ENTRIES] = [
            // A program whose headers aren't in memory is told 0.
            (AuxKey::PHDR, headers.map_or(Word::ZERO, Word::from)),
            (AuxKey::PHENT, Word(size_of::<Segment>() as u64)),
            (AuxKey::PHNUM, Word(count.into())),
            (AuxKey::PAGESZ, Word(PAGE as u64)),
            (AuxKey::BASE, base),
            (AuxKey::FLAGS, Word::ZERO),
            (AuxKey::ENTRY, self.program.entry.into()),
            (AuxKey::UID, ROOT),
            (AuxKey::EUID, ROOT),
            (AuxKey::GID, ROOT),
            (AuxKey::EGID, ROOT),
            (AuxKey::SECURE, Word::ZERO),
            (AuxKey::CLKTCK, CLOCK_TICKS),
            (AuxKey::RANDOM, random_at.into()),
            (AuxKey::EXECFN, path_at.into()),
            (AuxKey::PLATFORM, platform_at.into()),
            (AuxKey::MINSIGSTKSZ, self.min_sig_stack),
            (AuxKey::NULL, Word::ZERO),
        ];
        put_record(ends, to, entries.map(|(key, value)| Aux { key, value }))
    }
}
const ENTRIES: usize = 18;
/// How many zeros are behind the last string. So the stack ends with them, at the end of a page.
pub const BEHIND: usize = 8;

/// Goes down from the end. All of it is in the user half, so no difference can be too small. It may be the end of the user
/// half itself, which no [`UserVa`] is.
struct End(u64);
impl End {
    /// Bare: a count of bytes.
    fn down(&mut self, len: usize) -> UserVa {
        self.0 = self.0.saturating_sub(len as u64);
        must(UserVa::new(self.0), IN_THE_USER_HALF)
    }
}
const IN_THE_USER_HALF: &str = "a first stack is in the user half";
/// Bare: a count of bytes.
fn after(at: UserVa, len: usize) -> UserVa {
    let sum = at.get().saturating_add(len as u64);
    must(UserVa::new(sum), IN_THE_USER_HALF)
}
fn put_record<E: Ends>(
    ends: &mut E,
    to: UserVa,
    what: impl carrick_wire::Record,
) -> Result<(), E::Error> {
    sent(what, |piece| ends.put(to, piece))
}
/// Never a part of its caller either: its piece is as large as the one for the strings.
///
/// Bare: bytes for the program's memory, where all of this ends.
#[inline(never)]
fn put_bytes<E: Ends>(ends: &mut E, to: UserVa, bytes: &[u8]) -> Result<(), E::Error> {
    let mut piece = [0; PIECE];
    let mut at = to;
    for part in bytes.chunks(PIECE) {
        let copy = must(piece.get_mut(..part.len()), SHORT);
        copy.copy_from_slice(part);
        ends.put(at, &Racy::of(copy))?;
        if part.len() == PIECE {
            at = after(at, PIECE)
        }
    }
    Ok(())
}

/// Where each string is, in the order in which they lie: a list for the arguments, one for the environment, and a zero
/// behind each. They are written a few at a time.
struct Lists {
    /// Where the first of `all` goes.
    to: UserVa,
    all: [Word; Lists::AT_ONCE],
    /// Bare: how many of them there are.
    used: usize,
    /// Bare: how many arguments are still to come.
    args: usize,
    /// Bare: how many strings of the environment are still to come.
    env: usize,
}
impl Lists {
    const AT_ONCE: usize = 32;
    fn new(to: UserVa, told: Told) -> Lists {
        Lists {
            to,
            all: [Word::ZERO; Lists::AT_ONCE],
            used: 0,
            args: told.args,
            env: told.env,
        }
    }
    /// Those that begin in `bytes`, which are for `at`. `begins` says whether a string begins with the next byte.
    ///
    /// Bare: `bytes` are a piece of the strings.
    fn find<E: Ends>(
        &mut self,
        ends: &mut E,
        at: UserVa,
        bytes: &[u8],
        begins: &mut bool,
    ) -> Result<(), E::Error> {
        let mut rest = at.get();
        for part in bytes.split_inclusive(|byte| *byte == 0) {
            if *begins {
                self.string(ends, Word(rest))?;
            }
            *begins = part.last() == Some(&0);
            rest = rest.saturating_add(part.len() as u64);
        }
        Ok(())
    }
    /// The next one is there. If a program has made more of them meanwhile, nobody hears of those.
    fn string<E: Ends>(&mut self, ends: &mut E, at: Word) -> Result<(), E::Error> {
        if self.args > 0 {
            self.args = self.args.saturating_sub(1);
            self.push(ends, at)?;
            if self.args == 0 {
                self.push(ends, Word::ZERO)?;
                if self.env == 0 {
                    self.push(ends, Word::ZERO)?
                }
            }
        } else if self.env > 0 {
            self.env = self.env.saturating_sub(1);
            self.push(ends, at)?;
            if self.env == 0 {
                self.push(ends, Word::ZERO)?
            }
        }
        Ok(())
    }
    /// If a program has made fewer of them meanwhile, the missing ones are all where the last piece was.
    fn finish<E: Ends>(&mut self, ends: &mut E, last: UserVa) -> Result<(), E::Error> {
        while self.args > 0 || self.env > 0 {
            self.string(ends, last.into())?
        }
        self.flush(ends)
    }
    fn push<E: Ends>(&mut self, ends: &mut E, word: Word) -> Result<(), E::Error> {
        if self.used == Lists::AT_ONCE {
            self.flush(ends)?;
        }
        if let Some(place) = self.all.get_mut(self.used) {
            *place = word;
            self.used = self.used.saturating_add(1)
        }
        Ok(())
    }
    fn flush<E: Ends>(&mut self, ends: &mut E) -> Result<(), E::Error> {
        let len = self.used.saturating_mul(size_of::<Word>());
        self.used = 0;
        if len == 0 {
            return Ok(());
        }
        let to = self.to;
        sent_from(&mut self.all, |all| {
            ends.put(to, &must(all.part(0, len), "no more than there are"))
        })?;
        self.to = after(self.to, len);
        Ok(())
    }
}
