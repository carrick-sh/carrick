//! Trees in memory that lie over an image.
use carrick_linux_abi::{LONGEST_PATH, MOST_MOUNTS, MountAt, Programs, TreeLimit};
use carrick_wire::wrong;
use std::{error::Error, ffi::CString, fmt, num::NonZeroU64};

/// So many bytes, and never none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Size(NonZeroU64);
impl Size {
    /// So many bytes.
    ///
    /// # Errors
    /// [`BadSize`] for 0. Linux takes that for "no limit", and here [`Memory::without_limit`] says so.
    pub fn bytes(n: u64) -> Result<Size, BadSize> {
        NonZeroU64::new(n).map(Size).ok_or(BadSize)
    }
    /// So many MiB.
    ///
    /// # Errors
    /// [`BadSize`] for 0, and for more than 2⁶⁴ bytes.
    pub fn mib(n: u64) -> Result<Size, BadSize> {
        Size::bytes(n.checked_mul(1 << 20).ok_or(BadSize)?)
    }
}
/// Nothing can have that [`Size`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadSize;
impl fmt::Display for BadSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a size is at least one byte, and less than 2⁶⁴")
    }
}
impl Error for BadSize {}

/// A tree of files in the machine's memory: a tmpfs. It's empty when the container starts, and goes with it.
///
/// **Whoever makes one says whether it has a limit.** What is in it counts as the container's memory, and stays when the program that wrote it has
/// ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Memory {
    limit: Option<Size>,
    programs: Programs,
}
impl Memory {
    /// No more than this fits. A write past it hears "no space left on device".
    #[must_use]
    pub const fn with_limit(most: Size) -> Memory {
        Memory {
            limit: Some(most),
            programs: Programs::NeverRun,
        }
    }
    /// As much as the container can get at all.
    #[must_use]
    pub const fn without_limit() -> Memory {
        Memory {
            limit: None,
            programs: Programs::NeverRun,
        }
    }
    /// Programs may run from there. Without this, `execve` says "permission denied", and so does `mmap` of a file there that is to be run.
    ///
    /// That's how Docker's `--tmpfs` has it too. Such a folder is mostly for what a program writes while it runs, and what comes in that way is then
    /// no program by accident. A folder in which something is built needs this.
    #[must_use]
    pub const fn may_run(self) -> Memory {
        Memory {
            programs: Programs::MayRun,
            ..self
        }
    }
}
/// A [`Memory`], and where it lies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    /// An absolute path. A link in it is followed, inside of the container.
    pub path: Vec<u8>,
    /// What is there.
    pub tree: Memory,
}

/// Why nobody can [mount](crate::Container::mount) something there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BadMount {
    /// It doesn't begin with a `/`.
    NotAbsolute,
    /// There is a `..` in it.
    HasDots,
    /// There is a zero in it. For Linux it would end there.
    HasZero,
    /// It has more than 4,095 bytes.
    TooLong,
    /// The root, `/dev`, and `/proc` with all below it belong to the container itself. `/dev/shm` may have a tree of yours.
    Reserved,
    /// Another mount has the same path. Docker takes the last one, and never says so.
    Twice,
    /// There are more than [`MOST_MOUNTS`](carrick_linux_abi::MOST_MOUNTS).
    TooMany,
}
impl fmt::Display for BadMount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BadMount::NotAbsolute => "it's no absolute path",
            BadMount::HasDots => "it has a `..` in it",
            BadMount::HasZero => "it has a zero in it",
            BadMount::TooLong => "it's too long",
            BadMount::Reserved => "that place belongs to the container itself",
            BadMount::Twice => "another mount has the same path",
            BadMount::TooMany => "there are too many mounts",
        })
    }
}

/// The names of a path, without `.` and without what is between two slashes.
///
/// Bare: a path as somebody gave it.
fn names(path: &[u8]) -> Result<Vec<&[u8]>, BadMount> {
    if !path.starts_with(b"/") {
        return Err(BadMount::NotAbsolute);
    }
    if path.contains(&0) {
        return Err(BadMount::HasZero);
    }
    let all: Vec<_> = (path.split(|byte| *byte == b'/'))
        .filter(|name| !name.is_empty() && *name != b".")
        .collect();
    if all.contains(&&b".."[..]) {
        return Err(BadMount::HasDots);
    }
    match all[..] {
        [] | [b"proc", ..] | [b"dev"] if !wrong!(AnyPlaceIsFree) => Err(BadMount::Reserved),
        _ => Ok(all),
    }
}
/// A mount's place as the kernel gets it.
pub(crate) struct Placed<'a> {
    names: Vec<&'a [u8]>,
    path: CString,
    tree: Memory,
}
fn placed(one: &Mount) -> Result<Placed<'_>, BadMount> {
    let names = names(&one.path)?;
    let text = [&b"/"[..], &names.join(&b'/')].concat();
    if text.len() >= LONGEST_PATH {
        return Err(BadMount::TooLong);
    }
    Ok(Placed {
        names,
        path: CString::new(text).or(Err(BadMount::HasZero))?,
        tree: one.tree,
    })
}
impl Placed<'_> {
    pub(crate) fn told(&self) -> MountAt<'_> {
        MountAt {
            path: &self.path,
            limit: self.tree.limit.map(|Size(most)| TreeLimit(most)),
            programs: self.tree.programs,
        }
    }
}
/// What is in another one comes after that, in whatever order somebody has said them: `/a` never covers `/a/b`.
pub(crate) fn in_order(all: &[Mount]) -> Result<Vec<Placed<'_>>, (&Mount, BadMount)> {
    if let Some(one) = all.get(MOST_MOUNTS) {
        return Err((one, BadMount::TooMany));
    }
    let mut placed: Vec<Placed<'_>> = Vec::new();
    for one in all {
        let its = self::placed(one).map_err(|why| (one, why))?;
        if placed.iter().any(|other| other.path == its.path) && !wrong!(TheLastMountWins) {
            return Err((one, BadMount::Twice));
        }
        placed.push(its)
    }
    if !wrong!(AsSomebodySaysThem) {
        placed.sort_by_key(|one| one.names.len())
    }
    Ok(placed)
}
