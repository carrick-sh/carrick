//! What the host hands over to start a program: where it is, where it begins, its features, its arguments and its environment.
//! The program itself is in the image that comes with the launch.
use crate::{Features, features::FeatureWord};
use carrick_wire::{Cursor, Writer, index, must, record, wrong};
use core::{ffi::CStr, iter, num::NonZeroU64};

record! {
    /// Then come the [mounts](MountHead), and then the program's path, its folder, the arguments and the environment, each with its zero. Nothing
    /// follows those.
    ///
    /// Bare: `args`, `env` and `mounts` are counts, and `mounts_len` is one of bytes, as the host has written them. `root_stays` is 1 if nobody may
    /// change the root, and 0 if programs may.
    struct Head {
        args: u32,
        env: u32,
        features: FeatureWord,
        mounts: u32,
        mounts_len: u32,
        root_stays: u64,
    }
}
record! {
    /// A tree in memory, and then its path with a zero.
    ///
    /// Bare: `limit` is a count of bytes, or 0 for none. `runs` is 1 if programs may run from there, and 0 if not.
    struct MountHead {
        limit: u64,
        runs: u64,
    }
}
/// How much may be in a tree in memory. It's never 0: for Linux that would mean no limit at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TreeLimit(pub NonZeroU64);
/// Whether programs may run from a mount: mount(2), `MS_NOEXEC`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Programs {
    MayRun,
    NeverRun,
}
/// An empty tree in memory that is there from the beginning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountAt<'a> {
    /// An absolute path. A link in it is followed.
    pub path: &'a CStr,
    pub limit: Option<TreeLimit>,
    pub programs: Programs,
}
impl<'a> MountAt<'a> {
    fn take(at: &mut Cursor<'a>) -> Option<MountAt<'a>> {
        let MountHead { limit, runs } = at.take()?;
        let programs = match runs {
            0 => Programs::NeverRun,
            1 => Programs::MayRun,
            _ => return None,
        };
        Some(MountAt {
            path: at.text()?,
            limit: NonZeroU64::new(limit).map(TreeLimit),
            programs,
        })
    }
}
/// So many [`MountAt`]s may a launch have. The kernel's table has room for these, the root, and what each container gets.
pub const MOST_MOUNTS: usize = 60;
/// All mounts of a launch, in the order in which they are made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MountList<'a> {
    /// Bare: as they are in the payload.
    its: &'a [u8],
    /// Bare: a count, as the payload has it.
    count: u32,
}
impl<'a> MountList<'a> {
    pub fn iter(&self) -> impl Iterator<Item = MountAt<'a>> + use<'a> {
        let mut at = Cursor::new(self.its);
        iter::from_fn(move || MountAt::take(&mut at))
    }
    /// How many bytes [`write`](MountList::write) needs. `None` if there is no such number.
    ///
    /// Bare: a count of bytes.
    pub fn len(all: &[MountAt<'_>]) -> Option<usize> {
        let mut lens = all.iter().map(|one| one.path.to_bytes_with_nul().len());
        lens.try_fold(0usize, |all, path| {
            all.checked_add(size_of::<MountHead>())?.checked_add(path)
        })
    }
    /// `None` if there is no room for all of them, or too much of it, or if there are too many.
    ///
    /// Bare: room for their bytes.
    pub fn write(all: &[MountAt<'_>], into: &'a mut [u8]) -> Option<MountList<'a>> {
        if all.len() > MOST_MOUNTS || MountList::len(all)? != into.len() {
            return None;
        }
        let mut to = Writer::new(into);
        for one in all {
            to.put(&MountHead {
                limit: one.limit.map_or(0, |TreeLimit(limit)| limit.get()),
                runs: (one.programs == Programs::MayRun).into(),
            })?;
            to.text(one.path)?;
        }
        Some(MountList {
            count: all.len().try_into().ok()?,
            its: into,
        })
    }
    fn take(at: &mut Cursor<'a>, head: &Head) -> Option<MountList<'a>> {
        if places(head.mounts) > MOST_MOUNTS {
            return None;
        }
        let its = at.bytes(places(head.mounts_len))?;
        let mut each = Cursor::new(its);
        // Each has some bytes, so this ends with them, whatever the number says.
        for _ in 0..head.mounts {
            MountAt::take(&mut each)?;
        }
        let count = head.mounts;
        each.is_empty().then_some(MountList { its, count })
    }
}
/// How many strings a program gets as it starts, and how long they are together, each with its zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Told {
    /// Bare: a count of strings.
    pub args: usize,
    /// Bare: a count of strings.
    pub env: usize,
    /// Bare: a count of bytes.
    pub bytes: usize,
}

/// What programs may do with a container's root. It never changes the image, whatever they may.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RootIs {
    /// They make, write and remove files there, and only this container sees that.
    #[default]
    Writable,
    /// It stays as the image is. Whoever wants to change it hears EROFS. Docker calls it `--read-only`.
    ReadOnly,
}
/// Which program a launch starts, and what that finds around it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct First<'a> {
    /// As `execve` would get it. Without a slash it's looked for in the environment's `PATH`.
    pub path: &'a CStr,
    /// An absolute path. The program begins there.
    pub folder: &'a CStr,
    /// What the program and its children have of Linux.
    pub features: Features,
    pub root: RootIs,
    /// What lies over the image.
    pub mounts: MountList<'a>,
}
/// One definition for both sides. Two payloads that say the same have the same bytes.
///
/// Bare: `args` and `env` are counts of strings. `texts` has all of them, one behind the other, and the program's path and its
/// folder before them.
#[derive(Clone, Copy, Debug)]
pub struct Payload<'a> {
    texts: &'a [u8],
    args: u32,
    env: u32,
    features: Features,
    root: RootIs,
    mounts: MountList<'a>,
}
impl<'a> Payload<'a> {
    /// `None` if anything is missing or left over, or if no [`Features`] are like that. Every number may be wrong, and that
    /// costs no more than to look through `from` once.
    ///
    /// Bare: the host's bytes, and this makes the type of them.
    pub fn read(from: &'a [u8]) -> Option<Payload<'a>> {
        let mut at = Cursor::new(from);
        let head: Head = at.take()?;
        let features = head.features.features()?;
        let root = match head.root_stays {
            0 => RootIs::Writable,
            1 => RootIs::ReadOnly,
            _ => return None,
        };
        let mounts = MountList::take(&mut at, &head)?;
        let mut texts = at;
        path_and_folder(&mut at)?;
        // Each has a byte at least, so this ends with `from`, whatever the numbers say.
        for _ in (0..head.args).chain(0..head.env) {
            at.text()?;
        }
        let len = texts.rest().len().checked_sub(at.rest().len())?;
        let texts = texts.bytes(len)?;
        let all = at.is_empty() || wrong!(LeftOverPasses);
        all.then_some(Payload {
            texts,
            args: head.args,
            env: head.env,
            features,
            root,
            mounts,
        })
    }
    /// Which program it is, and what that finds around it.
    pub fn first(&self) -> First<'a> {
        let [path, folder] = self.split().0;
        First {
            path,
            folder: if wrong!(TheFolderGetsLost) {
                c"/"
            } else {
                folder
            },
            features: self.features,
            root: if wrong!(EveryRootIsWritable) {
                RootIs::Writable
            } else {
                self.root
            },
            mounts: self.mounts,
        }
    }
    /// The path and the folder, and then all others. They aren't kept apart, because a payload lies on small kernel stacks.
    fn split(&self) -> ([&'a CStr; 2], Cursor<'a>) {
        let mut at = Cursor::new(self.texts);
        let both = must(path_and_folder(&mut at), "`read` has looked at both");
        (both, at)
    }
    /// The arguments and the environment.
    pub fn told(&self) -> Told {
        Told {
            args: places(self.args),
            env: places(self.env),
            bytes: self.strings().len(),
        }
    }
    /// All of them, one behind the other, each with its zero.
    ///
    /// Bare: what a program finds on its stack, as it is.
    pub fn strings(&self) -> &'a [u8] {
        self.split().1.rest()
    }
    pub fn args(&self) -> impl Iterator<Item = &'a CStr> + use<'a> {
        self.texts().take(places(self.args))
    }
    pub fn env(&self) -> impl Iterator<Item = &'a CStr> + use<'a> {
        self.texts().skip(places(self.args))
    }
    fn texts(&self) -> impl Iterator<Item = &'a CStr> + use<'a> {
        let mut at = self.split().1;
        iter::from_fn(move || at.text())
    }
    /// How many bytes [`write`](Payload::write) needs. `None` if there is no such number. It doesn't look at
    /// how many strings there are, and `write` does.
    ///
    /// Bare: a count of bytes.
    pub fn len(first: &First<'_>, args: &[&CStr], env: &[&CStr]) -> Option<usize> {
        let strings = [&first.path, &first.folder].into_iter();
        let strings = strings.chain(args).chain(env);
        let mut lens = strings.map(|text| text.to_bytes_with_nul().len());
        let begin = size_of::<Head>().checked_add(first.mounts.its.len())?;
        lens.try_fold(begin, usize::checked_add)
    }
    /// Returns how much it has written. `None` if there's no room for all of it, or no payload can hold that much.
    ///
    /// Bare: room for the payload's bytes, and a count of them.
    pub fn write(
        first: &First<'_>,
        args: &[&CStr],
        env: &[&CStr],
        into: &mut [u8],
    ) -> Option<usize> {
        let mut to = Writer::new(into);
        to.put(&Head {
            args: args.len().try_into().ok()?,
            env: env.len().try_into().ok()?,
            mounts: first.mounts.count,
            mounts_len: first.mounts.its.len().try_into().ok()?,
            features: first.features.into(),
            root_stays: (first.root == RootIs::ReadOnly).into(),
        })?;
        to.bytes(first.mounts.its)?;
        to.text(first.path)?;
        to.text(first.folder)?;
        for text in args.iter().chain(env) {
            to.text(text)?;
        }
        Some(to.len())
    }
}
fn path_and_folder<'a>(at: &mut Cursor<'a>) -> Option<[&'a CStr; 2]> {
    Some([at.text()?, at.text()?])
}
/// Bare: the same count, for an iterator.
fn places(n: u32) -> usize {
    index(n.into())
}
