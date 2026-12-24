//! What the host hands over to start a program: where it is, where it begins, its features, its arguments and its environment.
//! The program itself is in the image that comes with the launch.
use crate::{Features, features::FeatureWord};
use carrick_wire::{Cursor, Writer, index, must, record, wrong};
use core::{ffi::CStr, iter};

record! {
    /// Then come the program's path, its folder, the arguments and the environment, each with its zero. Nothing follows those.
    ///
    /// Bare: `args` and `env` are counts, as the host has written them.
    struct Head {
        args: u32,
        env: u32,
        features: FeatureWord,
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

/// Which program a launch starts, and what that finds around it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct First<'a> {
    /// As `execve` would get it. Without a slash it's looked for in the environment's `PATH`.
    pub path: &'a CStr,
    /// An absolute path. The program begins there.
    pub folder: &'a CStr,
    /// What the program and its children have of Linux.
    pub features: Features,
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
    pub fn len(
        first: &First<'_>,
        args: &[&CStr],
        env: &[&CStr],
    ) -> Option<usize> {
        let strings = [&first.path, &first.folder].into_iter();
        let strings = strings.chain(args).chain(env);
        let mut lens = strings.map(|text| text.to_bytes_with_nul().len());
        lens.try_fold(size_of::<Head>(), usize::checked_add)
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
            features: first.features.into(),
        })?;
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
