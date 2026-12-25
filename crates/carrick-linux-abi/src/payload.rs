//! What the host hands over to start a program: where it is, where it begins, its features, its arguments, its environment,
//! and the files that it and its children can run. The first of those is the program itself, until 3.6 of
//! `docs/design/SLICE3.md` finds it in the image. Then the files go.
use crate::{Features, features::FeatureWord};
use carrick_wire::{Cursor, Writer, index, must, record, wrong};
use core::{ffi::CStr, iter};

record! {
    /// Then come the program's path, its folder, the arguments and the environment, each with its zero, and then the files.
    /// Nothing follows those.
    ///
    /// Bare: `args`, `env` and `files` are counts, as the host has written them.
    struct Head {
        args: u32,
        env: u32,
        features: FeatureWord,
        files: u64,
    }
}
record! {
    /// Then come the file's path, with its zero, and its bytes.
    ///
    /// Bare: `len` is a count of bytes, as the host has written it.
    struct FileHead {
        may: May,
        len: u64,
    }
}
record! {
    /// What anybody may do with a file.
    struct May(u64);
}
impl May {
    const READ: May = May(0);
    const RUN: May = May(1);
}

/// A file that comes with a launch. Slice 3 has images, and then there are no such files any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File<'a> {
    /// A program finds it only by exactly this. Nobody finds one without a name.
    pub path: &'a CStr,
    /// May anybody run it? If not, `execve` says EACCES.
    pub runs: bool,
    /// Nobody has looked at them: that's for [`Program::parse`](crate::Program::parse).
    ///
    /// Bare: a whole file.
    pub bytes: &'a [u8],
}
impl<'a> File<'a> {
    /// A program that starts, and that nobody can start again.
    ///
    /// Bare: a whole file, which nobody has looked at yet.
    pub fn unnamed(bytes: &'a [u8]) -> File<'a> {
        File {
            path: c"",
            runs: true,
            bytes,
        }
    }
    fn read(at: &mut Cursor<'a>) -> Option<File<'a>> {
        let head: FileHead = at.take()?;
        let runs = match head.may {
            May::RUN => true,
            May::READ => false,
            _ => return None,
        };
        let path = at.text()?;
        let bytes = at.bytes(index(head.len))?;
        Some(File { path, runs, bytes })
    }
    /// Bare: a count of bytes.
    fn len(&self) -> Option<usize> {
        let path = self.path.to_bytes_with_nul().len();
        let front = size_of::<FileHead>().checked_add(path)?;
        front.checked_add(self.bytes.len())
    }
    fn write(&self, to: &mut Writer<'_>) -> Option<()> {
        to.put(&FileHead {
            may: if self.runs { May::RUN } else { May::READ },
            len: self.bytes.len().try_into().ok()?,
        })?;
        to.text(self.path)?;
        to.bytes(self.bytes)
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
    /// As `execve` would get it. Without a slash it's looked for in the environment's `PATH`. Nobody reads it before 3.6.
    pub path: &'a CStr,
    /// An absolute path. The program begins there. Nobody reads it before 3.6.
    pub folder: &'a CStr,
    /// What the program and its children have of Linux.
    pub features: Features,
}
impl First<'static> {
    /// For a program that comes with the launch, and has no image.
    pub fn brought(features: Features) -> Self {
        First {
            path: c"",
            folder: c"/",
            features,
        }
    }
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
    /// The one that starts.
    pub program: File<'a>,
    /// At the first file. All of them are good.
    files: Cursor<'a>,
}
impl<'a> Payload<'a> {
    /// `None` if anything is missing or left over, if there is no program, or if no [`Features`] are like that. Every
    /// number may be wrong, and that costs no more than to look through `from` once.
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
        let files = at;
        let others = head.files.checked_sub(1)?;
        let program = File::read(&mut at)?;
        // Each has a head, so this ends too.
        for _ in 0..others {
            File::read(&mut at)?;
        }
        let all = at.is_empty() || wrong!(LeftOverPasses);
        all.then_some(Payload {
            texts,
            args: head.args,
            env: head.env,
            features,
            program,
            files,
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
    /// All that came, the program too.
    pub fn files(&self) -> impl Iterator<Item = File<'a>> + use<'a> {
        let mut at = self.files;
        iter::from_fn(move || {
            (!at.is_empty()).then(|| must(File::read(&mut at), "`read` has looked at each"))
        })
    }
    /// How many bytes [`write`](Payload::write) needs. `None` if there is no such number. It doesn't look at
    /// how many strings there are, and `write` does.
    ///
    /// Bare: a count of bytes.
    pub fn len(
        first: &First<'_>,
        args: &[&CStr],
        env: &[&CStr],
        files: &[File<'_>],
    ) -> Option<usize> {
        let strings = [&first.path, &first.folder].into_iter();
        let strings = strings.chain(args).chain(env);
        let strings = strings.map(|text| Some(text.to_bytes_with_nul().len()));
        let mut lens = strings.chain(files.iter().map(File::len));
        lens.try_fold(size_of::<Head>(), |all, len| all.checked_add(len?))
    }
    /// The first of `files` is the program. Returns how much it has written. `None` if there's no room for all of it, or
    /// no payload can hold that much.
    ///
    /// Bare: room for the payload's bytes, and a count of them.
    pub fn write(
        first: &First<'_>,
        args: &[&CStr],
        env: &[&CStr],
        files: &[File<'_>],
        into: &mut [u8],
    ) -> Option<usize> {
        let mut to = Writer::new(into);
        to.put(&Head {
            args: args.len().try_into().ok()?,
            env: env.len().try_into().ok()?,
            features: first.features.into(),
            files: files.len().try_into().ok()?,
        })?;
        to.text(first.path)?;
        to.text(first.folder)?;
        for text in args.iter().chain(env) {
            to.text(text)?;
        }
        for file in files {
            file.write(&mut to)?;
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
