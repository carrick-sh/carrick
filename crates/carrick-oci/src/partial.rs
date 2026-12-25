//! The one way that a file gets into the store. It has its name only once it is whole.
use crate::{Digest, Error, Step, Watch, What, digest::Hash, go_on, store::disk};
use carrick_wire::wrong;
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

/// So much is in memory at a time.
const PIECE: usize = 64 << 10;

/// What a file will be once all of it is there.
pub(crate) struct Whole<'a> {
    pub(crate) what: What<'a>,
    pub(crate) digest: &'a Digest,
    pub(crate) size: u64,
    /// Its place in the store.
    pub(crate) to: &'a Path,
}

/// Is this what a [`Partial`]'s file is called? Whatever has another name isn't ours to delete.
pub(crate) fn is_ours(name: &str) -> bool {
    name.split_once('.')
        .is_some_and(|(hex, n)| Digest::from_hex(hex).is_some() && n.parse::<u64>().is_ok())
}

/// A file without its name yet, and where it is. If nobody gives it one, it goes.
struct Partial(Option<PathBuf>);

impl Partial {
    /// An empty one. Two pulls may write the same blob at once, and one that was killed may have left something. So
    /// it takes the first number that nobody has.
    fn new(folder: &Path, digest: &Digest) -> Result<(Partial, File), Error> {
        let mut n = 0u64;
        loop {
            let path = folder.join(format!("{}.{n}", digest.hex()));
            let file = if wrong!(TwoWriteOneFile) {
                File::create(&path)
            } else {
                File::create_new(&path)
            };
            match file {
                Ok(file) => return Ok((Partial(Some(path)), file)),
                Err(why) if why.kind() == ErrorKind::AlreadyExists => n = n.saturating_add(1),
                Err(why) => return Err(disk("make", &path)(why)),
            }
        }
    }
    /// An empty one at this place, where nobody else may be now. So whatever is there has been left by somebody who was
    /// killed, and it goes first.
    fn alone(mut path: PathBuf) -> Result<(Partial, File), Error> {
        if wrong!(HalvesPileUp) {
            path.set_extension(std::process::id().to_string());
        }
        if let Err(why) = fs::remove_file(&path)
            && why.kind() != ErrorKind::NotFound
        {
            return Err(disk("delete", &path)(why));
        }
        let file = File::create_new(&path).map_err(disk("make", &path))?;
        Ok((Partial(Some(path)), file))
    }
    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or(Path::new(""))
    }
}

impl Drop for Partial {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "if it can't be deleted now, the next clean-up tries again"
    )]
    fn drop(&mut self) {
        if let Some(path) = &self.0
            && !wrong!(LeavesHalves)
        {
            let _ = fs::remove_file(path);
        }
    }
}

/// A file that is on the disk, and is what it should be. Only its name is missing.
pub(crate) struct Checked<'a> {
    partial: Partial,
    to: &'a Path,
}

impl Checked<'_> {
    /// The power may go at any moment: whoever sees the name after that finds the whole file. The name itself is on the
    /// disk after a [`sync`] of its folder.
    pub(crate) fn gets_its_name(mut self) -> Result<(), Error> {
        let path = self.partial.path();
        fs::rename(path, self.to).map_err(disk("rename", path))?;
        // From now on that is free, and may be somebody else's a moment later.
        self.partial.0 = None;
        Ok(())
    }
}

/// Writes a file, and looks at every byte on its way: is it as long as it should be, and does it have the digest that
/// it should have?
///
/// `failed` says what it means when no more bytes come.
pub(crate) fn write<'a>(
    folder: &Path,
    whole: &Whole<'a>,
    from: &mut dyn Read,
    failed: &dyn Fn(std::io::Error) -> Error,
    watch: Watch<'_>,
) -> Result<Checked<'a>, Error> {
    let &Whole {
        what,
        digest,
        size,
        to,
    } = whole;
    let mut kept;
    let from: &mut dyn Read = if wrong!(HeldInMemory) {
        let mut all = Vec::new();
        from.read_to_end(&mut all).map_err(failed)?;
        kept = std::io::Cursor::new(all);
        &mut kept
    } else {
        from
    };
    let (partial, mut file) = if wrong!(NamedAtOnce) {
        let file = File::create(to).map_err(disk("make", to))?;
        (Partial(Some(to.into())), file)
    } else {
        Partial::new(folder, digest)?
    };
    go_on(watch, Step::Begins { what, size })?;
    let mut from = BufReader::with_capacity(PIECE, from);
    let (mut hash, mut bytes) = (Hash::default(), 0u64);
    loop {
        let some = match from.fill_buf() {
            Ok([]) => break,
            Ok(some) => some,
            Err(why) if why.kind() == ErrorKind::Interrupted => continue,
            // Something came, and it's no piece yet. Whoever watches may have waited long enough.
            Err(why) if why.kind() == ErrorKind::WouldBlock => {
                go_on(watch, Step::Has { what, bytes, size })?;
                continue;
            }
            // The other side is gone. What came is either enough or not.
            Err(why) if why.kind() == ErrorKind::UnexpectedEof => break,
            Err(why) => return Err(failed(why)),
        };
        let n = some.len();
        bytes = bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if bytes > size && !wrong!(MoreThanItSaid) {
            let blob = digest.clone();
            return Err(Error::TooLong { blob, size });
        }
        hash.add(some);
        file.write_all(some)
            .map_err(disk("write", partial.path()))?;
        from.consume(n);
        go_on(watch, Step::Has { what, bytes, size })?;
    }
    if bytes < size && !wrong!(LessThanItSaid) {
        let blob = digest.clone();
        return Err(Error::TooShort {
            blob,
            got: bytes,
            size,
        });
    }
    let got = hash.digest();
    if got != *digest && !wrong!(AnyDigestWillDo) {
        let wanted = digest.clone();
        return Err(Error::WrongDigest { wanted, got });
    }
    file.sync_all().map_err(disk("write", partial.path()))?;
    go_on(watch, Step::Checked(what))?;
    Ok(Checked { partial, to })
}

/// A file that nobody knows anything about before it's there. Nobody may write to it once it has its name.
///
/// It's at `half` until then, and only one at a time may make it. `fill` gets it empty, and hears where it is.
pub(crate) fn make<'a>(
    half: PathBuf,
    to: &'a Path,
    fill: impl FnOnce(&mut File, &Path) -> Result<(), Error>,
) -> Result<Checked<'a>, Error> {
    let (partial, mut file) = if wrong!(HalfAPackHasAName) {
        let file = File::create(to).map_err(disk("make", to))?;
        (Partial(Some(to.into())), file)
    } else {
        Partial::alone(half)?
    };
    fill(&mut file, partial.path())?;
    let done = file.metadata().and_then(|it| {
        let mut rights = it.permissions();
        rights.set_readonly(true);
        file.set_permissions(rights)
    });
    let done = done.and_then(|()| file.sync_all());
    done.map_err(disk("write", partial.path()))?;
    Ok(Checked { partial, to })
}

/// The names in a folder are on the disk after this.
pub(crate) fn sync(folder: &Path) -> Result<(), Error> {
    let open = File::open(folder).and_then(|folder| folder.sync_all());
    open.map_err(disk("write", folder))
}

/// Makes a folder, and those above it that aren't there yet. All of them are on the disk after this.
pub(crate) fn make_folder(folder: &Path) -> Result<(), Error> {
    if folder.is_dir() {
        return Ok(());
    }
    // `a` has nothing above it in its own words.
    let above = folder.parent().filter(|it| !it.as_os_str().is_empty());
    let above = above.unwrap_or(Path::new("."));
    make_folder(above)?;
    match fs::create_dir(folder) {
        // Somebody else was quicker.
        Err(why) if why.kind() == ErrorKind::AlreadyExists && folder.is_dir() => {}
        made => made.map_err(disk("make the folder", folder))?,
    }
    sync(above)
}
