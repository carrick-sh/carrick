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
    fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or(Path::new(""))
    }
    /// Its old name is free from then on, and may be somebody else's a moment later. So it forgets that at once.
    fn gets_its_name(mut self, to: &Path) -> Result<(), Error> {
        fs::rename(self.path(), to).map_err(disk("rename", self.path()))?;
        self.0 = None;
        Ok(())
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

/// Writes a file, and looks at every byte on its way. It gets its name if it's as long as it should be and has the
/// digest that it should have. The power may go at any moment: a file that has its name is on the disk.
///
/// `failed` says what it means when no more bytes come.
pub(crate) fn write(
    folder: &Path,
    whole: &Whole<'_>,
    from: &mut dyn Read,
    failed: &dyn Fn(std::io::Error) -> Error,
    watch: Watch<'_>,
) -> Result<(), Error> {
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
    partial.gets_its_name(to)?;
    if let Some(folder) = to.parent() {
        sync(folder)?;
    }
    go_on(watch, Step::Kept(what))
}

/// The names in a folder are on the disk after this.
pub(crate) fn sync(folder: &Path) -> Result<(), Error> {
    let open = File::open(folder).and_then(|folder| folder.sync_all());
    open.map_err(disk("write", folder))
}
