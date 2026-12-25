//! All files of an image in one file, which a machine maps.
//!
//! The store keeps it in a folder of its own, `packed`. It's called after the digest of the image's manifest and the
//! version of the format. So an image that somebody pulls again is still packed, and a carrick with another format makes a
//! file of its own. Whoever packs an image has a lock for just that name, and others who want the same one wait for it.
use crate::{
    Attributes, Digest, Error, Image, Kind, Settings, Step, Tree, TreeLimits, Watch, What, go_on,
    lock::{How, Lock},
    partial,
    store::disk,
    tree::{Budget, Contents, FileId, Place, len},
};
use carrick_linux::{About, PackError, Packer, Special, TreePath};
use carrick_wire::{
    image::{MOST, VERSION},
    wrong,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, ErrorKind, Write},
    path::Path,
};

/// What the packed file of this image is called in its folder.
pub(crate) fn name(id: &Digest) -> String {
    format!("{}.{VERSION}", id.hex())
}
/// And the lock of whoever makes it.
fn lock_name(id: &Digest) -> String {
    format!("{}.{LOCK}", name(id))
}
const LOCK: &str = "lock";
/// And the file itself, in the folder for what isn't whole yet. Only whoever has the lock uses this name. So whatever
/// has it when the next one comes has been left by somebody who was killed, and can be deleted.
fn half_name(id: &Digest) -> String {
    format!("{}.{HALF}", name(id))
}
const HALF: &str = "half";

/// The parts of a name that we have made: whose it is, and what comes behind the version.
fn parts(file: &str) -> Option<(Digest, Option<&str>)> {
    let (hex, rest) = file.split_once('.')?;
    let id = Digest::from_hex(hex)?;
    let (version, end) = match rest.split_once('.') {
        Some((version, end)) => (version, Some(end)),
        None => (rest, None),
    };
    version.parse::<u32>().ok()?;
    Some((id, end))
}
/// Did we make a file with this name? `None` if not. Else whose it is, and if anybody would open it now.
pub(crate) fn whose(file: &str) -> Option<(Digest, bool)> {
    let (id, end) = parts(file)?;
    let is_used = file == name(&id);
    matches!(end, None | Some(LOCK)).then_some((id, is_used))
}
/// Has somebody begun to pack an image into a file with this name?
pub(crate) fn is_half(file: &str) -> bool {
    parts(file).is_some_and(|(_, end)| end == Some(HALF))
}

impl Image<'_> {
    /// All files of the image, packed into one, and what the image says about how to start its program. This is what a
    /// container starts from.
    ///
    /// ```no_run
    /// # use carrick_linux::Container;
    /// # use carrick_oci::{Image, TreeLimits};
    /// # use std::ops::ControlFlow;
    /// # fn f(image: Image<'_>) -> Result<(), Box<dyn std::error::Error>> {
    /// let packed = image.packed(&TreeLimits::default(), &mut |_| ControlFlow::Continue(()))?;
    /// // This is what `carrick::Machine::run` takes.
    /// let launch = Container::new(packed).command(["echo", "hello"]).launch()?;
    /// # drop(launch);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The store keeps the packed file, so this takes long only once for each image. If somebody else is packing the same
    /// one, this says [`Step::Waits`], and then takes what they have made. [`Store::clean_up`](crate::Store::clean_up)
    /// deletes it when the image has no name any more. A machine that has it can still use it then.
    ///
    /// Whoever is killed while packing leaves a file that can be as large as the packed one. Whoever packs the same image next
    /// deletes it, and so does a clean-up.
    ///
    /// **`limits` are for the work, and for the size.** An image from a stranger could take all of the disk, the memory or the
    /// day while somebody packs it. If it's packed already, none of that is left to do, whoever has done it, and with whatever
    /// limits. So only [`TreeLimits::packed`] counts then. It always holds.
    ///
    /// `watch` can stop it wherever [`Step`] says so. Only the disk has to finish what it has begun.
    pub fn packed(
        &self,
        limits: &TreeLimits,
        watch: Watch<'_>,
    ) -> Result<carrick_linux::Image, Error> {
        let folder = self.store.packed();
        let file = folder.join(name(&self.id));
        let packed = match open(&file)? {
            Some(there) => there,
            None => self.pack(&folder, &file, limits, watch)?,
        };
        let size = packed
            .file()
            .metadata()
            .map_err(disk("look at", &file))?
            .len();
        if size > limits.packed && !wrong!(OnlyThePackerLooksAtTheSize) {
            return Err(too_big(limits));
        }
        Ok(if wrong!(TheSettingsStayBehind) {
            packed
        } else {
            packed.with_settings(settings(self.settings()))
        })
    }

    fn pack(
        &self,
        folder: &Path,
        file: &Path,
        limits: &TreeLimits,
        watch: Watch<'_>,
    ) -> Result<carrick_linux::Image, Error> {
        let how = if wrong!(TwoPackAtOnce) {
            How::Shared
        } else {
            How::Alone
        };
        // Everybody who packs has the lock of all blobs too, together with others. So a clean-up can delete this one.
        let _only_us = Lock::take(&folder.join(lock_name(&self.id)), how, watch)?;
        // Those that we have waited for have made it.
        if !wrong!(TheSecondDoesntLook)
            && let Some(there) = open(file)?
        {
            return Ok(there);
        }
        let what = What::Packed(&self.id);
        let half = self.store.partial().join(half_name(&self.id));
        let whole = partial::make(half, file, |into, path| {
            write(&self.tree(limits, &mut *watch)?, limits, watch, into, path)
        })?;
        go_on(watch, Step::Checked(what))?;
        whole.gets_its_name()?;
        go_on(watch, Step::Kept(what))?;
        let packed = open(file)?;
        packed.ok_or_else(|| Error::Damaged {
            file: file.into(),
            why: "somebody has changed it since we made it".into(),
        })
    }
}

/// The packed file, if there is one that is any good. If its head is damaged, somebody has to make it again. All else in it
/// is checked as programs come to it.
fn open(path: &Path) -> Result<Option<carrick_linux::Image>, Error> {
    let file = match File::open(path) {
        Err(why) if why.kind() == ErrorKind::NotFound => return Ok(None),
        open => open.map_err(disk("open", path))?,
    };
    match carrick_linux::Image::open(file) {
        Ok(image) => Ok(Some(image)),
        Err(PackError::BadImage(_)) if !wrong!(ADamagedPackStays) => Ok(None),
        Err(PackError::Write(why)) => Err(disk("read", path)(why)),
        Err(why) => Err(Error::Unpackable(why)),
    }
}
fn too_big(limits: &TreeLimits) -> Error {
    Error::TooBig {
        what: "the packed image",
        most: limits.packed.min(MOST),
    }
}

fn settings(from: &Settings) -> carrick_linux::Settings {
    let Settings {
        entrypoint,
        command,
        env,
        working_dir,
        user,
        // Nobody asks a program to end yet.
        stop_signal: _,
    } = from;
    let words = |all: &[String]| all.iter().map(|one| one.as_bytes().to_vec()).collect();
    carrick_linux::Settings {
        entry_point: words(entrypoint),
        args: words(command),
        env: words(env),
        folder: working_dir.as_bytes().to_vec(),
        user: user.as_bytes().to_vec(),
    }
}

/// What the packer wants to know, and it has the names for it.
fn about(it: &Attributes) -> About {
    About {
        user: it.user,
        group: it.group,
        mode: it.mode,
        modified: it.modified,
    }
}

/// All paths of an image. The tree has counted each name once, but a path has the names of all folders above it too. Links
/// can lead a layer so deep into a tree that a short name there has a path without end. So these count once more, and
/// whoever waits is asked while somebody goes along them.
struct Paths<'t> {
    budget: Budget,
    /// Whoever waits hears of this one, because the work belongs to no layer. An image without any has no files.
    layer: Option<&'t Digest>,
}
impl<'t> Paths<'t> {
    fn new(tree: &'t Tree<'_>, limits: &TreeLimits) -> Paths<'t> {
        Paths {
            budget: Budget::new(limits.names),
            layer: tree.first_layer(),
        }
    }
    /// The path of one more name, with all that somebody has to remember for it.
    fn has(&mut self, path: &[u8], watch: Watch<'_>) -> Result<(), Error> {
        let taken = self.budget.take(len(path));
        taken.map_err(|_| self.budget.too_many())?;
        self.ask(watch)
    }
    /// Somebody goes along one that is there already. That's only work.
    fn goes_along(&mut self, path: &[u8], watch: Watch<'_>) -> Result<(), Error> {
        let taken = self.budget.take_only(len(path));
        taken.map_err(|_| self.budget.too_many())?;
        self.ask(watch)
    }
    fn ask(&mut self, watch: Watch<'_>) -> Result<(), Error> {
        match self.layer {
            Some(layer) if self.budget.is_long() && !wrong!(NobodyAsksForPaths) => {
                go_on(watch, Step::Unpacks { layer, bytes: 0 })
            }
            _ => Ok(()),
        }
    }
}

/// Packs the tree into this file, which is at `path`.
fn write(
    tree: &Tree<'_>,
    limits: &TreeLimits,
    watch: Watch<'_>,
    into: &mut File,
    path: &Path,
) -> Result<(), Error> {
    // The packer has something of this for each file, so it has to live longer. It comes only when all names are there,
    // because it takes the watch.
    let contents = RefCell::new(None);
    let mut packer = Packer::new();
    let names = Names::new(tree, limits, &mut packer, &mut *watch)?;
    names.files_into(
        &mut packer,
        &contents,
        Paths::new(tree, limits),
        &mut *watch,
    )?;
    *contents.borrow_mut() = Some(tree.contents(watch));

    match packer.write_up_to(limits.packed, into) {
        Ok(()) => {}
        Err(PackError::TooLarge(_)) => return Err(too_big(limits)),
        Err(PackError::Write(why)) => return Err(disk("write", path)(why)),
        // Either the bytes didn't come, and then it's one of ours, or they couldn't go.
        Err(PackError::Contents { why, .. }) => {
            return Err(why.downcast().unwrap_or_else(disk("write", path)));
        }
        Err(why) => return Err(Error::Unpackable(why)),
    }
    // Only at its end does a layer say whether all of it was right.
    if let Some(mut contents) = contents.into_inner() {
        while contents.next()?.is_some() {}
    }
    Ok(())
}

/// The bytes of this file. Those of others may come first, because the packer doesn't want them all: where carrick has a
/// file of its own, the image's has lost its name.
fn copy(from: &RefCell<Option<Contents<'_>>>, id: FileId, into: &mut dyn Write) -> io::Result<()> {
    if let Some(from) = &mut *from.borrow_mut() {
        while let Some(mut file) = from.next().map_err(io::Error::other)? {
            if file.id() == id || wrong!(TheNextFileWillDo) {
                return io::copy(&mut file, into).map(drop);
            }
        }
    }
    // The packer asks in the order in which we have added them, and that is the reader's.
    Err(ErrorKind::NotFound.into())
}

/// A file with bytes in it, or with none.
struct Waiting {
    place: Place,
    id: FileId,
    at: TreePath,
    about: About,
}
/// What the packer can't have before it has all else.
struct Names {
    files: Vec<Waiting>,
    /// The first name of each file that has several.
    first: BTreeMap<FileId, Option<TreePath>>,
    /// And all others.
    more: Vec<(TreePath, FileId)>,
}
impl Names {
    /// Everything but files goes into the packer.
    fn new(
        tree: &Tree<'_>,
        limits: &TreeLimits,
        packer: &mut Packer<'_>,
        watch: Watch<'_>,
    ) -> Result<Names, Error> {
        // Most files have only one name, and nobody has to remember that.
        let mut once = BTreeSet::new();
        let mut first = BTreeMap::<_, Option<TreePath>>::new();
        for entry in tree.walk().filter(|it| it.kind() != Kind::Folder) {
            if !once.insert(entry.id()) {
                first.insert(entry.id(), None);
            }
        }
        drop(once);

        let (mut files, mut more) = (Vec::new(), Vec::new());
        let mut paths = Paths::new(tree, limits);
        // The path of what comes now, and how much of it belongs to each of the folders that it's in.
        let (mut path, mut open): (Vec<u8>, Vec<(FileId, usize)>) = (Vec::new(), Vec::new());
        for entry in tree.walk() {
            while open
                .last()
                .is_some_and(|&(folder, _)| folder != entry.folder())
            {
                open.pop();
            }
            path.truncate(open.last().map_or(0, |&(_, len)| len));
            if !entry.name().is_empty() {
                path.push(b'/');
                path.extend_from_slice(entry.name());
            }
            paths.has(&path, &mut *watch)?;
            let id = entry.id();
            let at = match &*path {
                b"" => TreePath::new("/"),
                path => TreePath::new(path),
            };
            let at = at.map_err(Error::Unpackable)?;
            match first.get_mut(&id) {
                Some(Some(first)) => {
                    // The packer will look for that one each time.
                    if !wrong!(TheFirstNameIsFree) {
                        paths.goes_along(first.bytes(), &mut *watch)?;
                    }
                    more.push((at, id));
                    continue;
                }
                Some(none) => *none = Some(at.clone()),
                None => {}
            }
            let about = about(entry.attributes());
            let done = match entry.kind() {
                Kind::Folder => {
                    open.push((id, path.len()));
                    packer.folder(&at, about)
                }
                Kind::File { .. } => {
                    files.extend(entry.place().map(|place| Waiting {
                        place,
                        id,
                        at,
                        about,
                    }));
                    Ok(())
                }
                Kind::Link(to) => packer.link(&at, about, to),
                Kind::Characters(it) => packer.device(&at, about, Special::Characters(it)),
                Kind::Blocks(it) => packer.device(&at, about, Special::Blocks(it)),
                Kind::Pipe => packer.device(&at, about, Special::Pipe),
            };
            done.map_err(Error::Unpackable)?;
        }
        files.sort_by_key(|file| (file.place, file.id));
        Ok(Names { files, first, more })
    }

    /// The files go into the packer in the order in which the layers have them, and then all further names.
    fn files_into<'a>(
        self,
        packer: &mut Packer<'a>,
        contents: &'a RefCell<Option<Contents<'_>>>,
        mut paths: Paths<'_>,
        watch: Watch<'_>,
    ) -> Result<(), Error> {
        for Waiting {
            place,
            id,
            at,
            about,
        } in self.files
        {
            paths.goes_along(at.bytes(), &mut *watch)?;
            let bytes = if place.size == 0 {
                carrick_linux::Contents::Here(Vec::new())
            } else {
                carrick_linux::Contents::From(Box::new(move |into| copy(contents, id, into)))
            };
            packer.file(&at, about, bytes).map_err(Error::Unpackable)?;
        }
        for (at, id) in self.more {
            if let Some(Some(first)) = self.first.get(&id) {
                paths.goes_along(at.bytes(), &mut *watch)?;
                paths.goes_along(first.bytes(), &mut *watch)?;
                packer.same_file(&at, first).map_err(Error::Unpackable)?;
            }
        }
        Ok(())
    }
}
