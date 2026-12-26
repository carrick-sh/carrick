//! The images on disk.
//!
//! `blobs` has manifests, settings and layers, and each is called what its digest is. `names` has a small file for each
//! name. `packed` has the files of an image in one, for machines. `partial` has what isn't whole yet. All four are flat: no
//! name of an image ever becomes a folder. `lock.rs` says what the locks are for.
use crate::{
    Digest, Error, Limits, Packed, Platform, Reference, Settings, Step, Watch, What,
    digest::Hash,
    go_on,
    lock::{How, Lock},
    manifest::{Blob, Document, Manifest, choose},
    packed,
    partial::{self, Whole},
    registry::Registry,
    settings,
};
use carrick_wire::wrong;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fmt,
    fs::{self, File},
    io::{self, Read},
    ops::ControlFlow,
    path::{Path, PathBuf},
};

/// A folder with images in it.
#[derive(Debug)]
pub struct Store {
    root: PathBuf,
}

/// An image that is there, with all that it needs. As long as somebody has one of these, every clean-up waits, also in
/// another process. So drop it once it's [packed](Image::packed).
#[derive(Debug)]
pub struct Image<'store> {
    pub(crate) id: Digest,
    settings: Settings,
    layers: Vec<Layer>,
    _blobs_stay: Lock,
    /// Whoever has it open can't ask the same store for a clean-up, and then wait for themselves.
    pub(crate) store: &'store Store,
}

/// One layer of an image: a tar, packed as it came.
#[derive(Debug)]
pub struct Layer {
    digest: Digest,
    size: u64,
    packed: Packed,
    unpacked: Digest,
    file: PathBuf,
}

/// What an image is called here. A name may stand for one image on each kind of CPU.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Name {
    /// With its registry, also if nobody has written one.
    pub name: Reference,
    /// The kind of CPU that this image is for.
    pub platform: Platform,
}

/// One line of a list of images.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Listed {
    /// What it's called. An image with two names has two lines.
    pub name: Name,
    /// The digest of its manifest.
    pub id: Digest,
    /// How many bytes its blobs have. Other images may share some of them.
    pub size: u64,
}

/// All that the store has.
#[derive(Debug)]
pub struct Listing {
    /// Those that are whole.
    pub images: Vec<Listed>,
    /// Those that can't be read. No clean-up is possible while there is one.
    pub damaged: Vec<Error>,
}

/// What a clean-up has deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Freed {
    /// How many files have gone.
    pub files: usize,
    /// How many bytes they had together.
    pub bytes: u64,
}

/// What stands in the file for a name.
#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    #[serde(flatten)]
    name: Name,
    manifest: Digest,
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} for {}", self.name, self.platform)
    }
}

impl Image<'_> {
    /// The digest of its manifest.
    pub fn id(&self) -> &Digest {
        &self.id
    }
    /// How its author wants it to be started.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }
    /// The lowest one first: each changes what those before it have made. The same one may be there twice.
    pub fn layers(&self) -> &[Layer] {
        &self.layers
    }
}

impl Layer {
    /// The digest of the file as it is here, packed.
    pub fn digest(&self) -> &Digest {
        &self.digest
    }
    /// How many bytes the file has, packed.
    pub fn size(&self) -> u64 {
        self.size
    }
    /// Whoever unpacks the layer needs to know.
    pub fn packed(&self) -> Packed {
        self.packed
    }
    /// The digest that the tar has once it's unpacked. [`Image::tree`] checks it.
    pub fn unpacked(&self) -> &Digest {
        &self.unpacked
    }
    /// The file as it came, still packed. Nobody checks its digest again.
    pub fn open(&self) -> Result<File, Error> {
        File::open(&self.file).map_err(disk("open", &self.file))
    }
    pub(crate) fn file(&self) -> &Path {
        &self.file
    }
}

/// For `map_err`: what we were doing, and with which file.
pub(crate) fn disk(doing: &'static str, path: &Path) -> impl Fn(io::Error) -> Error {
    move |why| Error::Disk {
        doing,
        path: path.into(),
        why,
    }
}
fn length(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

impl Store {
    /// The store in this folder. If there is none, it makes an empty one.
    pub fn open(root: &Path) -> Result<Store, Error> {
        let store = Store { root: root.into() };
        for dir in [
            store.blobs(),
            store.names(),
            store.partial(),
            store.packed(),
        ] {
            partial::make_folder(&dir)?;
            // Else a clean-up would delete what is there, and that may be another store's.
            let it = fs::symlink_metadata(&dir).map_err(disk("look at", &dir))?;
            if it.is_symlink() {
                let why = "this is a link, and a store's own folder never is".into();
                return Err(Error::Damaged { file: dir, why });
            }
        }
        Ok(store)
    }

    /// Gets an image from its registry, and gives it this name here. What the store has already, it doesn't get again.
    pub fn pull(
        &self,
        name: &Reference,
        platform: Platform,
        limits: &Limits,
        watch: Watch<'_>,
    ) -> Result<Image<'_>, Error> {
        let mut registry = Registry::new(name, *limits)?;
        let (id, bytes) = find(&mut registry, name, platform, limits)?;
        let Document::One(manifest) = Document::read(&bytes, limits)? else {
            return Err(Error::NotAnImage(
                "a list of images has another list in it".into(),
            ));
        };
        let itself = Blob {
            size: length(&bytes),
            digest: id.clone(),
        };
        let name = Name {
            name: name.clone(),
            platform,
        };
        // From before the first look at what is there already.
        let blobs_stay = Lock::take(&self.blobs_lock(), How::Shared, watch)?;
        if !wrong!(NoCheckAfterBlobsLock) {
            registry.check_time()?;
        }
        self.keep(&itself, &mut &*bytes, &|why| registry.failed(why), watch)?;
        if wrong!(NameFirst) {
            self.give(&name, &id, watch)?;
        }
        // If these are for another CPU, nobody needs the layers.
        self.get(&manifest.settings, &mut registry, watch)?;
        self.settings(&manifest, platform)?;
        let mut seen = BTreeSet::new();
        for (layer, _) in &manifest.layers {
            if seen.insert(&layer.digest) || wrong!(ReadsEachRepeat) {
                self.get(layer, &mut registry, watch)?;
            }
        }
        registry.check_time()?;
        // Also those that another pull has just brought. The image's name mustn't be on the disk before they are.
        partial::sync(&self.blobs())?;
        let image = self.put_together(&id, platform, blobs_stay)?;
        self.give(&name, &id, watch)?;
        Ok(image)
    }

    /// The image that has this name here. It asks no registry.
    pub fn image(&self, name: &Reference, platform: Platform) -> Result<Option<Image<'_>>, Error> {
        let name = Name {
            name: name.clone(),
            platform,
        };
        let blobs_stay = Lock::take(&self.blobs_lock(), How::Shared, &mut wait)?;
        match self.entry(&self.name(&name))? {
            Some(entry) => {
                let image = self.put_together(&entry.manifest, platform, blobs_stay);
                image.map(Some)
            }
            None => Ok(None),
        }
    }

    /// All images, in the order of their names.
    pub fn list(&self) -> Result<Listing, Error> {
        let _blobs_stay = Lock::take(&self.blobs_lock(), How::Shared, &mut wait)?;
        let mut all = Listing {
            images: Vec::new(),
            damaged: Vec::new(),
        };
        for entry in self.entries()? {
            let listed = entry.and_then(|entry| {
                let size = self.manifest(&entry.manifest)?.size().unwrap_or(u64::MAX);
                Ok(Listed {
                    name: entry.name,
                    id: entry.manifest,
                    size,
                })
            });
            match listed {
                Ok(image) => all.images.push(image),
                Err(why) => all.damaged.push(why),
            }
        }
        all.images.sort();
        Ok(all)
    }

    /// Takes a name away. `what` is a name, and then it goes for every CPU. Or it is the beginning of an ID, and then
    /// only one image may fit, and that may have only one name. Returns the names that are gone.
    ///
    /// The blobs stay until the next [`Store::clean_up`].
    pub fn remove(&self, what: &str) -> Result<Vec<Name>, Error> {
        // From the look at what a name means until it's gone. Else a pull could give it another image in between.
        let names_stay = Lock::take(&self.names_lock(), How::Alone, &mut wait)?;
        if wrong!(RemovesBesideOthers) {
            names_stay.let_go();
        }
        if let Ok(name) = what.parse::<Reference>() {
            let mut gone = Vec::new();
            for platform in Platform::ALL {
                let name = Name {
                    name: name.clone(),
                    platform,
                };
                if self.forget(&name)? {
                    gone.push(name);
                }
            }
            if !gone.is_empty() {
                if wrong!(OthersGoAlong) {
                    for other in self.entries()?.into_iter().flatten() {
                        if other.name.name.repository().starts_with(name.repository()) {
                            self.forget(&other.name)?;
                        }
                    }
                }
                partial::sync(&self.names())?;
                return Ok(gone);
            }
        }
        let start = what.strip_prefix("sha256:").unwrap_or(what);
        // Those that can't be read have no ID that we know.
        let mut fit: Vec<_> = self.entries()?.into_iter().flatten().collect();
        fit.retain(|it| !start.is_empty() && it.manifest.hex().starts_with(start));
        let ids: BTreeSet<_> = fit.iter().map(|it| it.manifest.clone()).collect();
        let Some(id) = ids.first() else {
            return Err(Error::NotThere(what.to_owned()));
        };
        if ids.len() > 1 && !wrong!(EveryImageThatFits) {
            let start = start.to_owned();
            let ids = ids.into_iter().collect();
            return Err(Error::SeveralImages { start, ids });
        }
        let names: Vec<_> = fit.iter().map(|it| it.name.clone()).collect();
        if names.len() > ids.len() && !wrong!(EveryNameOfIt) {
            let id = id.clone();
            return Err(Error::SeveralNames { id, names });
        }
        for name in &names {
            self.forget(name)?;
        }
        partial::sync(&self.names())?;
        Ok(names)
    }

    /// Deletes every blob that no image needs, the packed files of images that have no name any more, and what killed
    /// processes have left. If one image can't be read, it deletes nothing.
    ///
    /// A machine may still have a packed file that goes. It keeps it until it ends, and the room on the disk is free only then.
    ///
    /// It waits until every pull is over and nobody has an [`Image`] of this store open, in any process.
    /// [`Step::Waits`] says so. Within one [`Store`] the compiler sees to that:
    ///
    /// ```compile_fail,E0502
    /// # use carrick_oci::{Error, Platform, Reference, Store};
    /// # use std::ops::ControlFlow;
    /// fn waits_for_itself(store: &mut Store, name: &Reference) -> Result<(), Error> {
    ///     let image = store.image(name, Platform::Arm64)?;
    ///     store.clean_up(&mut |_| ControlFlow::Continue(()))?;
    ///     drop(image);
    ///     Ok(())
    /// }
    /// ```
    pub fn clean_up(&mut self, watch: Watch<'_>) -> Result<Freed, Error> {
        let how = if wrong!(CleansUpBesideOthers) {
            How::Shared
        } else {
            How::Alone
        };
        let _nobody_else = Lock::take(&self.blobs_lock(), how, watch)?;
        let mut used = BTreeSet::new();
        let mut unreadable = Vec::new();
        for entry in self.entries()? {
            let needs = entry.and_then(|entry| Ok((self.manifest(&entry.manifest)?, entry)));
            match needs {
                Ok((manifest, entry)) => {
                    used.extend(manifest.blobs().map(|blob| blob.digest.clone()));
                    used.insert(entry.manifest);
                }
                Err(why) => unreadable.push(why),
            }
        }
        if !unreadable.is_empty() {
            return Err(Error::Unreadable(unreadable));
        }
        // A name that has just gone must not come back when the power goes, once its blobs are gone.
        partial::sync(&self.names())?;
        let mut freed = Freed::default();
        for (file, name) in files(&self.partial())? {
            let is_ours = partial::is_ours(&name) || packed::is_half(&name);
            if is_ours || wrong!(PartialIsAllOurs) {
                freed.delete(&file, watch)?;
            }
        }
        for (file, name) in files(&self.blobs())? {
            // Whatever has another name isn't ours.
            let Some(digest) = Digest::from_hex(&name) else {
                continue;
            };
            if !used.contains(&digest) {
                freed.delete(&file, watch)?;
            }
        }
        for (file, name) in files(&self.packed())? {
            let Some((id, is_used)) = packed::whose(&name) else {
                continue;
            };
            // Whoever wants a lock is packing, and nobody is now.
            let stays = is_used && (used.contains(&id) || wrong!(PackedFilesStay));
            if !stays {
                freed.delete(&file, watch)?;
            }
        }
        Ok(freed)
    }

    /// Everything that a manifest names, if it's there.
    fn put_together(
        &self,
        id: &Digest,
        platform: Platform,
        blobs_stay: Lock,
    ) -> Result<Image<'_>, Error> {
        if wrong!(ImagesLetGo) {
            blobs_stay.let_go();
        }
        let manifest = self.manifest(id)?;
        let (settings, unpacked) = self.settings(&manifest, platform)?;
        let layers = manifest.layers.into_iter().zip(unpacked);
        let layers = layers.map(|((blob, packed), unpacked)| {
            let file = self.blob(&blob.digest);
            if !self.has(&blob) {
                let why = format!("it should have {} bytes", blob.size);
                return Err(Error::Damaged { file, why });
            }
            Ok(Layer {
                digest: blob.digest,
                size: blob.size,
                packed,
                unpacked,
                file,
            })
        });
        Ok(Image {
            id: id.clone(),
            settings,
            layers: layers.collect::<Result<_, _>>()?,
            _blobs_stay: blobs_stay,
            store: self,
        })
    }

    fn manifest(&self, id: &Digest) -> Result<Manifest, Error> {
        // It was small enough when it came, whatever the limit was then.
        let any = Limits {
            image: u64::MAX,
            layers: usize::MAX,
            ..Limits::default()
        };
        match Document::read(&self.short(id)?, &any)? {
            Document::One(manifest) => Ok(manifest),
            Document::Each(_) => Err(Error::Damaged {
                file: self.blob(id),
                why: "it's a list of images".into(),
            }),
        }
    }
    fn settings(
        &self,
        it: &Manifest,
        platform: Platform,
    ) -> Result<(Settings, Vec<Digest>), Error> {
        settings::read(&self.short(&it.settings.digest)?, platform, it.layers.len())
    }
    /// A manifest or an image's settings, as they came.
    fn short(&self, digest: &Digest) -> Result<Vec<u8>, Error> {
        let file = self.blob(digest);
        let mut bytes = Vec::new();
        let open = match File::open(&file) {
            Err(why) if why.kind() == io::ErrorKind::NotFound => {
                let why = "it isn't there".into();
                return Err(Error::Damaged { file, why });
            }
            open => open.map_err(disk("open", &file))?,
        };
        let mut some = open.take(Limits::DOCUMENT);
        some.read_to_end(&mut bytes).map_err(disk("read", &file))?;
        if Digest::of(&bytes) != *digest {
            let why = "its bytes have another digest than its name says".into();
            return Err(Error::Damaged { file, why });
        }
        Ok(bytes)
    }

    fn has(&self, blob: &Blob) -> bool {
        let there = fs::metadata(self.blob(&blob.digest));
        there.is_ok_and(|it| it.is_file() && it.len() == blob.size)
    }
    /// It's here, and nothing has become of its bytes since it came.
    fn has_it_whole(&self, blob: &Blob) -> bool {
        if wrong!(LengthIsEnough) {
            return self.has(blob);
        }
        let open = File::open(self.blob(&blob.digest));
        let there = open.and_then(|mut file| Hash::of(&mut file));
        there.is_ok_and(|(size, digest)| size == blob.size && digest == blob.digest)
    }

    /// Gets a blob from the registry, unless it's here already. Somebody may pull again to mend what is damaged, so
    /// this reads all of it.
    fn get(&self, blob: &Blob, registry: &mut Registry, watch: Watch<'_>) -> Result<(), Error> {
        registry.check_time()?;
        if self.has_it_whole(blob) {
            return go_on(watch, Step::Known(&blob.digest));
        }
        let mut from = registry.blob(&blob.digest)?;
        self.keep(blob, &mut from, &|why| registry.failed(why), watch)
    }
    fn keep(
        &self,
        blob: &Blob,
        from: &mut dyn Read,
        failed: &dyn Fn(io::Error) -> Error,
        watch: Watch<'_>,
    ) -> Result<(), Error> {
        let whole = Whole {
            what: What::Blob(&blob.digest),
            digest: &blob.digest,
            size: blob.size,
            to: &self.blob(&blob.digest),
        };
        partial::write(&self.partial(), &whole, from, failed, watch)?.gets_its_name()?;
        go_on(watch, Step::Kept(whole.what))
    }
    /// Gives an image its name. From then on it's there for everybody.
    fn give(&self, name: &Name, id: &Digest, watch: Watch<'_>) -> Result<(), Error> {
        let to = &self.name(name);
        let entry = Entry {
            name: name.clone(),
            manifest: id.clone(),
        };
        let entry =
            serde_json::to_vec_pretty(&entry).map_err(|why| disk("write", to)(why.into()))?;
        let whole = Whole {
            what: What::Name(name),
            digest: &Digest::of(&entry),
            size: length(&entry),
            to,
        };
        let from = &mut &*entry;
        let checked = partial::write(&self.partial(), &whole, from, &disk("write", to), watch)?;
        let names_stay = Lock::take(&self.names_lock(), How::Alone, watch)?;
        checked.gets_its_name()?;
        partial::sync(&self.names())?;
        drop(names_stay);
        go_on(watch, Step::Kept(whole.what))
    }

    /// Not `blobs/sha256`, which would make the store look like an OCI layout. Then a clean-up of somebody else's
    /// layout would find all of its blobs unused.
    fn blobs(&self) -> PathBuf {
        self.root.join("blobs")
    }
    fn blob(&self, digest: &Digest) -> PathBuf {
        self.blobs().join(digest.hex())
    }
    /// What somebody is still writing.
    pub(crate) fn partial(&self) -> PathBuf {
        self.root.join("partial")
    }
    /// Images that a machine can use. `packed.rs` says what they are called.
    pub(crate) fn packed(&self) -> PathBuf {
        self.root.join("packed")
    }
    fn names(&self) -> PathBuf {
        self.root.join("names")
    }
    fn blobs_lock(&self) -> PathBuf {
        self.root.join("blobs.lock")
    }
    fn names_lock(&self) -> PathBuf {
        self.root.join("names.lock")
    }
    /// The file for a name. It's called after a digest, so that no name is a part of another, or differs from it only
    /// in capitals, which a Mac's disk takes for the same.
    fn name(&self, name: &Name) -> PathBuf {
        let digest = Digest::of(name.to_string().as_bytes());
        self.names().join(digest.hex())
    }
    /// Deletes the file for this name, and says whether there was one.
    fn forget(&self, name: &Name) -> Result<bool, Error> {
        let file = self.name(name);
        match fs::remove_file(&file) {
            Ok(()) => Ok(true),
            Err(why) if why.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(why) => Err(disk("delete", &file)(why)),
        }
    }

    /// Every name, or why it can't be read.
    fn entries(&self) -> Result<Vec<Result<Entry, Error>>, Error> {
        let mut entries = Vec::new();
        for (file, name) in files(&self.names())? {
            // Whatever has another name isn't ours.
            if Digest::from_hex(&name).is_some() {
                entries.extend(self.entry(&file).transpose());
            }
        }
        Ok(entries)
    }
    fn entry(&self, file: &Path) -> Result<Option<Entry>, Error> {
        let bytes = match fs::read(file) {
            Ok(bytes) => bytes,
            Err(why) if why.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(why) => return Err(disk("read", file)(why)),
        };
        let damaged = |why| Error::Damaged {
            file: file.into(),
            why,
        };
        let entry: Entry =
            serde_json::from_slice(&bytes).map_err(|why| damaged(why.to_string()))?;
        if self.name(&entry.name) != file {
            return Err(damaged(format!("{} is in it", entry.name)));
        }
        Ok(Some(entry))
    }
}

impl Freed {
    fn delete(&mut self, file: &Path, watch: Watch<'_>) -> Result<(), Error> {
        go_on(watch, Step::Deletes(file))?;
        let size = fs::symlink_metadata(file)
            .map_err(disk("look at", file))?
            .len();
        fs::remove_file(file).map_err(disk("delete", file))?;
        self.files = self.files.saturating_add(1);
        self.bytes = self.bytes.saturating_add(size);
        Ok(())
    }
}

/// Asks the registry for the image with this name, for this CPU. If the name has a digest, what comes has it too.
fn find(
    registry: &mut Registry,
    name: &Reference,
    platform: Platform,
    limits: &Limits,
) -> Result<(Digest, Vec<u8>), Error> {
    let get = |registry: &mut Registry, wanted: &Digest| {
        let bytes = registry.manifest(&wanted.to_string())?;
        let got = Digest::of(&bytes);
        if got != *wanted {
            let wanted = wanted.clone();
            return Err(Error::WrongDigest { wanted, got });
        }
        Ok((got, bytes))
    };
    let (id, bytes) = match name.digest() {
        Some(digest) => get(registry, digest)?,
        None => {
            let bytes = registry.manifest(name.tag().unwrap_or("latest"))?;
            (Digest::of(&bytes), bytes)
        }
    };
    match Document::read(&bytes, limits)? {
        Document::One(_) => Ok((id, bytes)),
        Document::Each(all) => get(registry, choose(&all, platform)?),
    }
}

/// For a lock that nobody has for long.
fn wait(_: Step<'_>) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

/// What is in a folder, with its name. The store makes no folder in there, so it leaves out what somebody else made.
fn files(dir: &Path) -> Result<Vec<(PathBuf, String)>, Error> {
    let mut all = Vec::new();
    for one in fs::read_dir(dir).map_err(disk("list", dir))? {
        let one = one.map_err(disk("list", dir))?;
        let kind = one.file_type().map_err(disk("look at", &one.path()))?;
        if !kind.is_dir() {
            all.push((one.path(), one.file_name().to_string_lossy().into_owned()));
        }
    }
    Ok(all)
}
