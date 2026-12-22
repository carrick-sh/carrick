//! Reading every stored image entry, and the blob cleanup that depends on it.
//!
//! A blob may be deleted only when every stored entry has been read and none
//! refers to it. [`UsedBlobs`] is that proof: its one constructor takes a whole
//! scan of the store and refuses it if any entry's digests are unknown, and
//! nothing can ask whether a blob is unused without holding one.
//!
//! An entry is a directory under `images/` that holds any of the store's own
//! files. Knowing which blobs an entry uses does not need its name: an image
//! whose stored name no longer parses still keeps its layers.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use oci_client::manifest::OciImageManifest;

use crate::held_dir::{self, ChildName, HeldDir, Resolved};
use crate::{ImageInfo, ImageReference, ImageStore, OciBootstrapError, PullSummary, sha256_digest};

const SUMMARY: &str = "carrick-image.json";
const MANIFEST: &str = "manifest.json";
const CONFIG: &str = "config.json";

/// Why a stored entry cannot be listed as an image.
#[derive(Debug, ::thiserror::Error)]
pub enum EntryFault {
    #[error("cannot read {}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{} is damaged: {source}", path.display())]
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("{} is missing", path.display())]
    MissingSummary { path: PathBuf },
    #[error("{} names an invalid digest {digest:?}", path.display())]
    Digest { path: PathBuf, digest: String },
    #[error("{} holds the invalid image name {name:?}: {source}", path.display())]
    Name {
        path: PathBuf,
        name: String,
        source: OciBootstrapError,
    },
}

/// A stored entry that cannot be listed as an image.
#[derive(Debug)]
pub struct BrokenEntry {
    /// Names this entry to [`ImageStore::remove_image_by_spec`]. It is derived
    /// from the entry's place in the store, the one thing always known about
    /// it, so it is not an image digest.
    pub id: String,
    pub dir: PathBuf,
    pub fault: EntryFault,
}

impl fmt::Display for BrokenEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.id, self.fault)
    }
}

/// What [`ImageStore::remove_image_by_spec`] removed.
#[derive(Debug)]
pub struct RemovedImage {
    /// The reference or the id it was removed by.
    pub name: String,
    /// Other damaged entries that were behind the link that was removed.
    pub also: Vec<BrokenEntry>,
}

/// Everything in the store: the images, and the entries that could not be
/// listed as one.
#[derive(Debug)]
pub struct ImageListing {
    /// Newest first.
    pub images: Vec<ImageInfo>,
    pub broken: Vec<BrokenEntry>,
}

/// The entries that kept the set of used blobs from being known. Never empty.
#[derive(Debug)]
pub struct UnreadableEntries(Vec<BrokenEntry>);

impl UnreadableEntries {
    pub fn entries(&self) -> &[BrokenEntry] {
        &self.0
    }
}

impl fmt::Display for UnreadableEntries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("these stored images cannot be read, so their layers may still be in use:")?;
        for entry in &self.0 {
            write!(f, "\n  {entry}")?;
        }
        Ok(())
    }
}

impl std::error::Error for UnreadableEntries {}

/// Why [`ImageStore::gc_blobs`] stopped.
#[derive(Debug, ::thiserror::Error)]
pub enum CleanupError {
    /// Nothing was deleted.
    #[error("no layers were deleted: {0}")]
    Unreadable(#[from] UnreadableEntries),
    #[error("layer cleanup stopped at {}: {source}", path.display())]
    Blob {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// What [`ImageStore::gc_blobs`] deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Reclaimed {
    pub blobs: usize,
    pub bytes: u64,
}

/// The blob pool's size, for `system df`.
#[derive(Debug)]
pub struct BlobUsage {
    pub total: u64,
    /// The bytes [`ImageStore::gc_blobs`] would delete, when that is known.
    pub reclaimable: Result<u64, UnreadableEntries>,
}

/// One entry, read as far as it can be.
enum ScannedEntry {
    Image {
        info: ImageInfo,
        blobs: Vec<BlobName>,
    },
    /// Its digests are known, its name is not.
    Unnamed {
        entry: BrokenEntry,
        blobs: Vec<BlobName>,
    },
    /// Its digests are not known.
    Unreadable(BrokenEntry),
}

/// A file name in `blobs/sha256`, in lower case.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BlobName(String);

impl BlobName {
    fn new(encoded: &str) -> Self {
        Self(encoded.to_ascii_lowercase())
    }
}

/// Every blob the store's entries use, built only from a scan that read them
/// all.
struct UsedBlobs(HashSet<BlobName>);

impl UsedBlobs {
    fn from_scan(scan: Vec<ScannedEntry>) -> Result<Self, UnreadableEntries> {
        let mut used = HashSet::new();
        let mut unreadable = Vec::new();
        for entry in scan {
            match entry {
                ScannedEntry::Image { blobs, .. } | ScannedEntry::Unnamed { blobs, .. } => {
                    used.extend(blobs);
                }
                ScannedEntry::Unreadable(entry) => unreadable.push(entry),
            }
        }
        if unreadable.is_empty() {
            Ok(Self(used))
        } else {
            Err(UnreadableEntries(unreadable))
        }
    }

    fn contains(&self, blob: &PoolBlob) -> bool {
        self.0.contains(&blob.name)
    }
}

/// A file in the blob pool.
struct PoolBlob {
    name: BlobName,
    path: PathBuf,
    size: u64,
}

/// The blob pool as it was before the entries were read, and what they use.
struct PoolScan {
    pool: Vec<PoolBlob>,
    used: Result<UsedBlobs, UnreadableEntries>,
}

/// What a directory under `images/` holds.
#[derive(Default)]
struct DirContents {
    subdirs: Vec<PathBuf>,
    /// It holds one of the store's own files, so it is an entry.
    is_entry: bool,
    /// Children that could not be examined, and so might be entries.
    faults: Vec<(PathBuf, std::io::Error)>,
}

fn read_image_dir(dir: &Path) -> DirContents {
    let mut contents = DirContents::default();
    let children = match std::fs::read_dir(dir) {
        Ok(children) => children,
        Err(source) => {
            contents.faults.push((dir.to_path_buf(), source));
            return contents;
        }
    };
    for child in children {
        let path = match child {
            Ok(child) => child.path(),
            Err(source) => {
                contents.faults.push((dir.to_path_buf(), source));
                break;
            }
        };
        // Follows symlinks: a store may keep part of itself on another disk.
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_dir() => contents.subdirs.push(path),
            Ok(_) => {
                contents.is_entry |= [SUMMARY, MANIFEST, CONFIG]
                    .iter()
                    .any(|name| path.file_name() == Some(OsStr::new(name)));
            }
            // Reading the entry reports this one.
            Err(_) if path.file_name() == Some(OsStr::new(SUMMARY)) => contents.is_entry = true,
            Err(source) => contents.faults.push((path, source)),
        }
    }
    contents
}

fn io_fault(path: &Path, source: std::io::Error) -> EntryFault {
    EntryFault::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// One of an entry's files, or `None` if it has no such file.
fn read_json<T: ::serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, EntryFault> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|source| EntryFault::Json {
                path: path.to_path_buf(),
                source,
            }),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(source) => Err(io_fault(path, source)),
    }
}

/// The pool file a layer's digest names. The store keeps layers only under
/// `sha256`, so any other algorithm is damage, not a layer kept elsewhere.
fn layer_blob_name(path: &Path, digest: &str) -> Result<BlobName, EntryFault> {
    optional_blob_name(path, digest)?.ok_or_else(|| digest_fault(path, digest))
}

/// The pool file that the digest of a manifest or a config names. `None` for
/// another algorithm: a registry may use one for these, and neither is stored
/// as a blob today.
fn optional_blob_name(path: &Path, digest: &str) -> Result<Option<BlobName>, EntryFault> {
    match digest.split_once(':') {
        Some(("sha256", encoded))
            if !encoded.is_empty() && encoded.chars().all(|c| c.is_ascii_hexdigit()) =>
        {
            Ok(Some(BlobName::new(encoded)))
        }
        Some((algorithm, encoded))
            if !matches!(algorithm, "" | "sha256") && !encoded.is_empty() =>
        {
            Ok(None)
        }
        _ => Err(digest_fault(path, digest)),
    }
}

fn digest_fault(path: &Path, digest: &str) -> EntryFault {
    EntryFault::Digest {
        path: path.to_path_buf(),
        digest: digest.to_owned(),
    }
}

/// The entry's summary, and every blob that it or its manifest names: the
/// layers, the config and the manifest itself.
fn read_entry_blobs(dir: &Path) -> Result<(PullSummary, Vec<BlobName>), EntryFault> {
    let summary_path = dir.join(SUMMARY);
    let Some(summary) = read_json::<PullSummary>(&summary_path)? else {
        return Err(EntryFault::MissingSummary { path: summary_path });
    };
    let mut blobs = Vec::new();
    if let Some(digest) = &summary.digest {
        blobs.extend(optional_blob_name(&summary_path, digest)?);
    }
    for layer in &summary.layers {
        blobs.push(layer_blob_name(&summary_path, &layer.digest)?);
    }

    // Optional, as it is when an image is resolved.
    let manifest_path = dir.join(MANIFEST);
    if let Some(manifest) = read_json::<OciImageManifest>(&manifest_path)? {
        blobs.extend(optional_blob_name(&manifest_path, &manifest.config.digest)?);
        for layer in &manifest.layers {
            blobs.push(layer_blob_name(&manifest_path, &layer.digest)?);
        }
    }
    Ok((summary, blobs))
}

/// Delete the store's own files in `dir`, then `dir` itself (`name` in
/// `parent`) unless something else is in it.
fn remove_entry_files(parent: &HeldDir, name: ChildName<'_>, dir: &HeldDir) -> std::io::Result<()> {
    // The summary goes last, so that a removal cut short leaves an entry that
    // still says what it can.
    for file in [CONFIG, MANIFEST, SUMMARY] {
        match dir.remove_file(ChildName::new(OsStr::new(file))?) {
            Err(err) if err.kind() != ErrorKind::NotFound => return Err(err),
            _ => {}
        }
    }
    match parent.remove_dir(name) {
        Err(err) if err.kind() != ErrorKind::DirectoryNotEmpty => Err(err),
        _ => Ok(()),
    }
}

/// What the store would lose with a link, besides the entry being removed.
struct Behind {
    /// Entries whose digests are known: cleanup would delete their layers.
    images: Vec<PathBuf>,
    damaged: Vec<BrokenEntry>,
}

/// Where `dir` really is. The last name may be a link that leads nowhere.
fn real_place(dir: &Path) -> PathBuf {
    dir.canonicalize().unwrap_or_else(|_| {
        let parent = dir.parent().and_then(|parent| parent.canonicalize().ok());
        match (parent, dir.file_name()) {
            (Some(parent), Some(name)) => parent.join(name),
            _ => dir.to_path_buf(),
        }
    })
}

impl ImageListing {
    /// The entries, other than `removed`, that no path without `link` leads to.
    fn only_behind(self, link: &Path, removed: &Path) -> Behind {
        let kept: HashSet<PathBuf> = self
            .images
            .iter()
            .map(|info| info.image_dir.as_path())
            .chain(self.broken.iter().map(|entry| entry.dir.as_path()))
            .filter(|dir| !dir.starts_with(link))
            .map(real_place)
            .collect();
        let lost = |dir: &Path| {
            dir.starts_with(link) && dir != removed && !kept.contains(&real_place(dir))
        };
        let (unnamed, damaged): (Vec<_>, Vec<_>) = self
            .broken
            .into_iter()
            .filter(|entry| lost(&entry.dir))
            .partition(|entry| matches!(entry.fault, EntryFault::Name { .. }));
        let images = self.images.into_iter().map(|info| info.image_dir);
        Behind {
            images: images
                .filter(|dir| lost(dir))
                .chain(unnamed.into_iter().map(|entry| entry.dir))
                .collect(),
            damaged,
        }
    }
}

impl ImageStore {
    /// Every image in the store, one per platform it was pulled for, and every
    /// entry that could not be listed as one.
    pub fn list_images(&self) -> ImageListing {
        let mut listing = ImageListing {
            images: Vec::new(),
            broken: Vec::new(),
        };
        for entry in self.scan() {
            match entry {
                ScannedEntry::Image { info, .. } => listing.images.push(info),
                ScannedEntry::Unnamed { entry, .. } | ScannedEntry::Unreadable(entry) => {
                    listing.broken.push(entry);
                }
            }
        }
        listing
            .images
            .sort_by_key(|info| std::cmp::Reverse(info.created_secs));
        listing.broken.sort_by(|a, b| a.dir.cmp(&b.dir));
        listing
    }

    /// Delete every blob that no stored image uses. If any entry cannot be
    /// read, delete nothing and name it.
    pub fn gc_blobs(&self) -> Result<Reclaimed, CleanupError> {
        let PoolScan { pool, used } = self.pool_scan().map_err(|source| CleanupError::Blob {
            path: self.blob_pool(),
            source,
        })?;
        let used = used?;
        let mut reclaimed = Reclaimed::default();
        for blob in pool.iter().filter(|blob| !used.contains(blob)) {
            match std::fs::remove_file(&blob.path) {
                Ok(()) => {
                    reclaimed.blobs += 1;
                    reclaimed.bytes += blob.size;
                }
                // Another cleanup got there first.
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(CleanupError::Blob {
                        path: blob.path.clone(),
                        source,
                    });
                }
            }
        }
        Ok(reclaimed)
    }

    /// The size of all blobs, and of those [`ImageStore::gc_blobs`] would
    /// delete.
    pub fn blob_disk_usage(&self) -> std::io::Result<BlobUsage> {
        let PoolScan { pool, used } = self.pool_scan()?;
        Ok(BlobUsage {
            total: pool.iter().map(|blob| blob.size).sum(),
            reclaimable: used.map(|used| {
                pool.iter()
                    .filter(|blob| !used.contains(blob))
                    .map(|blob| blob.size)
                    .sum()
            }),
        })
    }

    /// List the blob pool, and only then read the entries. A pull stores its
    /// layers before its summary, so in this order cleanup never sees a layer
    /// that arrived too late for its entry to be read. A layer already listed
    /// while its pull is still running is not protected (#4367).
    fn pool_scan(&self) -> std::io::Result<PoolScan> {
        let pool = self.pool_blobs()?;
        let used = UsedBlobs::from_scan(self.scan());
        Ok(PoolScan { pool, used })
    }

    /// Remove the entry that [`BrokenEntry::id`] names, and only it: another
    /// image's directory may sit inside. `None` if there is no such entry.
    ///
    /// If the entry is a link, or is reached through one, that link is what the
    /// store holds, so it is removed and nothing it leads to is. The other
    /// damaged entries that leave the store with it are returned.
    pub(crate) fn remove_broken_entry(&self, id: &str) -> std::io::Result<Option<RemovedImage>> {
        let listing = self.list_images();
        let Some(entry) = listing.broken.iter().find(|entry| entry.id == id) else {
            return Ok(None);
        };
        let entry_dir = entry.dir.clone();
        let place = entry_dir
            .strip_prefix(self.root())
            .map_err(std::io::Error::other)?;
        let also = match held_dir::resolve(self.root(), place)? {
            Resolved::Link { parent, name, path } => {
                let behind = listing.only_behind(&path, &entry_dir);
                if let Some(image) = behind.images.first() {
                    return Err(std::io::Error::other(format!(
                        "{} is a link that also leads to the image in {}, so it was not removed; \
                         delete {} yourself",
                        path.display(),
                        image.display(),
                        entry_dir.display()
                    )));
                }
                parent.remove_file(name)?;
                behind.damaged
            }
            Resolved::Dir { parent, name, dir } => {
                remove_entry_files(&parent, name, &dir)?;
                Vec::new()
            }
        };
        Ok(Some(RemovedImage {
            name: id.to_owned(),
            also,
        }))
    }

    fn scan(&self) -> Vec<ScannedEntry> {
        let root = self.root().join("images");
        let mut scan = Vec::new();
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            let contents = read_image_dir(&dir);
            for (path, source) in contents.faults {
                // Only a store with no `images` at all holds no images. A link
                // whose target is missing is a store that cannot be read.
                if path == root && source.kind() == ErrorKind::NotFound && !root.is_symlink() {
                    continue;
                }
                let fault = io_fault(&path, source);
                scan.push(ScannedEntry::Unreadable(self.broken_entry(path, fault)));
            }
            stack.extend(contents.subdirs);
            if contents.is_entry {
                scan.push(self.scan_entry(dir));
            }
        }
        scan
    }

    fn scan_entry(&self, dir: PathBuf) -> ScannedEntry {
        let (summary, blobs) = match read_entry_blobs(&dir) {
            Ok(read) => read,
            Err(fault) => return ScannedEntry::Unreadable(self.broken_entry(dir, fault)),
        };
        match ImageReference::parse(&summary.image) {
            Ok(image) => ScannedEntry::Image {
                info: ImageInfo::new(&image, &summary, &dir.join(SUMMARY), dir),
                blobs,
            },
            Err(source) => {
                let fault = EntryFault::Name {
                    path: dir.join(SUMMARY),
                    name: summary.image,
                    source,
                };
                ScannedEntry::Unnamed {
                    entry: self.broken_entry(dir, fault),
                    blobs,
                }
            }
        }
    }

    fn broken_entry(&self, dir: PathBuf, fault: EntryFault) -> BrokenEntry {
        let place = dir.strip_prefix(self.root()).unwrap_or(&dir);
        let digest = sha256_digest(place.as_os_str().as_encoded_bytes());
        let id = digest
            .trim_start_matches("sha256:")
            .chars()
            .take(12)
            .collect();
        BrokenEntry { id, dir, fault }
    }

    fn blob_pool(&self) -> PathBuf {
        self.root().join("blobs").join("sha256")
    }

    fn pool_blobs(&self) -> std::io::Result<Vec<PoolBlob>> {
        let children = match std::fs::read_dir(self.blob_pool()) {
            Ok(children) => children,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let mut pool = Vec::new();
        for child in children {
            let child = child?;
            let metadata = match child.metadata() {
                Ok(metadata) => metadata,
                // Another cleanup deleted it since the directory was read.
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            if let Some(name) = child.file_name().to_str()
                && !metadata.is_dir()
            {
                pool.push(PoolBlob {
                    name: BlobName::new(name),
                    path: child.path(),
                    size: metadata.len(),
                });
            }
        }
        Ok(pool)
    }
}
