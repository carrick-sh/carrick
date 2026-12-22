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

fn parse_json<T: ::serde::de::DeserializeOwned>(
    path: &Path,
    bytes: &[u8],
) -> Result<T, EntryFault> {
    serde_json::from_slice(bytes).map_err(|source| EntryFault::Json {
        path: path.to_path_buf(),
        source,
    })
}

/// The pool file a digest names. `None` for another algorithm, whose blobs the
/// `sha256` pool cannot hold.
fn pool_blob_name(path: &Path, digest: &str) -> Result<Option<BlobName>, EntryFault> {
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
        _ => Err(EntryFault::Digest {
            path: path.to_path_buf(),
            digest: digest.to_owned(),
        }),
    }
}

/// The entry's summary, and every blob that it or its manifest names: the
/// layers, the config and the manifest itself.
fn read_entry_blobs(dir: &Path) -> Result<(PullSummary, Vec<BlobName>), EntryFault> {
    let summary_path = dir.join(SUMMARY);
    let summary: PullSummary = match std::fs::read(&summary_path) {
        Ok(bytes) => parse_json(&summary_path, &bytes)?,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(EntryFault::MissingSummary { path: summary_path });
        }
        Err(err) => return Err(io_fault(&summary_path, err)),
    };
    let mut blobs = Vec::new();
    for digest in summary
        .digest
        .iter()
        .chain(summary.layers.iter().map(|layer| &layer.digest))
    {
        blobs.extend(pool_blob_name(&summary_path, digest)?);
    }

    // Optional, as it is when an image is resolved.
    let manifest_path = dir.join(MANIFEST);
    match std::fs::read(&manifest_path) {
        Ok(bytes) => {
            let manifest: OciImageManifest = parse_json(&manifest_path, &bytes)?;
            for descriptor in std::iter::once(&manifest.config).chain(&manifest.layers) {
                blobs.extend(pool_blob_name(&manifest_path, &descriptor.digest)?);
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(io_fault(&manifest_path, err)),
    }
    Ok((summary, blobs))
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
        let used = UsedBlobs::from_scan(self.scan())?;
        let pool = self.pool_blobs().map_err(|source| CleanupError::Blob {
            path: self.blob_pool(),
            source,
        })?;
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
        let pool = self.pool_blobs()?;
        Ok(BlobUsage {
            total: pool.iter().map(|blob| blob.size).sum(),
            reclaimable: UsedBlobs::from_scan(self.scan()).map(|used| {
                pool.iter()
                    .filter(|blob| !used.contains(blob))
                    .map(|blob| blob.size)
                    .sum()
            }),
        })
    }

    /// Remove the entry that [`BrokenEntry::id`] names, and only it: another
    /// image's directory may sit inside. `false` if there is no such entry.
    pub(crate) fn remove_broken_entry(&self, id: &str) -> std::io::Result<bool> {
        let Some(entry) = self
            .list_images()
            .broken
            .into_iter()
            .find(|entry| entry.id == id)
        else {
            return Ok(false);
        };
        // The summary goes last, so that a removal cut short leaves an entry
        // that still says what it can.
        for name in [CONFIG, MANIFEST, SUMMARY] {
            match std::fs::remove_file(entry.dir.join(name)) {
                Err(err) if err.kind() != ErrorKind::NotFound => return Err(err),
                _ => {}
            }
        }
        match std::fs::remove_dir(&entry.dir) {
            Err(err) if err.kind() != ErrorKind::DirectoryNotEmpty => Err(err),
            _ => Ok(true),
        }
    }

    fn scan(&self) -> Vec<ScannedEntry> {
        let root = self.root().join("images");
        // Only a store with no `images` at all holds no images. A link whose
        // target is missing is a store that cannot be read.
        if let Err(err) = std::fs::symlink_metadata(&root)
            && err.kind() == ErrorKind::NotFound
        {
            return Vec::new();
        }
        let mut scan = Vec::new();
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            let contents = read_image_dir(&dir);
            for (path, source) in contents.faults {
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
