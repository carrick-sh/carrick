//! A packed image, ready for a machine.
use crate::{About, Contents, PackError, Packer, Settings, TreePath};
use carrick_linux_abi::{Gid, Mode, Uid};
use carrick_wire::{
    Cursor, WallTime,
    image::{BadImage, PackedHead, Piece},
    wrong,
};
use std::{
    collections::{HashMap, hash_map::Entry},
    env,
    ffi::OsString,
    fs::{self, File, Metadata},
    hash::{BuildHasher, RandomState},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
    process,
    sync::Arc,
};

/// All files of an image, packed into one. Cheap to clone.
#[derive(Clone, Debug)]
pub struct Image {
    file: Arc<File>,
    /// Most have none, and those of a store have some.
    settings: Option<Arc<Settings>>,
}
impl Image {
    /// Packs a folder of the host, and all that is in it.
    ///
    /// Everything belongs to root in the image. So a file that ran as its owner, whoever started it, no longer does. A link
    /// stays a link, and nobody follows it. A pipe, a socket or a device is an [error](PackError::Unfit).
    ///
    /// Nobody may change the folder in the meantime. The image could have some of it from before and some from after. If a
    /// folder or a file becomes a link, it could also have what that leads to. And if a file becomes a named pipe, this may
    /// wait for ever.
    pub fn pack(folder: impl AsRef<Path>) -> Result<Image, PackError> {
        let folder = folder.as_ref();
        let mut packer = Packer::new();
        // Whoever names a link to the folder means the folder.
        let itself = read(folder, |path| fs::metadata(path))?;
        packer.folder(&TreePath::root(), about(&itself))?;

        // Files with several names, by what the host knows them by.
        let mut several = HashMap::new();
        let mut folders = vec![(folder.to_owned(), TreePath::root())];
        while let Some((folder, above)) = folders.pop() {
            for name in read(&folder, names_in)? {
                let path = folder.join(&name);
                let at = above.with(name.as_bytes())?;
                let there = read(&path, |path| match wrong!(ALinkIsFollowed) {
                    false => fs::symlink_metadata(path),
                    true => fs::metadata(path),
                })?;
                let (about, kind) = (about(&there), there.file_type());
                if kind.is_dir() {
                    packer.folder(&at, about)?;
                    folders.push((path, at));
                } else if kind.is_symlink() {
                    let target = read(&path, |path| fs::read_link(path))?;
                    // As on every Linux. A Mac's links have rights of their own.
                    let mode = Mode(0o777);
                    let about = About { mode, ..about };
                    packer.link(&at, about, target.as_os_str().as_bytes())?;
                } else if kind.is_file() {
                    let other = (there.nlink() > 1 && !wrong!(AHardLinkIsACopy))
                        .then(|| several.entry((there.dev(), there.ino())));
                    match other {
                        Some(Entry::Occupied(first)) => packer.same_file(&at, first.get())?,
                        other => {
                            packer.file(&at, about, Contents::HostFile(path))?;
                            if let Some(Entry::Vacant(first)) = other {
                                first.insert(at);
                            }
                        }
                    }
                } else if !wrong!(WhatIsUnfitIsLeftOut) {
                    return Err(PackError::Unfit(path));
                }
            }
        }
        Image::of(packer)
    }
    /// Packs a tree into a file that has no name. It takes room where the host keeps such files, as `TMPDIR` says, and is
    /// gone with the last clone and the last machine that uses it.
    pub fn of(packer: Packer<'_>) -> Result<Image, PackError> {
        let mut file = nameless().map_err(PackError::Write)?;
        packer.write(&mut file)?;
        Ok(Image::without_settings(file))
    }
    /// A file that was [packed](Packer::write) before. Its head is looked at here. All else in it is checked as a program
    /// comes to it, which hears of an I/O error if something is wrong there.
    ///
    /// **Nobody may write to the file or shorten it any more,** as long as a machine uses it. That can end the whole process.
    /// It may be deleted.
    pub fn open(file: File) -> Result<Image, PackError> {
        let len = file.metadata().map_err(PackError::Write)?.len();
        let mut head = [0; size_of::<PackedHead>()];
        // One that is shorter has nothing where its head should be.
        if len >= Piece::HEAD.len() {
            let done = file.read_exact_at(&mut head, Piece::HEAD.at());
            done.map_err(PackError::Write)?;
        }
        let head = Cursor::new(&head).take::<PackedHead>();
        let tables = head.ok_or(BadImage("the length"));
        if let Err(why) = tables.and_then(|head| head.tables(len))
            && !wrong!(NobodyLooksAtTheHead)
        {
            return Err(PackError::BadImage(why));
        }
        Ok(Image::without_settings(file))
    }
    fn without_settings(file: File) -> Image {
        Image {
            file: file.into(),
            settings: None,
        }
    }
    /// The same files, and how to start their program. They aren't in the packed file.
    #[must_use]
    pub fn with_settings(self, settings: Settings) -> Image {
        Image {
            settings: Some(settings.into()),
            ..self
        }
    }
    /// How the image wants its own program to be started. [`Container::new`](crate::Container::new) does it that way.
    pub fn settings(&self) -> &Settings {
        const NOTHING: &Settings = &Settings {
            entry_point: Vec::new(),
            args: Vec::new(),
            env: Vec::new(),
            folder: Vec::new(),
            user: Vec::new(),
        };
        self.settings.as_deref().unwrap_or(NOTHING)
    }
    /// The packed file. A copy of it can be [opened](Image::open) another time.
    pub fn file(&self) -> &File {
        &self.file
    }
    pub(crate) fn shared(&self) -> Arc<File> {
        self.file.clone()
    }
}
fn read<T>(path: &Path, how: impl FnOnce(&Path) -> io::Result<T>) -> Result<T, PackError> {
    how(path).map_err(|why| PackError::Host {
        path: path.into(),
        why,
    })
}
/// What is in a folder of the host, always in the same order.
fn names_in(folder: &Path) -> io::Result<Vec<OsString>> {
    let names = fs::read_dir(folder)?.map(|entry| Ok(entry?.file_name()));
    let mut names = names.collect::<io::Result<Vec<_>>>()?;
    if !wrong!(AsTheHostListsThem) {
        names.sort();
    }
    Ok(names)
}
/// Everything is root's. If it still ran as its owner, or with its owner's group, it would get more rights than it had.
fn about(there: &Metadata) -> About {
    let kept = match wrong!(ItRunsAsRoot) {
        false => 0o1777,
        true => 0o7777,
    };
    let seconds = there.mtime().saturating_mul(1_000_000_000);
    About {
        user: Uid(0),
        group: Gid(0),
        mode: Mode(there.mode() & kept),
        modified: WallTime(seconds.saturating_add(there.mtime_nsec())),
    }
}
/// It has a name for a moment, which nobody can guess, and only this user may open it.
#[expect(
    clippy::disallowed_methods,
    reason = "nobody runs this file, and for that moment no other user may open it"
)]
pub(crate) fn nameless() -> io::Result<File> {
    let number = RandomState::new().hash_one(process::id());
    let path = env::temp_dir().join(format!("carrick-image-{number:016x}"));
    let mut how = File::options();
    let file = how.read(true).write(true).create_new(true).mode(0o600);
    let file = file.open(&path)?;
    fs::remove_file(&path)?;
    Ok(file)
}
