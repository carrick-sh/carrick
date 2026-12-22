//! Deleting inside the store without following a link.
//!
//! A path checked and then used again can have a link swapped into it in
//! between. Here a path is resolved one name at a time from the store's root,
//! each directory is held open once reached, and a deletion takes one name in a
//! held directory. The kernel applies such a deletion to the name itself, so
//! nothing beyond a link can be deleted, whatever changes meanwhile.

use std::ffi::OsStr;
use std::io::{Error, ErrorKind, Result};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use crate::entries::NotRemovable;

/// One name in a directory: never `..`, and never a path of several.
#[derive(Clone, Copy)]
pub(crate) struct ChildName<'a>(&'a OsStr);

impl<'a> ChildName<'a> {
    pub(crate) fn new(name: &'a OsStr) -> Result<Self> {
        match Path::new(name).components().next() {
            Some(Component::Normal(only)) if only == name => Ok(Self(name)),
            _ => Err(Error::new(
                ErrorKind::InvalidInput,
                format!("{name:?} is not one name in a directory"),
            )),
        }
    }
}

/// An open directory that was reached from the store's root without a link.
pub(crate) struct HeldDir(OwnedFd);

/// A real directory in the store, and so is every one above it.
pub(crate) struct Resolved<'a> {
    pub(crate) parent: HeldDir,
    pub(crate) name: ChildName<'a>,
    pub(crate) dir: HeldDir,
}

/// Resolve `relative` from `root`, refusing the first link on the way, which
/// may be the path itself. Only `root` may be reached through a link: it is
/// where the user put the store.
pub(crate) fn resolve<'a>(
    root: &Path,
    relative: &'a Path,
) -> std::result::Result<Resolved<'a>, NotRemovable> {
    let mut parent = HeldDir::open(rustix::fs::CWD, root, OFlags::empty())?;
    let mut path = root.to_path_buf();
    let mut names = relative.iter().map(ChildName::new).peekable();
    while let Some(name) = names.next() {
        let name = name?;
        path.push(name.0);
        let dir = match HeldDir::open(&parent.0, name.0, OFlags::NOFOLLOW) {
            Ok(dir) => dir,
            // Hosts differ in the error they give for a link here.
            Err(_) if parent.kind(name)? == Some(FileType::Symlink) => {
                return Err(NotRemovable::Link(path));
            }
            Err(err) => return Err(err.into()),
        };
        if names.peek().is_none() {
            return Ok(Resolved { parent, name, dir });
        }
        parent = dir;
    }
    Err(Error::new(ErrorKind::InvalidInput, "an empty path").into())
}

impl HeldDir {
    fn open(at: impl AsFd, path: impl AsRef<OsStr>, extra: OFlags) -> Result<Self> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | extra;
        let fd = rustix::fs::openat(at, path.as_ref(), flags, Mode::empty())?;
        Ok(Self(fd))
    }

    /// What `name` itself is, a link included. `None` if there is no such name.
    pub(crate) fn kind(&self, name: ChildName<'_>) -> Result<Option<FileType>> {
        match rustix::fs::statat(&self.0, name.0, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(FileType::from_raw_mode(stat.st_mode))),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// Delete the file or link called `name`, never what a link points to.
    pub(crate) fn remove_file(&self, name: ChildName<'_>) -> Result<()> {
        self.unlink(name, AtFlags::empty())
    }

    /// Delete the directory called `name` if it is empty.
    pub(crate) fn remove_dir(&self, name: ChildName<'_>) -> Result<()> {
        self.unlink(name, AtFlags::REMOVEDIR)
    }

    fn unlink(&self, name: ChildName<'_>, flags: AtFlags) -> Result<()> {
        Ok(rustix::fs::unlinkat(&self.0, name.0, flags)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Links that appear once the path is resolved redirect nothing: neither
    /// one in place of the directory nor one in place of its parent.
    #[test]
    fn a_link_swapped_in_after_resolving_is_not_followed() {
        for swapped in ["a", "a/b"] {
            let store = tempfile::TempDir::new().unwrap();
            let outside = tempfile::TempDir::new().unwrap();
            for root in [store.path(), outside.path()] {
                std::fs::create_dir_all(root.join("a/b")).unwrap();
                std::fs::write(root.join("a/b/file"), b"x").unwrap();
            }
            let Resolved { parent, name, dir } = resolve(store.path(), Path::new("a/b")).unwrap();
            let moved = store.path().join("moved");
            std::fs::rename(store.path().join(swapped), &moved).unwrap();
            std::os::unix::fs::symlink(outside.path().join(swapped), store.path().join(swapped))
                .unwrap();

            dir.remove_file(ChildName::new(OsStr::new("file")).unwrap())
                .unwrap();
            // In the first case the held parent moved with the directory. In
            // the second, `b` in the held parent is now the link.
            assert_eq!(parent.remove_dir(name).is_ok(), swapped == "a");
            assert!(outside.path().join("a/b/file").exists(), "{swapped}");
            assert!(!moved.join("file").exists() && !moved.join("b/file").exists());
        }
    }

    #[test]
    fn a_child_name_is_one_name() {
        for name in ["", ".", "..", "/", "a/b", "../a", "a/", "/a"] {
            assert!(ChildName::new(OsStr::new(name)).is_err(), "{name:?}");
        }
        assert!(ChildName::new(OsStr::new("a")).is_ok());
    }
}
