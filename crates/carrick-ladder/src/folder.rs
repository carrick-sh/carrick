//! A folder for as long as somebody needs it.

use carrick_wire::wrong;
use std::{
    env, fs, io,
    ops::Deref,
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    thread,
};

/// An empty folder of our own, beside the machine's other temporary files. It goes with all that is in it when this is
/// dropped, so also after an error or a panic. Only a process that is killed leaves it behind.
#[derive(Debug)]
pub struct Folder(PathBuf);
impl Folder {
    /// `what` is for whoever finds it.
    pub fn new(what: &str) -> io::Result<Folder> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, Relaxed);
        let name = format!("carrick-ladder-{what}-{}-{number}", process::id());
        let path = env::temp_dir().join(name);
        fs::create_dir(&path)?;
        Ok(Folder(path))
    }
}
impl Deref for Folder {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}
impl AsRef<Path> for Folder {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}
impl Drop for Folder {
    /// If it can't go, that is an error too, and nobody has to look for it later.
    fn drop(&mut self) {
        let gone = match wrong!(AFolderStays) {
            true => Ok(()),
            false => fs::remove_dir_all(&self.0),
        };
        let left = self.0.exists();
        if (gone.is_err() || left) && !thread::panicking() {
            panic!("{} stays behind: {gone:?}", self.0.display())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic;

    #[test]
    fn nothing_is_left_of_a_folder() {
        for panics in [false, true] {
            let folder = Folder::new("test").expect("a folder");
            fs::create_dir(folder.join("inside")).expect("a folder in it");
            fs::write(folder.join("inside/file"), "text").expect("a file in that");
            let path = folder.to_path_buf();
            let ended = panic::catch_unwind(move || {
                let _folder = folder;
                assert!(!panics, "as a test does that fails")
            });
            let stays = path.exists();
            // Also when this test fails.
            let _ = fs::remove_dir_all(&path);
            assert!(!stays, "it stays behind, after a panic: {panics}");
            assert_eq!(ended.is_err(), panics);
        }
    }
}
