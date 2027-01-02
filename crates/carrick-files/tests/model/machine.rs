//! What several CPUs have at once in a container's root, and the words for it.
use carrick_files::{FileNr, Kind};
use carrick_kernel::model::machine::{beside, join_all};
use carrick_mem::TakeError;
use carrick_sync::Ended;
use std::sync::{Arc, Mutex};

/// An image: the folder, the name there, the file, and what that is. It never changes and never waits.
#[derive(Clone, Copy)]
pub struct Image(pub &'static [(FileNr, char, FileNr, Kind)]);
pub const ROOT: FileNr = FileNr(1);
/// A name in a folder.
pub type Place = (FileNr, char);
/// Which file somebody means.
#[derive(Clone, Copy)]
pub enum What {
    Name(Place),
    /// One that they know by its number.
    Looked(FileNr),
}
/// What somebody does with a file for as long as they keep it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    Reads,
    Writes,
    Runs,
    /// Nothing: the look says that they may not.
    Refused,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    NotThere,
    FolderHasGone,
    HasNames,
    IntoItself,
    Refused,
    MemoryIsFull,
    Ended,
}
impl From<TakeError> for No {
    fn from(_: TakeError) -> No {
        No::MemoryIsFull
    }
}
impl From<Ended> for No {
    fn from(_: Ended) -> No {
        No::Ended
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Made {
    New(FileNr),
    There(FileNr),
}

/// Something that several CPUs have at once.
pub trait OnEachCpu<const SHIPS: bool>: Clone + 'static {}
/// What another CPU says once it has stopped.
pub struct Says<const SHIPS: bool, T>(Arc<Mutex<Option<T>>>);
impl<const SHIPS: bool, T> Says<SHIPS, T> {
    pub fn hears(self) -> T {
        join_all::<SHIPS>();
        self.0.lock().unwrap().take().expect("it has stopped")
    }
}
pub fn on_another_cpu<const SHIPS: bool, C: OnEachCpu<SHIPS>, T: 'static>(
    root: &C,
    does: impl FnOnce(&C) -> T + 'static,
) -> Says<SHIPS, T> {
    let said = Arc::new(Mutex::new(None));
    let (root, says) = (root.clone(), said.clone());
    beside::<SHIPS>(move || {
        let what = does(&root);
        *says.lock().unwrap() = Some(what)
    });
    Says(said)
}
