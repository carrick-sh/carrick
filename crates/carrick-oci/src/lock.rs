//! Who has to wait for whom, between the processes that share a store and between the threads of each.
//!
//! There are two locks for the whole store, and one for each image that somebody packs. Whoever takes more than one takes
//! `blobs.lock` first:
//!
//! - `blobs.lock`: a blob that is there stays there. Pulls share it, and so do open images. A clean-up has it alone.
//! - `names.lock`: a name still means what it meant a moment ago. Whoever changes a name has it, alone, and never
//!   while it asks a registry or tells somebody of a [`Step`].
//! - The one beside a packed file: whoever has it makes that file, or looks if somebody has. It has an open image too, and
//!   so it shares `blobs.lock`.
//!
//! The system lets go of them when a process ends, however that happens. The files are empty. Those of the store stay for
//! good, and a clean-up deletes the others: it has `blobs.lock` alone, so nobody packs.
use crate::{Error, Step, Watch, go_on, store::disk};
use carrick_wire::wrong;
use std::{
    fs::{File, TryLockError},
    io::ErrorKind,
    path::Path,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum How {
    Shared,
    Alone,
}

/// A lock that somebody has, until this is dropped.
#[derive(Debug)]
pub(crate) struct Lock(File);

impl Lock {
    /// If somebody else has it, this says [`Step::Waits`] and then waits.
    pub(crate) fn take(path: &Path, how: How, watch: Watch<'_>) -> Result<Lock, Error> {
        let open = File::options().create(true).append(true).open(path);
        let file = open.map_err(disk("open", path))?;
        if how == How::Shared && wrong!(NobodyShares) {
            return Ok(Lock(file));
        }
        let now = match how {
            How::Shared => file.try_lock_shared(),
            How::Alone => file.try_lock(),
        };
        match now {
            Ok(()) => return Ok(Lock(file)),
            Err(TryLockError::WouldBlock) => go_on(watch, Step::Waits)?,
            Err(TryLockError::Error(why)) => return Err(disk("lock", path)(why)),
        }
        loop {
            let then = match how {
                How::Shared => file.lock_shared(),
                How::Alone => file.lock(),
            };
            match then {
                Ok(()) => return Ok(Lock(file)),
                // By a signal to this process, which has nothing to do with the lock.
                Err(why) if why.kind() == ErrorKind::Interrupted => {}
                Err(why) => return Err(disk("lock", path)(why)),
            }
        }
    }

    /// To close the file isn't enough: a process that is just being started by another thread has it open too.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "if this fails, the file is closed a moment later"
    )]
    pub(crate) fn let_go(&self) {
        let _ = self.0.unlock();
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        self.let_go();
    }
}
