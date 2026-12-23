use crate::rt::{thread, VersionVec, MAX_THREADS};
use carrick_wire::wrong;

#[derive(Debug, Clone)]
pub(crate) struct Access {
    path_id: usize,
    dpor_vv: VersionVec,
}

/// The last access of each thread.
///
/// One access for all of them isn't enough. Two loads don't depend on each other, so neither happens
/// before the other. A later store depends on both, and has to be compared with both. If only the
/// newest load were here, it would hide the other thread's.
#[derive(Debug, Default)]
pub(crate) struct Accesses([Option<Access>; MAX_THREADS]);

impl Access {
    pub(crate) fn new(path_id: usize, version: &VersionVec) -> Access {
        Access {
            path_id,
            dpor_vv: *version,
        }
    }

    /// Location in the path
    pub(crate) fn path_id(&self) -> usize {
        self.path_id
    }

    pub(crate) fn version(&self) -> &VersionVec {
        &self.dpor_vv
    }

    pub(crate) fn happens_before(&self, version: &VersionVec) -> bool {
        self.dpor_vv <= *version
    }
}

impl Accesses {
    pub(crate) fn set(&mut self, thread: thread::Id, path_id: usize, version: &VersionVec) {
        if wrong!(OneLastAccess) {
            self.0 = Default::default();
        }
        self.0[thread.as_usize()] = Some(Access::new(path_id, version));
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Access> {
        self.0.iter().flatten()
    }
}
