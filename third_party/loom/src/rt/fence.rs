use crate::rt::{self, atomic, Access, Execution, Location, VersionVec};
use carrick_wire::wrong;

use std::sync::atomic::Ordering;

/// All `SeqCst` fences are in one order, and each sees what those before it had seen. So such a fence
/// is a step of its own. If it ran together with the step before it, that step could never be seen
/// without it.
#[derive(Debug, Default)]
pub(super) struct State {
    last_access: Option<Access>,
}

/// Implements atomic fence behavior
pub(crate) fn fence(ordering: Ordering, location: Location) {
    if ordering == Ordering::SeqCst && !wrong!(FenceIsNoStep) {
        let all = rt::execution(|execution| {
            let objects = &mut execution.objects;
            *execution
                .fences
                .get_or_insert_with(|| objects.insert(State::default()))
        });
        all.branch_opaque(location);
    }

    rt::synchronize(|execution| match ordering {
        Ordering::Acquire => fence_acq(execution),
        Ordering::Release => fence_rel(execution),
        Ordering::AcqRel => fence_acqrel(execution),
        Ordering::SeqCst => fence_seqcst(execution),
        Ordering::Relaxed => panic!("there is no such thing as a relaxed fence"),
        order => unimplemented!("unimplemented ordering {:?}", order),
    });
}

fn fence_acq(execution: &mut Execution) {
    // Find all stores for all atomic objects and, if they have been read by
    // the current thread, establish an acquire synchronization.
    for state in execution.objects.iter_mut::<atomic::State>() {
        state.fence_acq(&mut execution.threads);
    }
}

fn fence_rel(execution: &mut Execution) {
    // take snapshot of cur view and record as rel view
    let active = execution.threads.active_mut();
    active.released = active.causality;
}

fn fence_acqrel(execution: &mut Execution) {
    fence_acq(execution);
    fence_rel(execution);
}

fn fence_seqcst(execution: &mut Execution) {
    fence_acqrel(execution);
    execution.threads.seq_cst_fence();
}

impl State {
    /// The last access of all is enough: whoever uses it depends on everybody before.
    pub(super) fn dependent_accesses(&self) -> impl Iterator<Item = &Access> {
        self.last_access.iter()
    }

    pub(super) fn set_last_access(&mut self, path_id: usize, version: &VersionVec) {
        self.last_access = Some(Access::new(path_id, version));
    }
}
