//! Which memory should end now that there is no frame left.
use crate::{Memory, Owners, Ref, Sys, Walk};
use carrick_arch::Pages;
use carrick_sync::{At, Drain};
use carrick_wire::wrong;

impl<S: Sys> Memory<S> {
    /// `None` if no program has one.
    ///
    /// 1. One whose programs all have to go already. Then nobody ends who would go on.
    /// 2. The largest one of the container that uses the most. If a program there is process 1, it's like any other, as on Linux.
    ///    Of two that are as large, the newer one ends: it has done less so far.
    ///
    /// A container may use the most and have no program that could end: its shared memory [stays](crate::MemObject::zeros) as long as anybody has
    /// it mapped. Only memories are looked at here, so such a container is passed over, and the next one is chosen.
    ///
    /// A memory that no program has had yet isn't one of these. Whoever makes it may be the first in line, and nobody would hear that it ends.
    ///
    /// Everybody goes on meanwhile. For each memory this takes the lock on a list of all of them and then the line's, each for a few steps.
    /// So whoever marks the memory looks again. What has ended by then is on this CPU's list.
    pub fn who_ends(&self, at: &mut At<'_, Drain>) -> Option<Ref<Owners<S>>> {
        if let Some(goes_anyway) = self.goes_anyway(at)
            && !wrong!(ThePickerPassesOverWhoGoesAnyway)
        {
            return Some(goes_anyway);
        }
        let walk = Walk::over_all(at);
        let mut most: Option<([Pages; 2], Ref<Owners<S>>)> = None;
        let mut last = None;
        while let Some(space) = self.spaces.before(at, last.as_ref()) {
            let holds = space.holds();
            let all = space.is_for().map_or(holds, |tally| walk.found(tally));
            // First its container's sum, and among those of one container its own.
            let sizes = if wrong!(TheLargestProgramEnds) {
                [holds, holds]
            } else {
                [all, holds]
            };
            let is_more = most.as_ref().is_none_or(|(most, _)| sizes > *most);
            if is_more
                && wrong!(ALargeSumOfNobodyEndsTheChoice)
                && !space.owners().is_a_programs(at)
            {
                return None;
            }
            if (is_more || wrong!(TheLastOneEnds)) && space.owners().is_a_programs(at) {
                most = Some((sizes, space.owners().clone()))
            }
            last = Some(space)
        }
        most.map(|(_, its)| its)
    }
    /// Its space may have gone already. So this doesn't go over the spaces.
    fn goes_anyway(&self, at: &mut At<'_, Drain>) -> Option<Ref<Owners<S>>> {
        let mut last = None;
        while let Some(owners) = self.owners.before(at, last.as_ref()) {
            if owners.all_have_to_go(at) {
                return Some(owners);
            }
            last = Some(owners)
        }
        None
    }
}
