//! What a process that begins empty is to load, in the kernel's own memory.
use crate::Cx;
use carrick_mem::{Bytes, Held, NotTaken, Ref, Sys, TakeError, UserRange};
use carrick_wire::wrong;

/// The bytes that say what a new process loads: [`Cx::launch_inside`]. The description counts for the container.
///
/// There is no way to have one that doesn't count. The bytes and their count go together, once the load is over or if nobody
/// commits the child.
pub struct Description<S: Sys> {
    bytes: Ref<Bytes<S>>,
    /// Its pages.
    held: Held<S>,
}
impl<S: Sys> Description<S> {
    /// Of bytes that the kernel has already.
    pub fn of(cx: &mut Cx<'_, S>, bytes: Bytes<S>) -> Result<Description<S>, TakeError> {
        let mut held = nothing_yet(cx);
        if !wrong!(AReadyDescriptionIsntCounted) {
            held.more(Bytes::<S>::pages_of(bytes.len()))
        }
        let bytes = bytes.share(&mut cx.at)?;
        Ok(Description { bytes, held })
    }
    pub(crate) fn into_parts(self) -> (Ref<Bytes<S>>, Held<S>) {
        (self.bytes, self.held)
    }
}
fn nothing_yet<S: Sys>(cx: &Cx<'_, S>) -> Held<S> {
    Held::nothing(cx.process().container().tally().clone())
}
impl<S: Sys> Cx<'_, S> {
    /// A description that the calling program has in its memory, copied once: [`bytes_from`](Cx::bytes_from), which says what ends
    /// that. Whoever calls this sets its own limit first, far below what [`Bytes`] can hold.
    ///
    /// Its pages count before anybody takes them. If the copy fails, all of it goes back.
    pub fn description_from(&mut self, from: UserRange) -> Result<Description<S>, NotTaken> {
        if from.len() > Bytes::<S>::MOST {
            return Err(NotTaken::TooLong);
        }
        let mut held = nothing_yet(self);
        if !wrong!(ADescriptionIsntCounted) {
            held.more(Bytes::<S>::pages_of(from.len()))
        }
        let bytes = self.bytes_from(from)?;
        let bytes = bytes.share(&mut self.at).map_err(|why| match why {
            TakeError::NoMemory => NotTaken::NoRoom,
            TakeError::Killed(why) => why.into(),
        })?;
        Ok(Description { bytes, held })
    }
}
