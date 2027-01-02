//! Bytes from one pipe into another.
//!
//! Whoever moves them sleeps with no turn: at the first pipe for bytes, and then at the second one for room. Then it takes both turns at once and looks again at
//! all of it. If somebody was faster, it sleeps for what that look has found missing. So bytes are always in one of the two pipes, and nothing leaves the
//! first one before there is a place for it.
//!
//! In both turns it touches no program's memory and takes none. A page that is in both pipes has one more owner, and so many can be counted. If that many
//! have it already and nothing else has gone, the call is over and says so: nobody would wake it.
use super::{Others, Reader, There, Writer};
use crate::half::{End, Moved, Of, Shows, Untold};
use carrick_arch::PAGE;
use carrick_mem::{NoMemory, Sys};
use carrick_sync::{At, Current, Ended, MayWaitForever, Until};
use carrick_wire::wrong;

/// What becomes of the bytes in the first pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stay {
    /// They leave it.
    Gone,
    /// It still has them.
    There,
}
/// So many bytes go by one call. The largest pipe holds as many.
const IN_ONE_CALL: usize = 256 * PAGE;

impl<S: Sys> Reader<S> {
    /// At most `most` bytes go from here into another pipe, as many as are there and as it has room for. It waits only as long as nothing at all can go, and with
    /// `None` not even that.
    ///
    /// The caller has made sure that they are two pipes.
    ///
    /// Bare: a count of bytes.
    pub fn goes_into<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        (to, most, stay): (&Writer<S>, usize, Stay),
        until: Option<Until>,
    ) -> Moved {
        let over = |bytes, end| Moved { bytes, end };
        if most == 0 {
            return over(0, End::Done);
        }
        let (from, into) = (&*self.0, &*to.0);
        loop {
            let seen = self.look(at);
            let has_ended = seen.others != Others::There;
            let waited = if seen.there == There::Nothing && !has_ended {
                // It looks at the second pipe only once there is something to bring, as Linux does.
                until.map(|until| self.waits(at, me, until))
            } else {
                let room = to.look(at);
                if room.others != Others::There {
                    return over(0, End::NobodyReads);
                }
                if seen.there == There::Nothing {
                    return over(0, End::Done);
                }
                if room.there == There::Nothing && !wrong!(ItLooksAgainWithoutASleep) {
                    until.map(|until| to.waits(at, me, until))
                } else {
                    Some(Ok(()))
                }
            };
            match waited {
                None => return over(0, End::WouldWait),
                Some(Err(why)) => return over(0, why.into()),
                Some(Ok(())) => {}
            }
            let mut rests = [Untold::default(), Untold::default()];
            let went = from.half.turns_of_both(
                &into.half,
                at,
                me,
                (from, into),
                &mut rests,
                |ours, its, at| {
                    if into.writers.is_alone(at) {
                        return Err(End::NobodyReads);
                    }
                    let most = most.min(IN_ONE_CALL);
                    let went = match stay {
                        Stay::Gone => ours.moves_to(its, most),
                        Stay::There => ours.shows_to(its, most),
                    };
                    went.map_err(|NoMemory| End::NoPage)
                },
            );
            let [ours, its] = rests;
            from.tells_the_rest(at, ours.0);
            into.tells_the_rest(at, its.0);
            match went {
                // Somebody was faster. The look above finds what is missing now.
                Ok(Ok(0)) if !wrong!(WhoeverComesTooLateBringsNothing) => {}
                Ok(Ok(bytes)) => return over(bytes, End::Done),
                Ok(Err(end)) => return over(0, end),
                Err(why) => return over(0, why.into()),
            }
        }
    }
}
impl<S: Sys> Writer<S> {
    /// Sleeps until there is room, or nobody reads any more. It brings nothing, so somebody else may be faster.
    fn waits<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        until: Until,
    ) -> Result<(), Ended> {
        let pipe = &*self.0;
        pipe.half.waits(at, me, (pipe, Of::Writers), until)
    }
}
