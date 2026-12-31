//! What a parent hears of a child that stops or goes on. `SLICE5.md`, 5.5.
//!
//! **A process that ends has only its end to tell,** whoever asks, and whenever the news was written: on real Linux nobody hears old news behind a kill
//! *(record: `stop_unread`)*. So whoever tells a parent of a stop asks first whether the child [still goes on](Known::still_goes_on): a wait, in
//! [`Member::hears_now`], and SIGCHLD, as it's sent. Neither can do it without a [`GoesOn`], and only that question makes one. A child's entry with its
//! parent may have old news, because nobody reads it without asking.
//!
//! **Nobody can keep the answer for a later hold.** It borrows from the hold of the family's lock in which somebody asked, and doesn't compile outside of
//! it. By then somebody may have ended the process.
use super::*;
use core::marker::PhantomData;

/// This process goes on: nobody has ended it by now. `'hold` is the hold of the family's lock in which somebody has asked.
pub(super) struct GoesOn<'hold>(PhantomData<&'hold ()>);
impl GoesOn<'_> {
    /// Nobody has asked.
    pub(super) fn by_mistake() -> Self {
        GoesOn(PhantomData)
    }
}
impl<S: Sys> Known<S> {
    /// `None` if somebody has ended this process, or it's gone. The process itself says so. Its threads don't, because only a few of them have heard
    /// yet.
    pub(super) fn still_goes_on<'hold>(
        &self,
        at: &mut At<'hold, FamilyL>,
        who: Pid,
    ) -> Option<GoesOn<'hold>> {
        let Some(process) = self.process(who) else {
            return wrong!(WhoeverIsGoneGoesOn).then(GoesOn::by_mistake);
        };
        (!process.is_ending(at)).then_some(GoesOn(PhantomData))
    }
}

/// What a halt makes for the parent to hear.
pub(super) struct HaltNews {
    life: Life,
    did: ChildDid,
}
impl HaltNews {
    pub(super) fn of(news: OfAHalt) -> Self {
        let (life, did) = match news {
            OfAHalt::AllStand(all, by) => {
                all.told();
                (Life::Stands(by), ChildDid::Stopped(by))
            }
            OfAHalt::GoesOn => (Life::WentOn, ChildDid::WentOn),
            OfAHalt::CutShort(by) if wrong!(AStopCutShortStands) => {
                (Life::Stands(by), ChildDid::Stopped(by))
            }
            OfAHalt::CutShort(_) if wrong!(AStopCutShortSaysItGoesOn) => {
                (Life::WentOn, ChildDid::WentOn)
            }
            OfAHalt::CutShort(by) => (Life::WentOn, ChildDid::Stopped(by)),
        };
        HaltNews { life, did }
    }
    /// For its entry with its parent.
    pub(super) fn life(&self) -> Life {
        self.life
    }
    pub(super) fn sigchld(&self, child: Pid, _: &GoesOn<'_>) -> Sender {
        let did = self.did;
        Sender::AChild { child, did }
    }
}
