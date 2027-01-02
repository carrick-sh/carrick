//! How long a call of a socket may wait: `SO_RCVTIMEO` and `SO_SNDTIMEO` of socket(7).
//!
//! **A limit is for the whole call, and counts from its beginning,** however often bytes come in between. If it's over, the call answers with the part that
//! it has done, or with its error. Whoever sleeps already doesn't hear of a new one *(record: `tcp_time_limits`)*.
//! On Linux only the time counts in which the call waits: `docs/linux.md` has that difference.
//!
//! **Less than no time is not at all,** and then a call is as with `O_NONBLOCK`. Linux shows such a limit as if there were none *(record:
//! `tcp_time_limits`)*.
//!
//! **With a limit no call is made again,** whatever a handler's flags say, and neither after a stop: signal(7). It's EINTR, or the part.
use super::{IfItTakesLong, Socket};
use crate::{
    linux::{Early, LinuxThread},
    signal::{BehindAStop, Cut, NotYet, OrStood, until_a_signal, waits_unless_it_stands},
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Errno, WaitLimit};
use carrick_mem::Sys;
use carrick_sync::{At, Ended, Level, Until};
use carrick_wire::{Ticks, wrong};
use core::time::Duration;

/// Which of the two limits counts for a call.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LimitOf {
    /// `SO_RCVTIMEO`: recv(2), read(2), accept(2).
    Reads,
    /// `SO_SNDTIMEO`: send(2), write(2), connect(2).
    Writes,
}
/// The limit of one call, which has begun.
#[derive(Clone, Copy)]
pub(super) struct ItsTime {
    if_long: IfItTakesLong,
    /// `None` is for ever.
    deadline: Option<Ticks>,
    how: (Cut, BehindAStop),
}
impl ItsTime {
    fn begins<S: Sys>(cx: &Cx<'_, S>, limit: WaitLimit) -> ItsTime {
        let for_ever = ItsTime {
            if_long: IfItTakesLong::Sleeps,
            deadline: None,
            how: (Cut::Restarts, BehindAStop::GoesOn),
        };
        match limit {
            WaitLimit::ForEver => for_ever,
            // It sleeps for nobody, so nothing can cut it short.
            WaitLimit::NotAtAll => ItsTime {
                if_long: IfItTakesLong::SaysSo,
                ..for_ever
            },
            WaitLimit::Until(how_long) => Self::ends_after(cx, how_long),
        }
    }
    fn ends_after<S: Sys>(cx: &Cx<'_, S>, how_long: Duration) -> ItsTime {
        let cut = if wrong!(ACallWithALimitIsMadeAgain) {
            Cut::Restarts
        } else {
            Cut::Interrupted
        };
        let behind = if wrong!(AStopLeavesALimitAlone) {
            BehindAStop::GoesOn
        } else {
            BehindAStop::IsMadeAgain
        };
        let deadline = cx.kernel().deadline(cx.moment_after(how_long));
        ItsTime {
            if_long: IfItTakesLong::Sleeps,
            deadline: deadline.filter(|_| !wrong!(ALimitIsForgotten)),
            how: (cut, behind),
        }
    }
    /// The same for a call that has its own word about that, such as `O_NONBLOCK`.
    pub(super) fn or_says_so(self, if_long: IfItTakesLong) -> IfItTakesLong {
        match self.if_long {
            IfItTakesLong::SaysSo => self.if_long,
            IfItTakesLong::Sleeps => if_long,
        }
    }
    /// The end of a wait, which something else may end before.
    pub(super) fn of(self, until: Until) -> Until {
        let deadline = self.deadline;
        Until { deadline, ..until }
    }
    /// For a wait that only a signal ends before.
    pub(super) fn until(self) -> Until {
        self.of(until_a_signal())
    }
}
impl<S: Sys> Socket<S> {
    /// A call begins.
    pub(super) fn its_time(&self, cx: &mut Cx<'_, S>, of: LimitOf) -> ItsTime {
        let limit = self.limit(&mut cx.at, of);
        ItsTime::begins(cx, limit)
    }
    pub(crate) fn limit<H: Level>(&self, at: &mut At<'_, H>, of: LimitOf) -> WaitLimit {
        let options = self.options_now(at);
        match of {
            LimitOf::Writes if !wrong!(BothWaysHaveOneLimit) => options.writes,
            LimitOf::Reads | LimitOf::Writes => options.reads,
        }
    }
    pub(crate) fn sets_limit<H: Level>(&self, at: &mut At<'_, H>, of: LimitOf, to: WaitLimit) {
        self.options.with(at, |options, _| match of {
            LimitOf::Reads => options.reads = to,
            LimitOf::Writes => options.writes = to,
        })
    }
}
/// [`signal::waits`](crate::signal::waits), for a call with a limit. If that is over, and nothing is done, the answer is `over`.
pub(super) fn waits<S: Sys, T>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (time, over): (ItsTime, Errno),
    mut once: impl FnMut(&mut Cx<'_, S>) -> Result<T, NotYet>,
) -> Result<T, Early> {
    let done = waits_unless_it_stands(cx, me, time.how, |cx| match once(cx) {
        Err(NotYet::Ended(Ended::TimedOut)) => Err(over.into()),
        all @ (Ok(_)
        | Err(NotYet::Early(_) | NotYet::Ended(Ended::Killed(_) | Ended::Attention(_)))) => all,
    });
    done.map_err(|end| match end {
        OrStood::Early(why) => why,
        OrStood::Stood => Errno::EINTR.into(),
    })
}
