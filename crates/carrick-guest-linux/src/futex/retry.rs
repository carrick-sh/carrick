//! Whether a sleep that something has cut short looks at its number again. The models compile this file too: `tests/model/futexes.rs`.
use super::wrong;
use carrick_sync::{Ended, RearmEnd};

/// Whether a retry after an alert may skip re-reading the number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetryLook {
    /// Read the number again (first try, or alert arrived before queueing).
    Read,
    /// Assume the expected value without re-reading (woken after queueing).
    Skip,
}
/// How a futex sleep ended.
#[derive(Debug)]
pub(crate) enum WaitEnd {
    Woken,
    TimedOut,
    Ended { why: Ended, retry: RetryLook },
}
/// Converts a plain (non-rearmable) futex wait result into [`WaitEnd`].
/// Every non-woken end is mapped to `AfterQueue`, including a pre-queue alert: that is safe for
/// plain waits because a signal's alert remains set and is handled on the next try (unlike a
/// wall-clock alert, which `rearm` consumes and clears).
pub(crate) fn finish_plain(res: Result<(), Ended>, prev_look: RetryLook) -> WaitEnd {
    finish_rearm(res.map_err(RearmEnd::AfterQueue), prev_look)
}
pub(crate) fn finish_rearm(res: Result<(), RearmEnd>, prev_look: RetryLook) -> WaitEnd {
    match res {
        Ok(()) => WaitEnd::Woken,
        Err(RearmEnd::BeforeQueue(Ended::TimedOut) | RearmEnd::AfterQueue(Ended::TimedOut)) => {
            WaitEnd::TimedOut
        }
        Err(RearmEnd::BeforeQueue(why)) => {
            // A before-queue alert (such as a wall-clock alert arriving between enrolling on
            // `WallWaiters` and entering the futex bucket) never queued this thread, so the
            // retry must re-read the number rather than assuming it is unchanged.
            let retry = if wrong!(WallAlertBeforeQueueSkipsLook)
                && prev_look == RetryLook::Read
                && matches!(why, Ended::Attention(_))
            {
                RetryLook::Skip
            } else {
                RetryLook::Read
            };
            WaitEnd::Ended { why, retry }
        }
        Err(RearmEnd::AfterQueue(why)) => {
            let retry = if prev_look == RetryLook::Read && matches!(why, Ended::Attention(_)) {
                RetryLook::Skip
            } else {
                RetryLook::Read
            };
            WaitEnd::Ended { why, retry }
        }
    }
}
