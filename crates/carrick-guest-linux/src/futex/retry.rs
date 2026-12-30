//! Whether a sleep that something has cut short looks at its number again.
use carrick_sync::Ended;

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
/// `prev_look`: what the try that has just ended did about the number.
///
/// An alert that came before the thread queued counts as one that came after it: a signal's alert stays until the signal has been taken, so it's
/// handled before the next try.
pub(crate) fn finishes(ended: Result<(), Ended>, prev_look: RetryLook) -> WaitEnd {
    match ended {
        Ok(()) => WaitEnd::Woken,
        Err(Ended::TimedOut) => WaitEnd::TimedOut,
        Err(why) => {
            let retry = if prev_look == RetryLook::Read && matches!(why, Ended::Attention(_)) {
                RetryLook::Skip
            } else {
                RetryLook::Read
            };
            WaitEnd::Ended { why, retry }
        }
    }
}
