//! Each CPU's ring of recent events, for whoever reads the wreckage.

#[derive(Clone, Copy, Debug)]
pub(crate) enum Event {
    EnterUser,
    LeaveUser,
    Switch,
    Wake,
    Idle,
    FlushSent,
    FlushDone,
    RequestSent,
    ReplySeen,
    Fatal,
}
/// Takes no lock, and makes no exit.
pub(crate) fn trace(event: Event, a: u64, b: u64) {
    todo!()
}
