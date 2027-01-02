//! An always-open gate for every operation of `carrick-files`, only in a planted build (3.12).
//!
//! Slice 9's host waits don't exist yet. Waiting here before returning an answer lets
//! `Stumble::WaitOnce` find every file operation by itself and try stalling or killing a thread
//! at each one. In every non-planted build this module is not compiled at all.
use crate::FileEnd;
use carrick_mem::{
    Sys,
    later::{HoldFile, WaitKind, seen_file},
};
use carrick_sync::{At, Current, Level, MayWaitForever, Until};

/// Which operation of [`Node`](crate::Node) is about to wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    Attr = 1,
    Lookup = 2,
    Called = 3,
    Parent = 4,
    List = 5,
    Read = 6,
    LookAt = 7,
    Target = 8,
    WholeTree = 9,
    Make = 10,
    Ask = 11,
    Remove = 12,
    Rename = 13,
    Link = 14,
    Change = 15,
    Write = 16,
    Cut = 17,
    Sync = 18,
    Object = 19,
    MakeNameless = 20,
    LastMark = 21,
    Finds = 22,
    KeepsRoom = 23,
}
/// The gate has room for all of them.
const _: WaitKind = WaitKind::new(Op::KeepsRoom as u8);
impl Op {
    fn kind(self) -> WaitKind {
        WaitKind::new(self as u8)
    }
}

/// Waits once at the always-open gate before answering.
#[inline(never)]
pub(crate) fn wait<S: Sys, H: MayWaitForever>(
    at: &mut At<'_, H>,
    me: &Current<'_, S>,
    op: Op,
    until: Until,
) -> Result<(), FileEnd> {
    if carrick_wire::wrong!(AFileWaitIsSkipped) {
        return Ok(());
    }
    S::memory()
        .later
        .wait(at, me, op.kind(), until)
        .map_err(FileEnd::Ended)
}

/// Only for planted mistakes (`AWaitUnderThePosition`): waits ignoring a kill.
pub fn wait_ignoring_kill<S: Sys, H: MayWaitForever>(
    at: &mut At<'_, H>,
    me: &Current<'_, S>,
    op: Op,
) {
    S::memory().later.wait_ignoring_kill(at, me, op.kind());
}

/// Closes the gate for `op` until [`let_go`] opens it again or a kill/signal ends the wait.
pub fn hold<S: Sys, H: Level>(at: &mut At<'_, H>, op: Op) {
    S::memory().later.hold(at, op.kind());
}
/// Opens the gate and wakes any parked waiters.
pub fn let_go<S: Sys, H: Level>(at: &mut At<'_, H>) {
    S::memory().later.let_go(at);
}
/// How many waits for `op` have reached this machine's gate.
///
/// Bare: a count of waits.
pub fn seen<S: Sys, H: Level>(at: &mut At<'_, H>, op: Op) -> u32 {
    S::memory().later.seen(at, op.kind())
}

/// Arms a one-shot hold on the next wait for `op`, for host-driven fake-CPU tests.
pub fn hold_next(op: Op) -> HoldFile {
    HoldFile::arm(op.kind())
}
/// How many waits for `op` have run since the process started, for host-driven fake-CPU tests.
///
/// Bare: a count of waits.
pub fn count(op: Op) -> u32 {
    seen_file(op.kind())
}
