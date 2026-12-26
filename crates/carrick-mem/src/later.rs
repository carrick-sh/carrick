//! Always-open gates for slice 3's waits, only in a planted build (3.12).
//!
//! Normally every wait returns at once, and `Stumble::WaitOnce` makes a thread queue there as if
//! the host hadn't answered yet. A test can also close a gate for one kind of wait (`hold`, or
//! `hold_next_file` from a host test thread), observe that a thread has reached it, and open it
//! again (`let_go`) or end the wait with a kill or signal.
#![expect(
    clippy::disallowed_types,
    reason = "only in a planted build, so a host test thread can arm and count file waits"
)]
use crate::Sys;
use carrick_sync::{
    At, Current, Ended, Gate, Level, MayWaitForever, ObjectL, Prompt, State, Until,
};
use core::{
    convert::Infallible,
    sync::atomic::{
        AtomicU8, AtomicU32,
        Ordering::{AcqRel, Acquire, Relaxed, Release},
    },
};

/// How many distinct wait kinds one [`Later`] gate can count (`0..KINDS`).
const KINDS: usize = 9;

/// Which kind of wait a gate is closed for, or counted under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitKind(
    /// Bare: small tag (`0..9`) chosen by the caller (`carrick-files` op, or 0 for an object page).
    pub u8,
);

/// One-shot hold armed by a host test thread (`0` = none, `1..KINDS` = `WaitKind`).
static HOLD_FILE: AtomicU8 = AtomicU8::new(0);
/// How many threads have parked because of [`HOLD_FILE`].
static HELD_FILE: AtomicU32 = AtomicU32::new(0);
/// Total waits observed per [`WaitKind`] on [`Memory::file_later`](crate::Memory::file_later).
static SEEN_FILE: [AtomicU32; KINDS] = [const { AtomicU32::new(0) }; KINDS];

/// The gate's state: open for every kind unless a test has closed it for one.
struct Open {
    held: Option<WaitKind>,
    /// True when `held` came from a one-shot host hold and should clear once the waiter leaves.
    one_shot: bool,
    /// Bare: how many waits of each kind have reached this gate.
    seen: [u32; KINDS],
}
impl State for Open {
    type Want = WaitKind;
    type Got = ();
    const NAME: &'static str = "a host wait";
    fn ready(&self, want: &WaitKind) -> bool {
        self.held != Some(*want)
    }
    fn take(&mut self, _: &WaitKind) {}
}
impl Prompt for Open {}

/// An always-open gate that only exists in a planted build.
pub struct Later<S: Sys> {
    gate: Gate<Open, ObjectL, S>,
    is_file: bool,
}
impl<S: Sys> Later<S> {
    pub(crate) fn for_files() -> Later<S> {
        Later {
            gate: Gate::new(Open {
                held: None,
                one_shot: false,
                seen: [0; KINDS],
            }),
            is_file: true,
        }
    }
    pub(crate) fn for_pages() -> Later<S> {
        Later {
            gate: Gate::new(Open {
                held: None,
                one_shot: false,
                seen: [0; KINDS],
            }),
            is_file: false,
        }
    }
    /// Waits once for `kind`. Returns `Ended` if killed (including under `Spots::Late`) or if an
    /// accepted alert ends the wait while held.
    #[inline(never)]
    pub fn wait<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        kind: WaitKind,
        until: Until,
    ) -> Result<(), Ended> {
        let mut armed_one_shot = false;
        let Ok(got) = self.gate.wait_unless(at, me, kind, until, |state, _| {
            if let Some(slot) = state.seen.get_mut(usize::from(kind.0)) {
                *slot = slot.saturating_add(1);
            }
            if self.is_file {
                if let Some(counter) = SEEN_FILE.get(usize::from(kind.0)) {
                    counter.fetch_add(1, Relaxed);
                }
                if kind.0 != 0
                    && HOLD_FILE
                        .compare_exchange(kind.0, 0, AcqRel, Acquire)
                        .is_ok()
                {
                    state.held = Some(kind);
                    state.one_shot = true;
                    armed_one_shot = true;
                    HELD_FILE.fetch_add(1, Release);
                }
            }
            Ok::<_, Infallible>(())
        });
        if armed_one_shot {
            self.gate.with(at, |state, _| {
                if state.one_shot && state.held == Some(kind) {
                    state.held = None;
                    state.one_shot = false;
                }
            });
        }
        got
    }
    /// Only for planted mistakes (`AWaitUnderThePosition`): a wait that ignores a kill.
    ///
    /// If the thread has already been killed (for instance under `Spots::Late`), or a host test
    /// armed a hold for `kind`, closes the gate so the prompt wait really hangs instead of
    /// returning as if the host had answered.
    #[inline(never)]
    pub fn wait_ignoring_kill<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        me: &Current<'_, S>,
        kind: WaitKind,
    ) {
        self.gate.wait_prompt_after(at, me, kind, |state| {
            if let Some(slot) = state.seen.get_mut(usize::from(kind.0)) {
                *slot = slot.saturating_add(1);
            }
            if self.is_file {
                if let Some(counter) = SEEN_FILE.get(usize::from(kind.0)) {
                    counter.fetch_add(1, Relaxed);
                }
                if kind.0 != 0
                    && HOLD_FILE
                        .compare_exchange(kind.0, 0, AcqRel, Acquire)
                        .is_ok()
                {
                    state.held = Some(kind);
                    state.one_shot = true;
                    HELD_FILE.fetch_add(1, Release);
                }
            }
            if me.word().alive().is_err() {
                state.held = Some(kind);
                state.one_shot = true;
            }
        });
    }
    /// Closes this gate for `kind`, so any thread reaching it parks until [`let_go`](Later::let_go)
    /// or a kill/signal ends its wait.
    pub fn hold<H: Level>(&self, at: &mut At<'_, H>, kind: WaitKind) {
        self.gate.with(at, |state, _| {
            state.held = Some(kind);
            state.one_shot = false;
        });
    }
    /// Opens this gate for every kind and wakes any parked waiters.
    pub fn let_go<H: Level>(&self, at: &mut At<'_, H>) {
        self.gate.with(at, |state, _| {
            state.held = None;
            state.one_shot = false;
        });
    }
    /// How many waits of `kind` have reached this gate.
    ///
    /// Bare: a count of waits.
    pub fn seen<H: Level>(&self, at: &mut At<'_, H>, kind: WaitKind) -> u32 {
        self.gate.with(at, |state, _| {
            state.seen.get(usize::from(kind.0)).copied().unwrap_or(0)
        })
    }
}

/// Arms a one-shot hold on the next file wait of `kind`, cleared on drop.
pub struct HoldFile {
    /// Bare: count of held waits before arming.
    before: u32,
}
impl HoldFile {
    pub fn arm(kind: WaitKind) -> HoldFile {
        let before = HELD_FILE.load(Acquire);
        HOLD_FILE.store(kind.0, Release);
        HoldFile { before }
    }
    /// Whether the armed file wait has been reached.
    pub fn arrived(&self) -> bool {
        HELD_FILE.load(Acquire) != self.before
    }
}
impl Drop for HoldFile {
    fn drop(&mut self) {
        HOLD_FILE.store(0, Release);
    }
}
/// Total file waits observed for `kind` across the process.
///
/// Bare: a count of waits.
pub fn seen_file(kind: WaitKind) -> u32 {
    SEEN_FILE
        .get(usize::from(kind.0))
        .map_or(0, |c| c.load(Relaxed))
}

/// The single kind used for waiting on a page of a [`MemObject`](crate::MemObject).
pub const PAGE: WaitKind = WaitKind(0);

/// Closes the object-page gate for tests.
pub fn hold_page<S: Sys, H: Level>(at: &mut At<'_, H>) {
    S::memory().page_later.hold(at, PAGE);
}
/// Opens the object-page gate and wakes any parked waiters.
pub fn let_go_page<S: Sys, H: Level>(at: &mut At<'_, H>) {
    S::memory().page_later.let_go(at);
}
/// How many object-page waits have reached the gate.
///
/// Bare: a count of waits.
pub fn seen_page<S: Sys, H: Level>(at: &mut At<'_, H>) -> u32 {
    S::memory().page_later.seen(at, PAGE)
}
