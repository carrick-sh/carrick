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
use carrick_wire::check;
use core::{
    convert::Infallible,
    sync::atomic::{
        AtomicU8, AtomicU32,
        Ordering::{AcqRel, Acquire, Relaxed, Release},
    },
};

/// How many distinct wait kinds one [`Later`] gate can count (`0..KINDS`).
const KINDS: usize = 19;
const _: () = check(KINDS <= u32::BITS as usize, "each has a bit");

/// Which kind of wait a gate is closed for, or counted under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitKind(
    /// Bare: small tag (`0..KINDS`) chosen by the caller (`carrick-files` op, or 0 for an object page).
    u8,
);
impl WaitKind {
    /// It has to be one that the gate can count, or a test would wait at a gate that never closes. In a constant, that's a build error.
    ///
    /// Bare: a small tag (`0..KINDS`).
    pub const fn new(kind: u8) -> WaitKind {
        check(
            (kind as usize) < KINDS,
            "the gate has no room for this kind",
        );
        WaitKind(kind)
    }
}

/// One-shot hold armed by a host test thread (`0` = none, `kind + 1` = `WaitKind(kind)`).
static HOLD_FILE: AtomicU8 = AtomicU8::new(0);
/// How many threads have parked because of [`HOLD_FILE`].
static HELD_FILE: AtomicU32 = AtomicU32::new(0);
/// Total waits observed per [`WaitKind`] on [`Memory::later`](crate::Memory::later).
static SEEN_FILE: [AtomicU32; KINDS] = [const { AtomicU32::new(0) }; KINDS];

/// The gate's state: open for every kind unless a test has closed it for one.
struct Open {
    /// Bitmask of held `WaitKind`s (`bit k` = `WaitKind(k)`).
    held: u32,
    /// Bitmask of held kinds armed via a one-shot host hold.
    one_shot: u32,
    /// Bare: how many waits of each kind have reached this gate.
    seen: [u32; KINDS],
}
impl Open {
    const fn bit(kind: WaitKind) -> u32 {
        1u32 << kind.0
    }
}
impl State for Open {
    type Shared = ();
    type Want = WaitKind;
    type Got = ();
    const NAME: &'static str = "a host wait";
    fn ready(&self, _: &(), want: &WaitKind) -> bool {
        self.held & Open::bit(*want) == 0
    }
    fn take(&mut self, _: &(), _: &WaitKind) {}
}
impl Prompt for Open {}

/// A planted-only lock representing a pipe's turn so `AForkTakesAPipesTurn` can deadlock a fork
/// against a writer holding the pipe's turn.
struct PipeTurnHeld(bool);
impl State for PipeTurnHeld {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "a pipe's turn";
    fn ready(&self, _: &(), _: &()) -> bool {
        !self.0
    }
    fn take(&mut self, _: &(), _: &()) {}
}
impl Prompt for PipeTurnHeld {}

/// An always-open gate that only exists in a planted build.
pub struct Later<S: Sys> {
    gate: Gate<Open, ObjectL, S>,
    pipe_turn: Gate<PipeTurnHeld, ObjectL, S>,
}
impl<S: Sys> Later<S> {
    pub(crate) fn new() -> Later<S> {
        Later {
            gate: Gate::new(Open {
                held: 0,
                one_shot: 0,
                seen: [0; KINDS],
            }),
            pipe_turn: Gate::new(PipeTurnHeld(false)),
        }
    }
    /// Whether `carrick_mem::AForkTakesAPipesTurn` is planted.
    pub fn pipe_turn_mistake() -> bool {
        carrick_wire::planted() == carrick_wire::mistake_number("carrick_mem::AForkTakesAPipesTurn")
    }
    /// Marks that a pipe writer currently holds a pipe's turn (for `AForkTakesAPipesTurn`).
    pub fn enter_pipe_turn<L: Level>(&self, at: &mut At<'_, L>) {
        self.pipe_turn.with(at, |turn, _| turn.0 = true)
    }
    /// Marks that a pipe writer has released a pipe's turn (for `AForkTakesAPipesTurn`).
    pub fn leave_pipe_turn<L: Level>(&self, at: &mut At<'_, L>) {
        self.pipe_turn.with(at, |turn, _| turn.0 = false)
    }
    /// Waits until no pipe writer holds a pipe's turn (for `AForkTakesAPipesTurn`).
    pub fn wait_for_pipe_turn(&self, at: &mut At<'_, carrick_sync::ChangeL>, me: &Current<'_, S>) {
        self.pipe_turn.wait_prompt(at, me, ());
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
        let bit = Open::bit(kind);
        let mut armed_one_shot = false;
        let Ok(got) = self.gate.wait_unless(at, me, kind, until, |state, _| {
            if let Some(slot) = state.seen.get_mut(usize::from(kind.0)) {
                *slot = slot.saturating_add(1);
            }
            if let Some(counter) = SEEN_FILE.get(usize::from(kind.0)) {
                counter.fetch_add(1, Relaxed);
            }
            if let Some(armed) = kind.0.checked_add(1)
                && HOLD_FILE
                    .compare_exchange(armed, 0, AcqRel, Acquire)
                    .is_ok()
            {
                state.held |= bit;
                state.one_shot |= bit;
                armed_one_shot = true;
                HELD_FILE.fetch_add(1, Release);
            }
            Ok::<_, Infallible>(())
        });
        if armed_one_shot {
            self.gate.with(at, |state, _| {
                if state.one_shot & bit != 0 {
                    state.held &= !bit;
                    state.one_shot &= !bit;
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
        let bit = Open::bit(kind);
        self.gate.wait_prompt_after(at, me, kind, |state| {
            if let Some(slot) = state.seen.get_mut(usize::from(kind.0)) {
                *slot = slot.saturating_add(1);
            }
            if let Some(counter) = SEEN_FILE.get(usize::from(kind.0)) {
                counter.fetch_add(1, Relaxed);
            }
            if let Some(armed) = kind.0.checked_add(1)
                && HOLD_FILE
                    .compare_exchange(armed, 0, AcqRel, Acquire)
                    .is_ok()
            {
                state.held |= bit;
                state.one_shot |= bit;
                HELD_FILE.fetch_add(1, Release);
            }
            if me.word().alive().is_err() {
                state.held |= bit;
                state.one_shot |= bit;
            }
        });
    }
    /// Closes this gate for `kind`, so any thread reaching it parks until [`let_go`](Later::let_go)
    /// or a kill/signal ends its wait.
    pub fn hold<H: Level>(&self, at: &mut At<'_, H>, kind: WaitKind) {
        let bit = Open::bit(kind);
        self.gate.with(at, |state, _| {
            state.held |= bit;
            state.one_shot &= !bit;
        });
    }
    /// Opens this gate for every kind and wakes any parked waiters.
    pub fn let_go<H: Level>(&self, at: &mut At<'_, H>) {
        self.gate.with(at, |state, _| {
            state.held = 0;
            state.one_shot = 0;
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
        let armed = kind.0.saturating_add(1);
        HOLD_FILE.store(armed, Release);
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
    S::memory().later.hold(at, PAGE);
}
/// Arms a one-shot hold on the next object-page wait from a host test thread.
pub fn hold_next_page() -> HoldFile {
    HoldFile::arm(PAGE)
}
/// Opens the object-page gate and wakes any parked waiters.
pub fn let_go_page<S: Sys, H: Level>(at: &mut At<'_, H>) {
    S::memory().later.let_go(at);
}
/// How many object-page waits have reached the gate.
///
/// Bare: a count of waits.
pub fn seen_page<S: Sys, H: Level>(at: &mut At<'_, H>) -> u32 {
    S::memory().later.seen(at, PAGE)
}
