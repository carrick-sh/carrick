//! Where a waiting thread came in from user space: a lock-free seqlock of atomics written only
//! by the thread itself when entering and leaving sleep (zero writes on non-blocking calls).
use carrick_sync::{AtomU64, Platform};
use carrick_wire::wrong;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

const KIND_CALL: u64 = 1;
const KIND_OTHER: u64 = 2;

/// One 64-bit user register word (call number, argument, stack pointer, or instruction pointer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegWord(u64);
impl RegWord {
    /// Bare: raw 64-bit user register word.
    pub const fn new(raw: u64) -> Self {
        RegWord(raw)
    }
    /// Bare: raw 64-bit user register word.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Odd seqlock generation counter returned by [`WaitingAt::enter`] and consumed by [`WaitingAt::leave`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitTurn(u64);

/// Where a waiting thread came in from user space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitingIn {
    Call {
        nr: RegWord,
        args: [RegWord; 6],
        sp: RegWord,
        pc: RegWord,
    },
    Other {
        sp: RegWord,
        pc: RegWord,
    },
}

/// Lock-free atomic snapshot of where a waiting thread came in.
///
/// Ownership: only the owning thread calls [`enter`](Self::enter) and [`leave`](Self::leave),
/// around its sleep (`switch_away`), or around all of its standing ([`Cx::stands_still`](crate::Cx::stands_still)). Any other thread may call [`read`](Self::read)
/// without holding a lock on the target thread; if the thread runs again after waking or starts
/// a new sleep during the read, `turn` changes and `read` returns `None` ("running").
/// Callers that also want a freshly woken thread to report "running" before it gets a CPU check
/// [`Thread::is_waiting`](crate::Thread::is_waiting) first.
pub struct WaitingAt<P: Platform> {
    /// Even while running or writing payload; odd while waiting with a consistent payload.
    turn: P::U64,
    kind: P::U64,
    nr: P::U64,
    args: [P::U64; 6],
    sp: P::U64,
    pc: P::U64,
}

impl<P: Platform> WaitingAt<P> {
    pub fn new() -> Self {
        WaitingAt {
            turn: P::U64::new(0),
            kind: P::U64::new(0),
            nr: P::U64::new(0),
            args: [
                P::U64::new(0),
                P::U64::new(0),
                P::U64::new(0),
                P::U64::new(0),
                P::U64::new(0),
                P::U64::new(0),
            ],
            sp: P::U64::new(0),
            pc: P::U64::new(0),
        }
    }

    /// Publishes `what` just before the thread parks. Returns the odd `turn` to pass to
    /// [`leave`](Self::leave) when the thread wakes.
    pub fn enter(&self, what: WaitingIn) -> WaitTurn {
        // Only this thread writes `turn`, and `turn` is always even here.
        let was = self.turn.load(Relaxed);
        match what {
            WaitingIn::Call { nr, args, sp, pc } => {
                self.kind.store(KIND_CALL, Relaxed);
                self.nr.store(nr.get(), Relaxed);
                for (slot, val) in self.args.iter().zip(args) {
                    slot.store(val.get(), Relaxed);
                }
                self.sp.store(sp.get(), Relaxed);
                self.pc.store(pc.get(), Relaxed);
            }
            WaitingIn::Other { sp, pc } => {
                self.kind.store(KIND_OTHER, Relaxed);
                self.sp.store(sp.get(), Relaxed);
                self.pc.store(pc.get(), Relaxed);
            }
        }
        let odd = was.wrapping_add(1);
        self.turn.store(odd, Release);
        WaitTurn(odd)
    }

    /// Whether it's written down already. Only for the thread itself: whoever has written it takes it back, and a sleep inside leaves it alone.
    pub fn is_there(&self) -> bool {
        self.turn.load(Relaxed) & 1 == 1
    }

    /// Marks the thread as no longer waiting after `switch_away` returns.
    pub fn leave(&self, odd: WaitTurn) {
        self.turn.store(odd.0.wrapping_add(1), Relaxed);
        // Orders `turn` becoming even before any subsequent `enter`'s Relaxed payload stores;
        // pairs with the Acquire fence in `read` if a concurrent reader sees a later payload store.
        if !wrong!(WaitingAtSkipsWriteFence) {
            P::fence(Release);
        }
    }

    /// Reads a consistent snapshot if the thread is currently waiting, or `None` if it is
    /// running or ran again during the read.
    pub fn read(&self) -> Option<WaitingIn> {
        let t1 = self.turn.load(Acquire);
        if t1 & 1 == 0 {
            return None;
        }
        let kind = self.kind.load(Relaxed);
        let snap = match kind {
            KIND_CALL => {
                let nr = RegWord::new(self.nr.load(Relaxed));
                let mut args = [RegWord::new(0); 6];
                for (dst, src) in args.iter_mut().zip(&self.args) {
                    *dst = RegWord::new(src.load(Relaxed));
                }
                let sp = RegWord::new(self.sp.load(Relaxed));
                let pc = RegWord::new(self.pc.load(Relaxed));
                WaitingIn::Call { nr, args, sp, pc }
            }
            KIND_OTHER => {
                let sp = RegWord::new(self.sp.load(Relaxed));
                let pc = RegWord::new(self.pc.load(Relaxed));
                WaitingIn::Other { sp, pc }
            }
            _ => return None,
        };
        if !wrong!(WaitingAtSkipsReadFence) {
            P::fence(Acquire);
        }
        if !wrong!(WaitingAtSkipsSecondLook) && self.turn.load(Relaxed) != t1 {
            return None;
        }
        Some(snap)
    }
}

impl<P: Platform> Default for WaitingAt<P> {
    fn default() -> Self {
        Self::new()
    }
}
