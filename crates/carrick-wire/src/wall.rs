//! The wall clock. The host sets it while the machine runs, and each CPU of the guest reads it.
use crate::{Atomics, Shared, Ticks, WallTime, laid_out, order, wrong};
use core::{
    num::{NonZeroU64, NonZeroU128},
    sync::atomic::{
        AtomicU32, AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
    time::Duration,
};

/// How the wall clock is set. It goes on with the counter, but for one second in which it may go a little faster or slower. So a clock that
/// is a little ahead of the host's never goes back for that: it goes slower until the other one has come.
///
/// Nobody else can make one, so `before` and `after` are never further apart than [`FAR`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setting {
    /// Until then the clock goes as `before` says, and a second later as `after` does.
    from: Ticks,
    /// What it said when the counter was 0, as somebody works that out who looks at it before `from`.
    before: WallTime,
    /// The same for whoever looks a second after `from`, or later.
    after: WallTime,
}
/// The host's clock may be so many nanoseconds away, and ours is right enough.
///
/// Bare: `abs_diff` of two times is a number. So is the next one.
const ENOUGH: u64 = 1_000_000;
/// If it's further away than this, somebody has set it, or the host has slept.
const FAR: u64 = 100_000_000;

impl Setting {
    /// The clock said this when the counter was 0, and has gone with it ever since.
    pub const fn always(zero: WallTime) -> Setting {
        Setting {
            from: Ticks(0),
            before: zero,
            after: zero,
        }
    }
    /// What the clock says at that tick, if the counter makes `hz` of them in a second.
    pub fn shows(&self, now: Ticks, hz: NonZeroU64) -> WallTime {
        let Setting {
            from,
            before,
            after,
        } = *self;
        let gone = now.0.saturating_sub(from.0);
        if gone >= hz.get() || wrong!(ACorrectedClockJumps) {
            return after.saturating_add(now.since_zero(hz));
        }
        // Both go into one sum, and only that is rounded. If each were rounded by itself, two CPUs that look at nearly the same moment
        // could see it go back by a nanosecond. The first is less than 2⁹⁴ and the second less than 2⁹¹. The sum is never less than 0,
        // because the clock goes slower by a tenth at most.
        let counted = i128::from(now.0).saturating_mul(1_000_000_000);
        let apart = i128::from(after.0).saturating_sub(before.0.into());
        let sum = counted.saturating_add(apart.saturating_mul(gone.into()));
        let since = sum.unsigned_abs() / NonZeroU128::from(hz);
        before.saturating_add(Duration::from_nanos_u128(since))
    }
    /// How it should go on from now on, if the clock on the host's wall said `right` when the counter was 0. `None` if it's right enough, or
    /// still on its way to being right.
    ///
    /// - **Less than 1 ms** away is right enough.
    /// - **Up to 100 ms** it goes at most a tenth faster or slower for a second. As fast as that is what Linux lets a clock be corrected too:
    ///   adjtimex(2), `tick`.
    /// - **Further away,** somebody has set the host's clock, or the host has slept. So it jumps, as Linux's clock does then.
    pub fn corrected(&self, now: Ticks, hz: NonZeroU64, right: WallTime) -> Option<Setting> {
        let hz = hz.get();
        if now.0.saturating_sub(self.from.0) < hz && self.before != self.after {
            return None;
        }
        let off = self.after.0.abs_diff(right.0);
        if off < ENOUGH {
            return None;
        }
        let far = off > FAR && !wrong!(NoClockEverJumps);
        if far || wrong!(EachCorrectionIsAJump) {
            return Some(Setting::always(right));
        }
        // Every CPU has to hear of it before anything changes, or one could show a time by the old setting, and then an earlier one by this.
        // That takes about a microsecond, so half a second is plenty. If the host lets our thread wait for even longer just then, the
        // clock can go back by a tenth of what is over.
        let soon = Ticks(now.0.saturating_add(hz / 2));
        Some(Setting {
            from: soon,
            before: self.after,
            after: right,
        })
    }
}

/// Where the host says how the wall clock is set. In guest memory, one for each machine.
///
/// There is room for two settings, and they take turns. So the host never writes over the one that counts, and no CPU ever waits for the
/// host. A CPU that has been away for so long that the host has written both begins again, and that is all.
#[repr(C)]
pub struct WallClock<N = AtomicU32, W = AtomicU64> {
    /// How often the host has set it. Its last bit says which of the two counts.
    times: N,
    _pad: N,
    settings: [Words<W>; 2],
}
/// A [`Setting`], word by word.
#[repr(C)]
struct Words<W> {
    from: W,
    before: W,
    after: W,
}
const _: () = {
    use core::mem::offset_of;
    laid_out(size_of::<WallClock>() == 56 && crate::PROTOCOL == 9);
    laid_out(offset_of!(WallClock, times) == 0 && offset_of!(WallClock, settings) == 8);
    laid_out(offset_of!(Words<AtomicU64>, from) == 0 && offset_of!(Words<AtomicU64>, before) == 8);
    laid_out(offset_of!(Words<AtomicU64>, after) == 16 && size_of::<Words<AtomicU64>>() == 24);
};
// SAFETY: every field is an atomic, and nothing is between them.
unsafe impl Atomics for WallClock {}

impl<N: Shared<u32>, W: Shared<u64>> WallClock<N, W> {
    /// With other atomics, for a model. They are all 0, as in new memory.
    #[cfg(test)]
    pub(crate) fn new(number: fn(u32) -> N, word: fn(u64) -> W) -> WallClock<N, W> {
        let words = || Words {
            from: word(0),
            before: word(0),
            after: word(0),
        };
        WallClock {
            times: number(0),
            _pad: number(0),
            settings: [words(), words()],
        }
    }
    /// Only the host calls it, and one of its threads at a time.
    pub fn set(&self, to: Setting) {
        let times = self.times.load(Relaxed).wrapping_add(1);
        let place = self.place(if wrong!(TheHostWritesOverIt) {
            times.wrapping_add(1)
        } else {
            times
        });
        // Whoever sees one of these also sees every earlier `times`.
        let each = order!(Release, ASettingIsWrittenRelaxed);
        place.from.store(to.from.0, each);
        place.before.store(to.before.0.cast_unsigned(), each);
        place.after.store(to.after.0.cast_unsigned(), each);
        self.times
            .store(times, order!(Release, ASettingIsSaidRelaxed));
    }
    /// How it's set now.
    pub fn get(&self) -> Setting {
        let mut times = self.times.load(order!(Acquire, ASettingIsHeardRelaxed));
        loop {
            let place = self.place(times);
            let each = order!(Acquire, ASettingIsReadRelaxed);
            let setting = Setting {
                from: Ticks(place.from.load(each)),
                before: WallTime(place.before.load(each).cast_signed()),
                after: WallTime(place.after.load(each).cast_signed()),
            };
            // If the host has begun to write here again, it had said so for the other place before.
            let again = self.times.load(Acquire);
            if again == times || wrong!(TheWallIsReadInHalves) {
                return setting;
            }
            times = again
        }
    }
    fn place(&self, times: u32) -> &Words<W> {
        let [even, odd] = &self.settings;
        if times.is_multiple_of(2) { even } else { odd }
    }
}
