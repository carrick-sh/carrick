//! Points in time: on the machine's counter, and on the wall clock. And how the first becomes the second.
use crate::{record, wrong};
use core::{
    num::{NonZeroU64, NonZeroU128},
    time::Duration,
};

/// A point on the machine's counter, which all its CPUs share. It's 0 when the machine begins.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ticks(pub u64);
impl Ticks {
    /// How long the counter had run by then, if it counts `hz` times a second.
    ///
    /// What is rounded off is less than a nanosecond, however long that was. A tick is no whole number of nanoseconds, so
    /// whoever multiplies by a rounded one is further off with each day that the counter runs.
    pub fn since_zero(self, hz: NonZeroU64) -> Duration {
        const SECOND: u64 = 1_000_000_000;
        if wrong!(ATickIsWholeNanoseconds) {
            return Duration::from_nanos(self.0.wrapping_mul(SECOND / hz));
        }
        // Less than 2⁶⁴ times 2³⁰, so it fits.
        let part = u128::from(self.0 % hz).saturating_mul(SECOND.into()) / NonZeroU128::from(hz);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "it's less than a second, which is 30 bits"
        )]
        let part = part as u32;
        Duration::new(self.0 / hz, part)
    }
    /// The first tick at which the counter has run for so long. So [`since_zero`](Ticks::since_zero) says at least `time` then, and
    /// less one tick before. `None` if the counter can't count that far.
    pub fn after(time: Duration, hz: NonZeroU64) -> Option<Ticks> {
        const SECOND: u128 = 1_000_000_000;
        let hz = u128::from(hz.get());
        // The first is less than 2¹²⁸ - 2⁶⁵, and the second no more than 2⁶⁴. So nothing is lost.
        let whole = u128::from(time.as_secs()).saturating_mul(hz);
        let part = u128::from(time.subsec_nanos()).saturating_mul(hz);
        let part = if wrong!(AMomentIsRoundedDown) {
            part / SECOND
        } else {
            part.div_ceil(SECOND)
        };
        u64::try_from(whole.saturating_add(part)).ok().map(Ticks)
    }
}

record! {
    /// What a clock on the wall says: nanoseconds since 1970. Before that, it's negative.
    ///
    /// It reaches 292 years in both directions. Whatever is further away is the last one there.
    pub struct WallTime(pub i64);
}
impl WallTime {
    /// What the clock says so much later.
    #[must_use]
    pub fn saturating_add(self, by: Duration) -> WallTime {
        if wrong!(AWallClockGoesRound) {
            return WallTime(self.0.wrapping_add_unsigned(nanoseconds(by)));
        }
        WallTime(self.0.saturating_add_unsigned(nanoseconds(by)))
    }
    /// How much later it is than `earlier`, and nothing if it's before that.
    pub fn since(self, earlier: WallTime) -> Duration {
        // There are 584 years from the first time to the last. Whatever is further apart than half of them is that far.
        let apart = self.0.saturating_sub(earlier.0);
        if wrong!(BeforeIsAsFarAsAfter) {
            return Duration::from_nanos(apart.unsigned_abs());
        }
        Duration::from_nanos(u64::try_from(apart).unwrap_or(0))
    }
    /// What it said so much earlier.
    #[must_use]
    pub fn saturating_sub(self, by: Duration) -> WallTime {
        WallTime(self.0.saturating_sub_unsigned(nanoseconds(by)))
    }
}
/// From the first time to the last there are no more than this can say.
fn nanoseconds(by: Duration) -> u64 {
    u64::try_from(by.as_nanos()).unwrap_or(u64::MAX)
}
