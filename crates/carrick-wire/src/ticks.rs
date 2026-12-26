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
    /// The first tick by which so much time has passed, so whoever waits for it never comes too early. If the counter can't come that far,
    /// it's the last one there is. No machine lives that long.
    pub fn after(since_zero: Duration, hz: NonZeroU64) -> Ticks {
        const SECOND: NonZeroU128 = NonZeroU128::new(1_000_000_000).unwrap();
        let ticks = since_zero.as_nanos().saturating_mul(u128::from(hz.get()));
        let whole = if wrong!(ATimeComesTooEarly) {
            ticks / SECOND
        } else {
            ticks.div_ceil(SECOND.get())
        };
        Ticks(u64::try_from(whole).unwrap_or(if wrong!(AFarTimeIsNow) { 0 } else { u64::MAX }))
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
