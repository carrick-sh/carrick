//! The soft carrier's record of the stage-2 windows that back high-VA pages
//! on first touch (#3294).
//!
//! The engine backs each hole of a high-VA mapping with one fresh private
//! window when the guest first touches it, and tells the backend when the
//! leaves of a VA range are gone (munmap, `MADV_DONTNEED`, `MAP_FIXED`
//! reuse, a zeroing move). A window leaves stage 2 when none of its VAs is
//! live any more, so a guest that maps, touches and unmaps the same VA
//! forever holds a bounded number of windows.
//!
//! Each window keeps the VAs it still backs as sorted, disjoint ranges.
//! A VA is live in at most one window: backing a VA still live in another
//! window is a missed release, a broken invariant the caller reports.

use std::collections::BTreeMap;
use std::ops::Range;

/// One first-touch window: the VA span it was made for, its GPA, and the
/// VAs it still backs.
#[derive(Debug)]
struct Window {
    va_end: u64,
    gpa: u64,
    live: Vec<Range<u64>>,
}

/// The GPA extent of a window that no VA backs any more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RetiredWindow {
    pub(crate) gpa: u64,
    pub(crate) len: u64,
}

/// A VA asked to be backed is still live in an earlier window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StillLive {
    pub(crate) va: u64,
    pub(crate) window_va: u64,
}

/// Every live first-touch window, keyed by the first VA it was made for and
/// its GPA (unique: a VA can be backed again while an older window still
/// backs the VAs after it).
#[derive(Debug, Default)]
pub(crate) struct FirstTouchWindows {
    by_va: BTreeMap<(u64, u64), Window>,
    /// The longest span any recorded window was made for: a window that
    /// overlaps a query starts at most this far below it.
    max_span: u64,
}

impl FirstTouchWindows {
    /// The windows whose span may overlap `[va, end)`.
    fn overlapping(&self, va: u64, end: u64) -> impl Iterator<Item = (&(u64, u64), &Window)> {
        self.by_va
            .range((va.saturating_sub(self.max_span), 0)..(end, 0))
            .filter(move |(_, window)| window.va_end > va)
    }

    /// Check that no VA of `[va, va + len)` is live in a recorded window.
    pub(crate) fn check_vacant(&self, va: u64, len: u64) -> Result<(), StillLive> {
        let end = va.saturating_add(len);
        for (&(window_va, _), window) in self.overlapping(va, end) {
            if let Some(live) = window.live.iter().find(|r| r.start < end && va < r.end) {
                return Err(StillLive {
                    va: live.start.max(va),
                    window_va,
                });
            }
        }
        Ok(())
    }

    /// Record a window at `gpa` backing `[va, va + len)`, after
    /// [`Self::check_vacant`] passed for it.
    pub(crate) fn insert(&mut self, va: u64, len: u64, gpa: u64) {
        let end = va.saturating_add(len);
        self.max_span = self.max_span.max(len);
        self.by_va.insert(
            (va, gpa),
            Window {
                va_end: end,
                gpa,
                live: std::iter::once(va..end).collect(),
            },
        );
    }

    /// `[va, va + len)` no longer has leaves: drop those VAs from every
    /// window, and return the windows that back nothing any more (removed
    /// from the record; the caller unmaps them from stage 2).
    pub(crate) fn release(&mut self, va: u64, len: u64) -> Vec<RetiredWindow> {
        let end = va.saturating_add(len);
        let touched: Vec<(u64, u64)> = self.overlapping(va, end).map(|(&key, _)| key).collect();
        let mut retired = Vec::new();
        for key in touched {
            let Some(window) = self.by_va.get_mut(&key) else {
                continue;
            };
            let mut kept = Vec::with_capacity(window.live.len() + 1);
            for live in window.live.drain(..) {
                if live.end <= va || end <= live.start {
                    kept.push(live);
                    continue;
                }
                if live.start < va {
                    kept.push(live.start..va);
                }
                if end < live.end {
                    kept.push(end..live.end);
                }
            }
            window.live = kept;
            if window.live.is_empty()
                && let Some(window) = self.by_va.remove(&key)
            {
                retired.push(RetiredWindow {
                    gpa: window.gpa,
                    len: window.va_end - key.0,
                });
            }
        }
        retired
    }

    /// How many windows are recorded, and how many VA bytes they still back.
    pub(crate) fn census(&self) -> (usize, u64) {
        let bytes = self
            .by_va
            .values()
            .flat_map(|window| window.live.iter())
            .map(|live| live.end - live.start)
            .sum();
        (self.by_va.len(), bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: u64 = 0x1000;
    const VA: u64 = 0x6415_3400_0000;

    #[test]
    fn a_window_retires_when_its_last_va_is_released() {
        let mut windows = FirstTouchWindows::default();
        windows.check_vacant(VA, 3 * PAGE).expect("vacant");
        windows.insert(VA, 3 * PAGE, 0x30_0000_0000);
        assert_eq!(windows.release(VA + PAGE, PAGE), []);
        assert_eq!(windows.census(), (1, 2 * PAGE));
        // Releasing the same VAs again changes nothing.
        assert_eq!(windows.release(VA + PAGE, PAGE), []);
        assert_eq!(windows.census(), (1, 2 * PAGE));
        assert_eq!(windows.release(VA, PAGE), []);
        assert_eq!(
            windows.release(VA + 2 * PAGE, 8 * PAGE),
            [RetiredWindow {
                gpa: 0x30_0000_0000,
                len: 3 * PAGE
            }]
        );
        assert_eq!(windows.census(), (0, 0));
    }

    #[test]
    fn a_released_va_can_be_backed_again_by_a_new_window() {
        let mut windows = FirstTouchWindows::default();
        windows.insert(VA, 4 * PAGE, 0x30_0000_0000);
        assert_eq!(
            windows.check_vacant(VA + 2 * PAGE, PAGE),
            Err(StillLive {
                va: VA + 2 * PAGE,
                window_va: VA
            })
        );
        assert_eq!(windows.release(VA + 2 * PAGE, PAGE), []);
        windows.check_vacant(VA + 2 * PAGE, PAGE).expect("released");
        windows.insert(VA + 2 * PAGE, PAGE, 0x30_0000_4000);
        assert_eq!(windows.census(), (2, 4 * PAGE));
        // One release spanning both windows retires both.
        let mut retired = windows.release(VA, 4 * PAGE);
        retired.sort_by_key(|window| window.gpa);
        assert_eq!(
            retired,
            [
                RetiredWindow {
                    gpa: 0x30_0000_0000,
                    len: 4 * PAGE
                },
                RetiredWindow {
                    gpa: 0x30_0000_4000,
                    len: PAGE
                }
            ]
        );
        assert_eq!(windows.census(), (0, 0));
    }

    #[test]
    fn backing_a_window_s_released_head_keeps_its_live_tail() {
        let mut windows = FirstTouchWindows::default();
        windows.insert(VA, 3 * PAGE, 0x30_0000_0000);
        assert_eq!(windows.release(VA, PAGE), []);
        windows.check_vacant(VA, PAGE).expect("head released");
        windows.insert(VA, PAGE, 0x30_0000_3000);
        assert_eq!(windows.census(), (2, 3 * PAGE));
        assert_eq!(
            windows.release(VA + PAGE, 2 * PAGE),
            [RetiredWindow {
                gpa: 0x30_0000_0000,
                len: 3 * PAGE
            }]
        );
        assert_eq!(windows.census(), (1, PAGE));
    }

    #[test]
    fn churn_holds_one_window() {
        let mut windows = FirstTouchWindows::default();
        for round in 0..10_000u64 {
            windows.check_vacant(VA, PAGE).expect("released last round");
            windows.insert(VA, PAGE, 0x30_0000_0000 + round * PAGE);
            assert_eq!(windows.census(), (1, PAGE));
            assert_eq!(windows.release(VA, PAGE).len(), 1);
        }
        assert_eq!(windows.census(), (0, 0));
    }
}
