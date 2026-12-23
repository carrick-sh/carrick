//! What a switch between two address spaces costs a program: what the guest measures, and how the host reads it.
//!
//! A program touches one set of pages, and then the other, over and over. In one half of the measurement each set is
//! in a space of its own, so every turn begins with a switch, and the CPU forgets every translation. In the other
//! half both sets are in one space, and nothing is forgotten. The memory, the program and the way in and out are the
//! same. So the difference is the most that address-space ids could save: with them the switch itself still costs
//! something.
use carrick_arch::Pages;

/// How many pages the program touches in each turn, for each measurement. A program that only passes a byte on
/// needs about 16. With the last, most CPUs have to look some up again even if nothing is forgotten.
pub const WIDTHS: [Pages; 4] = [Pages(1), Pages(16), Pages(128), Pages(1024)];
/// How many turns one timing has, half of them on each set. So it's long beside a tick of any CPU's clock.
pub const TURNS: u32 = 200;
/// Where the guest leaves the shortest timing in `Shared::out`, in ticks: for each width without a switch, and
/// then with one.
pub const fn place(width: usize, switches: bool) -> usize {
    2 * width + switches as usize
}

/// How many rounds the host asks for: a few, only to see that it still runs, or as many as this variable says.
#[cfg(not(target_os = "none"))]
pub fn rounds() -> u32 {
    let asked = std::env::var("CARRICK_SWITCH_ROUNDS").ok();
    asked.map_or(3, |n| n.parse().expect("CARRICK_SWITCH_ROUNDS is a number"))
}

/// One line of the result.
#[cfg(not(target_os = "none"))]
#[derive(Clone, Copy, Debug)]
pub struct SwitchCost {
    pub pages: Pages,
    /// How long one turn takes in both cases, in nanoseconds.
    pub kept: f64,
    pub dropped: f64,
}
#[cfg(not(target_os = "none"))]
impl SwitchCost {
    /// # Panics
    /// If the guest hasn't measured everything.
    pub fn all(end: &crate::End) -> [SwitchCost; WIDTHS.len()] {
        let turn = |at: usize| {
            assert!(end.out[at] > 0, "timing {at} is missing: {end}");
            end.out[at] as f64 * 1e9 / end.counter_hz as f64 / f64::from(TURNS)
        };
        std::array::from_fn(|i| SwitchCost {
            pages: WIDTHS[i],
            kept: turn(place(i, false)),
            dropped: turn(place(i, true)),
        })
    }
    /// What one switch costs, its own instructions included.
    pub fn switch(&self) -> f64 {
        self.dropped - self.kept
    }
}
#[cfg(not(target_os = "none"))]
impl std::fmt::Display for SwitchCost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:>4} pages: {:>8.0} ns a turn without a switch, {:>8.0} ns with one. The switch costs {:.0} ns",
            self.pages.0,
            self.kept,
            self.dropped,
            self.switch()
        )
    }
}
