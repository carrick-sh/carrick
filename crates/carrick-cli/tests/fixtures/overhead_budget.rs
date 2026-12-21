//! Non-sleep overhead budget for a guest fixture that sleeps by design (#3642).
//!
//! `x86_child_socket_wake.c` sleeps 3.5 s across its timeout and wake rows, so
//! a cap on its total wall time mostly measures the sleep: Carrick's own cost
//! can triple unseen on a quiet host, and a loaded host fails the cap without
//! a regression. This budget bounds each phase's wall time minus its designed
//! sleep instead.
//!
//! Each phase has two bounds, because the two ways to get slower need different
//! ones:
//!
//! - **CPU time** the carrier used in the phase. Waiting for a CPU is not in it,
//!   so a loaded host barely moves it and the bound can be tight. It catches
//!   added work.
//! - **Wall time** beyond the designed sleep. It catches added waiting, such as
//!   a wake that arrives a timer tick late. Load moves it a lot, so its bound is
//!   looser and scales with the load.
//!
//! [`PaceProbe`] measures what both scale with. One thread repeats a fixed unit
//! of pure-CPU work for as long as the guest runs, so over any window
//!
//! ```text
//! d = window wall time / (units finished in it * REFERENCE_UNIT_MS)
//! ```
//!
//! is how much slower than the quiet calibration host that same window was, and
//! the CPU time a unit took is how much slower the CPU itself was. A probe
//! before and after the run would miss load that came and went during it, which
//! is the normal case in a parallel test lane. The total bounds the sum of
//! `cost / d`, so load during one expensive phase is not averaged away over the
//! sleeps.
//!
//! Detection limits:
//! - The probe is one thread. In a short window it can get a whole CPU while the
//!   carrier shares one, so `d` can read low by about half. The wall budgets
//!   leave room for that; the CPU budgets do not need to.
//! - Under load a fixed added sleep does not grow with `d`, so a small one can
//!   fit inside the wall bound.
//! - The run's correctness checks never depend on `d`.

use std::io::{BufRead, BufReader, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Iterations in one unit of the pace probe's fixed work.
const PACE_UNIT_ITERATIONS: u32 = 50_000;

/// Milliseconds one unit takes on the quiet calibration host (an 8-vCPU
/// nested-KVM VM on a Ryzen 9 7950X3D) in this build profile.
const REFERENCE_UNIT_MS: f64 = if cfg!(debug_assertions) { 0.29 } else { 0.04 };

/// Shortest window `d` is read over. A shorter one can fall inside a single
/// scheduler slice, in which the probe either never ran or never stopped.
const MIN_PACE_WINDOW_MS: f64 = 250.0;

/// One part of a run. Phases partition it: the first starts at process spawn,
/// each later one where the one before it ended, and the last ends at exit.
#[derive(Clone, Copy, Debug)]
pub struct PhaseBudget {
    pub name: &'static str,
    /// The first word of the stdout line that ends the phase, timed when it
    /// reaches the harness. `None`, for the last phase only, is process exit.
    pub ends_at: Option<&'static str>,
    /// Sleeps and timeouts the fixture itself asks for in this phase.
    pub designed_sleep_ms: f64,
    /// Most non-sleep wall time the phase may take at `d = 1`.
    pub quiet_wall_ms: f64,
    /// Most CPU time (user, system and guest) the carrier may use in the phase
    /// at reference speed.
    pub quiet_cpu_ms: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct OverheadBudget {
    /// When to stop waiting and capture a live, hung carrier. Not a cost bound.
    pub hang_timeout: Duration,
    pub phases: &'static [PhaseBudget],
    /// Most non-sleep wall time all phases may take together at `d = 1`.
    pub quiet_total_ms: f64,
}

/// One budget line evaluated against a run.
#[derive(Clone, Copy, Debug)]
pub struct BoundCheck {
    pub name: &'static str,
    /// `wall` or `cpu`.
    pub clock: &'static str,
    pub cost_ms: f64,
    pub dilation: f64,
    pub quiet_budget_ms: f64,
}

impl BoundCheck {
    pub fn limit_ms(&self) -> f64 {
        self.dilation * self.quiet_budget_ms
    }

    pub fn exceeded(&self) -> bool {
        self.cost_ms > self.limit_ms()
    }
}

impl std::fmt::Display for BoundCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} {}: {:.1} ms, limit {:.1} ms (d={:.2} * {:.0} ms)",
            if self.exceeded() { "OVER" } else { "ok" },
            self.name,
            self.clock,
            self.cost_ms,
            self.limit_ms(),
            self.dilation,
            self.quiet_budget_ms
        )
    }
}

/// A moment of a run: wall time since its start, and the CPU time the carrier
/// had used by then.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Moment {
    pub wall_ms: f64,
    pub cpu_ms: f64,
}

/// What the harness measured about one finished run.
pub struct RunTiming {
    /// Process exit.
    pub end: Moment,
    /// When each stdout line's first word first arrived.
    pub markers: Vec<(String, Moment)>,
    pub pace: HostPace,
}

impl RunTiming {
    /// Every bound of `budget`, evaluated against this run.
    pub fn check(&self, budget: &OverheadBudget) -> Vec<BoundCheck> {
        let mut start = Moment {
            wall_ms: 0.0,
            cpu_ms: 0.0,
        };
        let mut checks = Vec::new();
        let mut total_ms = 0.0;
        for phase in budget.phases {
            let end = phase.ends_at.map_or(self.end, |word| {
                self.markers
                    .iter()
                    .find(|(name, _)| name == word)
                    .map(|&(_, at)| at)
                    .unwrap_or_else(|| panic!("no {word:?} line in {:?}", self.markers))
            });
            let pace = self.pace.over(start.wall_ms, end.wall_ms);
            let wall_ms = end.wall_ms - start.wall_ms - phase.designed_sleep_ms;
            total_ms += wall_ms / pace.wall_dilation;
            checks.push(BoundCheck {
                name: phase.name,
                clock: "wall",
                cost_ms: wall_ms,
                dilation: pace.wall_dilation,
                quiet_budget_ms: phase.quiet_wall_ms,
            });
            checks.push(BoundCheck {
                name: phase.name,
                clock: "cpu",
                cost_ms: end.cpu_ms - start.cpu_ms,
                dilation: pace.cpu_dilation,
                quiet_budget_ms: phase.quiet_cpu_ms,
            });
            start = end;
        }
        assert_eq!(start, self.end, "the last phase ends at process exit");
        checks.push(BoundCheck {
            name: "total",
            clock: "wall / d",
            cost_ms: total_ms,
            dilation: 1.0,
            quiet_budget_ms: budget.quiet_total_ms,
        });
        checks
    }
}

/// How fast fixed work ran on this host during a run. `samples[n]` is the
/// probe's own wall and CPU time after `n` units.
pub struct HostPace {
    samples: Vec<Moment>,
}

/// How much slower than on the quiet calibration host a unit of work was in one
/// window, by each clock. Never below 1.
struct WindowPace {
    /// Covers a slower CPU and the share of it the probe got.
    wall_dilation: f64,
    /// Covers a slower CPU only: waiting for one is not CPU time.
    cpu_dilation: f64,
}

impl HostPace {
    /// The probe's progress at `at_ms`: units finished, counting the one in
    /// progress pro rata, and the CPU time they took.
    fn progress_at(&self, at_ms: f64) -> (f64, f64) {
        let after = self
            .samples
            .partition_point(|sample| sample.wall_ms <= at_ms)
            .clamp(1, self.samples.len() - 1);
        let (from, to) = (self.samples[after - 1], self.samples[after]);
        let part = ((at_ms - from.wall_ms) / (to.wall_ms - from.wall_ms)).clamp(0.0, 1.0);
        (
            (after - 1) as f64 + part,
            from.cpu_ms + part * (to.cpu_ms - from.cpu_ms),
        )
    }

    /// The pace between `start_ms` and `end_ms`.
    fn over(&self, start_ms: f64, end_ms: f64) -> WindowPace {
        let first = self.samples[0].wall_ms;
        let last = self.samples[self.samples.len() - 1].wall_ms;
        let widen = ((MIN_PACE_WINDOW_MS - (end_ms - start_ms)) / 2.0).max(0.0);
        let start = (start_ms - widen).max(first);
        let end = (end_ms + widen).min(last);
        let (units_before, cpu_before) = self.progress_at(start);
        let (units_after, cpu_after) = self.progress_at(end);
        let reference_ms = (units_after - units_before) * REFERENCE_UNIT_MS;
        WindowPace {
            wall_dilation: ((end - start) / reference_ms).max(1.0),
            cpu_dilation: ((cpu_after - cpu_before) / reference_ms).max(1.0),
        }
    }
}

/// The running pace probe. Its start is the run's time zero.
pub struct PaceProbe {
    start: Instant,
    stop: Arc<AtomicBool>,
    worker: std::thread::JoinHandle<HostPace>,
}

impl PaceProbe {
    pub fn start() -> Self {
        let start = Instant::now();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            let sample = || Moment {
                wall_ms: ms(start.elapsed()),
                cpu_ms: cpu_ms(libc::CLOCK_THREAD_CPUTIME_ID),
            };
            let mut samples = vec![sample()];
            // At least one unit, so a pace always covers a real interval.
            loop {
                pace_unit();
                samples.push(sample());
                if stopped.load(Ordering::Relaxed) {
                    return HostPace { samples };
                }
            }
        });
        Self {
            start,
            stop,
            worker,
        }
    }

    /// This moment of `child`'s run. `child` must not be reaped yet: a zombie
    /// still has its final CPU time, a reaped process has none.
    pub fn moment(&self, child: ProcessCpuClock) -> Moment {
        moment(self.start, child)
    }

    pub fn finish(self) -> HostPace {
        self.stop.store(true, Ordering::Relaxed);
        self.worker.join().expect("pace probe thread")
    }

    /// Drain `child`'s stdout on its own thread, timing the first line that
    /// starts with each word. Join the drain before reaping `child`: see
    /// [`Self::moment`].
    pub fn time_lines(
        &self,
        child: ProcessCpuClock,
        stdout: impl Read + Send + 'static,
    ) -> TimedLines {
        let start = self.start;
        let markers = Arc::new(Mutex::new(Vec::<(String, Moment)>::new()));
        let seen = Arc::clone(&markers);
        let bytes = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut bytes = Vec::new();
            loop {
                let line_start = bytes.len();
                if reader.read_until(b'\n', &mut bytes)? == 0 {
                    return Ok(bytes);
                }
                let at = moment(start, child);
                let line = String::from_utf8_lossy(&bytes[line_start..]);
                if let Some(word) = line.split_whitespace().next() {
                    let mut seen = seen.lock().unwrap();
                    if seen.iter().all(|(name, _)| name != word) {
                        seen.push((word.to_owned(), at));
                    }
                }
            }
        });
        TimedLines { bytes, markers }
    }
}

/// A child's stdout being drained, and when each line's first word arrived.
pub struct TimedLines {
    pub bytes: std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
    pub markers: Arc<Mutex<Vec<(String, Moment)>>>,
}

/// The clock of the CPU time one unreaped process has used in all its threads,
/// running vCPUs included.
#[derive(Clone, Copy, Debug)]
pub struct ProcessCpuClock(libc::clockid_t);

impl ProcessCpuClock {
    pub fn of(child: &Child) -> Self {
        let mut clock = 0;
        // SAFETY: `clock` is writable for the duration of the call.
        let rc = unsafe { libc::clock_getcpuclockid(child.id() as libc::pid_t, &mut clock) };
        assert_eq!(rc, 0, "clock_getcpuclockid of child {}", child.id());
        Self(clock)
    }
}

fn moment(start: Instant, child: ProcessCpuClock) -> Moment {
    Moment {
        wall_ms: ms(start.elapsed()),
        cpu_ms: cpu_ms(child.0),
    }
}

fn pace_unit() {
    let mut acc: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..PACE_UNIT_ITERATIONS {
        acc = std::hint::black_box(
            acc.wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407),
        );
    }
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn cpu_ms(clock: libc::clockid_t) -> f64 {
    // SAFETY: an all-zero timespec is a valid value.
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: `now` is writable for the duration of the call.
    let rc = unsafe { libc::clock_gettime(clock, &mut now) };
    assert_eq!(rc, 0, "clock_gettime: {}", std::io::Error::last_os_error());
    ms(Duration::new(now.tv_sec as u64, now.tv_nsec as u32))
}

/// Wait up to `timeout` for `child` to exit, without reaping it.
pub fn exits_within(child: &Child, timeout: Duration) -> bool {
    let pid = libc::pid_t::try_from(child.id()).expect("child pid");
    // SAFETY: pidfd_open(2) takes a pid and flags and returns a new descriptor.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    assert!(raw >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
    // SAFETY: `raw` was just returned to this caller, which owns it.
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    let deadline = Instant::now() + timeout;
    loop {
        let mut exited = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let left = deadline.saturating_duration_since(Instant::now());
        let left_ms = libc::c_int::try_from(left.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: `exited` is one valid pollfd.
        match unsafe { libc::poll(&mut exited, 1, left_ms) } {
            1 => return true,
            0 => return false,
            _ => {
                let error = std::io::Error::last_os_error();
                assert_eq!(error.kind(), std::io::ErrorKind::Interrupted, "{error}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUDGET: OverheadBudget = OverheadBudget {
        hang_timeout: Duration::from_secs(1),
        phases: &[
            PhaseBudget {
                name: "first",
                ends_at: Some("a"),
                designed_sleep_ms: 200.0,
                quiet_wall_ms: 100.0,
                quiet_cpu_ms: 50.0,
            },
            PhaseBudget {
                name: "second",
                ends_at: None,
                designed_sleep_ms: 1000.0,
                quiet_wall_ms: 100.0,
                quiet_cpu_ms: 50.0,
            },
        ],
        quiet_total_ms: 150.0,
    };

    /// A pace whose units take `unit_wall_ms(t)` of wall time from time `t`
    /// and `unit_cpu_ms` of CPU each, covering `total_ms`.
    fn pace(total_ms: f64, unit_cpu_ms: f64, unit_wall_ms: impl Fn(f64) -> f64) -> HostPace {
        let mut samples = vec![at(0.0, 0.0)];
        while samples[samples.len() - 1].wall_ms < total_ms {
            let last = samples[samples.len() - 1];
            samples.push(at(
                last.wall_ms + unit_wall_ms(last.wall_ms),
                last.cpu_ms + unit_cpu_ms,
            ));
        }
        HostPace { samples }
    }

    fn at(wall_ms: f64, cpu_ms: f64) -> Moment {
        Moment { wall_ms, cpu_ms }
    }

    /// The bounds a run exceeds, whose `a` line arrives at `a` and which ends
    /// at `end`.
    fn over(a: Moment, end: Moment, pace: HostPace) -> Vec<String> {
        RunTiming {
            end,
            markers: vec![("a".to_owned(), a)],
            pace,
        }
        .check(&BUDGET)
        .iter()
        .filter(|check| check.exceeded())
        .map(|check| format!("{} {}", check.name, check.clock))
        .collect()
    }

    fn quiet() -> HostPace {
        pace(2000.0, REFERENCE_UNIT_MS, |_| REFERENCE_UNIT_MS)
    }

    #[test]
    fn a_quiet_host_is_held_to_the_quiet_budget() {
        assert_eq!(over(at(260.0, 40.0), at(1320.0, 80.0), quiet()), [""; 0]);
        // 60 ms of added sleep in the first phase.
        assert_eq!(
            over(at(320.0, 40.0), at(1380.0, 80.0), quiet()),
            ["first wall", "total wall / d"]
        );
        // 20 ms of added CPU in the second phase, too little for its wall bound.
        assert_eq!(
            over(at(260.0, 40.0), at(1340.0, 100.0), quiet()),
            ["second cpu"]
        );
    }

    #[test]
    fn load_loosens_the_wall_bound_of_its_own_window_only() {
        // The host gives a third of a CPU until 500 ms, then a whole one.
        let load_then_quiet = || {
            pace(2000.0, REFERENCE_UNIT_MS, |at| {
                REFERENCE_UNIT_MS * if at < 500.0 { 3.0 } else { 1.0 }
            })
        };
        // 3x a passing 90 ms first phase still passes under that load.
        assert_eq!(
            over(at(470.0, 40.0), at(1530.0, 80.0), load_then_quiet()),
            [""; 0]
        );
        // 120 ms in the second phase does not: it is mostly quiet.
        assert_eq!(
            over(at(260.0, 40.0), at(1380.0, 80.0), load_then_quiet()),
            ["second wall"]
        );
    }

    #[test]
    fn load_does_not_loosen_a_cpu_bound() {
        // The probe gets a tenth of a CPU, and so does the carrier.
        let starved = pace(4000.0, REFERENCE_UNIT_MS, |_| 10.0 * REFERENCE_UNIT_MS);
        assert_eq!(
            over(at(800.0, 60.0), at(2400.0, 100.0), starved),
            ["first cpu"]
        );
    }

    #[test]
    fn a_slower_cpu_scales_every_bound() {
        let slow = || pace(2000.0, 2.0 * REFERENCE_UNIT_MS, |_| 2.0 * REFERENCE_UNIT_MS);
        assert_eq!(over(at(340.0, 90.0), at(1480.0, 180.0), slow()), [""; 0]);
        assert_eq!(
            over(at(401.0, 101.0), at(1602.0, 202.0), slow()),
            [
                "first wall",
                "first cpu",
                "second wall",
                "second cpu",
                "total wall / d"
            ]
        );
    }

    #[test]
    fn a_window_inside_one_unit_still_has_a_pace() {
        // One unit starved for the whole run: 1000 ms for one unit of work.
        let pace = pace(1000.0, REFERENCE_UNIT_MS, |_| 1000.0).over(400.0, 410.0);
        let d = pace.wall_dilation;
        assert!((d - 1000.0 / REFERENCE_UNIT_MS).abs() < 1e-6, "{d}");
        assert!((pace.cpu_dilation - 1.0).abs() < 1e-6);
    }

    /// The live clocks, on a child that burns CPU and then sleeps.
    #[test]
    fn a_live_run_separates_cpu_time_from_sleep() {
        let probe = PaceProbe::start();
        let mut child = std::process::Command::new("sh")
            .args([
                "-c",
                "i=0; while [ $i -lt 100000 ]; do i=$((i+1)); done; echo a 1; echo a 2; sleep 0.2; echo b",
            ])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let clock = ProcessCpuClock::of(&child);
        let lines = probe.time_lines(clock, child.stdout.take().unwrap());
        assert!(exits_within(&child, Duration::from_secs(60)));
        let end = probe.moment(clock);
        assert_eq!(lines.bytes.join().unwrap().unwrap(), b"a 1\na 2\nb\n");
        assert!(child.wait().unwrap().success());
        let markers = std::mem::take(&mut *lines.markers.lock().unwrap());
        let [(a_name, a), (b_name, b)] = &markers[..] else {
            panic!("{markers:?}")
        };
        assert_eq!((a_name.as_str(), b_name.as_str()), ("a", "b"));
        assert!(b.wall_ms - a.wall_ms >= 199.0, "{markers:?}");
        assert!(a.cpu_ms > 5.0, "{markers:?}");
        assert!(b.cpu_ms - a.cpu_ms < a.cpu_ms, "{markers:?}");
        assert!(end.cpu_ms >= b.cpu_ms, "{end:?} {markers:?}");
        let pace = probe.finish().over(0.0, end.wall_ms);
        for d in [pace.wall_dilation, pace.cpu_dilation] {
            assert!(d.is_finite() && d >= 1.0, "{d}");
        }
    }
}
