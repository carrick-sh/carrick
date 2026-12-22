//! Non-sleep overhead budget for a guest fixture that sleeps by design (#3642).
//!
//! `x86_child_socket_wake.c` sleeps 3.5 s across its timeout and wake rows. A
//! cap on its total wall time gives Carrick what the sleep leaves over, and on
//! a loaded host that is too little for a run with nothing wrong. This budget
//! bounds the wall time beyond the designed sleep instead, and allows for the
//! load on the host.
//!
//! [`PaceProbe`] measures that load. One thread repeats a fixed unit of
//! pure-CPU work for as long as the guest runs, so over any window
//!
//! ```text
//! d = window wall time / (units finished in it * REFERENCE_UNIT_MS)
//! ```
//!
//! is how much slower than the quiet calibration host that same window was. A
//! probe before and after the run would miss load that came and went during
//! it, which is the normal case in a parallel test lane. The run is split into
//! phases, and each phase's cost is divided by its own `d`: over the whole run,
//! `d` would mostly describe the sleeps.
//!
//! This is a backstop for gross cost and added waiting, not a way to find a
//! small regression, and it must stay loose. In a VM, neither wall nor CPU time
//! measures work: both take in whatever else runs on the physical host, which a
//! probe inside the VM sees only in part. One binary's boot took 112 to 357 ms
//! of CPU time in 14 runs that executed the same number of instructions within
//! 1%. Tighter budgets than this one, on either clock, failed runs with nothing
//! wrong.

use carrick_portable::{HostProcessId, process_exit_fd};
use std::io::{BufRead, BufReader, Read};
use std::os::fd::AsRawFd;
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
pub struct Phase {
    pub name: &'static str,
    /// The first word of the stdout line that ends the phase, timed when it
    /// reaches the harness. `None`, for the last phase only, is process exit.
    pub ends_at: Option<&'static str>,
    /// Sleeps and timeouts the fixture itself asks for in this phase.
    pub designed_sleep_ms: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct OverheadBudget {
    /// When to stop waiting and capture a live, hung carrier. Not a cost bound.
    pub hang_timeout: Duration,
    pub phases: &'static [Phase],
    /// Most wall time beyond the designed sleep the run may take at `d = 1`.
    pub quiet_total_ms: f64,
}

/// What one phase cost: its wall time beyond the designed sleep, and `d`.
#[derive(Clone, Copy, Debug)]
pub struct PhaseCost {
    pub name: &'static str,
    pub wall_ms: f64,
    pub dilation: f64,
}

/// A finished run's costs against its budget.
pub struct OverheadReport {
    pub phases: Vec<PhaseCost>,
    pub budget_ms: f64,
}

impl OverheadReport {
    /// The run's cost with the load on the host divided out.
    pub fn total_ms(&self) -> f64 {
        self.phases
            .iter()
            .map(|phase| phase.wall_ms / phase.dilation)
            .sum()
    }

    pub fn exceeded(&self) -> bool {
        self.total_ms() > self.budget_ms
    }
}

impl std::fmt::Display for OverheadReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for phase in &self.phases {
            writeln!(
                f,
                "  {}: {:.1} ms beyond its sleeps, d={:.2}",
                phase.name, phase.wall_ms, phase.dilation
            )?;
        }
        writeln!(
            f,
            "  {} total: {:.1} ms at d=1, budget {:.0} ms",
            if self.exceeded() { "OVER" } else { "ok" },
            self.total_ms(),
            self.budget_ms
        )
    }
}

/// What the harness measured about one finished run, in milliseconds since the
/// probe started.
pub struct RunTiming {
    /// Process exit.
    pub end_ms: f64,
    /// When each stdout line's first word first arrived.
    pub markers: Vec<(String, f64)>,
    pub pace: HostPace,
}

impl RunTiming {
    pub fn report(&self, budget: &OverheadBudget) -> OverheadReport {
        let mut start_ms = 0.0;
        let phases = budget
            .phases
            .iter()
            .map(|phase| {
                let end_ms = phase.ends_at.map_or(self.end_ms, |word| {
                    self.markers
                        .iter()
                        .find(|(name, _)| name == word)
                        .map(|&(_, at_ms)| at_ms)
                        .unwrap_or_else(|| panic!("no {word:?} line in {:?}", self.markers))
                });
                let cost = PhaseCost {
                    name: phase.name,
                    wall_ms: end_ms - start_ms - phase.designed_sleep_ms,
                    dilation: self.pace.dilation(start_ms, end_ms),
                };
                start_ms = end_ms;
                cost
            })
            .collect();
        assert_eq!(start_ms, self.end_ms, "the last phase ends at process exit");
        OverheadReport {
            phases,
            budget_ms: budget.quiet_total_ms,
        }
    }
}

/// How fast fixed work ran on this host during a run: `finished_ms[n]` is when
/// the probe had finished `n` units.
pub struct HostPace {
    finished_ms: Vec<f64>,
}

impl HostPace {
    /// Units finished by `at_ms`, counting the one in progress pro rata.
    fn units_at(&self, at_ms: f64) -> f64 {
        let after = self
            .finished_ms
            .partition_point(|&finished| finished <= at_ms)
            .clamp(1, self.finished_ms.len() - 1);
        let (from, to) = (self.finished_ms[after - 1], self.finished_ms[after]);
        (after - 1) as f64 + ((at_ms - from) / (to - from)).clamp(0.0, 1.0)
    }

    /// `d` between `start_ms` and `end_ms`. Never below 1.
    fn dilation(&self, start_ms: f64, end_ms: f64) -> f64 {
        let first = self.finished_ms[0];
        let last = self.finished_ms[self.finished_ms.len() - 1];
        let widen = ((MIN_PACE_WINDOW_MS - (end_ms - start_ms)) / 2.0).max(0.0);
        let start = (start_ms - widen).max(first);
        let end = (end_ms + widen).min(last);
        let units = self.units_at(end) - self.units_at(start);
        ((end - start) / (units * REFERENCE_UNIT_MS)).max(1.0)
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
            let mut finished_ms = vec![ms(start.elapsed())];
            // At least one unit, so a pace always covers a real interval.
            loop {
                pace_unit();
                finished_ms.push(ms(start.elapsed()));
                if stopped.load(Ordering::Relaxed) {
                    return HostPace { finished_ms };
                }
            }
        });
        Self {
            start,
            stop,
            worker,
        }
    }

    pub fn elapsed_ms(&self) -> f64 {
        ms(self.start.elapsed())
    }

    pub fn finish(self) -> HostPace {
        self.stop.store(true, Ordering::Relaxed);
        self.worker.join().expect("pace probe thread")
    }

    /// Drain `stdout` on its own thread, timing the first line that starts with
    /// each word.
    pub fn time_lines(&self, stdout: impl Read + Send + 'static) -> TimedLines {
        let start = self.start;
        let markers = Arc::new(Mutex::new(Vec::<(String, f64)>::new()));
        let seen = Arc::clone(&markers);
        let bytes = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut bytes = Vec::new();
            loop {
                let line_start = bytes.len();
                if reader.read_until(b'\n', &mut bytes)? == 0 {
                    return Ok(bytes);
                }
                let at_ms = ms(start.elapsed());
                let line = String::from_utf8_lossy(&bytes[line_start..]);
                if let Some(word) = line.split_whitespace().next() {
                    let mut seen = seen.lock().unwrap();
                    if seen.iter().all(|(name, _)| name != word) {
                        seen.push((word.to_owned(), at_ms));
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
    pub markers: Arc<Mutex<Vec<(String, f64)>>>,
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

/// Wait up to `timeout` for `child` to exit, without reaping it.
pub fn exits_within(child: &Child, timeout: Duration) -> bool {
    let pid = libc::pid_t::try_from(child.id()).expect("child pid");
    let pidfd = HostProcessId::from_native(pid)
        .and_then(process_exit_fd)
        .expect("watch the child for exit");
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
            Phase {
                name: "first",
                ends_at: Some("a"),
                designed_sleep_ms: 200.0,
            },
            Phase {
                name: "second",
                ends_at: None,
                designed_sleep_ms: 1000.0,
            },
        ],
        quiet_total_ms: 150.0,
    };

    /// A pace covering `total_ms` whose units take `d(t)` times the reference
    /// from time `t`.
    fn pace(total_ms: f64, d: impl Fn(f64) -> f64) -> HostPace {
        let mut finished_ms = vec![0.0];
        while finished_ms[finished_ms.len() - 1] < total_ms {
            let last = finished_ms[finished_ms.len() - 1];
            finished_ms.push(last + d(last) * REFERENCE_UNIT_MS);
        }
        HostPace { finished_ms }
    }

    /// The report of a run whose `a` line arrives at `a_ms` and which ends at
    /// `end_ms`.
    fn report(a_ms: f64, end_ms: f64, pace: HostPace) -> OverheadReport {
        RunTiming {
            end_ms,
            markers: vec![("a".to_owned(), a_ms)],
            pace,
        }
        .report(&BUDGET)
    }

    #[test]
    fn a_quiet_run_is_held_to_its_cost_beyond_the_sleeps() {
        // 80 + 60 ms beyond the 1200 ms of sleep.
        let passing = report(280.0, 1340.0, pace(2000.0, |_| 1.0));
        assert!((passing.total_ms() - 140.0).abs() < 0.1, "{passing}");
        assert!(!passing.exceeded(), "{passing}");
        // 20 ms more, in either phase.
        for (a_ms, end_ms) in [(300.0, 1360.0), (280.0, 1360.0)] {
            let slow = report(a_ms, end_ms, pace(2000.0, |_| 1.0));
            assert!(slow.exceeded(), "{slow}");
        }
    }

    #[test]
    fn load_excuses_the_phase_it_was_in() {
        // The host gives a third of a CPU until the first phase ends at 500 ms.
        let loaded_then_quiet = || pace(2000.0, |at| if at < 500.0 { 3.0 } else { 1.0 });
        // 300 ms there is 100 ms of work.
        let passing = report(500.0, 1540.0, loaded_then_quiet());
        assert!((passing.total_ms() - 140.0).abs() < 1.0, "{passing}");
        assert!(!passing.exceeded(), "{passing}");
        // In the quiet second phase the same 300 ms is all Carrick's.
        let slow = report(240.0, 1540.0, loaded_then_quiet());
        assert!(slow.exceeded(), "{slow}");
    }

    #[test]
    fn a_quiet_sleep_does_not_hide_load_in_a_short_phase() {
        // Over the whole run d is about 1.25; in the first phase it is 3.
        let run = report(
            500.0,
            1530.0,
            pace(2000.0, |at| if at < 500.0 { 3.0 } else { 1.0 }),
        );
        assert!((run.phases[0].dilation - 3.0).abs() < 0.01, "{run}");
        assert!((run.phases[1].dilation - 1.0).abs() < 0.01, "{run}");
    }

    #[test]
    fn a_window_inside_one_unit_still_has_a_pace() {
        // One unit starved for the whole run: 1000 ms for one unit of work.
        let pace = HostPace {
            finished_ms: vec![0.0, 1000.0],
        };
        let d = pace.dilation(400.0, 410.0);
        assert!((d - 1000.0 / REFERENCE_UNIT_MS).abs() < 1e-6, "{d}");
    }

    /// The live clocks, on a child that sleeps between its lines.
    #[test]
    fn a_live_run_times_each_first_word_once() {
        let probe = PaceProbe::start();
        let mut child = std::process::Command::new("sh")
            .args(["-c", "echo a 1; echo a 2; sleep 0.2; echo b"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let lines = probe.time_lines(child.stdout.take().unwrap());
        assert!(exits_within(&child, Duration::from_secs(60)));
        let end_ms = probe.elapsed_ms();
        assert_eq!(lines.bytes.join().unwrap().unwrap(), b"a 1\na 2\nb\n");
        assert!(child.wait().unwrap().success());
        let markers = std::mem::take(&mut *lines.markers.lock().unwrap());
        let [(a_name, a_ms), (b_name, b_ms)] = &markers[..] else {
            panic!("{markers:?}")
        };
        assert_eq!((a_name.as_str(), b_name.as_str()), ("a", "b"));
        assert!(b_ms - a_ms >= 199.0, "{markers:?}");
        let d = probe.finish().dilation(0.0, end_ms);
        assert!(d.is_finite() && d >= 1.0, "{d}");
    }
}
