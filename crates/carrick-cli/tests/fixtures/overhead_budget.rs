//! Non-sleep overhead budget for a guest fixture that sleeps by design (#3642).
//!
//! `x86_child_socket_wake.c` sleeps 3.5 s across its timeout and wake rows, so
//! its total wall time says little about Carrick. This budget splits the run
//! into phases and bounds two things instead.
//!
//! **Work: the instructions each phase executes.** [`InstructionCounter`]
//! counts them in every thread and child of the timed process. Load does not
//! change the count, so these budgets are tight. No clock can do this in a VM,
//! where wall and CPU time both take in whatever else runs on the physical
//! host: one binary's boot took 112 to 357 ms of CPU time in 14 runs that
//! executed the same number of user instructions within 1%.
//!
//! **Waiting: the wall time beyond the designed sleep, over the whole run.**
//! Load does change that, so it is loose, and it is divided by the load that
//! [`PaceProbe`] measures. One thread repeats a fixed unit of pure-CPU work for
//! as long as the guest runs, so over any window
//!
//! ```text
//! d = window wall time / (units finished in it * REFERENCE_UNIT_MS)
//! ```
//!
//! is how much slower than the quiet calibration host that same window was. A
//! probe before and after the run would miss load that came and went during
//! it, which is the normal case in a parallel test lane. Each phase is divided
//! by its own `d`: over the whole run, `d` would mostly describe the sleeps.
//!
//! Only the work budget needs a counter, which some hosts lack (#4336). A run
//! held to [`Checks::Wait`] is timed the same way and counts nothing.

use carrick_portable::{HostProcessId, process_exit_fd};
use perf_event::{Builder, Counter};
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
    /// Most instructions the phase may execute, in millions, on any host.
    pub user_budget_m: f64,
    pub kernel_budget_m: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct OverheadBudget {
    /// When to stop waiting and capture a live, hung carrier. Not a cost bound.
    pub hang_timeout: Duration,
    pub phases: &'static [Phase],
    /// Most wall time beyond the designed sleep the run may take at `d = 1`.
    pub quiet_total_ms: f64,
}

/// Which of its budgets a run is held to.
#[derive(Clone, Copy, Debug)]
pub enum Checks {
    /// The wait budget alone, on any host.
    Wait,
    /// The wait budget and every phase's instructions. A host that cannot count
    /// them fails the run.
    WaitAndWork,
}

/// Millions of instructions executed so far, or in one phase.
#[derive(Clone, Copy, Debug)]
pub struct Instructions {
    pub user_m: f64,
    pub kernel_m: f64,
}

impl Instructions {
    fn since(self, earlier: Self) -> Self {
        Self {
            user_m: self.user_m - earlier.user_m,
            kernel_m: self.kernel_m - earlier.kernel_m,
        }
    }
}

/// When something happened, in milliseconds since the probe started, and what
/// the timed process had executed by then, if the run counts that.
#[derive(Clone, Copy, Debug)]
pub struct Moment {
    pub at_ms: f64,
    pub executed: Option<Instructions>,
}

/// What one phase cost: the instructions it executed, its wall time beyond the
/// designed sleep, and `d`.
#[derive(Clone, Copy, Debug)]
pub struct PhaseCost {
    pub phase: Phase,
    pub executed: Option<Instructions>,
    pub wall_ms: f64,
    pub dilation: f64,
}

impl PhaseCost {
    fn exceeded(&self) -> bool {
        self.executed.is_some_and(|executed| {
            executed.user_m > self.phase.user_budget_m
                || executed.kernel_m > self.phase.kernel_budget_m
        })
    }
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
        self.waited_too_long() || self.phases.iter().any(PhaseCost::exceeded)
    }

    fn waited_too_long(&self) -> bool {
        self.total_ms() > self.budget_ms
    }
}

impl std::fmt::Display for OverheadReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let verdict = |exceeded| if exceeded { "OVER" } else { "ok" };
        for cost in &self.phases {
            match cost.executed {
                Some(executed) => write!(
                    f,
                    "  {} {} instructions: user {:.1} of {:.0} M, kernel {:.1} of {:.0} M",
                    verdict(cost.exceeded()),
                    cost.phase.name,
                    executed.user_m,
                    cost.phase.user_budget_m,
                    executed.kernel_m,
                    cost.phase.kernel_budget_m,
                )?,
                None => write!(f, "  {} instructions: not counted", cost.phase.name)?,
            }
            writeln!(
                f,
                "; {:.1} ms beyond its sleeps, d={:.2}",
                cost.wall_ms, cost.dilation
            )?;
        }
        writeln!(
            f,
            "  {} total wait: {:.1} of {:.0} ms at d=1",
            verdict(self.waited_too_long()),
            self.total_ms(),
            self.budget_ms
        )
    }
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
    pub fn report(&self, budget: &OverheadBudget) -> OverheadReport {
        // Some virtual counters open, run and always read zero. This is not
        // asked of each phase: a harness thread that stamps a line late can
        // leave a short phase nothing.
        if let Some(executed) = self.end.executed {
            for (mode, counted_m) in [("user", executed.user_m), ("kernel", executed.kernel_m)] {
                assert!(
                    counted_m > 0.0,
                    "no {mode} instructions counted: the counter does not work on this host"
                );
            }
        }
        let mut start = Moment {
            at_ms: 0.0,
            executed: self.end.executed.map(|_| Instructions {
                user_m: 0.0,
                kernel_m: 0.0,
            }),
        };
        let phases = budget
            .phases
            .iter()
            .map(|&phase| {
                let end = phase.ends_at.map_or(self.end, |word| {
                    self.markers
                        .iter()
                        .find(|(name, _)| name == word)
                        .map(|&(_, moment)| moment)
                        .unwrap_or_else(|| panic!("no {word:?} line in {:?}", self.markers))
                });
                let cost = PhaseCost {
                    phase,
                    executed: end
                        .executed
                        .zip(start.executed)
                        .map(|(now, then)| now.since(then)),
                    wall_ms: end.at_ms - start.at_ms - phase.designed_sleep_ms,
                    dilation: self.pace.dilation(start.at_ms, end.at_ms),
                };
                start = end;
                cost
            })
            .collect();
        assert_eq!(
            start.at_ms, self.end.at_ms,
            "the last phase ends at process exit"
        );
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

    /// Drain `stdout` on its own thread, taking the [`Moment`] of the first line
    /// that starts with each word. `counter` is the timed process's, if it has one.
    pub fn time_lines(
        &self,
        counter: Option<&Arc<Mutex<InstructionCounter>>>,
        stdout: impl Read + Send + 'static,
    ) -> TimedLines {
        let start = self.start;
        let counter = counter.cloned();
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
                let moment = Moment {
                    executed: counter
                        .as_ref()
                        .map(|counter| counter.lock().unwrap().read()),
                    at_ms: ms(start.elapsed()),
                };
                let line = String::from_utf8_lossy(&bytes[line_start..]);
                if let Some(word) = line.split_whitespace().next() {
                    let mut seen = seen.lock().unwrap();
                    if seen.iter().all(|(name, _)| name != word) {
                        seen.push((word.to_owned(), moment));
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

/// Counts the instructions the next process this thread spawns executes, from
/// its `execve` on, in all its threads and children.
///
/// A host that cannot count them fails the gate. Nothing here falls back to a
/// clock or skips: a lane without a counter must say so, not pass.
pub struct InstructionCounter {
    user: Counter,
    kernel: Counter,
}

impl InstructionCounter {
    /// Call on the thread that will spawn the process: a counter is inherited
    /// from the thread it was opened on, and stays off until `execve`.
    pub fn for_next_exec() -> Self {
        let open = |mode: &str, count_user: bool| {
            let mut builder = Builder::new();
            builder
                .inherit(true)
                .enable_on_exec(true)
                .exclude_user(!count_user)
                .exclude_kernel(count_user);
            builder.build().unwrap_or_else(|error| {
                panic!(
                    "the overhead gate (#3642) cannot count {mode} instructions on this \
                     host: {error}. It needs a hardware instruction counter and \
                     permission to count the kernel (kernel.perf_event_paranoid <= 1)"
                )
            })
        };
        Self {
            user: open("user", true),
            kernel: open("kernel", false),
        }
    }

    pub fn read(&mut self) -> Instructions {
        let millions = |counter: &mut Counter| {
            let read = counter.read_count_and_time().expect("read the counter");
            // A counter that shared its hardware saw only part of the run.
            assert_eq!(
                read.time_running, read.time_enabled,
                "the instruction counter was not on the CPU for the whole run"
            );
            read.count as f64 / 1e6
        };
        Instructions {
            user_m: millions(&mut self.user),
            kernel_m: millions(&mut self.kernel),
        }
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
    use std::io::Write;

    const BUDGET: OverheadBudget = OverheadBudget {
        hang_timeout: Duration::from_secs(1),
        phases: &[
            Phase {
                name: "first",
                ends_at: Some("a"),
                designed_sleep_ms: 200.0,
                user_budget_m: 100.0,
                kernel_budget_m: 40.0,
            },
            Phase {
                name: "second",
                ends_at: None,
                designed_sleep_ms: 1000.0,
                user_budget_m: 10.0,
                kernel_budget_m: 4.0,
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
        report_executing(Some([(90.0, 30.0), (99.0, 33.0)]), a_ms, end_ms, pace)
    }

    /// As [`report`], having executed `(user, kernel)` million instructions by
    /// the `a` line and by exit, or having counted nothing.
    fn report_executing(
        executed: Option<[(f64, f64); 2]>,
        a_ms: f64,
        end_ms: f64,
        pace: HostPace,
    ) -> OverheadReport {
        let moment = |at_ms, index: usize| Moment {
            at_ms,
            executed: executed.map(|by| Instructions {
                user_m: by[index].0,
                kernel_m: by[index].1,
            }),
        };
        RunTiming {
            end: moment(end_ms, 1),
            markers: vec![("a".to_owned(), moment(a_ms, 0))],
            pace,
        }
        .report(&BUDGET)
    }

    #[test]
    fn each_phase_is_held_to_its_own_instructions_at_any_load() {
        let over = |executed, d: f64| {
            let run = report_executing(Some(executed), 280.0, 1340.0, pace(2000.0, |_| d));
            assert!(run.total_ms() <= run.budget_ms, "{run}");
            run.phases
                .iter()
                .map(PhaseCost::exceeded)
                .collect::<Vec<_>>()
        };
        for d in [1.0, 5.0] {
            assert_eq!(over([(99.0, 39.0), (108.0, 42.0)], d), [false, false]);
            // Too many user instructions, then too many kernel ones.
            assert_eq!(over([(101.0, 39.0), (110.0, 42.0)], d), [true, false]);
            assert_eq!(over([(99.0, 41.0), (108.0, 44.0)], d), [true, false]);
            // The first phase's room is not the second's.
            assert_eq!(over([(50.0, 9.0), (61.0, 12.0)], d), [false, true]);
        }
    }

    #[test]
    #[should_panic(expected = "no user instructions counted")]
    fn a_counter_that_reads_zero_fails() {
        let executed = Some([(0.0, 30.0), (0.0, 33.0)]);
        report_executing(executed, 280.0, 1340.0, pace(2000.0, |_| 1.0));
    }

    #[test]
    #[should_panic(expected = "no kernel instructions counted")]
    fn a_kernel_counter_that_reads_zero_fails() {
        let executed = Some([(90.0, 0.0), (99.0, 0.0)]);
        report_executing(executed, 280.0, 1340.0, pace(2000.0, |_| 1.0));
    }

    #[test]
    fn a_run_that_counts_nothing_is_held_to_its_wait() {
        let passing = report_executing(None, 280.0, 1340.0, pace(2000.0, |_| 1.0));
        assert!(!passing.exceeded(), "{passing}");
        let slow = report_executing(None, 280.0, 1360.0, pace(2000.0, |_| 1.0));
        assert!(slow.exceeded(), "{slow}");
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

    /// A child's stdout that lets the child go on only when it is asked for more.
    /// The child waits for a line of input after each one it prints, and the
    /// harness asks for the next line only when it has stamped the last. So what
    /// each stamp must include does not depend on how late a thread runs.
    struct Lockstep {
        stdout: std::process::ChildStdout,
        stdin: std::process::ChildStdin,
        start: Instant,
        /// When the harness asked for each read.
        asked_ms: Arc<Mutex<Vec<f64>>>,
    }

    impl Read for Lockstep {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let mut asked_ms = self.asked_ms.lock().unwrap();
            asked_ms.push(ms(self.start.elapsed()));
            if asked_ms.len() > 1 {
                // The child stops listening before its last lines.
                let _ = self.stdin.write_all(b"\n");
            }
            drop(asked_ms);
            self.stdout.read(buffer)
        }
    }

    /// The live clocks and counter, on a child whose own child does the work.
    #[test]
    fn a_live_run_is_timed_and_counted_by_line() {
        let probe = PaceProbe::start();
        let counter = Arc::new(Mutex::new(InstructionCounter::for_next_exec()));
        // The harness's own work is not the process's.
        for _ in 0..100 {
            pace_unit();
        }
        let before = counter.lock().unwrap().read();
        assert_eq!((before.user_m, before.kernel_m), (0.0, 0.0), "{before:?}");
        let work = "i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done";
        let mut child = std::process::Command::new("sh")
            .args([
                "-c",
                &format!("echo a 1; read go; echo b 1; read go; ({work}); echo b 2; echo c"),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let asked_ms = Arc::new(Mutex::new(Vec::new()));
        let lockstep = Lockstep {
            stdout: child.stdout.take().unwrap(),
            stdin: child.stdin.take().unwrap(),
            start: probe.start,
            asked_ms: Arc::clone(&asked_ms),
        };
        let lines = probe.time_lines(Some(&counter), lockstep);
        assert!(exits_within(&child, Duration::from_secs(60)));
        let end_ms = probe.elapsed_ms();
        assert_eq!(lines.bytes.join().unwrap().unwrap(), b"a 1\nb 1\nb 2\nc\n");
        assert!(child.wait().unwrap().success());
        let markers = std::mem::take(&mut *lines.markers.lock().unwrap());
        let [(a_name, a), (b_name, b), (c_name, c)] = &markers[..] else {
            panic!("{markers:?}")
        };
        assert_eq!([a_name, b_name, c_name], ["a", "b", "c"]);
        // Each line is stamped between the read that brought it and the next one,
        // so `b` is its first line's time, not its second's.
        let asked_ms = asked_ms.lock().unwrap();
        let in_order = [
            asked_ms[0],
            a.at_ms,
            asked_ms[1],
            b.at_ms,
            asked_ms[2],
            c.at_ms,
        ];
        assert!(in_order.is_sorted(), "{in_order:?}");
        // The loop runs in a subshell: 20,000 turns of an interpreter. It starts
        // only once `b` is stamped.
        let between =
            |from: &Moment, to: &Moment| to.executed.unwrap().since(from.executed.unwrap());
        let idle = between(a, b);
        let worked = between(b, c);
        assert!(worked.user_m > 5.0, "{worked:?}");
        // Forking and reaping that subshell is the kernel's work.
        assert!(worked.kernel_m > 0.0, "{worked:?}");
        assert!(idle.user_m < worked.user_m / 2.0, "{idle:?} {worked:?}");
        let d = probe.finish().dilation(0.0, end_ms);
        assert!(d.is_finite() && d >= 1.0, "{d}");
    }
}
