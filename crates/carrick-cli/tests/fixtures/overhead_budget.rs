//! Shared CPU-share-normalized non-sleep overhead budget for timed guest
//! fixtures (#3642).
//!
//! A fixture that sleeps for several seconds by design (for example
//! `x86_child_socket_wake.c` sleeps 3.50 s across sequential timeout and wake
//! rows) spends most of its wall time sleeping, so a fixed total-wall cap
//! measures the sleep rather than Carrick's own cost and flakes under CPU
//! oversubscription. Normalizing against native's millisecond-scale non-sleep
//! phases fails too when native `nanosleep` jitter does not track 2-3x CFS
//! dilation.
//!
//! Instead, this harness runs a short (~60 ms thread-CPU) pure-CPU loop on the
//! host immediately before spawning the guest and immediately after it exits,
//! measuring the host CPU dilation factor `d = (wall_ms / thread_cpu_ms).max(1.0)`
//! (`dilation = (d_pre + d_post) / 2.0`). It timestamps unbuffered stdout line
//! arrivals alongside `wait4` process CPU time (`ru_utime + ru_stime`),
//! subtracts each phase's designed sleep, and enforces:
//! 1. per-phase non-sleep wall bounds scaled by `d`:
//!    `guest_phase_ms <= d * phase.quiet_budget_ms`,
//! 2. a total non-sleep wall bound scaled by `d`:
//!    `guest_non_sleep_ms <= d * budget.max_total_non_sleep_quiet_ms`, and
//! 3. a load-invariant total `wait4` CPU ceiling:
//!    `guest_cpu_ms <= budget.max_cpu_ms`.
//!
//! Detection limits (measured on 8-vCPU nested KVM, #3642):
//! - Quiet (`d ~= 1.0`): catches both CPU-shaped and sleep-shaped regressions
//!   above `quiet_budget_ms` (for example `+200 ms` in `connect`, whether sleep
//!   or CPU, is red 10/10 when `quiet_budget_ms = 150.0`).
//! - Loaded (`d ~= 2.0..3.2` under 16 CPU hogs): catches CPU-shaped regressions
//!   because both the cost and the bound scale with `d` (for example `+200 ms`
//!   CPU in `connect` is red 20/20). A fixed added *sleep* does not scale with
//!   `d`, so under heavy dilation a small fixed sleep can fit inside
//!   `d * quiet_budget_ms` (for example `+200 ms` sleep in `connect` is missed
//!   when `d >= 2.9` and baseline `boot_and_connect` is low).
//! - Unconditional correctness (exit status, exact stdout match against the
//!   native oracle, census checks, and live capture on `hang_timeout`) always
//!   runs regardless of `d`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, ExitStatus, Output};
use std::time::{Duration, Instant};

/// Target thread-CPU duration (ms) for each pre/post CPU-share probe.
/// Long enough (~60 ms) to span multiple CFS/EEVDF slices so `d` tracks real
/// oversubscription rather than single-slice luck.
pub const PROBE_TARGET_CPU_MS: f64 = 60.0;

/// A timed boundary between two stdout markers (or process start / exit).
#[derive(Clone, Copy, Debug)]
pub struct PhaseBudget {
    pub name: &'static str,
    /// First whitespace-delimited token of the starting stdout line, or `None`
    /// for process spawn (`t = 0`).
    pub start_marker: Option<&'static str>,
    /// First whitespace-delimited token of the ending stdout line, or `None`
    /// for process exit.
    pub end_marker: Option<&'static str>,
    /// Sequential sleep/timeout built into this phase by fixture design.
    pub designed_sleep_ms: f64,
    /// Maximum allowed non-sleep duration (ms) on a quiet host (`d = 1.0`).
    /// Under load the enforced bound is `d * quiet_budget_ms`.
    pub quiet_budget_ms: f64,
}

/// Complete overhead budget for a fixture run.
#[derive(Clone, Copy, Debug)]
pub struct OverheadBudget {
    /// Finite reap cap used only to capture a live deadlocked carrier.
    pub hang_timeout: Duration,
    /// Sum of sequential designed sleeps/timeouts in the fixture.
    pub designed_sleep_ms: f64,
    /// Maximum allowed `guest_total_wall_ms - designed_sleep_ms` at `d = 1.0`.
    /// Under load the enforced bound is `d * max_total_non_sleep_quiet_ms`.
    pub max_total_non_sleep_quiet_ms: f64,
    /// Load-invariant ceiling on the carrier's `wait4` CPU time (`ru_utime + ru_stime`).
    pub max_cpu_ms: f64,
    pub phases: &'static [PhaseBudget],
}

/// Captured output, wall timestamps, `wait4` CPU time, and measured CPU
/// dilation factor for one process run.
pub struct TimedRun {
    pub output: Output,
    pub total_ms: f64,
    pub cpu_ms: f64,
    pub d_pre: f64,
    pub d_post: f64,
    pub dilation: f64,
    pub markers_ms: BTreeMap<String, f64>,
}

/// Join handle returning captured stdout bytes and first-seen marker timestamps.
pub type StdoutCapture = std::thread::JoinHandle<std::io::Result<(Vec<u8>, BTreeMap<String, f64>)>>;

/// Outcome of running a process with [`run_timed_with_rusage`].
pub enum TimedOutcome {
    Finished(TimedRun),
    /// The process stayed alive past `hang_timeout` and is still unreaped.
    TimedOut {
        child: Child,
        out: StdoutCapture,
        err: std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
    },
}

fn clock_ms(clock: libc::clockid_t) -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid writable stack local.
    let rc = unsafe { libc::clock_gettime(clock, &mut ts) };
    assert_eq!(
        rc,
        0,
        "clock_gettime({clock}) failed: {}",
        std::io::Error::last_os_error()
    );
    ts.tv_sec as f64 * 1000.0 + ts.tv_nsec as f64 / 1_000_000.0
}

/// Run a pure-CPU dependent loop until `target_cpu_ms` of thread CPU time has
/// elapsed, returning the observed CPU dilation factor `wall_ms / cpu_ms`
/// clamped to at least `1.0`.
pub fn measure_cpu_dilation(target_cpu_ms: f64) -> f64 {
    let wall_start = clock_ms(libc::CLOCK_MONOTONIC);
    let cpu_start = clock_ms(libc::CLOCK_THREAD_CPUTIME_ID);
    let mut acc: u64 = 0x9e37_79b9_7f4a_7c15;
    let cpu_ms = loop {
        for _ in 0..100_000u32 {
            acc = std::hint::black_box(
                acc.wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407),
            );
        }
        let elapsed_cpu = clock_ms(libc::CLOCK_THREAD_CPUTIME_ID) - cpu_start;
        if elapsed_cpu >= target_cpu_ms {
            break elapsed_cpu;
        }
    };
    let wall_ms = clock_ms(libc::CLOCK_MONOTONIC) - wall_start;
    std::hint::black_box(acc);
    if cpu_ms <= 0.0 {
        1.0
    } else {
        (wall_ms / cpu_ms).max(1.0)
    }
}

fn rusage_cpu_ms(usage: &libc::rusage) -> f64 {
    let user_ms = usage.ru_utime.tv_sec as f64 * 1000.0 + usage.ru_utime.tv_usec as f64 / 1000.0;
    let sys_ms = usage.ru_stime.tv_sec as f64 * 1000.0 + usage.ru_stime.tv_usec as f64 / 1000.0;
    user_ms + sys_ms
}

fn try_wait4_with_rusage(pid: u32) -> Option<(ExitStatus, f64)> {
    use std::os::unix::process::ExitStatusExt;
    let mut raw_status: libc::c_int = 0;
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `pid` is this test's own live child process; `raw_status` and
    // `usage` are valid writable stack locals.
    let waited = unsafe {
        libc::wait4(
            pid as libc::pid_t,
            &mut raw_status,
            libc::WNOHANG,
            &mut usage,
        )
    };
    if waited == 0 {
        return None;
    }
    if waited < 0 {
        let err = std::io::Error::last_os_error();
        panic!("wait4(WNOHANG, {pid}): {err}");
    }
    Some((ExitStatus::from_raw(raw_status), rusage_cpu_ms(&usage)))
}

/// Spawn `command`, timestamp each unbuffered stdout line as it arrives, drain
/// stderr concurrently, and collect `wait4` CPU time upon exit. When
/// `probe_dilation` is true, measures a pre/post pure-CPU dilation factor.
// The finished path reaps `child` via `libc::wait4` (which clippy does not
// recognize as `Child::wait`), and the `TimedOut` path hands `child` to the
// caller to capture and reap.
#[allow(clippy::zombie_processes)]
pub fn run_timed_with_rusage(
    mut command: Command,
    hang_timeout: Duration,
    probe_dilation: bool,
) -> TimedOutcome {
    let d_pre = if probe_dilation {
        measure_cpu_dilation(PROBE_TARGET_CPU_MS)
    } else {
        1.0
    };
    let start = Instant::now();
    let mut child = command.spawn().expect("spawn timed command");
    let pid = child.id();
    let stdout = child.stdout.take().expect("piped timed stdout");
    let mut stderr = child.stderr.take().expect("piped timed stderr");
    let out = std::thread::spawn(
        move || -> std::io::Result<(Vec<u8>, BTreeMap<String, f64>)> {
            let mut reader = BufReader::new(stdout);
            let mut bytes = Vec::new();
            let mut line = Vec::new();
            let mut markers = BTreeMap::new();
            loop {
                line.clear();
                let read = reader.read_until(b'\n', &mut line)?;
                if read == 0 {
                    break;
                }
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                if let Ok(text) = std::str::from_utf8(&line)
                    && let Some(key) = text.split_whitespace().next()
                {
                    markers.entry(key.to_owned()).or_insert(elapsed_ms);
                }
                bytes.extend_from_slice(&line);
            }
            Ok((bytes, markers))
        },
    );
    let err = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).map(|_| bytes)
    });

    let deadline = start + hang_timeout;
    let (status, cpu_ms) = loop {
        if let Some(done) = try_wait4_with_rusage(pid) {
            break done;
        }
        if Instant::now() >= deadline {
            return TimedOutcome::TimedOut { child, out, err };
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let total_ms = start.elapsed().as_secs_f64() * 1000.0;
    let (stdout, markers_ms) = out.join().unwrap().unwrap();
    let stderr = err.join().unwrap().unwrap();
    let d_post = if probe_dilation {
        measure_cpu_dilation(PROBE_TARGET_CPU_MS)
    } else {
        1.0
    };
    let dilation = ((d_pre + d_post) / 2.0).max(1.0);
    TimedOutcome::Finished(TimedRun {
        output: Output {
            status,
            stdout,
            stderr,
        },
        total_ms,
        cpu_ms,
        d_pre,
        d_post,
        dilation,
        markers_ms,
    })
}

fn phase_non_sleep_ms(run: &TimedRun, phase: PhaseBudget) -> Result<f64, String> {
    let start_ms = match phase.start_marker {
        None => 0.0,
        Some(marker) => *run
            .markers_ms
            .get(marker)
            .ok_or_else(|| format!("phase {} missing start marker {marker:?}", phase.name))?,
    };
    let end_ms = match phase.end_marker {
        None => run.total_ms,
        Some(marker) => *run
            .markers_ms
            .get(marker)
            .ok_or_else(|| format!("phase {} missing end marker {marker:?}", phase.name))?,
    };
    Ok((end_ms - start_ms - phase.designed_sleep_ms).max(0.0))
}

/// Evaluate every bound in `budget` against `guest` using its measured host
/// CPU dilation factor `guest.dilation`, returning violation descriptions
/// (empty when within budget).
pub fn evaluate_overhead(budget: &OverheadBudget, guest: &TimedRun) -> Vec<String> {
    let mut violations = Vec::new();
    let d = guest.dilation.max(1.0);
    for &phase in budget.phases {
        let guest_ms = match phase_non_sleep_ms(guest, phase) {
            Ok(ms) => ms,
            Err(err) => {
                violations.push(format!("guest {err}"));
                continue;
            }
        };
        let limit_ms = d * phase.quiet_budget_ms;
        if guest_ms > limit_ms {
            violations.push(format!(
                "phase {}: guest non-sleep {:.1} ms > limit {:.1} ms (d={:.2} * quiet_budget {:.1} ms)",
                phase.name, guest_ms, limit_ms, d, phase.quiet_budget_ms
            ));
        }
    }
    if guest.cpu_ms > budget.max_cpu_ms {
        violations.push(format!(
            "carrier cpu: guest {:.1} ms > limit {:.1} ms",
            guest.cpu_ms, budget.max_cpu_ms
        ));
    }
    let guest_non_sleep_ms = (guest.total_ms - budget.designed_sleep_ms).max(0.0);
    let total_limit_ms = d * budget.max_total_non_sleep_quiet_ms;
    if guest_non_sleep_ms > total_limit_ms {
        violations.push(format!(
            "total non-sleep: guest {:.1} ms > limit {:.1} ms (d={:.2} * quiet_budget {:.1} ms; total {:.1} ms - designed sleep {:.1} ms)",
            guest_non_sleep_ms,
            total_limit_ms,
            d,
            budget.max_total_non_sleep_quiet_ms,
            guest.total_ms,
            budget.designed_sleep_ms
        ));
    }
    violations
}

/// Format a compact summary of the dilation factor, measured phases, and CPU
/// times for both the guest and native oracle.
pub fn format_summary(budget: &OverheadBudget, native: &TimedRun, guest: &TimedRun) -> String {
    let d = guest.dilation.max(1.0);
    let mut lines = vec![format!(
        "overhead summary: d={:.2} ({:.2}/{:.2}) guest total={:.1}ms non_sleep={:.1}ms (lim {:.1}ms) cpu={:.1}ms (lim {:.1}ms); native total={:.1}ms non_sleep={:.1}ms cpu={:.1}ms",
        d,
        guest.d_pre,
        guest.d_post,
        guest.total_ms,
        (guest.total_ms - budget.designed_sleep_ms).max(0.0),
        d * budget.max_total_non_sleep_quiet_ms,
        guest.cpu_ms,
        budget.max_cpu_ms,
        native.total_ms,
        (native.total_ms - budget.designed_sleep_ms).max(0.0),
        native.cpu_ms,
    )];
    for &phase in budget.phases {
        let n = phase_non_sleep_ms(native, phase).unwrap_or(f64::NAN);
        let g = phase_non_sleep_ms(guest, phase).unwrap_or(f64::NAN);
        let limit = d * phase.quiet_budget_ms;
        lines.push(format!(
            "  {}: guest={:.1}ms guest/d={:.1}ms native={:.1}ms limit={:.1}ms (quiet={:.1}ms)",
            phase.name,
            g,
            g / d,
            n,
            limit,
            phase.quiet_budget_ms
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn sample_run(total_ms: f64, cpu_ms: f64, dilation: f64, markers: &[(&str, f64)]) -> TimedRun {
        TimedRun {
            output: Output {
                status: ExitStatus::from_raw(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
            total_ms,
            cpu_ms,
            d_pre: dilation,
            d_post: dilation,
            dilation,
            markers_ms: markers.iter().map(|&(k, v)| (k.to_owned(), v)).collect(),
        }
    }

    const PHASES: &[PhaseBudget] = &[
        PhaseBudget {
            name: "boot_and_connect",
            start_marker: None,
            end_marker: Some("child.connect"),
            designed_sleep_ms: 200.0,
            quiet_budget_ms: 150.0,
        },
        PhaseBudget {
            name: "fill_row_f",
            start_marker: Some("child.d.write"),
            end_marker: Some("child.f.filled"),
            designed_sleep_ms: 0.0,
            quiet_budget_ms: 550.0,
        },
    ];

    const BUDGET: OverheadBudget = OverheadBudget {
        hang_timeout: Duration::from_secs(15),
        designed_sleep_ms: 3500.0,
        max_total_non_sleep_quiet_ms: 750.0,
        max_cpu_ms: 800.0,
        phases: PHASES,
    };

    #[test]
    fn overhead_budget_scales_with_dilation_and_rejects_slow_connect() {
        let guest_quiet = sample_run(
            3939.3,
            401.8,
            1.0,
            &[
                ("child.connect", 304.5),
                ("child.d.write", 1710.0),
                ("child.f.filled", 1978.8),
            ],
        );
        assert!(evaluate_overhead(&BUDGET, &guest_quiet).is_empty());

        let slow_connect_quiet = sample_run(
            4139.3,
            401.8,
            1.0,
            &[
                ("child.connect", 504.5),
                ("child.d.write", 1910.0),
                ("child.f.filled", 2178.8),
            ],
        );
        let violations = evaluate_overhead(&BUDGET, &slow_connect_quiet);
        assert!(
            violations
                .iter()
                .any(|v| v.starts_with("phase boot_and_connect:")),
            "expected quiet boot_and_connect violation: {violations:?}"
        );

        let guest_load = sample_run(
            4671.1,
            459.0,
            2.6,
            &[
                ("child.connect", 442.8),
                ("child.d.write", 1900.0),
                ("child.f.filled", 2645.9),
            ],
        );
        assert!(evaluate_overhead(&BUDGET, &guest_load).is_empty());

        // A +200 ms CPU regression scales by d (2.6 * 200 = +520 ms) and is red.
        let slow_cpu_connect_load = sample_run(
            5191.1,
            659.0,
            2.6,
            &[
                ("child.connect", 962.8),
                ("child.d.write", 2420.0),
                ("child.f.filled", 3165.9),
            ],
        );
        let load_violations = evaluate_overhead(&BUDGET, &slow_cpu_connect_load);
        assert!(
            load_violations
                .iter()
                .any(|v| v.starts_with("phase boot_and_connect:")),
            "expected load boot_and_connect violation: {load_violations:?}"
        );

        let runaway_cpu = sample_run(
            4671.1,
            850.0,
            2.6,
            &[
                ("child.connect", 442.8),
                ("child.d.write", 1900.0),
                ("child.f.filled", 2645.9),
            ],
        );
        let cpu_violations = evaluate_overhead(&BUDGET, &runaway_cpu);
        assert!(
            cpu_violations.iter().any(|v| v.starts_with("carrier cpu:")),
            "expected carrier cpu violation: {cpu_violations:?}"
        );
    }

    #[test]
    fn cpu_dilation_probe_is_at_least_one() {
        let d = measure_cpu_dilation(5.0);
        assert!(d.is_finite() && d >= 1.0, "invalid dilation: {d}");
    }
}
