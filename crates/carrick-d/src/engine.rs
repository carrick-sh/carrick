//! Execution engine for carrick's D subset over [`carrick_look::Looks`] and
//! [`carrick_inspect::Names`].
use crate::ast::{
    AggName, BinOp, ByteLimit, Clause, DurationNs, Expr, Line, LooksFacts, ParseError, ProbeSpec,
    RateHz, RowLimit, Script, Stmt, UnaryOp, Var,
};
use crate::check::{NamesAvailability, PrintfChunk, check_for_run, parse_printf_format};
use carrick_inspect::{Call, Cut, KernelId, Names, StackEnd};
use carrick_look::{Look, Looks, State, Why, waiters};
use carrick_machine::{Missed, Ticks};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroU64;

/// Configuration for running a D script over [`Looks`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunConfig {
    /// Maximum number of distinct keys per aggregation table before new keys are dropped.
    pub max_table_rows: RowLimit,
    /// Maximum virtual trace duration before a script without `exit()` is stopped (default 60 s).
    pub default_timeout: DurationNs,
    /// Maximum total bytes emitted by `printf()` before output is truncated (default 1 MiB).
    pub max_output_bytes: ByteLimit,
    /// Facts about the [`Looks`] capture (rate asked/reached, begin/end ticks). None are assumed.
    pub facts: LooksFacts,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            max_table_rows: RowLimit(4096),
            default_timeout: DurationNs::from_secs(60),
            max_output_bytes: ByteLimit(1024 * 1024),
            facts: LooksFacts::default(),
        }
    }
}

/// A typed value supplied by a custom provider event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldValue {
    /// Signed 64-bit integer.
    Int(i64),
    /// Unsigned 64-bit integer.
    Uint(u64),
    /// String.
    Str(String),
}

/// An event emitted by a custom provider registered in [`crate::Catalog`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomEvent {
    /// Provider name (e.g. `"locks"`).
    pub provider: String,
    /// Place name (e.g. `"held"`).
    pub place: String,
    /// Timestamp in nanoseconds.
    pub timestamp: DurationNs,
    /// Named field values matching the place's [`crate::FieldDesc`]s.
    pub fields: BTreeMap<String, FieldValue>,
}

/// One element of an aggregation key tuple.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyPart {
    /// Signed 64-bit integer key.
    Int(i64),
    /// Unsigned 64-bit integer key.
    Uint(u64),
    /// String key (with guest control characters escaped when rendered).
    Str(String),
}

/// An aggregation key tuple (`@a[k1, k2]`), or empty for scalar aggregations (`@a = count()`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AggKey(pub Vec<KeyPart>);

/// One aggregation table after a script finishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggTable {
    /// Name of the aggregation (`""` for anonymous `@`).
    pub name: AggName,
    /// Counts by key.
    pub rows: BTreeMap<AggKey, u64>,
    /// Number of updates dropped because the table reached `max_table_rows`.
    pub dropped: u64,
}

/// Counts of samples processed during a run, by kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SampleCounts {
    /// Total `Look`s processed (plus custom events).
    pub total: usize,
    /// `profile:::profile-*` samples (`Idle`, `InAProgram`, `InTheKernel`).
    pub profile: usize,
    /// `threads:::waits-*` samples (`Sleeps`).
    pub waits: usize,
    /// `threads:::ready-*` samples (`Ready`).
    pub ready: usize,
    /// `lock:::waits` samples caught waiting on a spinlock.
    pub lock_waits: usize,
    /// Custom provider events processed.
    pub custom: usize,
}

/// Breakdown of [`carrick_look::Looks::lost`] entries up to the script's end, keeping late CPUs
/// distinct from CPUs that were not running.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LostSummary {
    /// Total number of known-count lost entries (`cpu_*` + `moved`).
    pub known_total: usize,
    /// Total number of `Lost` entries in scope (including unknown-count `list_changed` / `too_many_threads`).
    pub total: usize,
    /// CPUs that answered late.
    pub cpu_late: usize,
    /// CPUs that were not running.
    pub cpu_not_running: usize,
    /// CPUs whose registers the host refused to read.
    pub cpu_refused: usize,
    /// Threads that moved or exited while their stack was being read.
    pub moved: usize,
    /// Times the kernel thread list changed mid-walk (unknown number of threads missed).
    pub list_changed: usize,
    /// Times there were more threads than one look visits (unknown number of threads missed).
    pub too_many_threads: usize,
}

impl LostSummary {
    /// True if any loss event missed an unknown number of threads, so a lost percentage cannot be
    /// computed honestly.
    pub const fn has_unknown_count(&self) -> bool {
        self.list_changed > 0 || self.too_many_threads > 0
    }
}

/// Complete typed result of running a D script over [`Looks`], with full provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutput {
    /// Kernel image identity of the [`Looks`] list.
    pub kernel: KernelId,
    /// Samples processed, by kind.
    pub samples: SampleCounts,
    /// Capture duration when both `LooksFacts::began` and `ended` were given; `None` if unknown.
    pub duration: Option<DurationNs>,
    /// Sampling rate asked for, if recorded in `LooksFacts`.
    pub asked_rate: Option<RateHz>,
    /// Sampling rate actually reached, if recorded in `LooksFacts`.
    pub reached_rate: Option<RateHz>,
    /// Warning when `reached_rate` is more than 5% below `asked_rate`.
    pub rate_shortfall: Option<String>,
    /// Number of processed samples whose kernel stack was cut (`StackEnd::Cut`).
    pub cut_stacks: usize,
    /// Formatted strings produced by `printf()` statements in firing order.
    pub prints: Vec<String>,
    /// True if `printf()` output reached `max_output_bytes` and later writes were truncated.
    pub output_truncated: bool,
    /// Per-clause runtime errors (such as divide-by-zero or `caller` on a cut stack).
    pub errors: Vec<String>,
    /// Aggregation tables in order of first insertion.
    pub tables: Vec<AggTable>,
    /// Explanation when all tables are empty and nothing was printed.
    pub empty_reason: Option<String>,
    /// Exit status passed to `exit()`, if `exit()` fired.
    pub exit_code: Option<i64>,
    /// True if the run stopped at `default_timeout` without an `exit()`.
    pub timed_out: bool,
    /// Table row limit that was in effect.
    pub max_table_rows: RowLimit,
    /// Timeout limit that was in effect.
    pub timeout: DurationNs,
    /// Summary of lost samples up to the script's end.
    pub lost: LostSummary,
}

/// Error returned by [`run`] — either an upfront check refusal before anything ran, or an
/// unrecoverable runtime error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeError {
    /// Refused before any sample was processed.
    Refused(ParseError),
    /// Runtime evaluation error on a specific line.
    Eval {
        /// 1-based line of the failing statement or clause.
        line: Line,
        /// Description of what went wrong.
        message: String,
    },
}

impl RuntimeError {
    fn eval(line: Line, message: impl Into<String>) -> Self {
        Self::Eval {
            line,
            message: message.into(),
        }
    }

    fn is_clause_abort(&self) -> bool {
        match self {
            RuntimeError::Eval { message, .. } => {
                message == "division by zero"
                    || message == "modulo by zero"
                    || message.starts_with("caller unknown:")
            }
            RuntimeError::Refused(_) => false,
        }
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuntimeError::Refused(err) => err.fmt(f),
            RuntimeError::Eval { line, message } => write!(f, "line {line}: {message}"),
        }
    }
}

impl std::error::Error for RuntimeError {}

/// Runs a parsed [`Script`] over `looks` using [`carrick_inspect::Names`] (when `lock:::waits` is used).
pub fn run(
    script: &Script,
    looks: &Looks,
    names: Option<&Names>,
    config: &RunConfig,
) -> Result<RunOutput, RuntimeError> {
    run_full(script, looks, names, &[], config)
}

/// Runs a parsed [`Script`] over `looks` with optional [`CustomEvent`]s.
pub fn run_full(
    script: &Script,
    looks: &Looks,
    names: Option<&Names>,
    custom_events: &[CustomEvent],
    config: &RunConfig,
) -> Result<RunOutput, RuntimeError> {
    let custom_providers: BTreeSet<String> =
        custom_events.iter().map(|e| e.provider.clone()).collect();
    let names_avail = if names.is_some() {
        NamesAvailability::Present
    } else {
        NamesAvailability::Missing
    };
    check_for_run(
        script,
        config.facts.asked_rate,
        names_avail,
        &custom_providers,
    )
    .map_err(RuntimeError::Refused)?;

    let lock_waits_usage = if script
        .clauses
        .iter()
        .any(|c| c.probes.iter().any(|p| matches!(p, ProbeSpec::LockWaits)))
    {
        LockWaitsUsage::Used
    } else {
        LockWaitsUsage::Unused
    };
    let uses_lock_waits = matches!(lock_waits_usage, LockWaitsUsage::Used);

    // If `lock:::waits` is used, verify from the samples themselves that `Names` has DWARF lines
    // before returning an empty table.
    if uses_lock_waits && let Some(names) = names {
        let mut saw_any_resolved = false;
        let mut saw_any_line = false;
        for look in &looks.seen {
            for call in &look.stack.calls {
                for named in names.at(*call) {
                    saw_any_resolved = true;
                    if named.line.is_some() {
                        saw_any_line = true;
                    }
                }
            }
        }
        if saw_any_resolved && !saw_any_line {
            return Err(RuntimeError::Refused(ParseError::unavailable(
                Line(1),
                "lock:::waits",
                "kernel file has no DWARF lines (build with build_kernel_with_names)",
            )));
        }
    }

    let rate_shortfall = check_rate_shortfall(config.facts.asked_rate, config.facts.reached_rate);
    let mut state = ExecState::new(looks.kernel, config, rate_shortfall);

    // Collect tick timers. Deduplicate by interval unless the planted mistake is active.
    let mut tick_intervals: Vec<u64> = Vec::new();
    let mut seen_intervals: BTreeSet<u64> = BTreeSet::new();
    for clause in &script.clauses {
        for probe in &clause.probes {
            if let ProbeSpec::Tick { interval, .. } = probe {
                let ns = interval.as_nanos();
                if carrick_wire::wrong!(TwoTicksFireTwice) || seen_intervals.insert(ns) {
                    tick_intervals.push(ns);
                }
            }
        }
    }
    let mut next_tick: Vec<u64> = tick_intervals.clone();

    // Sort looks stably by `asked` timestamp (unless planted mistake skips sorting).
    let mut ordered: Vec<&Look> = looks.seen.iter().collect();
    if !carrick_wire::wrong!(SamplesArentSortedByTime) {
        ordered.sort_by_key(|look| look.asked);
    }

    let base_ticks = config
        .facts
        .began
        .or_else(|| ordered.first().map(|first| first.asked));
    let base_ns = base_ticks
        .map(|t| ticks_to_ns(t, looks.counter_hz))
        .or_else(|| custom_events.first().map(|e| e.timestamp.as_nanos()))
        .unwrap_or(0);
    let mut last_ns = base_ns;
    let mut script_end_ticks: Option<Ticks> = config.facts.ended;

    // 1. Fire BEGIN on the unified clock.
    let begin_ctx = EventCtx::lifecycle(FiredProbe::Begin, "dtrace", "BEGIN", base_ns);
    state.fire_clauses(script, &begin_ctx)?;
    if state.exit_code.is_some() {
        script_end_ticks = base_ticks.or(Some(Ticks(0)));
    }

    // 2. Process Looks samples in time order, interleaving due tick-* probes.
    if state.exit_code.is_none() {
        for look in ordered {
            let abs_ns = ticks_to_ns(look.asked, looks.counter_hz);
            let rel_ns = abs_ns.saturating_sub(base_ns);
            let tick_cap = rel_ns.min(config.default_timeout.as_nanos());

            if let Some(exited_at_ns) = fire_due_ticks(
                script,
                &mut state,
                &tick_intervals,
                &mut next_tick,
                base_ns,
                tick_cap,
            )? {
                last_ns = last_ns.max(exited_at_ns);
                script_end_ticks = Some(ns_to_ticks(exited_at_ns, looks.counter_hz));
                break;
            }

            if rel_ns > config.default_timeout.as_nanos() {
                state.timed_out = true;
                let end_ns = base_ns.saturating_add(config.default_timeout.as_nanos());
                last_ns = last_ns.max(end_ns);
                script_end_ticks = Some(ns_to_ticks(end_ns, looks.counter_hz));
                break;
            }

            last_ns = last_ns.max(abs_ns);
            state.samples.total = state.samples.total.saturating_add(1);
            match look.state {
                State::Idle | State::InAProgram | State::InTheKernel => {
                    state.samples.profile = state.samples.profile.saturating_add(1);
                }
                State::Sleeps => {
                    state.samples.waits = state.samples.waits.saturating_add(1);
                }
                State::Ready => {
                    state.samples.ready = state.samples.ready.saturating_add(1);
                }
            }
            if matches!(look.stack.end, StackEnd::Cut(_)) {
                state.cut_stacks = state.cut_stacks.saturating_add(1);
            }

            let ctx = look_to_ctx(look, abs_ns, config.facts.asked_rate);
            state.fire_clauses(script, &ctx)?;
            if state.exit_code.is_some() {
                script_end_ticks = Some(look.asked);
                break;
            }

            // Fire `lock:::waits` by calling `carrick_look::waiters` directly (no second walk).
            if uses_lock_waits
                && look.cpu.is_some()
                && look.state == State::InTheKernel
                && let Some(names) = names
                && let Some(lock_ctx) = lock_waits_ctx(looks, look, abs_ns, names)
            {
                state.samples.lock_waits = state.samples.lock_waits.saturating_add(1);
                state.fire_clauses(script, &lock_ctx)?;
                if state.exit_code.is_some() {
                    script_end_ticks = Some(look.asked);
                    break;
                }
            }
        }
    }

    // 3. Process any custom provider events (in timestamp order).
    if state.exit_code.is_none() && !state.timed_out && !custom_events.is_empty() {
        let mut sorted_custom: Vec<&CustomEvent> = custom_events.iter().collect();
        sorted_custom.sort_by_key(|e| e.timestamp);
        for ev in sorted_custom {
            let abs_ns = ev.timestamp.as_nanos();
            let rel_ns = abs_ns.saturating_sub(base_ns);
            let tick_cap = rel_ns.min(config.default_timeout.as_nanos());
            if let Some(exited_at_ns) = fire_due_ticks(
                script,
                &mut state,
                &tick_intervals,
                &mut next_tick,
                base_ns,
                tick_cap,
            )? {
                last_ns = last_ns.max(exited_at_ns);
                break;
            }
            if rel_ns > config.default_timeout.as_nanos() {
                state.timed_out = true;
                last_ns = base_ns.saturating_add(config.default_timeout.as_nanos());
                break;
            }
            last_ns = last_ns.max(abs_ns);
            state.samples.total = state.samples.total.saturating_add(1);
            state.samples.custom = state.samples.custom.saturating_add(1);

            let ctx = EventCtx {
                probe: FiredProbe::Custom {
                    provider: ev.provider.clone(),
                    place: ev.place.clone(),
                },
                cpu: -1,
                tid: 0,
                idle: 0,
                probefunc: String::new(),
                probeprov: ev.provider.clone(),
                probemod: String::new(),
                probename: ev.place.clone(),
                caller: 0,
                caller_cut: None,
                timestamp: abs_ns,
                custom_fields: ev.fields.clone(),
            };
            state.fire_clauses(script, &ctx)?;
            if state.exit_code.is_some() {
                break;
            }
        }
    }

    // 3b. Fire any remaining due ticks after the last sample up to `LooksFacts::ended`
    // (clamped by `default_timeout`).
    if state.exit_code.is_none()
        && !state.timed_out
        && !carrick_wire::wrong!(TicksStopAtLastSample)
        && let Some(ended) = config.facts.ended
    {
        let end_abs_ns = ticks_to_ns(ended, looks.counter_hz);
        let end_rel_ns = end_abs_ns.saturating_sub(base_ns);
        let tick_cap = end_rel_ns.min(config.default_timeout.as_nanos());
        if let Some(exited_at_ns) = fire_due_ticks(
            script,
            &mut state,
            &tick_intervals,
            &mut next_tick,
            base_ns,
            tick_cap,
        )? {
            last_ns = last_ns.max(exited_at_ns);
            script_end_ticks = Some(ns_to_ticks(exited_at_ns, looks.counter_hz));
        } else if end_rel_ns > config.default_timeout.as_nanos() {
            state.timed_out = true;
            let end_ns = base_ns.saturating_add(config.default_timeout.as_nanos());
            last_ns = last_ns.max(end_ns);
            script_end_ticks = Some(ns_to_ticks(end_ns, looks.counter_hz));
        } else {
            last_ns = last_ns.max(end_abs_ns);
        }
    }

    // Duration is only known when both `began` and `ended` were provided in `LooksFacts`.
    state.duration = match (config.facts.began, config.facts.ended) {
        (Some(began), Some(ended)) => {
            let eff_end = script_end_ticks.map_or(ended, |s| s.min(ended));
            let b_ns = ticks_to_ns(began, looks.counter_hz);
            let e_ns = ticks_to_ns(eff_end, looks.counter_hz);
            Some(DurationNs(e_ns.saturating_sub(b_ns)))
        }
        _ => None,
    };

    // Scope `Looks::lost` to entries at or before the script ended (unless planted mistake counts all).
    let loss_cutoff = if carrick_wire::wrong!(LossesAfterExitCount) {
        None
    } else {
        script_end_ticks
    };
    state.lost = summarize_lost(looks, loss_cutoff);

    // 4. Fire END once on the same unified clock.
    let end_ctx = EventCtx::lifecycle(FiredProbe::End, "dtrace", "END", last_ns);
    state.fire_end(script, &end_ctx)?;

    Ok(state.into_output(lock_waits_usage))
}

fn check_rate_shortfall(asked: Option<RateHz>, reached: Option<RateHz>) -> Option<String> {
    let (Some(a), Some(r)) = (asked, reached) else {
        return None;
    };
    let lhs = u128::from(r.get()).saturating_mul(100);
    let rhs = u128::from(a.get()).saturating_mul(95);
    if lhs < rhs {
        Some(format!(
            "reached rate {r} is more than 5% below asked rate {a}"
        ))
    } else {
        None
    }
}

/// Calls `carrick_look::waiters` on a single CPU sample so `lock:::waits` uses the exact same
/// whole-stack walk as `carrick-look` (no second walk).
fn lock_waits_ctx(
    parent_looks: &Looks,
    look: &Look,
    timestamp_ns: u64,
    names: &Names,
) -> Option<EventCtx> {
    if carrick_wire::wrong!(LockWaitsChecksOnlyInnermost) {
        let first = look.stack.calls.first()?;
        let named = names.at(*first);
        let innermost = named.first()?;
        if !(innermost.is_in("carrick-sync/src/lock.rs") && innermost.short() == "wait") {
            return None;
        }
    }

    let mut one = Looks::new(parent_looks.kernel, parent_looks.counter_hz);
    one.seen.push(look.clone());
    let w = waiters(&one, names, 1);
    if w.waited == 0 {
        return None;
    }

    let cpu = look.cpu.map_or(-1, |c| i64::from(c.0));
    let tid = look.thread.map_or(0, |t| t.0);
    let (caller, caller_cut) = extract_caller(look);

    Some(EventCtx {
        probe: FiredProbe::LockWaits,
        cpu,
        tid,
        idle: 0,
        probefunc: String::new(),
        probeprov: "lock".to_owned(),
        probemod: String::new(),
        probename: "waits".to_owned(),
        caller,
        caller_cut,
        timestamp: timestamp_ns,
        custom_fields: BTreeMap::new(),
    })
}

fn fire_due_ticks(
    script: &Script,
    state: &mut ExecState,
    intervals: &[u64],
    next_tick: &mut [u64],
    base_ns: u64,
    up_to_ns: u64,
) -> Result<Option<u64>, RuntimeError> {
    if intervals.is_empty() {
        return Ok(None);
    }
    loop {
        let mut earliest: Option<(usize, u64)> = None;
        for (idx, &due) in next_tick.iter().enumerate() {
            if due <= up_to_ns {
                match earliest {
                    None => earliest = Some((idx, due)),
                    Some((_, best)) if due < best => earliest = Some((idx, due)),
                    Some(_) => {}
                }
            }
        }
        let Some((idx, due)) = earliest else {
            break;
        };
        let Some(&interval) = intervals.get(idx) else {
            break;
        };
        if let Some(slot) = next_tick.get_mut(idx) {
            *slot = due.saturating_add(interval);
        }
        let ts = base_ns.saturating_add(due);
        state.fire_tick_clauses(script, interval, ts)?;
        if state.exit_code.is_some() {
            return Ok(Some(ts));
        }
    }
    Ok(None)
}

#[derive(Clone, Copy)]
enum LockWaitsUsage {
    Used,
    Unused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FiredProbe {
    Begin,
    End,
    Profile,
    Tick { interval_ns: u64 },
    ThreadsWaits,
    ThreadsReady,
    LockWaits,
    Custom { provider: String, place: String },
}

fn probe_matches(spec: &ProbeSpec, fired: &FiredProbe) -> bool {
    match (spec, fired) {
        (ProbeSpec::Begin, FiredProbe::Begin) => true,
        (ProbeSpec::End, FiredProbe::End) => true,
        (ProbeSpec::Profile { .. }, FiredProbe::Profile) => true,
        (ProbeSpec::Tick { interval, .. }, FiredProbe::Tick { interval_ns }) => {
            interval.as_nanos() == *interval_ns
        }
        (ProbeSpec::ThreadsWaits { .. } | ProbeSpec::ThreadsAll, FiredProbe::ThreadsWaits) => true,
        (ProbeSpec::ThreadsReady { .. } | ProbeSpec::ThreadsAll, FiredProbe::ThreadsReady) => true,
        (ProbeSpec::LockWaits, FiredProbe::LockWaits) => true,
        (
            ProbeSpec::Custom { provider: sp, name },
            FiredProbe::Custom {
                provider: fp,
                place,
            },
        ) => sp == fp && (name == "*" || name == place),
        (
            ProbeSpec::Begin
            | ProbeSpec::End
            | ProbeSpec::Profile { .. }
            | ProbeSpec::Tick { .. }
            | ProbeSpec::ThreadsWaits { .. }
            | ProbeSpec::ThreadsReady { .. }
            | ProbeSpec::ThreadsAll
            | ProbeSpec::LockWaits
            | ProbeSpec::Custom { .. },
            _,
        ) => false,
    }
}

struct EventCtx {
    probe: FiredProbe,
    cpu: i64,
    tid: u64,
    idle: i64,
    probefunc: String,
    probeprov: String,
    probemod: String,
    probename: String,
    caller: u64,
    caller_cut: Option<Cut>,
    timestamp: u64,
    custom_fields: BTreeMap<String, FieldValue>,
}

impl EventCtx {
    fn lifecycle(probe: FiredProbe, prov: &str, name: &str, timestamp: u64) -> Self {
        Self {
            probe,
            cpu: 0,
            tid: 0,
            idle: 0,
            probefunc: String::new(),
            probeprov: prov.to_owned(),
            probemod: String::new(),
            probename: name.to_owned(),
            caller: 0,
            caller_cut: None,
            timestamp,
            custom_fields: BTreeMap::new(),
        }
    }
}

fn cut_label(cut: Cut) -> &'static str {
    match cut {
        Cut::NoTable => "no table",
        Cut::TableTooHard => "table too hard",
        Cut::NoCallThere => "no call there",
        Cut::OutsideTheStack => "outside the stack",
        Cut::TooDeep => "too deep",
    }
}

fn extract_caller(look: &Look) -> (u64, Option<Cut>) {
    if let Some(&call) = look.stack.calls.get(1) {
        let addr = if carrick_wire::wrong!(CallerIsOneByteOff) {
            match call {
                Call::At(va) | Call::BackTo(va) => va.0,
            }
        } else {
            call.place().0
        };
        (addr, None)
    } else if let StackEnd::Cut(cut) = look.stack.end {
        (0, Some(cut))
    } else {
        (0, None)
    }
}

fn look_to_ctx(look: &Look, timestamp_ns: u64, asked_rate: Option<RateHz>) -> EventCtx {
    let cpu = look.cpu.map_or(-1, |c| i64::from(c.0));
    let tid = look.thread.map_or(0, |t| t.0);
    let (caller, caller_cut) = extract_caller(look);

    let rate_suffix = asked_rate.map_or_else(|| "*".to_owned(), |r| r.get().to_string());
    let (probe, probeprov, probename, idle) = match look.state {
        State::Idle => (
            FiredProbe::Profile,
            "profile",
            format!("profile-{rate_suffix}"),
            1,
        ),
        State::InAProgram | State::InTheKernel => (
            FiredProbe::Profile,
            "profile",
            format!("profile-{rate_suffix}"),
            0,
        ),
        State::Sleeps => (
            FiredProbe::ThreadsWaits,
            "threads",
            format!("waits-{rate_suffix}"),
            0,
        ),
        State::Ready => (
            FiredProbe::ThreadsReady,
            "threads",
            format!("ready-{rate_suffix}"),
            0,
        ),
    };

    EventCtx {
        probe,
        cpu,
        tid,
        idle,
        probefunc: String::new(),
        probeprov: probeprov.to_owned(),
        probemod: String::new(),
        probename,
        caller,
        caller_cut,
        timestamp: timestamp_ns,
        custom_fields: BTreeMap::new(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Int(i64),
    Uint(u64),
    Str(String),
}

impl Value {
    fn as_truthy(&self) -> bool {
        match self {
            Value::Int(n) => *n != 0,
            Value::Uint(u) => *u != 0,
            Value::Str(s) => !s.is_empty(),
        }
    }

    fn as_int(&self, line: Line) -> Result<i64, RuntimeError> {
        match self {
            Value::Int(n) => Ok(*n),
            Value::Uint(u) => Ok(u64_to_i64_wrapping(*u)),
            Value::Str(_) => Err(RuntimeError::eval(line, "expected an integer value")),
        }
    }

    fn into_key_part(self) -> KeyPart {
        match self {
            Value::Int(n) => KeyPart::Int(n),
            Value::Uint(u) => KeyPart::Uint(u),
            Value::Str(s) => KeyPart::Str(s),
        }
    }
}

struct ExecState {
    kernel: KernelId,
    config: RunConfig,
    samples: SampleCounts,
    duration: Option<DurationNs>,
    rate_shortfall: Option<String>,
    cut_stacks: usize,
    matched_events: usize,
    filtered_events: usize,
    prints: Vec<String>,
    output_bytes: usize,
    output_truncated: bool,
    errors: Vec<String>,
    table_order: Vec<AggName>,
    tables: BTreeMap<AggName, AggTable>,
    exit_code: Option<i64>,
    timed_out: bool,
    lost: LostSummary,
}

impl ExecState {
    fn new(kernel: KernelId, config: &RunConfig, rate_shortfall: Option<String>) -> Self {
        Self {
            kernel,
            config: config.clone(),
            samples: SampleCounts::default(),
            duration: None,
            rate_shortfall,
            cut_stacks: 0,
            matched_events: 0,
            filtered_events: 0,
            prints: Vec::new(),
            output_bytes: 0,
            output_truncated: false,
            errors: Vec::new(),
            table_order: Vec::new(),
            tables: BTreeMap::new(),
            exit_code: None,
            timed_out: false,
            lost: LostSummary::default(),
        }
    }

    fn fire_clauses(&mut self, script: &Script, ctx: &EventCtx) -> Result<(), RuntimeError> {
        for clause in &script.clauses {
            if self.exit_code.is_some() {
                break;
            }
            if clause.probes.iter().any(|p| probe_matches(p, &ctx.probe)) {
                self.run_clause(clause, ctx)?;
            }
        }
        Ok(())
    }

    /// Fires every clause matching `interval_ns`, giving each clause its OWN `probename` (so
    /// `tick-1s` beside `tick-1000ms` both fire once per second and each sees its own name).
    fn fire_tick_clauses(
        &mut self,
        script: &Script,
        interval_ns: u64,
        timestamp: u64,
    ) -> Result<(), RuntimeError> {
        for clause in &script.clauses {
            if self.exit_code.is_some() {
                break;
            }
            let matched_name = clause.probes.iter().find_map(|p| match p {
                ProbeSpec::Tick {
                    interval,
                    probename,
                } if interval.as_nanos() == interval_ns => Some(probename.as_str()),
                ProbeSpec::Begin
                | ProbeSpec::End
                | ProbeSpec::Profile { .. }
                | ProbeSpec::Tick { .. }
                | ProbeSpec::ThreadsWaits { .. }
                | ProbeSpec::ThreadsReady { .. }
                | ProbeSpec::ThreadsAll
                | ProbeSpec::LockWaits
                | ProbeSpec::Custom { .. } => None,
            });
            if let Some(probename) = matched_name {
                let ctx = EventCtx::lifecycle(
                    FiredProbe::Tick { interval_ns },
                    "profile",
                    probename,
                    timestamp,
                );
                self.run_clause(clause, &ctx)?;
            }
        }
        Ok(())
    }

    fn fire_end(&mut self, script: &Script, ctx: &EventCtx) -> Result<(), RuntimeError> {
        for clause in &script.clauses {
            if clause.probes.iter().any(|p| probe_matches(p, &ctx.probe)) {
                self.run_clause(clause, ctx)?;
            }
        }
        Ok(())
    }

    fn run_clause(&mut self, clause: &Clause, ctx: &EventCtx) -> Result<(), RuntimeError> {
        self.matched_events = self.matched_events.saturating_add(1);
        if let Some(pred) = &clause.predicate {
            let cond = if carrick_wire::wrong!(AConditionIsAlwaysTrue) {
                true
            } else {
                match eval_expr(pred, ctx, clause.line) {
                    Ok(val) => val.as_truthy(),
                    Err(err) if err.is_clause_abort() => {
                        self.errors.push(err.to_string());
                        self.filtered_events = self.filtered_events.saturating_add(1);
                        return Ok(());
                    }
                    Err(err) => return Err(err),
                }
            };
            if !cond {
                self.filtered_events = self.filtered_events.saturating_add(1);
                return Ok(());
            }
        }

        for stmt in &clause.body {
            match stmt {
                Stmt::AggCount { name, keys, line } => {
                    let mut key_parts = Vec::with_capacity(keys.len());
                    for k in keys {
                        match eval_expr(k, ctx, *line) {
                            Ok(val) => key_parts.push(val.into_key_part()),
                            Err(err) if err.is_clause_abort() => {
                                self.errors.push(err.to_string());
                                return Ok(());
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    self.record_count(name, AggKey(key_parts));
                }
                Stmt::Printf { format, args, line } => {
                    let mut vals = Vec::with_capacity(args.len());
                    for a in args {
                        match eval_expr(a, ctx, *line) {
                            Ok(val) => vals.push(val),
                            Err(err) if err.is_clause_abort() => {
                                self.errors.push(err.to_string());
                                return Ok(());
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    let rendered = format_printf(format, &vals, *line)?;
                    let next_bytes = self.output_bytes.saturating_add(rendered.len());
                    if next_bytes > self.config.max_output_bytes.0 {
                        self.output_truncated = true;
                    } else {
                        self.output_bytes = next_bytes;
                        self.prints.push(rendered);
                    }
                }
                Stmt::Exit { code, line } => {
                    let code = match eval_expr(code, ctx, *line) {
                        Ok(val) => val.as_int(*line)?,
                        Err(err) if err.is_clause_abort() => {
                            self.errors.push(err.to_string());
                            return Ok(());
                        }
                        Err(err) => return Err(err),
                    };
                    self.exit_code = Some(code);
                }
            }
        }
        Ok(())
    }

    fn record_count(&mut self, name: &AggName, key: AggKey) {
        if !self.tables.contains_key(name) {
            self.table_order.push(name.clone());
            self.tables.insert(
                name.clone(),
                AggTable {
                    name: name.clone(),
                    rows: BTreeMap::new(),
                    dropped: 0,
                },
            );
        }
        let Some(table) = self.tables.get_mut(name) else {
            return;
        };
        if let Some(count) = table.rows.get_mut(&key) {
            *count = count.saturating_add(1);
        } else if table.rows.len() < self.config.max_table_rows.0 {
            table.rows.insert(key, 1);
        } else if !carrick_wire::wrong!(ADropIsntShown) {
            table.dropped = table.dropped.saturating_add(1);
        }
    }

    fn into_output(mut self, lock_waits_usage: LockWaitsUsage) -> RunOutput {
        let uses_lock_waits = matches!(lock_waits_usage, LockWaitsUsage::Used);
        let mut tables = Vec::with_capacity(self.table_order.len());
        for name in self.table_order {
            if let Some(table) = self.tables.remove(&name) {
                tables.push(table);
            }
        }
        let has_rows = tables.iter().any(|t| !t.rows.is_empty());
        let empty_reason = if !has_rows && self.prints.is_empty() {
            if uses_lock_waits && self.samples.lock_waits == 0 {
                Some(format!(
                    "0 of {} CPU samples were waiting on a spinlock",
                    self.samples.profile
                ))
            } else if self.matched_events == 0 {
                Some(format!(
                    "0 of {} samples matched any probe in the script",
                    self.samples.total
                ))
            } else if self.filtered_events == self.matched_events {
                Some(format!(
                    "all {} matched events were filtered out by predicates or errors",
                    self.matched_events
                ))
            } else {
                Some("no output or aggregation rows were produced".to_owned())
            }
        } else {
            None
        };

        RunOutput {
            kernel: self.kernel,
            samples: self.samples,
            duration: self.duration,
            asked_rate: self.config.facts.asked_rate,
            reached_rate: self.config.facts.reached_rate,
            rate_shortfall: self.rate_shortfall,
            cut_stacks: self.cut_stacks,
            prints: self.prints,
            output_truncated: self.output_truncated,
            errors: self.errors,
            tables,
            empty_reason,
            exit_code: self.exit_code,
            timed_out: self.timed_out,
            max_table_rows: self.config.max_table_rows,
            timeout: self.config.default_timeout,
            lost: self.lost,
        }
    }
}

fn eval_expr(expr: &Expr, ctx: &EventCtx, line: Line) -> Result<Value, RuntimeError> {
    match expr {
        Expr::Int(n) => Ok(Value::Int(*n)),
        Expr::Uint(u) => Ok(Value::Uint(*u)),
        Expr::Str(s) => Ok(Value::Str(s.clone())),
        Expr::Var(var) => match var {
            Var::Cpu => Ok(Value::Int(ctx.cpu)),
            Var::Tid => Ok(Value::Uint(ctx.tid)),
            Var::Idle => Ok(Value::Int(ctx.idle)),
            Var::Probefunc => Ok(Value::Str(ctx.probefunc.clone())),
            Var::Probeprov => Ok(Value::Str(ctx.probeprov.clone())),
            Var::Probemod => Ok(Value::Str(ctx.probemod.clone())),
            Var::Probename => Ok(Value::Str(ctx.probename.clone())),
            Var::Caller => {
                if let Some(cut) = ctx.caller_cut {
                    return Err(RuntimeError::eval(
                        line,
                        format!("caller unknown: stack was cut ({})", cut_label(cut)),
                    ));
                }
                Ok(Value::Uint(ctx.caller))
            }
            Var::Timestamp => Ok(Value::Uint(ctx.timestamp)),
        },
        Expr::Field(name) => match ctx.custom_fields.get(name) {
            Some(FieldValue::Int(n)) => Ok(Value::Int(*n)),
            Some(FieldValue::Uint(u)) => Ok(Value::Uint(*u)),
            Some(FieldValue::Str(s)) => Ok(Value::Str(s.clone())),
            None => Err(RuntimeError::eval(
                line,
                format!("provider field '{name}' missing on event"),
            )),
        },
        Expr::Unary(op, inner) => {
            let val = eval_expr(inner, ctx, line)?;
            match op {
                UnaryOp::Not => Ok(Value::Int(i64::from(!val.as_truthy()))),
                UnaryOp::Neg => match val {
                    Value::Int(n) => Ok(Value::Int(n.wrapping_neg())),
                    Value::Uint(u) => Ok(Value::Uint(u.wrapping_neg())),
                    Value::Str(_) => Err(RuntimeError::eval(line, "expected an integer value")),
                },
                UnaryOp::Pos => Ok(val),
            }
        }
        Expr::Binary(BinOp::And, lhs, rhs) => {
            if !eval_expr(lhs, ctx, line)?.as_truthy() {
                return Ok(Value::Int(0));
            }
            Ok(Value::Int(i64::from(
                eval_expr(rhs, ctx, line)?.as_truthy(),
            )))
        }
        Expr::Binary(BinOp::Or, lhs, rhs) => {
            if eval_expr(lhs, ctx, line)?.as_truthy() {
                return Ok(Value::Int(1));
            }
            Ok(Value::Int(i64::from(
                eval_expr(rhs, ctx, line)?.as_truthy(),
            )))
        }
        Expr::Binary(op, lhs, rhs) => {
            let left = eval_expr(lhs, ctx, line)?;
            let right = eval_expr(rhs, ctx, line)?;
            eval_binary(*op, left, right, line)
        }
    }
}

fn eval_binary(op: BinOp, left: Value, right: Value, line: Line) -> Result<Value, RuntimeError> {
    match (left, right) {
        (Value::Int(a), Value::Int(b)) => eval_signed(op, a, b, line),
        (Value::Uint(a), Value::Uint(b)) => eval_unsigned(op, a, b, line),
        (Value::Uint(a), Value::Int(b)) => eval_unsigned(op, a, i64_to_u64_wrapping(b), line),
        (Value::Int(a), Value::Uint(b)) => eval_unsigned(op, i64_to_u64_wrapping(a), b, line),
        (Value::Str(a), Value::Str(b)) => match op {
            BinOp::Eq => Ok(Value::Int(i64::from(a == b))),
            BinOp::Ne => Ok(Value::Int(i64::from(a != b))),
            BinOp::Lt => Ok(Value::Int(i64::from(a < b))),
            BinOp::Le => Ok(Value::Int(i64::from(a <= b))),
            BinOp::Gt => Ok(Value::Int(i64::from(a > b))),
            BinOp::Ge => Ok(Value::Int(i64::from(a >= b))),
            BinOp::Add
            | BinOp::Sub
            | BinOp::Mul
            | BinOp::Div
            | BinOp::Mod
            | BinOp::And
            | BinOp::Or => Err(RuntimeError::eval(line, "incompatible operand types")),
        },
        _ => Err(RuntimeError::eval(line, "incompatible operand types")),
    }
}

fn eval_signed(op: BinOp, a: i64, b: i64, line: Line) -> Result<Value, RuntimeError> {
    match op {
        BinOp::Add => Ok(Value::Int(a.wrapping_add(b))),
        BinOp::Sub => Ok(Value::Int(a.wrapping_sub(b))),
        BinOp::Mul => Ok(Value::Int(a.wrapping_mul(b))),
        BinOp::Div => {
            if b == 0 {
                return Err(RuntimeError::eval(line, "division by zero"));
            }
            Ok(Value::Int(a.checked_div(b).unwrap_or(i64::MIN)))
        }
        BinOp::Mod => {
            if b == 0 {
                return Err(RuntimeError::eval(line, "modulo by zero"));
            }
            Ok(Value::Int(a.checked_rem(b).unwrap_or(0)))
        }
        BinOp::Eq => Ok(Value::Int(i64::from(a == b))),
        BinOp::Ne => Ok(Value::Int(i64::from(a != b))),
        BinOp::Lt => Ok(Value::Int(i64::from(a < b))),
        BinOp::Le => Ok(Value::Int(i64::from(a <= b))),
        BinOp::Gt => Ok(Value::Int(i64::from(a > b))),
        BinOp::Ge => Ok(Value::Int(i64::from(a >= b))),
        BinOp::And | BinOp::Or => Err(RuntimeError::eval(line, "unexpected logical op")),
    }
}

fn eval_unsigned(op: BinOp, a: u64, b: u64, line: Line) -> Result<Value, RuntimeError> {
    match op {
        BinOp::Add => Ok(Value::Uint(a.wrapping_add(b))),
        BinOp::Sub => Ok(Value::Uint(a.wrapping_sub(b))),
        BinOp::Mul => Ok(Value::Uint(a.wrapping_mul(b))),
        BinOp::Div => {
            if b == 0 {
                return Err(RuntimeError::eval(line, "division by zero"));
            }
            Ok(Value::Uint(a.checked_div(b).unwrap_or(0)))
        }
        BinOp::Mod => {
            if b == 0 {
                return Err(RuntimeError::eval(line, "modulo by zero"));
            }
            Ok(Value::Uint(a.checked_rem(b).unwrap_or(0)))
        }
        BinOp::Eq => Ok(Value::Int(i64::from(a == b))),
        BinOp::Ne => Ok(Value::Int(i64::from(a != b))),
        BinOp::Lt => Ok(Value::Int(i64::from(a < b))),
        BinOp::Le => Ok(Value::Int(i64::from(a <= b))),
        BinOp::Gt => Ok(Value::Int(i64::from(a > b))),
        BinOp::Ge => Ok(Value::Int(i64::from(a >= b))),
        BinOp::And | BinOp::Or => Err(RuntimeError::eval(line, "unexpected logical op")),
    }
}

fn format_printf(format: &str, args: &[Value], line: Line) -> Result<String, RuntimeError> {
    let chunks = parse_printf_format(format, line).map_err(RuntimeError::Refused)?;
    let mut arg_idx: usize = 0;
    let mut out = String::new();

    for chunk in chunks {
        match chunk {
            PrintfChunk::Literal(s) => out.push_str(&s),
            PrintfChunk::Spec {
                left_align,
                zero_pad,
                width,
                long,
                letter,
            } => {
                let Some(val) = args.get(arg_idx) else {
                    return Err(RuntimeError::eval(
                        line,
                        format!("printf missing argument for '%{letter}'"),
                    ));
                };
                arg_idx = arg_idx.saturating_add(1);

                let int_width = if long {
                    IntWidth::Long64
                } else {
                    IntWidth::Default32
                };
                let formatted = match letter {
                    'd' | 'i' => match val {
                        Value::Int(n) => format!("{n}"),
                        Value::Uint(u) => format!("{u}"),
                        Value::Str(_) => {
                            return Err(RuntimeError::eval(
                                line,
                                "printf integer specifier requires a number",
                            ));
                        }
                    },
                    'u' => format_unsigned_radix(val, int_width, Radix::Dec, line)?,
                    'x' => format_unsigned_radix(val, int_width, Radix::HexLower, line)?,
                    'X' => format_unsigned_radix(val, int_width, Radix::HexUpper, line)?,
                    'o' => format_unsigned_radix(val, int_width, Radix::Oct, line)?,
                    'c' => {
                        let n = val.as_int(line)?;
                        let byte = u8::try_from(n.rem_euclid(256)).unwrap_or(b'?');
                        char::from(byte).to_string()
                    }
                    's' => match val {
                        Value::Str(s) => escape_guest_text(s),
                        Value::Int(_) | Value::Uint(_) => {
                            return Err(RuntimeError::eval(
                                line,
                                "printf '%s' requires a string argument",
                            ));
                        }
                    },
                    other => {
                        return Err(RuntimeError::eval(
                            line,
                            format!("unsupported printf specifier '%{other}'"),
                        ));
                    }
                };

                let pad = if left_align {
                    Pad::Left
                } else if zero_pad {
                    Pad::Zero
                } else {
                    Pad::Right
                };
                pad_into(&mut out, &formatted, width, pad);
            }
        }
    }

    Ok(out)
}

#[derive(Clone, Copy)]
enum IntWidth {
    Default32,
    Long64,
}

#[derive(Clone, Copy)]
enum Radix {
    Dec,
    Oct,
    HexLower,
    HexUpper,
}

fn format_unsigned_radix(
    val: &Value,
    width: IntWidth,
    radix: Radix,
    line: Line,
) -> Result<String, RuntimeError> {
    let v: u64 = match val {
        Value::Int(n) => match width {
            IntWidth::Default32 if i32::try_from(*n).is_ok() => {
                u64::from(i32_to_u32_wrapping(i32::try_from(*n).unwrap_or(0)))
            }
            IntWidth::Default32 | IntWidth::Long64 => i64_to_u64_wrapping(*n),
        },
        Value::Uint(u) => *u,
        Value::Str(_) => {
            return Err(RuntimeError::eval(
                line,
                "printf unsigned specifier requires a number",
            ));
        }
    };
    Ok(match radix {
        Radix::Oct => format!("{v:o}"),
        Radix::HexUpper => format!("{v:X}"),
        Radix::HexLower => format!("{v:x}"),
        Radix::Dec => format!("{v}"),
    })
}

fn i32_to_u32_wrapping(v: i32) -> u32 {
    if let Ok(u) = u32::try_from(v) {
        u
    } else {
        let mag = u32::try_from(v.wrapping_neg()).unwrap_or(1u32 << 31);
        u32::MAX.wrapping_sub(mag).wrapping_add(1)
    }
}

enum Pad {
    Right,
    Left,
    Zero,
}

fn pad_into(out: &mut String, text: &str, width: usize, pad_mode: Pad) {
    let len = text.chars().count();
    if len >= width {
        out.push_str(text);
        return;
    }
    let pad = width.saturating_sub(len);
    match pad_mode {
        Pad::Left => {
            out.push_str(text);
            for _ in 0..pad {
                out.push(' ');
            }
        }
        Pad::Zero => {
            if let Some(rest) = text.strip_prefix('-') {
                out.push('-');
                for _ in 0..pad {
                    out.push('0');
                }
                out.push_str(rest);
            } else {
                for _ in 0..pad {
                    out.push('0');
                }
                out.push_str(text);
            }
        }
        Pad::Right => {
            for _ in 0..pad {
                out.push(' ');
            }
            out.push_str(text);
        }
    }
}

/// Escapes control characters from guest-provided strings before printing.
pub(crate) fn escape_guest_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                out.push_str(&format!("\\x{:02x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out
}

fn summarize_lost(looks: &Looks, cutoff: Option<Ticks>) -> LostSummary {
    let mut summary = LostSummary::default();
    for entry in &looks.lost {
        if let Some(end) = cutoff
            && entry.asked > end
        {
            continue;
        }
        summary.total = summary.total.saturating_add(1);
        match &entry.why {
            Why::Cpu(_, Missed::Late) => {
                summary.cpu_late = summary.cpu_late.saturating_add(1);
                summary.known_total = summary.known_total.saturating_add(1);
            }
            Why::Cpu(_, Missed::NotRunning) => {
                summary.cpu_not_running = summary.cpu_not_running.saturating_add(1);
                summary.known_total = summary.known_total.saturating_add(1);
            }
            Why::Cpu(_, Missed::Refused(_)) => {
                summary.cpu_refused = summary.cpu_refused.saturating_add(1);
                summary.known_total = summary.known_total.saturating_add(1);
            }
            Why::Moved(_) => {
                summary.moved = summary.moved.saturating_add(1);
                summary.known_total = summary.known_total.saturating_add(1);
            }
            Why::ListChanged => {
                summary.list_changed = summary.list_changed.saturating_add(1);
            }
            Why::TooManyThreads => {
                summary.too_many_threads = summary.too_many_threads.saturating_add(1);
            }
        }
    }
    summary
}

fn ticks_to_ns(ticks: Ticks, hz: NonZeroU64) -> u64 {
    if carrick_wire::wrong!(CounterRateIsIgnored) {
        return ticks.0;
    }
    u128::from(ticks.0)
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_div(u128::from(hz.get())))
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(u64::MAX)
}

fn ns_to_ticks(ns: u64, hz: NonZeroU64) -> Ticks {
    let t = u128::from(ns)
        .checked_mul(u128::from(hz.get()))
        .and_then(|n| n.checked_div(1_000_000_000))
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(u64::MAX);
    Ticks(t)
}

fn u64_to_i64_wrapping(v: u64) -> i64 {
    if let Ok(signed) = i64::try_from(v) {
        signed
    } else {
        let inv = i64::try_from(u64::MAX.saturating_sub(v)).unwrap_or(0);
        inv.saturating_neg().saturating_sub(1)
    }
}

pub(crate) fn i64_to_u64_wrapping(v: i64) -> u64 {
    if let Ok(unsigned) = u64::try_from(v) {
        unsigned
    } else {
        let mag = u64::try_from(v.wrapping_neg()).unwrap_or(1u64 << 63);
        u64::MAX.wrapping_sub(mag).wrapping_add(1)
    }
}
