//! Execution engine for carrick's D subset over a [`carrick_look::Looks`] list.
use crate::ast::{AggName, BinOp, Clause, Expr, Line, ProbeSpec, Script, Stmt, UnaryOp, Var};
use crate::names::Names;
use carrick_look::{Look, Looks, State, Why};
use carrick_machine::Ticks;
use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;

/// Configuration for running a D script over [`Looks`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunConfig {
    /// Maximum number of distinct keys per aggregation table before new keys are dropped.
    pub max_table_rows: usize,
    /// Maximum virtual duration (in nanoseconds) before a script without `exit()` is stopped.
    /// Defaults to 60 seconds.
    pub default_timeout_ns: u64,
    /// Optional list of leading function names to strip from `stack()` output (shown in the answer).
    pub strip_leading_frames: Vec<String>,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            max_table_rows: 4096,
            default_timeout_ns: 60_000_000_000,
            strip_leading_frames: Vec::new(),
        }
    }
}

/// One element of an aggregation key tuple.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyPart {
    /// Signed 64-bit integer key.
    Int(i64),
    /// String key (with guest control characters escaped when rendered).
    Str(String),
    /// Resolved kernel stack frames (innermost first), by function name.
    Stack(Vec<String>),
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

/// Breakdown of [`carrick_look::Looks::lost`] entries seen during the run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LostSummary {
    /// Total number of lost entries.
    pub total: usize,
    /// CPUs that missed answering a look.
    pub cpu: usize,
    /// Threads that moved or exited while their stack was being read.
    pub moved: usize,
    /// Times the kernel thread list changed mid-walk.
    pub list_changed: usize,
    /// Times there were more threads than one look visits.
    pub too_many_threads: usize,
}

/// Complete typed result of running a D script over [`Looks`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutput {
    /// Formatted strings produced by `printf()` statements in firing order.
    pub prints: Vec<String>,
    /// Per-clause runtime errors (such as divide-by-zero) that aborted only their clause.
    pub errors: Vec<String>,
    /// Aggregation tables in order of first insertion.
    pub tables: Vec<AggTable>,
    /// Exit status passed to `exit()`, if `exit()` fired.
    pub exit_code: Option<i64>,
    /// True if the run stopped at `default_timeout_ns` without an `exit()`.
    pub timed_out: bool,
    /// Table row limit that was in effect.
    pub max_table_rows: usize,
    /// Timeout limit in nanoseconds that was in effect.
    pub timeout_ns: u64,
    /// Leading frame names stripped from `stack()` output, if configured.
    pub stripped_frames: Vec<String>,
    /// Summary of lost samples from [`Looks::lost`].
    pub lost: LostSummary,
}

/// Runtime evaluation error (for example division by zero or type mismatch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeError {
    /// 1-based line of the failing statement or clause.
    pub line: Line,
    /// Description of what went wrong.
    pub message: String,
}

impl RuntimeError {
    fn is_clause_abort(&self) -> bool {
        self.message == "division by zero" || self.message == "modulo by zero"
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for RuntimeError {}

/// Runs a parsed [`Script`] over `looks` using `names` to resolve kernel addresses.
pub fn run(
    script: &Script,
    looks: &Looks,
    names: &dyn Names,
    config: &RunConfig,
) -> Result<RunOutput, RuntimeError> {
    let mut state = ExecState::new(config, summarize_lost(looks));

    // Collect tick intervals present in the script.
    let tick_intervals: Vec<u64> = script
        .clauses
        .iter()
        .flat_map(|c| c.probes.iter())
        .filter_map(|p| match p {
            ProbeSpec::Tick { interval_ns } => Some(*interval_ns),
            ProbeSpec::Begin
            | ProbeSpec::End
            | ProbeSpec::Profile { .. }
            | ProbeSpec::ThreadsWaits { .. }
            | ProbeSpec::ThreadsReady { .. }
            | ProbeSpec::ThreadsAll
            | ProbeSpec::Custom { .. } => None,
        })
        .collect();
    let mut next_tick: Vec<u64> = tick_intervals.clone();

    // 1. Fire BEGIN.
    let begin_ctx = EventCtx {
        probe: FiredProbe::Begin,
        cpu: 0,
        pid: 0,
        tid: 0,
        execname: String::new(),
        probefunc: String::new(),
        probeprov: "dtrace",
        probemod: "",
        probename: "BEGIN",
        arg0: 0,
        arg1: 0,
        caller: 0,
        timestamp: 0,
        stack: Vec::new(),
    };
    state.fire_clauses(script, &begin_ctx, names)?;

    // 2. Sort looks stably by `asked` timestamp and process them.
    if state.exit_code.is_none() {
        let mut ordered: Vec<&Look> = looks.seen.iter().collect();
        ordered.sort_by_key(|look| look.asked);

        let base_ns = ordered
            .first()
            .map_or(0, |first| ticks_to_ns(first.asked, looks.counter_hz));

        for look in ordered {
            let abs_ns = ticks_to_ns(look.asked, looks.counter_hz);
            let rel_ns = abs_ns.saturating_sub(base_ns);

            // Fire any tick-* probes whose interval has elapsed up to `rel_ns` (capped by timeout).
            let tick_cap = rel_ns.min(config.default_timeout_ns);
            fire_due_ticks(
                script,
                &mut state,
                &tick_intervals,
                &mut next_tick,
                tick_cap,
                names,
            )?;
            if state.exit_code.is_some() {
                break;
            }

            if rel_ns > config.default_timeout_ns {
                state.timed_out = true;
                break;
            }

            let ctx = look_to_ctx(look, abs_ns, names, &config.strip_leading_frames);
            state.fire_clauses(script, &ctx, names)?;
            if state.exit_code.is_some() {
                break;
            }
        }
    }

    // 3. Fire END once.
    let end_ctx = EventCtx {
        probe: FiredProbe::End,
        cpu: 0,
        pid: 0,
        tid: 0,
        execname: String::new(),
        probefunc: String::new(),
        probeprov: "dtrace",
        probemod: "",
        probename: "END",
        arg0: 0,
        arg1: 0,
        caller: 0,
        timestamp: 0,
        stack: Vec::new(),
    };
    state.fire_end(script, &end_ctx, names)?;

    Ok(state.into_output())
}

fn fire_due_ticks(
    script: &Script,
    state: &mut ExecState,
    intervals: &[u64],
    next_tick: &mut [u64],
    up_to_ns: u64,
    names: &dyn Names,
) -> Result<(), RuntimeError> {
    if intervals.is_empty() {
        return Ok(());
    }
    loop {
        // Pick the earliest due tick across all tick-* probes.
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
        let ctx = EventCtx {
            probe: FiredProbe::Tick {
                interval_ns: interval,
            },
            cpu: 0,
            pid: 0,
            tid: 0,
            execname: String::new(),
            probefunc: String::new(),
            probeprov: "profile",
            probemod: "",
            probename: "tick",
            arg0: 0,
            arg1: 0,
            caller: 0,
            timestamp: u64_to_i64_wrapping(due),
            stack: Vec::new(),
        };
        state.fire_clauses(script, &ctx, names)?;
        if state.exit_code.is_some() {
            break;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FiredProbe {
    Begin,
    End,
    Profile,
    Tick { interval_ns: u64 },
    ThreadsWaits,
    ThreadsReady,
}

fn probe_matches(spec: &ProbeSpec, fired: FiredProbe) -> bool {
    match (spec, fired) {
        (ProbeSpec::Begin, FiredProbe::Begin) => true,
        (ProbeSpec::End, FiredProbe::End) => true,
        (ProbeSpec::Profile { .. }, FiredProbe::Profile) => true,
        (ProbeSpec::Tick { interval_ns: a }, FiredProbe::Tick { interval_ns: b }) => *a == b,
        (ProbeSpec::ThreadsWaits { .. } | ProbeSpec::ThreadsAll, FiredProbe::ThreadsWaits) => true,
        (ProbeSpec::ThreadsReady { .. } | ProbeSpec::ThreadsAll, FiredProbe::ThreadsReady) => true,
        (
            ProbeSpec::Begin
            | ProbeSpec::End
            | ProbeSpec::Profile { .. }
            | ProbeSpec::Tick { .. }
            | ProbeSpec::ThreadsWaits { .. }
            | ProbeSpec::ThreadsReady { .. }
            | ProbeSpec::ThreadsAll
            | ProbeSpec::Custom { .. },
            _,
        ) => false,
    }
}

struct EventCtx {
    probe: FiredProbe,
    cpu: i64,
    pid: i64,
    tid: i64,
    execname: String,
    probefunc: String,
    probeprov: &'static str,
    probemod: &'static str,
    probename: &'static str,
    arg0: i64,
    arg1: i64,
    caller: i64,
    timestamp: i64,
    stack: Vec<String>,
}

fn look_to_ctx(
    look: &Look,
    timestamp_ns: u64,
    names: &dyn Names,
    strip_leading_frames: &[String],
) -> EventCtx {
    let cpu = look.cpu.map_or(-1, |c| i64::from(c.0));
    let tid = look.thread.map_or(0, |t| u64_to_i64_wrapping(t.0));
    let mut stack: Vec<String> = look
        .stack
        .calls
        .iter()
        .map(|call| {
            let va = call.place();
            match names.resolve(va) {
                Some(sym) => sym.name,
                None => format!("0x{:x}", va.0),
            }
        })
        .collect();
    if !strip_leading_frames.is_empty() {
        let drop_count = stack
            .iter()
            .take_while(|frame| strip_leading_frames.iter().any(|s| s == *frame))
            .count();
        if drop_count > 0 {
            stack.drain(0..drop_count);
        }
    }
    let innermost_va = look
        .stack
        .calls
        .first()
        .map_or(0, |c| u64_to_i64_wrapping(c.place().0));
    let caller_va = look
        .stack
        .calls
        .get(1)
        .map_or(0, |c| u64_to_i64_wrapping(c.place().0));

    let (probe, probeprov, probename, pid, arg0, arg1) = match look.state {
        State::Idle => (FiredProbe::Profile, "profile", "profile-99", 0, 0, 0),
        State::InAProgram => (
            FiredProbe::Profile,
            "profile",
            "profile-99",
            if tid == 0 { 1 } else { tid },
            0,
            1,
        ),
        State::InTheKernel => (
            FiredProbe::Profile,
            "profile",
            "profile-99",
            if tid == 0 { 1 } else { tid },
            innermost_va,
            0,
        ),
        State::Sleeps => (
            FiredProbe::ThreadsWaits,
            "threads",
            "waits-99",
            if tid == 0 { 1 } else { tid },
            innermost_va,
            0,
        ),
        State::Ready => (
            FiredProbe::ThreadsReady,
            "threads",
            "ready-99",
            if tid == 0 { 1 } else { tid },
            innermost_va,
            0,
        ),
    };

    // In DTrace, `probefunc` and `probemod` are empty for `profile:::` (and `threads:::`) probes;
    // scripts resolve addresses with `func(arg0)` or `stack()`.
    EventCtx {
        probe,
        cpu,
        pid,
        tid,
        execname: String::new(),
        probefunc: String::new(),
        probeprov,
        probemod: "",
        probename,
        arg0,
        arg1,
        caller: caller_va,
        timestamp: u64_to_i64_wrapping(timestamp_ns),
        stack,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Int(i64),
    Str(String),
    Stack(Vec<String>),
}

impl Value {
    fn as_truthy(&self, line: Line) -> Result<bool, RuntimeError> {
        match self {
            Value::Int(n) => Ok(*n != 0),
            Value::Str(s) => Ok(!s.is_empty()),
            Value::Stack(_) => Err(RuntimeError {
                line,
                message: "stack() cannot be used as a boolean condition".to_owned(),
            }),
        }
    }

    fn as_int(&self, line: Line) -> Result<i64, RuntimeError> {
        match self {
            Value::Int(n) => Ok(*n),
            Value::Str(_) | Value::Stack(_) => Err(RuntimeError {
                line,
                message: "expected an integer value".to_owned(),
            }),
        }
    }

    fn into_key_part(self) -> KeyPart {
        match self {
            Value::Int(n) => KeyPart::Int(n),
            Value::Str(s) => KeyPart::Str(s),
            Value::Stack(frames) => KeyPart::Stack(frames),
        }
    }
}

struct ExecState {
    config: RunConfig,
    prints: Vec<String>,
    errors: Vec<String>,
    table_order: Vec<AggName>,
    tables: BTreeMap<AggName, AggTable>,
    exit_code: Option<i64>,
    timed_out: bool,
    lost: LostSummary,
}

impl ExecState {
    fn new(config: &RunConfig, lost: LostSummary) -> Self {
        Self {
            config: config.clone(),
            prints: Vec::new(),
            errors: Vec::new(),
            table_order: Vec::new(),
            tables: BTreeMap::new(),
            exit_code: None,
            timed_out: false,
            lost,
        }
    }

    fn fire_clauses(
        &mut self,
        script: &Script,
        ctx: &EventCtx,
        names: &dyn Names,
    ) -> Result<(), RuntimeError> {
        for clause in &script.clauses {
            if self.exit_code.is_some() {
                break;
            }
            if clause.probes.iter().any(|p| probe_matches(p, ctx.probe)) {
                self.run_clause(clause, ctx, names)?;
            }
        }
        Ok(())
    }

    fn fire_end(
        &mut self,
        script: &Script,
        ctx: &EventCtx,
        names: &dyn Names,
    ) -> Result<(), RuntimeError> {
        for clause in &script.clauses {
            if clause.probes.iter().any(|p| probe_matches(p, ctx.probe)) {
                self.run_clause(clause, ctx, names)?;
            }
        }
        Ok(())
    }

    fn run_clause(
        &mut self,
        clause: &Clause,
        ctx: &EventCtx,
        names: &dyn Names,
    ) -> Result<(), RuntimeError> {
        if let Some(pred) = &clause.predicate {
            let cond = if carrick_wire::wrong!(AConditionIsAlwaysTrue) {
                true
            } else {
                eval_expr(pred, ctx, names, clause.line)?.as_truthy(clause.line)?
            };
            if !cond {
                return Ok(());
            }
        }

        for stmt in &clause.body {
            match stmt {
                Stmt::AggCount { name, keys, line } => {
                    let mut key_parts = Vec::with_capacity(keys.len());
                    for k in keys {
                        match eval_expr(k, ctx, names, *line) {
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
                        match eval_expr(a, ctx, names, *line) {
                            Ok(val) => vals.push(val),
                            Err(err) if err.is_clause_abort() => {
                                self.errors.push(err.to_string());
                                return Ok(());
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    let rendered = format_printf(format, &vals, *line)?;
                    self.prints.push(rendered);
                }
                Stmt::Exit { code, line } => {
                    // In DTrace, `exit()` schedules termination after the current clause finishes
                    // (the rest of the same clause still runs, later clauses do not, and END runs).
                    let code = match eval_expr(code, ctx, names, *line) {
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
        } else if table.rows.len() < self.config.max_table_rows {
            table.rows.insert(key, 1);
        } else if !carrick_wire::wrong!(ADropIsntShown) {
            table.dropped = table.dropped.saturating_add(1);
        }
    }

    fn into_output(mut self) -> RunOutput {
        let mut tables = Vec::with_capacity(self.table_order.len());
        for name in self.table_order {
            if let Some(table) = self.tables.remove(&name) {
                tables.push(table);
            }
        }
        RunOutput {
            prints: self.prints,
            errors: self.errors,
            tables,
            exit_code: self.exit_code,
            timed_out: self.timed_out,
            max_table_rows: self.config.max_table_rows,
            timeout_ns: self.config.default_timeout_ns,
            stripped_frames: self.config.strip_leading_frames,
            lost: self.lost,
        }
    }
}

fn eval_expr(
    expr: &Expr,
    ctx: &EventCtx,
    names: &dyn Names,
    line: Line,
) -> Result<Value, RuntimeError> {
    match expr {
        Expr::Int(n) => Ok(Value::Int(*n)),
        Expr::Str(s) => Ok(Value::Str(s.clone())),
        Expr::Var(var) => Ok(match var {
            Var::Cpu => Value::Int(ctx.cpu),
            Var::Pid => Value::Int(ctx.pid),
            Var::Tid => Value::Int(ctx.tid),
            Var::Execname => Value::Str(ctx.execname.clone()),
            Var::Probefunc => Value::Str(ctx.probefunc.clone()),
            Var::Probeprov => Value::Str(ctx.probeprov.to_owned()),
            Var::Probemod => Value::Str(ctx.probemod.to_owned()),
            Var::Probename => Value::Str(ctx.probename.to_owned()),
            Var::Arg0 => Value::Int(ctx.arg0),
            Var::Arg1 => Value::Int(ctx.arg1),
            Var::Caller => Value::Int(ctx.caller),
            Var::Timestamp => Value::Int(ctx.timestamp),
        }),
        Expr::Stack(limit) => {
            let frames = match limit {
                Some(n) => ctx.stack.iter().take(*n).cloned().collect(),
                None => ctx.stack.clone(),
            };
            Ok(Value::Stack(frames))
        }
        Expr::Func(addr_expr) => {
            let raw = eval_expr(addr_expr, ctx, names, line)?.as_int(line)?;
            let va = carrick_machine::KernelVa(i64_to_u64_wrapping(raw));
            let resolved = match names.resolve(va) {
                Some(sym) => sym.name,
                None => format!("0x{:x}", va.0),
            };
            Ok(Value::Str(resolved))
        }
        Expr::Field(name) => Err(RuntimeError {
            line,
            message: format!("provider field '{name}' is not populated by Looks"),
        }),
        Expr::Unary(op, inner) => {
            let val = eval_expr(inner, ctx, names, line)?;
            match op {
                UnaryOp::Not => Ok(Value::Int(i64::from(!val.as_truthy(line)?))),
                UnaryOp::Neg => {
                    let n = val.as_int(line)?;
                    Ok(Value::Int(n.wrapping_neg()))
                }
                UnaryOp::Pos => Ok(Value::Int(val.as_int(line)?)),
            }
        }
        Expr::Binary(BinOp::And, lhs, rhs) => {
            if !eval_expr(lhs, ctx, names, line)?.as_truthy(line)? {
                return Ok(Value::Int(0));
            }
            Ok(Value::Int(i64::from(
                eval_expr(rhs, ctx, names, line)?.as_truthy(line)?,
            )))
        }
        Expr::Binary(BinOp::Or, lhs, rhs) => {
            if eval_expr(lhs, ctx, names, line)?.as_truthy(line)? {
                return Ok(Value::Int(1));
            }
            Ok(Value::Int(i64::from(
                eval_expr(rhs, ctx, names, line)?.as_truthy(line)?,
            )))
        }
        Expr::Binary(op, lhs, rhs) => {
            let left = eval_expr(lhs, ctx, names, line)?;
            let right = eval_expr(rhs, ctx, names, line)?;
            eval_binary(*op, left, right, line)
        }
    }
}

fn eval_binary(op: BinOp, left: Value, right: Value, line: Line) -> Result<Value, RuntimeError> {
    match (op, left, right) {
        (BinOp::Add, Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.wrapping_add(b))),
        (BinOp::Sub, Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.wrapping_sub(b))),
        (BinOp::Mul, Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.wrapping_mul(b))),
        (BinOp::Div, Value::Int(a), Value::Int(b)) => {
            if b == 0 {
                return Err(RuntimeError {
                    line,
                    message: "division by zero".to_owned(),
                });
            }
            Ok(Value::Int(a.checked_div(b).unwrap_or(i64::MIN)))
        }
        (BinOp::Mod, Value::Int(a), Value::Int(b)) => {
            if b == 0 {
                return Err(RuntimeError {
                    line,
                    message: "modulo by zero".to_owned(),
                });
            }
            Ok(Value::Int(a.checked_rem(b).unwrap_or(0)))
        }
        (BinOp::Eq, Value::Int(a), Value::Int(b)) => Ok(Value::Int(i64::from(a == b))),
        (BinOp::Ne, Value::Int(a), Value::Int(b)) => Ok(Value::Int(i64::from(a != b))),
        (BinOp::Lt, Value::Int(a), Value::Int(b)) => Ok(Value::Int(i64::from(a < b))),
        (BinOp::Le, Value::Int(a), Value::Int(b)) => Ok(Value::Int(i64::from(a <= b))),
        (BinOp::Gt, Value::Int(a), Value::Int(b)) => Ok(Value::Int(i64::from(a > b))),
        (BinOp::Ge, Value::Int(a), Value::Int(b)) => Ok(Value::Int(i64::from(a >= b))),
        (BinOp::Eq, Value::Str(a), Value::Str(b)) => Ok(Value::Int(i64::from(a == b))),
        (BinOp::Ne, Value::Str(a), Value::Str(b)) => Ok(Value::Int(i64::from(a != b))),
        (BinOp::Lt, Value::Str(a), Value::Str(b)) => Ok(Value::Int(i64::from(a < b))),
        (BinOp::Le, Value::Str(a), Value::Str(b)) => Ok(Value::Int(i64::from(a <= b))),
        (BinOp::Gt, Value::Str(a), Value::Str(b)) => Ok(Value::Int(i64::from(a > b))),
        (BinOp::Ge, Value::Str(a), Value::Str(b)) => Ok(Value::Int(i64::from(a >= b))),
        _ => Err(RuntimeError {
            line,
            message: "incompatible operand types".to_owned(),
        }),
    }
}

fn format_printf(format: &str, args: &[Value], line: Line) -> Result<String, RuntimeError> {
    let chars: Vec<char> = format.chars().collect();
    let mut pos: usize = 0;
    let mut arg_idx: usize = 0;
    let mut out = String::new();

    while let Some(ch) = chars.get(pos).copied() {
        pos = pos.saturating_add(1);
        if ch != '%' {
            out.push(ch);
            continue;
        }
        if chars.get(pos) == Some(&'%') {
            pos = pos.saturating_add(1);
            out.push('%');
            continue;
        }

        let mut left_align = false;
        let mut zero_pad = false;
        while let Some(flag) = chars.get(pos).copied() {
            match flag {
                '-' => {
                    left_align = true;
                    pos = pos.saturating_add(1);
                }
                '0' => {
                    zero_pad = true;
                    pos = pos.saturating_add(1);
                }
                _ => break,
            }
        }
        if left_align {
            zero_pad = false;
        }

        let mut width: usize = 0;
        while let Some(digit) = chars.get(pos).copied() {
            if let Some(d) = digit.to_digit(10) {
                width = width
                    .saturating_mul(10)
                    .saturating_add(usize::try_from(d).unwrap_or(0));
                pos = pos.saturating_add(1);
            } else {
                break;
            }
        }

        // Skip optional `l` / `ll` length modifiers.
        while matches!(chars.get(pos), Some(&'l')) {
            pos = pos.saturating_add(1);
        }

        let Some(spec) = chars.get(pos).copied() else {
            return Err(RuntimeError {
                line,
                message: "incomplete printf format specifier".to_owned(),
            });
        };
        pos = pos.saturating_add(1);

        let Some(val) = args.get(arg_idx) else {
            return Err(RuntimeError {
                line,
                message: format!("printf missing argument for '%{spec}'"),
            });
        };
        arg_idx = arg_idx.saturating_add(1);

        let formatted = match spec {
            'd' | 'i' => format!("{}", val.as_int(line)?),
            'u' => format!("{}", i64_to_u64_wrapping(val.as_int(line)?)),
            'x' => format!("{:x}", i64_to_u64_wrapping(val.as_int(line)?)),
            'X' => format!("{:X}", i64_to_u64_wrapping(val.as_int(line)?)),
            'o' => format!("{:o}", i64_to_u64_wrapping(val.as_int(line)?)),
            'c' => {
                let n = val.as_int(line)?;
                let byte = u8::try_from(n.rem_euclid(256)).unwrap_or(b'?');
                char::from(byte).to_string()
            }
            's' => match val {
                Value::Str(s) => escape_guest_text(s),
                Value::Int(_) | Value::Stack(_) => {
                    return Err(RuntimeError {
                        line,
                        message: "printf '%s' requires a string argument".to_owned(),
                    });
                }
            },
            other => {
                return Err(RuntimeError {
                    line,
                    message: format!("unsupported printf specifier '%{other}'"),
                });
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

    Ok(out)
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

fn summarize_lost(looks: &Looks) -> LostSummary {
    let mut summary = LostSummary {
        total: looks.lost.len(),
        ..LostSummary::default()
    };
    for entry in &looks.lost {
        match entry.why {
            Why::Cpu(_, _) => summary.cpu = summary.cpu.saturating_add(1),
            Why::Moved(_) => summary.moved = summary.moved.saturating_add(1),
            Why::ListChanged => summary.list_changed = summary.list_changed.saturating_add(1),
            Why::TooManyThreads => {
                summary.too_many_threads = summary.too_many_threads.saturating_add(1);
            }
        }
    }
    summary
}

fn ticks_to_ns(ticks: Ticks, hz: NonZeroU64) -> u64 {
    u128::from(ticks.0)
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_div(u128::from(hz.get())))
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(u64::MAX)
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
