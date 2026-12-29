//! Typed AST, units, capture facts, parser limits, and parse/check errors for carrick's D subset.
use carrick_machine::Ticks;
use std::fmt;
use std::num::NonZeroU64;

/// A 1-based line number in a D script.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Line(pub usize);

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Sampling rate in hertz (always positive).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RateHz(pub NonZeroU64);

impl RateHz {
    /// Creates a positive sampling rate, returning `None` for zero.
    pub const fn new(hz: u64) -> Option<Self> {
        match NonZeroU64::new(hz) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// The underlying hertz count.
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Display for RateHz {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}Hz", self.0)
    }
}

/// A duration in nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DurationNs(pub u64);

impl DurationNs {
    /// Duration from whole seconds (saturating on overflow).
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(1_000_000_000))
    }

    /// Duration from whole milliseconds (saturating on overflow).
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms.saturating_mul(1_000_000))
    }

    /// Duration from whole microseconds (saturating on overflow).
    pub const fn from_micros(us: u64) -> Self {
        Self(us.saturating_mul(1_000))
    }

    /// Underlying nanoseconds.
    pub const fn as_nanos(self) -> u64 {
        self.0
    }
}

impl fmt::Display for DurationNs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.0.checked_div(1_000_000_000).unwrap_or(0);
        let ms = self
            .0
            .checked_rem(1_000_000_000)
            .unwrap_or(0)
            .checked_div(1_000_000)
            .unwrap_or(0);
        write!(f, "{secs}.{ms:03}s")
    }
}

/// Limit on bytes (e.g. script length or total `printf` output).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteLimit(pub usize);

/// Limit on distinct rows in one aggregation table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RowLimit(pub usize);

/// Facts about how a [`carrick_look::Looks`] capture was taken.
///
/// The tool never assumes any of these. Any field left `None` is reported as unknown, and
/// specific-rate probes (such as `profile-99`) are refused when `asked_rate` is `None`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LooksFacts {
    /// Sampling rate requested for the capture.
    pub asked_rate: Option<RateHz>,
    /// Sampling rate actually achieved. If more than 5% below `asked_rate`, the answer says so.
    pub reached_rate: Option<RateHz>,
    /// Guest counter tick when the capture began.
    pub began: Option<Ticks>,
    /// Guest counter tick when the capture ended.
    pub ended: Option<Ticks>,
}

/// Minimum allowed `tick-*` interval (200 microseconds, matching the DTrace guide).
pub const MIN_TICK_INTERVAL: DurationNs = DurationNs::from_micros(200);

/// Maximum allowed field width in a `printf` specifier.
pub const MAX_PRINTF_WIDTH: usize = 1024;

/// Static D type of an expression or variable, checked before anything runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DType {
    /// Signed 64-bit integer (`int64_t` / `int`).
    Int64,
    /// Unsigned 64-bit integer (`uint64_t` / `uintptr_t`, e.g. `caller`, `arg0`, `timestamp`).
    Uint64,
    /// D string (`string`).
    Str,
    /// Resolved kernel stack (`stack()`).
    Stack,
}

impl DType {
    /// Short D type label for help text and error messages.
    pub const fn label(self) -> &'static str {
        match self {
            DType::Int64 => "int64_t",
            DType::Uint64 => "uintptr_t",
            DType::Str => "string",
            DType::Stack => "stack",
        }
    }

    /// True for signed or unsigned integer types.
    pub const fn is_numeric(self) -> bool {
        matches!(self, DType::Int64 | DType::Uint64)
    }
}

/// Hard limits enforced by the parser so no input can panic, overflow the stack, or run forever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum script size in bytes.
    pub max_bytes: usize,
    /// Maximum number of lexer tokens.
    pub max_tokens: usize,
    /// Maximum expression/parenthesis/unary nesting depth.
    pub max_depth: usize,
    /// Maximum total expression AST nodes across one expression (bounds long flat sums `1+1+...`).
    pub max_expr_nodes: usize,
    /// Maximum number of probe clauses in one script.
    pub max_clauses: usize,
    /// Maximum number of statements across a script.
    pub max_stmts: usize,
    /// Maximum number of keys in one aggregation tuple.
    pub max_keys: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 64 * 1024,
            max_tokens: 8192,
            max_depth: 32,
            max_expr_nodes: 256,
            max_clauses: 128,
            max_stmts: 256,
            max_keys: 16,
        }
    }
}

/// A parsed, type-checked D script ready to execute over [`carrick_look::Looks`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    /// Clauses in the order they appear in the script.
    pub clauses: Vec<Clause>,
}

/// One `probe_list /predicate/ { body }` clause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clause {
    /// One or more probe specifications that trigger this clause.
    pub probes: Vec<ProbeSpec>,
    /// Optional `/expr/` guard evaluated before executing `body`.
    pub predicate: Option<Expr>,
    /// Statements executed in order when a probe matches and `predicate` is true.
    pub body: Vec<Stmt>,
    /// 1-based line where this clause begins.
    pub line: Line,
}

/// A probe specification resolved from [`crate::Catalog`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProbeSpec {
    /// `BEGIN` — fires once before any sample.
    Begin,
    /// `END` — fires once after all samples or after `exit()`.
    End,
    /// `profile:::profile-99` (or `profile-N` / `profile:::profile-*` / `profile:::*`).
    Profile {
        /// Optional frequency in Hz (`None` means wildcard `*`).
        rate: Option<RateHz>,
    },
    /// `tick-Ns` / `tick-1sec` / `tick-1m` / `profile:::tick-*`.
    Tick {
        /// Interval (always >= `MIN_TICK_INTERVAL`).
        interval: DurationNs,
        /// Exact probe name written in the script (e.g. `"tick-1sec"`, `"tick-100ms"`).
        probename: String,
    },
    /// `threads:::waits-99` (or `threads:::waits-*`).
    ThreadsWaits {
        /// Optional frequency in Hz (`None` means wildcard `*`).
        rate: Option<RateHz>,
    },
    /// `threads:::ready-99` (or `threads:::ready-*`).
    ThreadsReady {
        /// Optional frequency in Hz (`None` means wildcard `*`).
        rate: Option<RateHz>,
    },
    /// `threads:::*` — matches both `waits-*` and `ready-*`.
    ThreadsAll,
    /// `lock:::waits` — filled by `carrick_look::waiters` for CPUs waiting on a spinlock.
    LockWaits,
    /// A probe from an additional provider registered in a [`crate::Catalog`].
    Custom {
        /// Provider name.
        provider: String,
        /// Probe place name (or `"*"`).
        name: String,
    },
}

/// Name of an aggregation variable (`@` has an empty name; `@foo` has `"foo"`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AggName(pub String);

impl fmt::Display for AggName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            f.write_str("@")
        } else {
            write!(f, "@{}", self.0)
        }
    }
}

/// One statement inside a clause body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    /// `@name[k1, k2] = count();` (or `@name = count();` with empty `keys`).
    AggCount {
        /// Aggregation name (`""` for anonymous `@`).
        name: AggName,
        /// Key expressions.
        keys: Vec<Expr>,
        /// Line where the statement begins.
        line: Line,
    },
    /// `printf("fmt", args...);`
    Printf {
        /// Format string literal.
        format: String,
        /// Argument expressions matching format specifiers.
        args: Vec<Expr>,
        /// Line where the statement begins.
        line: Line,
    },
    /// `exit(code);`
    Exit {
        /// Exit status expression.
        code: Expr,
        /// Line where the statement begins.
        line: Line,
    },
}

/// A built-in read-only variable declared in [`crate::Catalog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Var {
    /// `cpu` — CPU index (`int64_t`), or `-1` when a thread is not on a CPU.
    Cpu,
    /// `tid` — kernel thread id (`uintptr_t`, `0` when no thread is present).
    Tid,
    /// `probefunc` — probe function name (`""` on `dtrace:::`, `profile:::`, `threads:::`, `lock:::`).
    Probefunc,
    /// `probeprov` — provider name (`"dtrace"`, `"profile"`, `"threads"`, `"lock"`, ...).
    Probeprov,
    /// `probemod` — module name (`""` on built-in providers).
    Probemod,
    /// `probename` — probe name (`"BEGIN"`, `"END"`, `"profile-99"`, `"tick-1sec"`, `"waits"`, ...).
    Probename,
    /// `arg0` — kernel PC (`uintptr_t`) for `InTheKernel`/`threads:::*`, `0` for `InAProgram`, unknown on `Idle`.
    Arg0,
    /// `idle` — carrick's own `profile:::` field: `1` if the CPU is idle, `0` otherwise.
    Idle,
    /// `lock` — `lock:::waits` field: `"kernel"` for the kernel lock, or `"not the kernel's own (<place>)"`.
    Lock,
    /// `caller_place` — `lock:::waits` field: first canonical frame above `carrick-sync`.
    CallerPlace,
    /// `caller` — kernel PC (`uintptr_t`) of the caller of the current function (`0` if whole stack has < 2 frames; error if stack was cut).
    Caller,
    /// `timestamp` — monotonic nanoseconds (`uintptr_t`) from `Looks::counter_hz`.
    Timestamp,
}

/// Unary prefix operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnaryOp {
    /// Logical negation `!x` (yields `1` if `x == 0`, else `0`).
    Not,
    /// Arithmetic negation `-x`.
    Neg,
    /// Unary plus `+x`.
    Pos,
}

/// Binary operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BinOp {
    /// `*`
    Mul,
    /// `/` (integer division truncating toward zero)
    Div,
    /// `%` (integer remainder)
    Mod,
    /// `+`
    Add,
    /// `-`
    Sub,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
    /// `==`
    Eq,
    /// `!=`
    Ne,
    /// `&&` (short-circuiting, returns `0` or `1`)
    And,
    /// `||` (short-circuiting, returns `0` or `1`)
    Or,
}

/// An expression in a predicate, aggregation key, `printf` argument, or `exit` argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// Signed 64-bit integer literal.
    Int(i64),
    /// Unsigned 64-bit integer literal (values `> i64::MAX`, e.g. kernel addresses `0xffff800000001000`).
    Uint(u64),
    /// String literal.
    Str(String),
    /// Built-in variable.
    Var(Var),
    /// `stack()` or `stack(max_frames)` — resolved kernel stack frames.
    Stack(Option<usize>),
    /// `func(addr)` — resolves a kernel address expression to its canonical function name.
    Func(Box<Expr>),
    /// A named, typed field declared by a provider's place in [`crate::Catalog`].
    Field(String),
    /// Unary prefix operation.
    Unary(UnaryOp, Box<Expr>),
    /// Binary operation.
    Binary(BinOp, Box<Expr>, Box<Expr>),
}

/// An error produced before anything runs: syntax error, type/check error, limit exceeded,
/// unavailable value, unknown kernel symbol, or unsupported DTrace construct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    /// 1-based line where the problem was found.
    pub line: Line,
    /// Human-readable explanation (always ends with `Nothing was run.`).
    pub message: String,
}

impl ParseError {
    /// Refusal for a construct that belongs to DTrace but is not supported by carrick.
    pub(crate) fn dtrace_only(line: Line, what: &str) -> Self {
        Self {
            line,
            message: format!(
                "line {line}: {what} is DTrace's, but carrick doesn't have it. Nothing was run."
            ),
        }
    }

    /// Refusal for a value carrick cannot know yet (e.g. `pid`, `execname`, `arg1`, or an unsampled rate).
    pub(crate) fn unavailable(line: Line, what: &str, reason: &str) -> Self {
        Self {
            line,
            message: format!("line {line}: {what} is not available ({reason}). Nothing was run."),
        }
    }

    /// Refusal for a syntax error, type mismatch, unknown word, or parser limit.
    pub(crate) fn syntax(line: Line, detail: impl fmt::Display) -> Self {
        Self {
            line,
            message: format!("line {line}: {detail}. Nothing was run."),
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ParseError {}
