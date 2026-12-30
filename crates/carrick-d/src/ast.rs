//! What a script says once it is read, the numbers it uses, and why it was refused.
use crate::{Known, catalog::Place, run::same_rate};
use carrick_look::RoundsASecond;
use std::fmt;

/// A 1-based line number in a D script.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Line(pub usize);

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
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
        // To the millisecond, and further only if there is more.
        let secs = self.0.checked_div(1_000_000_000).unwrap_or(0);
        let rest = self.0.checked_rem(1_000_000_000).unwrap_or(0);
        let rest = format!("{rest:09}");
        let more = rest.trim_end_matches('0');
        write!(f, "{secs}.{more:0<3}s")
    }
}

/// Limit on bytes (e.g. script length or total `printf` output).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteLimit(pub usize);

/// Limit on distinct rows in one aggregation table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RowLimit(pub usize);

/// Minimum allowed `tick-*` interval (200 microseconds, matching the DTrace guide).
pub const MIN_TICK_INTERVAL: DurationNs = DurationNs::from_micros(200);

/// Maximum allowed field width in a `printf` specifier.
pub const MAX_PRINTF_WIDTH: usize = 1024;

/// Static D type of an expression or variable, checked before anything runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DType {
    /// 32 bits with a sign, as `cpu`.
    Int,
    /// 64 bits with a sign, as a number that is too big for an `int`.
    Long,
    /// 64 bits without one, as `caller` and `timestamp`.
    Unsigned,
    /// D string (`string`).
    Str,
}

impl DType {
    /// Short D type label for help text and error messages.
    pub const fn label(self) -> &'static str {
        match self {
            DType::Int => "int",
            DType::Long => "int64_t",
            DType::Unsigned => "uint64_t",
            DType::Str => "string",
        }
    }

    /// True for signed or unsigned integer types.
    pub const fn is_numeric(self) -> bool {
        matches!(self, DType::Int | DType::Long | DType::Unsigned)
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

/// A script that was read and checked. Only [`crate::parse`] makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Script {
    /// Clauses in the order they appear in the script.
    pub(crate) clauses: Vec<Clause>,
}
impl Script {
    /// Whether it wants to know of threads that are on no CPU. Whoever looks for it has to go to them, apart from the CPUs.
    pub fn asks_for_threads(&self) -> bool {
        let mut probes = self.clauses.iter().flat_map(|clause| &clause.probes);
        probes.any(|probe| {
            matches!(
                probe,
                ProbeSpec::ThreadsWaits { .. }
                    | ProbeSpec::ThreadsReady { .. }
                    | ProbeSpec::ThreadsAll
            )
        })
    }
    /// Whether looks with this rate can answer it. If it names another one, [`run`](crate::run) would refuse it too, but only after the looks.
    pub fn fits(&self, looks: RoundsASecond) -> Result<(), Refused> {
        for clause in &self.clauses {
            for probe in &clause.probes {
                if let ProbeSpec::Profile { rate }
                | ProbeSpec::ThreadsWaits { rate }
                | ProbeSpec::ThreadsReady { rate } = probe
                {
                    let name = probe.to_string();
                    same_rate(clause.line, &name, *rate, Known::Is(looks))?
                }
            }
        }
        Ok(())
    }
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

/// Where a clause runs, as the script wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeSpec {
    /// `BEGIN` — fires once before any sample.
    Begin,
    /// `END` — fires once after all samples or after `exit()`.
    End,
    /// `profile-99`, or `profile-*` for whatever rate the looks have.
    Profile {
        /// `None` for `*`.
        rate: Option<RoundsASecond>,
    },
    /// `tick-1s`. Two names are two places, even if they mean the same time.
    Tick {
        /// At least [`MIN_TICK_INTERVAL`].
        interval: DurationNs,
        /// As the script has it, such as `tick-1sec`.
        probename: String,
    },
    /// `threads:::waits-99`, or `threads:::waits-*`.
    ThreadsWaits {
        /// `None` for `*`.
        rate: Option<RoundsASecond>,
    },
    /// `threads:::ready-99`, or `threads:::ready-*`.
    ThreadsReady {
        /// `None` for `*`.
        rate: Option<RoundsASecond>,
    },
    /// `threads:::*`: both of them.
    ThreadsAll,
    /// `lock:::waits`.
    LockWaits,
}
impl ProbeSpec {
    /// The places that this stands for.
    pub(crate) fn places(&self) -> &'static [Place] {
        match self {
            ProbeSpec::Begin => &[Place::Begin],
            ProbeSpec::End => &[Place::End],
            ProbeSpec::Tick { .. } => &[Place::Tick],
            ProbeSpec::Profile { .. } => &[Place::Cpu],
            ProbeSpec::ThreadsWaits { .. } => &[Place::Sleeping],
            ProbeSpec::ThreadsReady { .. } => &[Place::Ready],
            ProbeSpec::ThreadsAll if carrick_wire::wrong!(ReadyThreadsAreForgotten) => {
                &[Place::Sleeping]
            }
            ProbeSpec::ThreadsAll => &[Place::Sleeping, Place::Ready],
            ProbeSpec::LockWaits => &[Place::LockWaits],
        }
    }
}

/// As a script writes it.
impl fmt::Display for ProbeSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (of, rate) = match self {
            ProbeSpec::Begin => return f.write_str("BEGIN"),
            ProbeSpec::End => return f.write_str("END"),
            ProbeSpec::Tick { probename, .. } => return f.write_str(probename),
            ProbeSpec::ThreadsAll => return f.write_str("threads:::*"),
            ProbeSpec::LockWaits => return f.write_str("lock:::waits"),
            ProbeSpec::Profile { rate } => ("profile", rate),
            ProbeSpec::ThreadsWaits { rate } => ("threads:::waits", rate),
            ProbeSpec::ThreadsReady { rate } => ("threads:::ready", rate),
        };
        match rate {
            Some(RoundsASecond(rate)) => write!(f, "{of}-{rate}"),
            None => write!(f, "{of}-*"),
        }
    }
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

/// What a script can ask of a place. [`crate::VARS`] says what each is, and [`crate::PLACES`] who has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Var {
    /// `cpu`
    Cpu,
    /// `tid`
    Tid,
    /// `idle`
    Idle,
    /// `caller`
    Caller,
    /// `timestamp`
    Timestamp,
    /// `probeprov`
    Probeprov,
    /// `probemod`
    Probemod,
    /// `probefunc`
    Probefunc,
    /// `probename`
    Probename,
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
    /// Unary prefix operation.
    Unary(UnaryOp, Box<Expr>),
    /// Binary operation.
    Binary(BinOp, Box<Expr>, Box<Expr>),
}

/// Why nothing was run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// Where in the script. `None` if the script is good, and what it should run on isn't.
    pub line: Option<Line>,
    /// For people. It always ends with `Nothing was run.`
    pub message: String,
}
impl Refused {
    /// DTrace has it, and we don't.
    pub(crate) fn dtrace_only(line: Line, what: &str) -> Self {
        let message = format!(
            "line {line}: {what} is DTrace's, but carrick doesn't have it. Nothing was run."
        );
        Self {
            line: Some(line),
            message,
        }
    }
    /// Nobody can know it.
    pub(crate) fn unavailable(line: Line, what: &str, reason: &str) -> Self {
        Self {
            line: Some(line),
            message: format!("line {line}: {what} is not available ({reason}). Nothing was run."),
        }
    }
    /// The script is wrong.
    pub(crate) fn syntax(line: Line, detail: impl fmt::Display) -> Self {
        Self {
            line: Some(line),
            message: format!("line {line}: {detail}. Nothing was run."),
        }
    }
    /// What is said about the looks can't all be true.
    pub(crate) fn looks(detail: &str) -> Self {
        Self {
            line: None,
            message: format!("{detail}. Nothing was run."),
        }
    }
}
impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Refused {}
