//! Typed AST, source positions, parser limits, and parse errors for carrick's D subset.
use std::fmt;

/// A 1-based line number in a D script.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Line(pub usize);

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Hard limits enforced by the parser so no input can panic or run forever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum script size in bytes.
    pub max_bytes: usize,
    /// Maximum number of lexer tokens.
    pub max_tokens: usize,
    /// Maximum expression/parenthesis nesting depth.
    pub max_depth: usize,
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
            max_clauses: 128,
            max_stmts: 256,
            max_keys: 16,
        }
    }
}

/// A parsed, validated D script ready to execute over [`carrick_look::Looks`].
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

/// A probe specification supported on [`carrick_look::Looks`] in C1.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ProbeSpec {
    /// `BEGIN` — fires once before any sample.
    Begin,
    /// `END` — fires once after all samples or after `exit()`.
    End,
    /// `profile:::profile-99` (or `profile-N` / `profile:::profile-*` / `profile:::*`).
    Profile {
        /// Optional frequency in Hz (`None` means wildcard `*`).
        rate_hz: Option<u64>,
    },
    /// `tick-Ns` / `profile:::tick-Ns` (also `ms`, `us`, `ns`, `hz`).
    Tick {
        /// Interval in nanoseconds (always > 0).
        interval_ns: u64,
    },
    /// `threads:::waits-99` (or `threads:::waits-*`).
    ThreadsWaits {
        /// Optional frequency in Hz (`None` means wildcard `*`).
        rate_hz: Option<u64>,
    },
    /// `threads:::ready-99` (or `threads:::ready-*`).
    ThreadsReady {
        /// Optional frequency in Hz (`None` means wildcard `*`).
        rate_hz: Option<u64>,
    },
    /// `threads:::*` — matches both `waits-*` and `ready-*`.
    ThreadsAll,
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

/// A built-in read-only variable supported in C1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Var {
    /// `cpu` — CPU index, or `-1` when a thread is not on a CPU.
    Cpu,
    /// `pid` — process id (`0` for an idle CPU; `0` until labels land in piece 3).
    Pid,
    /// `tid` — kernel thread id (`0` when no thread is present).
    Tid,
    /// `execname` — program name (`""` until labels land in piece 3).
    Execname,
    /// `probefunc` — innermost resolved kernel function name (or `""`).
    Probefunc,
    /// `probeprov` — provider name (`"dtrace"`, `"profile"`, `"threads"`).
    Probeprov,
    /// `probemod` — module name (`""` for C1 probes).
    Probemod,
    /// `probename` — probe name (`"BEGIN"`, `"END"`, `"profile-99"`, `"waits-99"`, ...).
    Probename,
    /// `arg0` — kernel PC for `profile-99` in kernel, or innermost call VA; `0` otherwise.
    Arg0,
    /// `arg1` — `1` for `profile-99` in a program, `0` otherwise.
    Arg1,
    /// `caller` — kernel PC of the caller of the current function (`0` if none).
    Caller,
    /// `timestamp` — nanoseconds derived from `Look::asked` and `Looks::counter_hz`.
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
    /// 64-bit signed integer literal.
    Int(i64),
    /// String literal.
    Str(String),
    /// Built-in variable.
    Var(Var),
    /// `stack()` or `stack(max_frames)` — resolved kernel stack frames.
    Stack(Option<usize>),
    /// `func(addr)` — resolves a kernel address expression to its function name.
    Func(Box<Expr>),
    /// A named, typed field declared by a provider's place in [`crate::Catalog`].
    Field(String),
    /// Unary prefix operation.
    Unary(UnaryOp, Box<Expr>),
    /// Binary operation.
    Binary(BinOp, Box<Expr>, Box<Expr>),
}

/// An error produced before anything runs: syntax error, limit exceeded, or unsupported DTrace construct.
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

    /// Refusal for a syntax error, unknown word, or parser limit.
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
