//! What a script may ask, and where: one table for the reader, the check before a run, and the help.
use crate::ast::{DType, Var};

/// A place where a clause can run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// `BEGIN`.
    Begin,
    /// `END`.
    End,
    /// `tick-1s`.
    Tick,
    /// `profile-99`: a CPU, whatever it did.
    Cpu,
    /// `threads:::waits-99`: a thread that waits for something else than a CPU.
    Sleeping,
    /// `threads:::ready-99`: a thread that waits for a CPU.
    Ready,
    /// `lock:::waits`: a CPU that waits for a spinlock.
    LockWaits,
}
/// One line of the table of places.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaceDesc {
    /// Which one.
    pub place: Place,
    /// As a script writes it.
    pub name: &'static str,
    /// For the help.
    pub doc: &'static str,
    /// What is known there, besides [`EVERYWHERE`]. **A clause can't use anything else.** So a tick has no CPU, and never says that it was number 0.
    pub has: &'static [Var],
}
/// What every place knows.
pub const EVERYWHERE: &[Var] = &[
    Var::Timestamp,
    Var::Probeprov,
    Var::Probemod,
    Var::Probefunc,
    Var::Probename,
];
/// All places.
pub const PLACES: &[PlaceDesc] = &[
    PlaceDesc {
        place: Place::Begin,
        name: "BEGIN",
        doc: "once, before anything else",
        has: &[],
    },
    PlaceDesc {
        place: Place::End,
        name: "END",
        doc: "once, after everything else or after exit()",
        has: &[],
    },
    PlaceDesc {
        place: Place::Tick,
        name: "tick-1s",
        doc: "each time that so much time has gone by (s, sec, ms, us, ns, m, min or hz, at least 200us)",
        has: &[],
    },
    PlaceDesc {
        place: Place::Cpu,
        name: "profile-99",
        doc: "each CPU, so many times a second, whatever it does",
        has: &[Var::Cpu, Var::Tid, Var::Idle, Var::Caller],
    },
    PlaceDesc {
        place: Place::Sleeping,
        name: "threads:::waits-99",
        doc: "each thread that sleeps, so many times a second",
        has: &[Var::Tid, Var::Caller],
    },
    PlaceDesc {
        place: Place::Ready,
        name: "threads:::ready-99",
        doc: "each thread that waits for a CPU, so many times a second",
        has: &[Var::Tid, Var::Caller],
    },
    PlaceDesc {
        place: Place::LockWaits,
        name: "lock:::waits",
        doc: "each CPU of profile-99 that waits for a spinlock (needs a kernel file with lines)",
        has: &[Var::Cpu, Var::Tid, Var::Caller],
    },
];
impl Place {
    /// Whether this is known there.
    pub fn has(self, var: Var) -> bool {
        let here = PLACES.iter().find(|desc| desc.place == self);
        EVERYWHERE.contains(&var) || here.is_some_and(|desc| desc.has.contains(&var))
    }
    /// As a script writes it.
    pub fn name(self) -> &'static str {
        let here = PLACES.iter().find(|desc| desc.place == self);
        here.map_or("a place", |desc| desc.name)
    }
}

/// One line of the table of variables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VarDesc {
    /// Which one.
    pub var: Var,
    /// As a script writes it.
    pub name: &'static str,
    /// Its type.
    pub ty: DType,
    /// For the help.
    pub doc: &'static str,
}
/// All variables.
pub const VARS: &[VarDesc] = &[
    VarDesc {
        var: Var::Cpu,
        name: "cpu",
        ty: DType::Int,
        doc: "the CPU's number",
    },
    VarDesc {
        var: Var::Tid,
        name: "tid",
        ty: DType::Unsigned,
        doc: "the number of the kernel's thread. An error where there is none, as on an idle CPU",
    },
    VarDesc {
        var: Var::Idle,
        name: "idle",
        ty: DType::Int,
        doc: "1 if the CPU was idle, 0 if not. Carrick's own",
    },
    VarDesc {
        var: Var::Caller,
        name: "caller",
        ty: DType::Unsigned,
        doc: "the address in the kernel from where the innermost function was called. An error where there is none",
    },
    VarDesc {
        var: Var::Timestamp,
        name: "timestamp",
        ty: DType::Unsigned,
        doc: "nanoseconds of the guest's clock",
    },
    VarDesc {
        var: Var::Probeprov,
        name: "probeprov",
        ty: DType::Str,
        doc: "the first part of the place's name",
    },
    VarDesc {
        var: Var::Probemod,
        name: "probemod",
        ty: DType::Str,
        doc: "always empty, so it can only be printed",
    },
    VarDesc {
        var: Var::Probefunc,
        name: "probefunc",
        ty: DType::Str,
        doc: "always empty, so it can only be printed",
    },
    VarDesc {
        var: Var::Probename,
        name: "probename",
        ty: DType::Str,
        doc: "the last part of the place's name",
    },
];
impl Var {
    /// Its line in the table.
    pub(crate) fn desc(self) -> Option<&'static VarDesc> {
        VARS.iter().find(|desc| desc.var == self)
    }
}

/// Names that a script may well try, and why there is no answer yet. They are refused before the run, and never 0 or empty.
pub const NOT_YET: &[(&str, &str)] = &[
    (
        "pid",
        "nobody labels threads with their process yet; `idle` tells idle CPUs",
    ),
    (
        "execname",
        "nobody labels threads with their program yet; `idle` tells idle CPUs",
    ),
    (
        "arg0",
        "the place in the kernel comes with the kernel's names, in a later piece; `idle` tells idle CPUs",
    ),
    (
        "arg1",
        "nobody asks where in a program a CPU is; `idle` tells idle CPUs",
    ),
    ("lock", "which lock it is comes in a later piece"),
    (
        "caller_place",
        "the kernel's names come in a later piece; `caller` is the address",
    ),
    (
        "stack",
        "the kernel's names come in a later piece; `caller` is an address",
    ),
    (
        "func",
        "the kernel's names come in a later piece; `caller` is an address",
    ),
];

/// How numbers work, for the help. **It isn't what `dtrace` does if a result has no room.**
const NUMBERS: &str = "\
Numbers:
  int: 32 bits. A number that fits is one, and so is what two of them make
  int64_t: 64 bits. A larger number is one, and so is what it makes with an int
  uint64_t: 64 bits without a sign, as tid, caller and timestamp. So is what one of them makes with any other number
  A result that doesn't fit into its type is an error, also one below 0 without a sign, as tid - 25 for thread 24.
  dtrace shows its lower bits there, as if nothing were wrong
  Next to a number without a sign, a comparison takes the other one without a sign too, as in C: -1 < tid never holds
Texts:
  A control character is written as \\n, \\t or \\x1b, by %s and %c and in a table's keys, and a backslash as two of them.
  So nothing that a script finds does anything to a terminal. dtrace writes them as they are, and so do we what stands in printf's own format
  Two different keys never look the same, but for spaces at its end and characters that nobody sees, such as one without a width. JSON has them all
";

/// All of it, for people.
pub fn help() -> String {
    let mut out = String::from("Places:\n");
    for desc in PLACES {
        let has = desc.has.iter().filter_map(|var| Some(var.desc()?.name));
        let has: Vec<_> = has.collect();
        let has = if has.is_empty() {
            String::new()
        } else {
            format!(". Has {}", has.join(", "))
        };
        out.push_str(&format!("  {}: {}{has}\n", desc.name, desc.doc));
    }
    out.push_str("Variables:\n");
    for desc in VARS {
        let (name, ty, doc) = (desc.name, desc.ty.label(), desc.doc);
        out.push_str(&format!("  {name} ({ty}): {doc}\n"));
    }
    out.push_str(NUMBERS);
    out.push_str("Not yet:\n");
    for (name, why) in NOT_YET {
        out.push_str(&format!("  {name}: {why}\n"));
    }
    out
}
