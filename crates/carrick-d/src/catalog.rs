//! Single catalog table of variables, format letters, providers, probe places, and typed fields.
//!
//! The parser, upfront static checker, refusals, engine dispatch, and help text all read from this
//! one table, so adding a new kernel-specific provider takes one [`ProviderDesc`] row and no
//! parser changes.
use crate::ast::{DType, Var};

/// Whether carrick can currently supply a value from [`carrick_look::Looks`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    /// Real data is available.
    Known,
    /// Not yet available; must be refused before running with this reason (never 0 or empty).
    Unavailable(&'static str),
}

/// One universal built-in variable entry in the single table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VarDesc {
    /// Identifier in D scripts.
    pub name: &'static str,
    /// Static D type.
    pub ty: DType,
    /// Availability on current `Looks` data.
    pub availability: Availability,
    /// AST variant when [`Availability::Known`].
    pub var: Option<Var>,
    /// Short description for help text.
    pub doc: &'static str,
}

/// Universal built-in variables (with D types and availability).
pub const BUILTIN_VARS: &[VarDesc] = &[
    VarDesc {
        name: "cpu",
        ty: DType::Int64,
        availability: Availability::Known,
        var: Some(Var::Cpu),
        doc: "CPU index (-1 when a thread is not on a CPU)",
    },
    VarDesc {
        name: "tid",
        ty: DType::Uint64,
        availability: Availability::Known,
        var: Some(Var::Tid),
        doc: "kernel thread id (0 when none)",
    },
    VarDesc {
        name: "probeprov",
        ty: DType::Str,
        availability: Availability::Known,
        var: Some(Var::Probeprov),
        doc: "provider name",
    },
    VarDesc {
        name: "probemod",
        ty: DType::Str,
        availability: Availability::Known,
        var: Some(Var::Probemod),
        doc: "module name (empty for dtrace, profile, threads, and lock)",
    },
    VarDesc {
        name: "probefunc",
        ty: DType::Str,
        availability: Availability::Known,
        var: Some(Var::Probefunc),
        doc: "probe function name (empty for dtrace, profile, threads, and lock)",
    },
    VarDesc {
        name: "probename",
        ty: DType::Str,
        availability: Availability::Known,
        var: Some(Var::Probename),
        doc: "probe name",
    },
    VarDesc {
        name: "caller",
        ty: DType::Uint64,
        availability: Availability::Known,
        var: Some(Var::Caller),
        doc: "caller kernel PC (uintptr_t; errors if stack was cut)",
    },
    VarDesc {
        name: "timestamp",
        ty: DType::Uint64,
        availability: Availability::Known,
        var: Some(Var::Timestamp),
        doc: "monotonic nanoseconds from the guest counter",
    },
    VarDesc {
        name: "pid",
        ty: DType::Int64,
        availability: Availability::Unavailable(
            "process labels (pid) are not in Looks yet; use idle for idle CPUs",
        ),
        var: None,
        doc: "process id (unavailable until labels land)",
    },
    VarDesc {
        name: "execname",
        ty: DType::Str,
        availability: Availability::Unavailable("program names (execname) are not in Looks yet"),
        var: None,
        doc: "program name (unavailable until labels land)",
    },
];

/// Expected argument category for a `printf` conversion letter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatArgKind {
    /// Any integer (`int64_t` or `uintptr_t`).
    Numeric,
    /// String (`string`).
    Str,
}

/// One `printf` conversion letter entry in the single table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatSpecDesc {
    /// Conversion character (e.g. `'d'`, `'s'`).
    pub letter: char,
    /// Required argument type.
    pub requires: FormatArgKind,
    /// Short description for help text.
    pub doc: &'static str,
}

/// Supported `printf` format conversion letters.
pub const FORMAT_SPECS: &[FormatSpecDesc] = &[
    FormatSpecDesc {
        letter: 'd',
        requires: FormatArgKind::Numeric,
        doc: "signed decimal (or unsigned for uintptr_t)",
    },
    FormatSpecDesc {
        letter: 'i',
        requires: FormatArgKind::Numeric,
        doc: "signed decimal",
    },
    FormatSpecDesc {
        letter: 'u',
        requires: FormatArgKind::Numeric,
        doc: "unsigned decimal",
    },
    FormatSpecDesc {
        letter: 'x',
        requires: FormatArgKind::Numeric,
        doc: "lowercase hexadecimal",
    },
    FormatSpecDesc {
        letter: 'X',
        requires: FormatArgKind::Numeric,
        doc: "uppercase hexadecimal",
    },
    FormatSpecDesc {
        letter: 'o',
        requires: FormatArgKind::Numeric,
        doc: "octal",
    },
    FormatSpecDesc {
        letter: 'c',
        requires: FormatArgKind::Numeric,
        doc: "ASCII character",
    },
    FormatSpecDesc {
        letter: 's',
        requires: FormatArgKind::Str,
        doc: "string",
    },
];

/// One named, typed value exposed by a probe place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldDesc {
    /// Variable name in D scripts (for example `"arg0"`, `"idle"`, `"lock"`, `"caller_place"`).
    pub name: &'static str,
    /// Static D type of the value.
    pub ty: DType,
    /// Availability on current data.
    pub availability: Availability,
    /// Short human-readable description for help text.
    pub doc: &'static str,
}

/// How a probe name inside a provider is matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceMatch {
    /// Exact probe name (for example `"BEGIN"`, `"END"`, `"waits"`, `"held"`).
    Exact(&'static str),
    /// Rate-suffixed name `<prefix><rate_hz>` or `<prefix>*` (for example `"profile-"`).
    RatePrefix(&'static str),
    /// Interval-suffixed name `<prefix><N>(s|sec|ms|us|ns|m|min|hz)` (for example `"tick-"`).
    TickPrefix(&'static str),
}

/// One probe place inside a provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaceDesc {
    /// Display name shown in help text (for example `"profile-99"`, `"waits-99"`, `"waits"`).
    pub display: &'static str,
    /// Matcher used by the parser.
    pub matcher: PlaceMatch,
    /// Short description shown in help text.
    pub doc: &'static str,
    /// Named, typed values exposed by this place (in addition to universal D built-ins).
    pub fields: &'static [FieldDesc],
}

/// One provider entry in the single catalog table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderDesc {
    /// Provider name (for example `"dtrace"`, `"profile"`, `"threads"`, `"lock"`).
    pub name: &'static str,
    /// Whether single-part shorthand names (`BEGIN`, `END`, `profile-99`, `tick-10s`) are allowed.
    pub allow_shorthand: bool,
    /// Short description shown in help text.
    pub doc: &'static str,
    /// Probe places offered by this provider.
    pub places: &'static [PlaceDesc],
}

const DTRACE_PLACES: &[PlaceDesc] = &[
    PlaceDesc {
        display: "BEGIN",
        matcher: PlaceMatch::Exact("BEGIN"),
        doc: "fires once before any sample",
        fields: &[],
    },
    PlaceDesc {
        display: "END",
        matcher: PlaceMatch::Exact("END"),
        doc: "fires once after all samples or exit()",
        fields: &[],
    },
];

const PROFILE_FIELDS: &[FieldDesc] = &[
    FieldDesc {
        name: "arg0",
        ty: DType::Uint64,
        availability: Availability::Unavailable(
            "arg0 is not available yet; use `idle` to distinguish idle CPUs",
        ),
        doc: "kernel PC (unavailable in this piece; use `idle`)",
    },
    FieldDesc {
        name: "arg1",
        ty: DType::Uint64,
        availability: Availability::Unavailable(
            "program PC (arg1) is not sampled yet; use `idle` to distinguish idle CPUs",
        ),
        doc: "user program PC (unavailable until user-PC sampling lands)",
    },
    FieldDesc {
        name: "idle",
        ty: DType::Int64,
        availability: Availability::Known,
        doc: "1 when the CPU is idle, 0 otherwise",
    },
];

const PROFILE_PLACES: &[PlaceDesc] = &[
    PlaceDesc {
        display: "profile-99",
        matcher: PlaceMatch::RatePrefix("profile-"),
        doc: "periodic CPU sample",
        fields: PROFILE_FIELDS,
    },
    PlaceDesc {
        display: "tick-Ns",
        matcher: PlaceMatch::TickPrefix("tick-"),
        doc: "periodic timer tick (s, sec, ms, us, ns, m, min, or hz; >= 200us)",
        fields: &[],
    },
];

const THREADS_FIELDS: &[FieldDesc] = &[FieldDesc {
    name: "arg0",
    ty: DType::Uint64,
    availability: Availability::Unavailable(
        "arg0 is not available yet; use `idle` on profile probes or `tid` on threads probes",
    ),
    doc: "innermost kernel instruction address (unavailable in this piece)",
}];

const THREADS_PLACES: &[PlaceDesc] = &[
    PlaceDesc {
        display: "waits-99",
        matcher: PlaceMatch::RatePrefix("waits-"),
        doc: "periodic sample of threads sleeping in the kernel",
        fields: THREADS_FIELDS,
    },
    PlaceDesc {
        display: "ready-99",
        matcher: PlaceMatch::RatePrefix("ready-"),
        doc: "periodic sample of runnable threads waiting for a CPU",
        fields: THREADS_FIELDS,
    },
];

const LOCK_FIELDS: &[FieldDesc] = &[
    FieldDesc {
        name: "lock",
        ty: DType::Str,
        availability: Availability::Unavailable(
            "lock is not available yet; lock identity comes from the tracer base in a later piece",
        ),
        doc: "lock identity (unavailable until the tracer base provides it)",
    },
    FieldDesc {
        name: "caller_place",
        ty: DType::Str,
        availability: Availability::Unavailable(
            "caller_place is not available yet; kernel symbol names come from the tracer base in a later piece",
        ),
        doc: "lock waiter caller place (unavailable until kernel symbol names land)",
    },
];

const LOCK_PLACES: &[PlaceDesc] = &[PlaceDesc {
    display: "waits",
    matcher: PlaceMatch::Exact("waits"),
    doc: "CPU sample caught waiting on a spinlock (filled from carrick_look::waiters; needs DWARF lines)",
    fields: LOCK_FIELDS,
}];

/// The built-in providers shipped in C1 (`dtrace`, `profile`, `threads`, `lock`).
pub const DEFAULT_PROVIDERS: &[ProviderDesc] = &[
    ProviderDesc {
        name: "dtrace",
        allow_shorthand: true,
        doc: "script lifecycle probes",
        places: DTRACE_PLACES,
    },
    ProviderDesc {
        name: "profile",
        allow_shorthand: true,
        doc: "periodic CPU and timer probes",
        places: PROFILE_PLACES,
    },
    ProviderDesc {
        name: "threads",
        allow_shorthand: false,
        doc: "periodic kernel thread-state probes",
        places: THREADS_PLACES,
    },
    ProviderDesc {
        name: "lock",
        allow_shorthand: false,
        doc: "spinlock contention samples derived from carrick_look::waiters",
        places: LOCK_PLACES,
    },
];

/// Catalog of providers, places, variables, and format letters shared by the parser, checker,
/// refusals, engine, and help text.
#[derive(Clone, Debug)]
pub struct Catalog {
    providers: Vec<ProviderDesc>,
}

impl Default for Catalog {
    fn default() -> Self {
        Self {
            providers: DEFAULT_PROVIDERS.to_vec(),
        }
    }
}

impl Catalog {
    /// Creates a catalog from an explicit list of providers.
    pub fn from_providers(providers: &[ProviderDesc]) -> Self {
        Self {
            providers: providers.to_vec(),
        }
    }

    /// Returns a copy of the default catalog with additional provider rows appended.
    pub fn with_extra(extra: &[ProviderDesc]) -> Self {
        let mut providers = DEFAULT_PROVIDERS.to_vec();
        providers.extend_from_slice(extra);
        Self { providers }
    }

    /// All providers in this catalog.
    pub fn providers(&self) -> &[ProviderDesc] {
        &self.providers
    }

    /// Looks up a provider by name.
    pub fn provider(&self, name: &str) -> Option<&ProviderDesc> {
        self.providers.iter().find(|p| p.name == name)
    }

    /// Looks up a universal built-in variable by name.
    pub fn builtin_var(name: &str) -> Option<&'static VarDesc> {
        BUILTIN_VARS.iter().find(|v| v.name == name)
    }

    /// Looks up a `printf` format specifier letter.
    pub fn format_spec(letter: char) -> Option<&'static FormatSpecDesc> {
        FORMAT_SPECS.iter().find(|s| s.letter == letter)
    }

    /// Renders human-readable help listing every provider, place, named typed field, universal
    /// variable, and `printf` format letter from this single table.
    pub fn help(&self) -> String {
        let mut out = String::new();
        out.push_str("Providers:\n");
        for prov in &self.providers {
            out.push_str(&format!("  {}: {}\n", prov.name, prov.doc));
            for place in prov.places {
                out.push_str(&format!(
                    "    {}:::{} - {}\n",
                    prov.name, place.display, place.doc
                ));
                for field in place.fields {
                    let status = match field.availability {
                        Availability::Known => "",
                        Availability::Unavailable(_) => " [unavailable]",
                    };
                    out.push_str(&format!(
                        "      {} ({}){}: {}\n",
                        field.name,
                        field.ty.label(),
                        status,
                        field.doc
                    ));
                }
            }
        }
        out.push_str("Variables:\n");
        for v in BUILTIN_VARS {
            let status = match v.availability {
                Availability::Known => "",
                Availability::Unavailable(_) => " [unavailable]",
            };
            out.push_str(&format!(
                "  {} ({}){}: {}\n",
                v.name,
                v.ty.label(),
                status,
                v.doc
            ));
        }
        out.push_str("printf specifiers:\n");
        for spec in FORMAT_SPECS {
            out.push_str(&format!("  %{}: {}\n", spec.letter, spec.doc));
        }
        out
    }
}
