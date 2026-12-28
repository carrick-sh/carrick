//! Single catalog table of providers, probe places, and their named typed values.
//!
//! The parser, upfront refusals, and help text all read from this one table, so adding a new
//! kernel-specific provider takes one [`ProviderDesc`] row and no parser changes.

/// Static type of a named value provided by a probe place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldType {
    /// Signed 64-bit integer.
    Int,
    /// String.
    Str,
}

impl FieldType {
    /// Short type label used in help text.
    pub const fn label(self) -> &'static str {
        match self {
            FieldType::Int => "int",
            FieldType::Str => "str",
        }
    }
}

/// One named, typed value exposed by a probe place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldDesc {
    /// Variable name in D scripts (for example `"arg0"` or `"owner_tid"`).
    pub name: &'static str,
    /// Static type of the value.
    pub ty: FieldType,
    /// Short human-readable description for help text.
    pub doc: &'static str,
}

/// How a probe name inside a provider is matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceMatch {
    /// Exact probe name (for example `"BEGIN"`, `"END"`, `"held"`).
    Exact(&'static str),
    /// Rate-suffixed name `<prefix><rate_hz>` or `<prefix>*` (for example `"profile-"`).
    RatePrefix(&'static str),
    /// Interval-suffixed name `<prefix><N>(s|ms|us|ns|hz)` (for example `"tick-"`).
    TickPrefix(&'static str),
}

/// One probe place inside a provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaceDesc {
    /// Display name shown in help text (for example `"profile-99"` or `"waits-99"`).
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
    /// Provider name (for example `"dtrace"`, `"profile"`, `"threads"`).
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
        ty: FieldType::Int,
        doc: "kernel instruction address when in the kernel, else 0",
    },
    FieldDesc {
        name: "arg1",
        ty: FieldType::Int,
        doc: "1 when running a program, else 0",
    },
];

const PROFILE_PLACES: &[PlaceDesc] = &[
    PlaceDesc {
        display: "profile-99",
        matcher: PlaceMatch::RatePrefix("profile-"),
        doc: "periodic CPU sample (idle CPUs have pid 0)",
        fields: PROFILE_FIELDS,
    },
    PlaceDesc {
        display: "tick-Ns",
        matcher: PlaceMatch::TickPrefix("tick-"),
        doc: "periodic timer tick (s, ms, us, ns, or hz)",
        fields: &[],
    },
];

const THREADS_FIELDS: &[FieldDesc] = &[FieldDesc {
    name: "arg0",
    ty: FieldType::Int,
    doc: "innermost kernel instruction address of the thread",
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

/// The three providers shipped in C1 (`dtrace`, `profile`, `threads`).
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
];

/// Catalog of providers, places, and typed fields shared by the parser, refusals, and help text.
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

    /// Renders human-readable help listing every provider, place, and named typed field.
    pub fn help(&self) -> String {
        let mut out = String::new();
        for prov in &self.providers {
            out.push_str(&format!("{}: {}\n", prov.name, prov.doc));
            for place in prov.places {
                out.push_str(&format!(
                    "  {}:::{} - {}\n",
                    prov.name, place.display, place.doc
                ));
                for field in place.fields {
                    out.push_str(&format!(
                        "    {} ({}): {}\n",
                        field.name,
                        field.ty.label(),
                        field.doc
                    ));
                }
            }
        }
        out
    }
}
