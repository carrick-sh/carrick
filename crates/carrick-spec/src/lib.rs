//! The carrick vocabulary crate: the plain-data nouns that every layer of the
//! runtime agrees on — OCI references, resolved image config, mounts,
//! namespaces, and the fully-resolved [`RunSpec`] that tells the runtime what
//! Linux process to launch.
//!
//! # Why this crate exists
//!
//! carrick is a multi-crate workspace whose product dependency edges flow
//! strictly downhill: `carrick-cli` → `carrick-engine` → {`carrick-image`,
//! `carrick-runtime`} → `carrick-spec`. Platform-selected VMM and host crates
//! hang below the runtime. This crate sits at the very bottom.
//! Every layer above it speaks in these types, so they are the *lingua franca*
//! that crosses every layer boundary:
//!
//! - `carrick-image` parses an OCI image's `config.json` and produces an
//!   [`ImageConfig`] (its entrypoint, cmd, env, working dir, exposed ports,
//!   stop signal). It never decides *how* to run anything; it only reports what
//!   the image declares.
//! - `carrick-cli` parses the user's `carrick run …` flags. The clap-derived
//!   enums ([`FsBackendKind`], [`PidMode`]) live here, gated behind the optional
//!   `clap` feature, so the CLI gets `--fs host`/`--pid host` parsing for free
//!   without forcing the clap dependency on `carrick-runtime` or
//!   `carrick-image`.
//! - `carrick-engine` is the only place that *merges*: it folds the CLI request
//!   and the resolved [`ImageConfig`] into a single [`RunSpec`] (image
//!   entrypoint vs. argv override, `--env` over image `ENV`, `--user` over image
//!   `USER`, working dir, mounts, namespace modes). The merge precedence lives
//!   in the engine; this crate only supplies the fields the merge writes into.
//! - `carrick-runtime` consumes the finished [`RunSpec`] and nothing else from
//!   the CLI side. It is handed a complete, self-describing launch request and
//!   does not re-read flags or image metadata.
//!
//! Keeping the vocabulary in a leaf crate of its own means these types can be
//! named in a function signature that crosses two layers without dragging in
//! either layer's machinery: `carrick-image` does not depend on the runtime,
//! the runtime does not depend on the image puller, yet both can speak
//! [`ImageConfig`] because both depend *down* on this crate. It also keeps the
//! types cheap to recompile — touching a runtime dispatch handler does not
//! rebuild the vocabulary, and adding a field here does not rebuild the
//! ~40k-line runtime until a consumer actually reads it.
//!
//! # What belongs here (and what does not)
//!
//! Strictly inert data: structs, enums, their `serde` derives, their `Default`
//! impls, and trivially pure helpers ([`ImageReference::parse`],
//! [`Platform::from_oci_str`]). There is no I/O, no syscall, no host or guest
//! state, and no dependency on any other carrick crate — only general-purpose
//! utility crates (`oci-client` for reference parsing, `camino` for
//! UTF-8-guaranteed paths, `serde`/`serde_json`, `thiserror`). Anything that
//! *acts* — pulling a layer, mapping a page, dispatching a syscall — lives in a
//! crate above this one. If a type here grows a method that touches the
//! filesystem or the network, it is in the wrong crate.
//!
//! # Invariants worth stating
//!
//! - Every type is `serde`-round-trippable: the engine serializes a [`RunSpec`]
//!   and the runtime deserializes it, and `run -d` persists an [`ImageConfig`]
//!   to disk. New fields therefore carry `#[serde(default)]` (or `Option`) so an
//!   older persisted document still loads — see the `stop_signal` and
//!   `image_config_stop_signal_round_trips_and_defaults` test for the pattern.
//! - Paths are [`Utf8PathBuf`], not `PathBuf`: a guest path that cannot be
//!   represented as UTF-8 cannot round-trip through JSON anyway, so the
//!   constraint is enforced at the type level rather than discovered at
//!   serialization time.
//! - [`NamespaceMode`] currently has exactly one variant, `Host`. The
//!   per-namespace [`NamespaceConfig`] is the seam for future private
//!   namespaces; today it documents that carrick behaves like `docker run`
//!   with every `--namespace=host`. (The one namespace that has actually grown a
//!   private mode, the PID namespace, is modeled separately by [`PidMode`],
//!   which the engine threads into the runtime.)

use camino::Utf8PathBuf;
use oci_client::Reference;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, ::thiserror::Error)]
pub enum OciBootstrapError {
    #[error("invalid OCI image reference: {0}")]
    ParseReference(#[from] oci_client::ParseError),
    #[error("invalid OCI content digest: {0}")]
    InvalidDigest(String),
    #[error("OCI registry operation failed: {0}")]
    Registry(#[from] oci_client::errors::OciDistributionError),
    #[error("failed to write image store: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to serialize OCI metadata: {0}")]
    Json(#[from] serde_json::Error),
    #[error("registry authentication failed: {0}")]
    Auth(String),
    #[error("invalid registry config: {0}")]
    Config(String),
    #[error("malformed docker-archive: {0}")]
    Archive(String),
}

/// A parsed, validated OCI image reference (registry / repository / tag or
/// digest).
///
/// This is a newtype over `oci_client::Reference` rather than a re-export so
/// the rest of carrick depends on a stable surface (`registry()`,
/// `repository()`, `tag()`, `digest()`, `canonical()`) instead of the upstream
/// crate's API, and so it can carry carrick's own `serde` representation.
///
/// The serde shape is deliberately a flat *string*, not a struct of its parts:
/// `ImageReference` serializes to its canonical whole (`whole()`, e.g.
/// `docker.io/library/ubuntu:latest`) and deserializes by re-parsing that
/// string. The default-registry / default-tag normalization that
/// `oci_client` applies on parse therefore happens exactly once, on the way in;
/// a round-trip through JSON is idempotent (re-parsing an already-canonical
/// string is a no-op), which the `test_image_reference_parsing_and_serialization`
/// test pins. The constructor [`ImageReference::parse`] is the only way to make
/// one, so an `ImageReference` is always well-formed by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference {
    inner: Reference,
}

impl ImageReference {
    pub fn parse(input: &str) -> Result<Self, OciBootstrapError> {
        // Fast path for common ASCII tagged references: `oci_spec`'s parser
        // compiles a Unicode regex on first use (`[\w]` expands every Unicode
        // word codepoint), costing ~160 ms of every debug `carrick run`.
        // Everything outside this exact grammar falls back to `input.parse()`.
        if let Some(inner) = parse_ascii_tagged_reference(input) {
            return Ok(Self { inner });
        }
        Ok(Self {
            inner: input.parse()?,
        })
    }

    pub fn registry(&self) -> &str {
        self.inner.registry()
    }

    pub fn repository(&self) -> &str {
        self.inner.repository()
    }

    pub fn tag(&self) -> Option<&str> {
        self.inner.tag()
    }

    pub fn digest(&self) -> Option<&str> {
        self.inner.digest()
    }

    pub fn canonical(&self) -> String {
        self.inner.whole()
    }

    pub fn as_oci_reference(&self) -> &Reference {
        &self.inner
    }
}

impl Serialize for ImageReference {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.canonical().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ImageReference {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn is_ascii_lower_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

fn is_valid_domain_label(label: &[u8]) -> bool {
    let Some((&first, rest)) = label.split_first() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    let Some((&last, middle)) = rest.split_last() else {
        return true;
    };
    last.is_ascii_alphanumeric()
        && middle
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_valid_dotted_domain(domain: &str) -> bool {
    let mut parts = domain.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    if !is_valid_domain_label(first.as_bytes()) {
        return false;
    }
    let mut count = 1usize;
    for part in parts {
        if !is_valid_domain_label(part.as_bytes()) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

fn is_valid_repo_component(component: &str) -> bool {
    let bytes = component.as_bytes();
    let mut i = 0usize;
    let start = i;
    while i < bytes.len() && is_ascii_lower_alnum(bytes[i]) {
        i += 1;
    }
    if i == start {
        return false;
    }
    while i < bytes.len() {
        match bytes[i] {
            b'.' => i += 1,
            b'_' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'_' {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'-' => {
                while i < bytes.len() && bytes[i] == b'-' {
                    i += 1;
                }
            }
            _ => return false,
        }
        let seg = i;
        while i < bytes.len() && is_ascii_lower_alnum(bytes[i]) {
            i += 1;
        }
        if i == seg {
            return false;
        }
    }
    true
}

fn is_valid_ascii_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn parse_ascii_tagged_reference(input: &str) -> Option<Reference> {
    if input.is_empty() || !input.is_ascii() || input.contains('@') {
        return None;
    }
    let (name, tag) = match input.split_once(':') {
        Some((name, tag)) => {
            if tag.contains(':') || !is_valid_ascii_tag(tag) {
                return None;
            }
            (name, tag)
        }
        None => (input, "latest"),
    };
    let (registry, remainder) = match name.split_once('/') {
        Some((first, rest))
            if first == "localhost" || (first.contains('.') && is_valid_dotted_domain(first)) =>
        {
            let registry = if first == "index.docker.io" {
                "docker.io"
            } else {
                first
            };
            (registry, rest)
        }
        _ => ("docker.io", name),
    };
    if !remainder.split('/').all(is_valid_repo_component) {
        return None;
    }
    let repository = if registry == "docker.io" && !remainder.contains('/') {
        format!("library/{remainder}")
    } else {
        remainder.to_owned()
    };
    if repository.len() > 255 {
        return None;
    }
    Some(Reference::with_tag(
        registry.to_owned(),
        repository,
        tag.to_owned(),
    ))
}

/// The source of a runnable container/guest image: an OCI image reference or
/// a freestanding host ELF binary with optional rootfs layers.
#[derive(Debug, Clone, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
pub enum ImageSource {
    Oci(String),
    HostElf {
        path: Utf8PathBuf,
        #[serde(default)]
        rootfs_layers: Vec<Utf8PathBuf>,
    },
}

impl Default for ImageSource {
    fn default() -> Self {
        Self::Oci(String::new())
    }
}

impl From<String> for ImageSource {
    fn from(s: String) -> Self {
        Self::Oci(s)
    }
}

impl From<&str> for ImageSource {
    fn from(s: &str) -> Self {
        Self::Oci(s.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize, Default)]
#[serde(default)]
pub struct ImageConfig {
    pub entrypoint: Option<Vec<String>>,
    pub cmd: Option<Vec<String>>,
    pub env: Vec<String>,
    pub working_dir: Option<Utf8PathBuf>,
    pub user: Option<String>,
    pub exposed_ports: Option<HashSet<String>>,
    pub labels: Option<HashMap<String, String>>,
    /// Raw OCI `StopSignal` (e.g. `SIGQUIT`), flowed into the container's stop
    /// signal at `run -d` if `--stop-signal` is not given.
    pub stop_signal: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
pub struct Mount {
    pub source: Utf8PathBuf,
    pub target: Utf8PathBuf,
    pub readonly: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
pub enum NamespaceMode {
    Host,
}

#[derive(Debug, Clone, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
pub struct NamespaceConfig {
    pub network: NamespaceMode,
    pub pid: NamespaceMode,
    pub mount: NamespaceMode,
    pub uts: NamespaceMode,
    pub ipc: NamespaceMode,
    pub user: NamespaceMode,
}

impl Default for NamespaceConfig {
    fn default() -> Self {
        Self {
            network: NamespaceMode::Host,
            pid: NamespaceMode::Host,
            mount: NamespaceMode::Host,
            uts: NamespaceMode::Host,
            ipc: NamespaceMode::Host,
            user: NamespaceMode::Host,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum FsBackendKind {
    /// In-memory writable overlay. Gated behind the default-off `fs-memory`
    /// feature: silently incoherent across guest `fork` (separate host
    /// processes get private copy-on-write copies), so it is opt-in only.
    #[cfg(feature = "fs-memory")]
    Memory,
    /// Host-APFS passthrough via cap-std: the kernel is the single fork-coherent
    /// source of truth. The only backend in a default build.
    #[default]
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ::serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecBackendRequest {
    #[default]
    #[serde(rename = "hvpatch")]
    HvPatch,
}

impl ExecBackendRequest {
    fn parse_value(input: &str, ignore_case: bool) -> Result<Self, String> {
        let matches = |expected: &str| {
            if ignore_case {
                input.eq_ignore_ascii_case(expected)
            } else {
                input == expected
            }
        };

        if matches("hvpatch") || matches("hv_patch") || matches("auto") {
            Ok(Self::HvPatch)
        } else if matches("native") || matches("vmm") || matches("hvf") {
            Err(
                "native and legacy vmm backends were retired; only 'hvpatch' is supported"
                    .to_string(),
            )
        } else {
            Err(format!(
                "unknown execution backend '{input}'; expected 'hvpatch'"
            ))
        }
    }
}

impl<'de> Deserialize<'de> for ExecBackendRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let input = String::deserialize(deserializer)?;
        Self::parse_value(&input, false).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "clap")]
impl clap::ValueEnum for ExecBackendRequest {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::HvPatch]
    }

    fn from_str(input: &str, ignore_case: bool) -> Result<Self, String> {
        Self::parse_value(input, ignore_case)
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::HvPatch => clap::builder::PossibleValue::new("hvpatch"),
        })
    }
}

/// Virtual CPU backend requested by `--vcpu` / `CARRICK_VCPU` (#1486).
///
/// Orthogonal to [`ExecBackendRequest`]: `hvpatch` runs the same guest kernel
/// on either a hardware hypervisor or the VM-free soft CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum VcpuBackendRequest {
    /// Require a hardware hypervisor (HVF on macOS, KVM on Linux).
    Hardware,
    /// Run on the VM-free soft CPU (Linux x86_64 CPL0).
    Soft,
    /// Prefer hardware when hypervisor capability is present; choose `soft`
    /// only when hypervisor capability is absent (never after a hardware open
    /// error).
    #[default]
    Auto,
}

// Relocated to `carrick-guest-mem` (see the note there) so the extracted
// native-DSR crates can embed these leaf types without inheriting this
// crate's oci-client/reqwest graph; re-exported so every
// `carrick_spec::NativePageProfile` / `carrick_spec::NativePageGeometry`
// path (CLI, engine, runtime) is unchanged.
pub use carrick_guest_mem::{NativePageGeometry, NativePageProfile};

/// `carrick run --pid <mode>` — which PID namespace the container runs in,
/// mirroring `docker run --pid`. `Private` (the default) places the container
/// in a fresh PID namespace (its init is pid 1, ns-local child pids, ns-filtered
/// /proc — docs/namespaces-design.md §5.2). `Host` shares the host PID namespace
/// (no remap; getpid returns the real host pid), like `docker run --pid=host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum PidMode {
    /// A fresh PID namespace (default; `docker run` default).
    #[default]
    Private,
    /// Share the host PID namespace (`docker run --pid=host`).
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum NetworkMode {
    #[default]
    Host,
    Bridge,
    None,
}

/// Where the guest's stdout/stderr bytes go for one run — the output mode the
/// runtime installs on the dispatcher before boot. Replaces the retired
/// `raw: bool` (stream vs. buffer, which the engine hardcoded on) and the
/// never-read `interactive: bool`.
///
/// * `Inherit` — stream byte-exact to the carrier's own fds 1/2 as the guest
///   writes, like `docker run`; `RunResult.stdout`/`stderr` stay empty. The
///   CLI default.
/// * `Captured` — buffer into `RunResult.stdout`/`stderr` and hand them back
///   with the exit status (library callers, tests).
/// * `Piped` — deliver to a caller-supplied `Write` sink installed through
///   `Runtime::prepare`. `Runtime::execute` alone carries no sink and refuses
///   this mode at configuration time instead of guessing.
///
/// A `tty: true` run allocates a pty and ignores this field; tty output modes
/// are outside the embed v1 surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdioMode {
    #[default]
    Inherit,
    Captured,
    Piped,
}

/// Launch-time container syscall policy — carrick's model of
/// `docker run --security-opt seccomp=...`.
///
/// Docker installs its default seccomp profile at container launch, BEFORE the
/// entrypoint runs; syscalls the profile lists fail with a configured errno
/// (EPERM) without ever reaching a kernel handler. carrick models that as a
/// launch-time deny table consulted at the dispatch-entry seam (see
/// `carrick_kernel::container_policy`) — never by editing individual syscall
/// handlers to fabricate policy-shaped errnos (recorded maintainer ruling,
/// 2026-07-10). `ContainerDefault` is the serde default so a persisted
/// container spec is docker-shaped; bare-ELF developer fixtures explicitly
/// choose `Unconfined`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompPolicy {
    /// Model of Docker's default seccomp profile (a launch-time syscall-deny
    /// table applied before dispatch, inherited by the whole process tree).
    #[default]
    ContainerDefault,
    /// No launch-time syscall policy (`--security-opt seccomp=unconfined`):
    /// every syscall reaches its handler; absent backends stay honest ENOSYS.
    Unconfined,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, ::serde::Serialize, ::serde::Deserialize)]
pub struct NetworkNamespaceId(String);

impl NetworkNamespaceId {
    /// The namespace id `NetworkNamespaceSpec::bridge_default` used to hardcode.
    /// It is a machine-wide constant, so every instance that kept it shared one
    /// loopback endpoint key (`ns-<hex "default">-127.0.0.1-<port>-<proto>`) and
    /// one guest's `127.0.0.1:8080` was resolvable from a concurrent instance.
    /// Nothing constructs it any more; the runtime's defaulting choke point
    /// still recognises it so a persisted or hand-built spec cannot smuggle it
    /// back in.
    pub const LEGACY_SHARED: &'static str = "default";

    /// Prefix of an identity derived from a process rather than from a user
    /// name: `anon-<pid>`. It is minted once per run, before any guest fork, so
    /// every fork child inherits the same id (fork-coherence) while two
    /// concurrent runs never share one.
    const ANONYMOUS_PREFIX: &'static str = "anon-";

    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The identity of a run that has no better name to go by. `pid` is passed
    /// in rather than read here so this crate stays a pure description of a
    /// container: the caller decides *when* the pid is sampled, which is what
    /// makes the id fork-coherent (sampled once at spec build, never at use).
    pub fn anonymous(pid: u32) -> Self {
        Self(format!("{}{pid}", Self::ANONYMOUS_PREFIX))
    }

    /// The pid this identity was minted from, if it is an `anon-<pid>` one.
    /// Lets a reclaimer decide a whole family of records with a single liveness
    /// check instead of one per file.
    pub fn anonymous_owner_pid(&self) -> Option<i32> {
        self.0.strip_prefix(Self::ANONYMOUS_PREFIX)?.parse().ok()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, ::serde::Serialize, ::serde::Deserialize)]
pub struct BridgeId(String);

impl BridgeId {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn default_bridge() -> Self {
        Self("carrick0".to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ::serde::Serialize, ::serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
pub struct PortMapping {
    pub host_ip: Option<IpAddr>,
    pub host_port: Option<u16>,
    pub container_port: u16,
    pub protocol: PortProtocol,
}

#[derive(Debug, Clone, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(default)]
pub struct NetworkAttachmentSpec {
    pub bridge_id: BridgeId,
    pub container_name: Option<String>,
    pub aliases: Vec<String>,
    pub ipv4: Ipv4Addr,
    pub gateway_v4: Ipv4Addr,
}

impl NetworkAttachmentSpec {
    pub fn bridge_default(
        bridge_id: BridgeId,
        container_name: Option<String>,
        aliases: Vec<String>,
        ipv4: Option<Ipv4Addr>,
    ) -> Self {
        Self {
            bridge_id,
            ipv4: ipv4.unwrap_or_else(|| bridge_ipv4_for_name(container_name.as_deref())),
            gateway_v4: Ipv4Addr::new(172, 31, 0, 1),
            container_name,
            aliases,
        }
    }
}

impl Default for NetworkAttachmentSpec {
    fn default() -> Self {
        Self {
            bridge_id: BridgeId::default_bridge(),
            container_name: None,
            aliases: Vec::new(),
            ipv4: Ipv4Addr::new(0, 0, 0, 0),
            gateway_v4: Ipv4Addr::new(0, 0, 0, 0),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(default)]
pub struct NetworkNamespaceSpec {
    pub mode: NetworkMode,
    pub namespace_id: Option<NetworkNamespaceId>,
    pub bridge_id: BridgeId,
    pub container_name: Option<String>,
    pub aliases: Vec<String>,
    pub ipv4: Ipv4Addr,
    pub gateway_v4: Ipv4Addr,
    pub dns_servers: Vec<IpAddr>,
    #[serde(default)]
    pub dns_search: Vec<String>,
    #[serde(default)]
    pub dns_options: Vec<String>,
    pub published_ports: Vec<PortMapping>,
    #[serde(default)]
    pub attachments: Vec<NetworkAttachmentSpec>,
}

impl NetworkNamespaceSpec {
    pub fn bridge_default(
        container_name: Option<String>,
        aliases: Vec<String>,
        published_ports: Vec<PortMapping>,
    ) -> Self {
        let ipv4 = bridge_ipv4_for_name(container_name.as_deref());
        let bridge_id = BridgeId::default_bridge();
        let gateway_v4 = Ipv4Addr::new(172, 31, 0, 1);
        let attachment = NetworkAttachmentSpec {
            bridge_id: bridge_id.clone(),
            container_name: container_name.clone(),
            aliases: aliases.clone(),
            ipv4,
            gateway_v4,
        };
        Self {
            mode: NetworkMode::Bridge,
            // Deliberately unnamed. A constant id here is a machine-wide
            // constant, and every path builder keyed on it then aliases across
            // concurrent instances. The runtime mints an instance-unique id in
            // one place (`RuntimeNetwork::create`), before any guest fork.
            namespace_id: None,
            bridge_id,
            container_name,
            aliases,
            ipv4,
            gateway_v4,
            dns_servers: vec![IpAddr::V4(Ipv4Addr::new(172, 31, 0, 1))],
            dns_search: Vec::new(),
            dns_options: Vec::new(),
            published_ports,
            attachments: vec![attachment],
        }
    }

    pub fn none() -> Self {
        Self {
            mode: NetworkMode::None,
            ..Self::default()
        }
    }

    pub fn effective_attachments(&self) -> Vec<NetworkAttachmentSpec> {
        let primary = NetworkAttachmentSpec {
            bridge_id: self.bridge_id.clone(),
            container_name: self.container_name.clone(),
            aliases: self.aliases.clone(),
            ipv4: self.ipv4,
            gateway_v4: self.gateway_v4,
        };
        if self.attachments.is_empty() {
            return vec![primary];
        }
        if self.attachments.len() == 1 {
            let only = &self.attachments[0];
            if only.bridge_id != self.bridge_id || only.ipv4 != self.ipv4 {
                return vec![primary];
            }
        }
        self.attachments.clone()
    }
}

/// Is `ip` in the default bridge's placeholder /24 (`172.31.0.0/24`)?
///
/// `bridge_ipv4_for_name` derives `third = 1 + bucket/253` for every non-empty
/// name, so a name-derived address is always in `172.31.[1..=253].[2..=254]` --
/// disjoint from this /24, which therefore holds only the gateway
/// (`172.31.0.1`) and the "no address was allocated, here is a placeholder"
/// address handed to an unnamed container (`172.31.0.2`). That disjointness is
/// load-bearing: it is what lets the runtime treat a `172.31.0.0/24` endpoint
/// as private to one instance without touching any address a user can name.
/// `unnamed_container_address_is_disjoint_from_every_named_one` pins it.
pub fn is_bridge_placeholder_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 172 && octets[1] == 31 && octets[2] == 0
}

fn bridge_ipv4_for_name(container_name: Option<&str>) -> Ipv4Addr {
    let Some(name) = container_name.filter(|name| !name.is_empty()) else {
        return Ipv4Addr::new(172, 31, 0, 2);
    };
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in name.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let bucket = hash % (253 * 253);
    let third = 1 + (bucket / 253) as u8;
    let fourth = 2 + (bucket % 253) as u8;
    Ipv4Addr::new(172, 31, third, fourth)
}

impl Default for NetworkNamespaceSpec {
    fn default() -> Self {
        Self {
            mode: NetworkMode::Host,
            namespace_id: None,
            bridge_id: BridgeId::default_bridge(),
            container_name: None,
            aliases: Vec::new(),
            ipv4: Ipv4Addr::new(0, 0, 0, 0),
            gateway_v4: Ipv4Addr::new(0, 0, 0, 0),
            dns_servers: Vec::new(),
            dns_search: Vec::new(),
            dns_options: Vec::new(),
            published_ports: Vec::new(),
            attachments: Vec::new(),
        }
    }
}

/// The instruction-set architecture of the Linux container to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    /// AArch64 / arm64 — native on Apple Silicon and arm64 Linux hosts.
    Aarch64,
    /// x86_64 / amd64 — native on x86_64 hosts (the KVM/bhyve/NVMM lanes); on
    /// an aarch64 host it runs through Apple Rosetta 2 translation.
    Amd64,
}

/// How a guest [`Platform`] is executed on the host carrick was built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostExecution {
    /// Guest ISA == host ISA — runs directly, no translation.
    Native,
    /// An x86_64 guest on an aarch64 host — runs via Apple Rosetta 2 (the only
    /// cross-ISA path carrick supports), and only when Rosetta is installed.
    RosettaTranslated,
    /// No execution path exists on this host. The concrete case is an arm64
    /// guest on an x86_64 host: carrick has no arm64-on-x86_64 translation.
    Unsupported,
}

/// The host operating system carrick was built for. Fixed at compile time —
/// carrick always runs as a host-native binary — but modelled explicitly,
/// instead of left implicit in `cfg(target_os)` scattered through the
/// runnability logic, so the backend capability table can gate translators per
/// host OS (Apple Rosetta exists on macOS and Apple-Silicon Linux, but not the
/// BSD lanes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    /// Apple macOS (the HVF lane).
    Macos,
    /// Linux (the KVM lane); on arm64 it can expose Rosetta-for-Linux.
    Linux,
    /// FreeBSD (the bhyve lane).
    FreeBsd,
    /// NetBSD (the NVMM lane).
    NetBsd,
    /// Any other host OS carrick was not built to target.
    Other,
}

impl HostOs {
    /// The host OS this carrick binary was compiled for.
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "freebsd")]
        {
            Self::FreeBsd
        }
        #[cfg(target_os = "netbsd")]
        {
            Self::NetBsd
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "linux",
            target_os = "freebsd",
            target_os = "netbsd"
        )))]
        {
            Self::Other
        }
    }
}

/// What the carrick binary in front of you can actually run: the host OS and ISA
/// it was built for, and — via [`host_execution`](Self::host_execution) — which
/// guest [`Platform`]s it admits natively versus through a translator. This is
/// the "backend capability table" seam: it keeps apart the three concerns
/// `Platform::host_execution` used to fuse — the GUEST ISA ([`Platform`]), the
/// HOST build target (this descriptor), and the EXECUTION MECHANISM
/// ([`HostExecution`]). A new (host_os, host_isa, guest) execution path is a new
/// arm in [`host_execution`](Self::host_execution), not an edit scattered across
/// `Platform`.
///
/// The VMM backend (HVF/KVM/bhyve/NVMM) is a fourth dimension the audit names,
/// but today it is fixed by the compile-time `platform-*` feature and fully
/// implied by `host_os`, so it is not carried here yet — it joins this descriptor
/// when the per-VMM runtime-platform descriptor lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendCapabilities {
    /// The host OS this build targets.
    pub host_os: HostOs,
    /// The host CPU ISA this build runs on (the ISA a guest runs natively).
    pub host_isa: Platform,
}

impl BackendCapabilities {
    /// The capabilities of the carrick binary you are running — derived from the
    /// compile-time host OS and ISA.
    pub const fn current() -> Self {
        Self {
            host_os: HostOs::current(),
            host_isa: Platform::host_native(),
        }
    }

    /// Classify how this host would run a `guest` [`Platform`]:
    /// [`Native`](HostExecution::Native) when the guest ISA matches the host
    /// ISA; [`RosettaTranslated`](HostExecution::RosettaTranslated) for an
    /// x86_64 guest on an aarch64 host on the macOS or Linux lanes (Apple
    /// Rosetta 2 / Rosetta-for-Linux — the one cross-ISA path carrick models,
    /// and only where a translator can exist);
    /// [`Unsupported`](HostExecution::Unsupported) otherwise (an arm64 guest on
    /// an x86_64 host has no reverse translation, and the BSD arm lanes have no
    /// translator). This is the STATIC capability answer; the caller still probes
    /// that the translator is actually installed
    /// (`carrick_engine::check_platform_runnable` →
    /// `carrick_runtime::rosetta_available`).
    pub const fn host_execution(&self, guest: Platform) -> HostExecution {
        match (self.host_isa, guest) {
            (Platform::Aarch64, Platform::Aarch64) | (Platform::Amd64, Platform::Amd64) => {
                HostExecution::Native
            }
            (Platform::Aarch64, Platform::Amd64) => match self.host_os {
                HostOs::Macos | HostOs::Linux => HostExecution::RosettaTranslated,
                HostOs::FreeBsd | HostOs::NetBsd | HostOs::Other => HostExecution::Unsupported,
            },
            (Platform::Amd64, Platform::Aarch64) => HostExecution::Unsupported,
        }
    }
}

impl Platform {
    /// The host's native guest ISA — what `carrick run` targets when
    /// `--platform` is omitted. carrick always runs as a host-native binary
    /// (never itself under emulation), so the compiled-in `target_arch` *is* the
    /// host CPU architecture: aarch64 on Apple Silicon (and arm64 Linux),
    /// x86_64 on the amd64 Linux/FreeBSD/NetBSD lanes. This is the value behind
    /// [`Default`], used both for the CLI `--platform` fallback and the
    /// [`RunSpec::platform`] serde default.
    pub const fn host_native() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64
        }
        #[cfg(target_arch = "x86_64")]
        {
            Self::Amd64
        }
        // carrick only builds for aarch64/x86_64; fall back to aarch64 so the
        // type still has a sensible default on any other host arch.
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            Self::Aarch64
        }
    }

    /// Parse from OCI platform strings ("linux/amd64", "linux/arm64", …) or
    /// bare arch tokens ("amd64", "arm64"). Returns `None` for anything we
    /// can't run, so the caller can fall back to the default.
    pub fn from_oci_str(s: &str) -> Option<Self> {
        // Accept an optional "linux/" (or other os/) prefix; we only run linux
        // guests, so the os component is advisory.
        let arch = s.rsplit('/').next().unwrap_or(s).trim();
        match arch {
            "amd64" | "x86_64" | "x86-64" => Some(Self::Amd64),
            "arm64" | "aarch64" => Some(Self::Aarch64),
            _ => None,
        }
    }

    /// The OCI `architecture` token used in image-index platform matching.
    pub fn oci_arch(self) -> &'static str {
        match self {
            Self::Aarch64 => "arm64",
            Self::Amd64 => "amd64",
        }
    }
}

/// Defaults to the host-native ISA (see [`Platform::host_native`]) so a
/// `carrick run` with no `--platform` targets the architecture carrick can run
/// without translation, and a `RunSpec` deserialized without an explicit
/// `platform` field inherits that same host-native default. (Historically this
/// was hard-wired to `Aarch64`; pre-`platform` specs were only ever produced on
/// aarch64 macOS, where host-native is still `Aarch64`, so the default is
/// back-compatible there.)
impl Default for Platform {
    fn default() -> Self {
        Self::host_native()
    }
}

/// Whether initial credentials were fully resolved at spec construction or must
/// be resolved against the image root prepared by the runtime.
///
/// Older serialized specs have no field and therefore retain their resolved
/// uid/gid behavior through the default.
#[derive(Debug, Clone, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitialIdentity {
    #[default]
    Resolved,
    Named(String),
}

/// The fully-resolved launch request: everything `carrick-runtime` needs to
/// start one Linux process, with every CLI-vs-image precedence decision already
/// made.
///
/// A `RunSpec` is the hand-off point between the merge layer and the execution
/// layer. `carrick-engine::resolve_run_spec` produces it by folding the user's
/// CLI request over the resolved [`ImageConfig`]; `carrick-runtime` consumes it
/// and re-reads neither the flags nor the image metadata. Read in that light,
/// the fields compose five typed sub-specs:
///
/// - [`ProcessSpec`]: what to run (`executable`, `argv`, `envp`, `cwd`, `tty`,
///   `stdio`, initial `uid`/`gid`, and `pid` mode).
/// - [`MountSpec`]: what it sees (`rootfs_layers`, `fs_backend`, `mounts`).
/// - [`NetworkSpec`]: network environment (`namespace`, `extra_hosts`, `hostname`).
/// - [`ResourceSpec`]: limits and debugging (`max_traps`, `debug_state_path`).
/// - [`SecuritySpec`]: security policies (`seccomp_policy`, `cap_add`).
/// - `platform` and `exec_backend`: execution target and backend selection.
///
/// The sub-specs and trailing fields carry `#[serde(default)]` so a `RunSpec`
/// persisted by an older build still deserializes.
#[derive(Debug, Clone, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[serde(default)]
pub struct ProcessSpec {
    pub executable: String,
    pub argv: Vec<String>,
    pub envp: Vec<String>,
    pub cwd: Option<Utf8PathBuf>,
    pub tty: bool,
    /// Output mode for guest fd 1/2 — see [`StdioMode`]. Serde-defaults to
    /// `Inherit`, the docker-shaped streaming mode.
    #[serde(default)]
    pub stdio: StdioMode,
    /// Initial guest user id (`docker run --user` / image `USER`). The guest's
    /// real/effective/saved/fs uid are all seeded to this. Defaults to 0 (root).
    #[serde(default)]
    pub uid: carrick_abi::NsUid,
    /// Initial guest group id. Defaults to 0 (root); for a numeric `--user UID`
    /// with no group, docker uses gid 0.
    #[serde(default)]
    pub gid: carrick_abi::NsGid,
    /// A named `--user` / image `USER` expression retained for resolution
    /// against the prepared image root. Defaults to [`InitialIdentity::Resolved`]
    /// for persisted specs from earlier builds.
    #[serde(default)]
    pub initial_identity: InitialIdentity,
    /// PID namespace mode (`docker run --pid`). `Private` (default) gives the
    /// container its own pid ns (init == pid 1); `Host` shares the host pid ns.
    #[serde(default)]
    pub pid: PidMode,
}

/// Filesystem and mount configuration for the container root and overlays.
#[derive(Debug, Clone, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[serde(default)]
pub struct MountSpec {
    pub rootfs_layers: Vec<Utf8PathBuf>,
    pub fs_backend: FsBackendKind,
    pub mounts: Vec<Mount>,
}

/// Network configuration, namespace parameters, and host identity.
#[derive(Debug, Clone, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[serde(default)]
pub struct NetworkSpec {
    /// Network namespace mode and resolved bridge view.
    #[serde(default)]
    pub namespace: NetworkNamespaceSpec,
    /// Docker-compatible `/etc/hosts` additions, expressed as `name:ip` or
    /// `name=ip`.
    #[serde(default)]
    pub extra_hosts: Vec<String>,
    /// Docker-compatible container hostname / UTS identity. `None` preserves the
    /// runtime's host-derived fallback for legacy and non-container runs.
    #[serde(default)]
    pub hostname: Option<String>,
}

/// Resource constraints and debug dump paths.
#[derive(Debug, Clone, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[serde(default)]
pub struct ResourceSpec {
    pub max_traps: usize,
    pub debug_state_path: Option<Utf8PathBuf>,
}

/// Security policies and Linux capability sets.
#[derive(Debug, Clone, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[serde(default)]
pub struct SecuritySpec {
    /// Launch-time container syscall policy (`--security-opt seccomp=...`).
    /// Serde-defaults to [`SeccompPolicy::ContainerDefault`]: a container spec
    /// is docker-shaped, and docker applies its default profile unless the user
    /// asks for `unconfined`.
    #[serde(default)]
    pub seccomp_policy: SeccompPolicy,
    /// Capabilities granted beyond the Docker default set (`--cap-add`), by
    /// their `capabilities(7)` names WITHOUT the `CAP_` prefix, exactly as
    /// docker spells them (`SYS_ADMIN`, `SYS_PTRACE`, ...).
    #[serde(default)]
    pub cap_add: Vec<String>,
}

pub use carrick_guest_mem::ArmRingFirst;

#[derive(Debug, Clone, PartialEq, Eq, Default, ::serde::Serialize, ::serde::Deserialize)]
#[serde(default)]
pub struct RunSpec {
    /// ARM EL1 crossing policy resolved by the frontend.
    pub arm_ring_first: ArmRingFirst,
    pub process: ProcessSpec,
    pub mounts: MountSpec,
    pub network: NetworkSpec,
    pub resources: ResourceSpec,
    pub security: SecuritySpec,
    /// Target ISA of the container. Defaults to the host-native architecture.
    #[serde(default)]
    pub platform: Platform,
    /// Execution backend requested by CLI/API policy.
    #[serde(default)]
    pub exec_backend: ExecBackendRequest,
    /// Virtual CPU backend requested by `--vcpu` / `CARRICK_VCPU` (#1486).
    #[serde(default)]
    pub vcpu: VcpuBackendRequest,
}

/// Versioned native Linux OCI materialization authority. The native oracle key
/// and rootfs exporter share these determinants; Docker keys omit them.
pub const OCI_NATIVE_EXTRACTOR_ID: &str = "carrick-oci-contained-native-v1";
pub const OCI_NATIVE_EXTRACTOR_FLAGS: &[&str] = &[
    "numeric-owners",
    "exact-modes",
    "tar-mtimes",
    "special-nodes",
    "contained-symlinks",
    "reject-unsupported-pax-metadata",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_backend_defaults_to_hvpatch() {
        assert_eq!(ExecBackendRequest::default(), ExecBackendRequest::HvPatch);
    }

    #[test]
    fn exec_backend_serde_accepts_hvpatch() {
        assert_eq!(
            serde_json::from_str::<ExecBackendRequest>(r#""hvpatch""#)
                .expect("hvpatch backend should deserialize"),
            ExecBackendRequest::HvPatch
        );
        assert_eq!(
            serde_json::from_str::<ExecBackendRequest>(r#""auto""#)
                .expect("auto backend should deserialize"),
            ExecBackendRequest::HvPatch
        );

        let native = serde_json::from_str::<ExecBackendRequest>(r#""native""#)
            .expect_err("native must be rejected");
        assert!(
            native.to_string().contains(
                "native and legacy vmm backends were retired; only 'hvpatch' is supported"
            ),
            "unexpected native migration error: {native}"
        );

        let vmm = serde_json::from_str::<ExecBackendRequest>(r#""vmm""#)
            .expect_err("vmm must be rejected");
        assert!(
            vmm.to_string().contains(
                "native and legacy vmm backends were retired; only 'hvpatch' is supported"
            ),
            "unexpected vmm migration error: {vmm}"
        );
    }

    #[cfg(feature = "clap")]
    #[test]
    fn exec_backend_clap_accepts_hvpatch() {
        use clap::ValueEnum;

        assert_eq!(
            ExecBackendRequest::from_str("hvpatch", false).expect("hvpatch should parse"),
            ExecBackendRequest::HvPatch
        );
        assert_eq!(
            ExecBackendRequest::from_str("auto", false).expect("auto should parse"),
            ExecBackendRequest::HvPatch
        );

        let values = ExecBackendRequest::value_variants();
        assert_eq!(
            values
                .iter()
                .filter_map(clap::ValueEnum::to_possible_value)
                .map(|value| value.get_name().to_owned())
                .collect::<Vec<_>>(),
            ["hvpatch"]
        );

        let native = ExecBackendRequest::from_str("native", false).expect_err("native must fail");
        assert_eq!(
            native,
            "native and legacy vmm backends were retired; only 'hvpatch' is supported"
        );
        let vmm = ExecBackendRequest::from_str("vmm", false).expect_err("vmm must fail");
        assert_eq!(
            vmm,
            "native and legacy vmm backends were retired; only 'hvpatch' is supported"
        );
    }

    #[test]
    fn run_spec_network_defaults_to_host() {
        let json = r#"{
            "process": {
                "executable": "/bin/sh",
                "argv": ["/bin/sh"],
                "envp": [],
                "cwd": "/",
                "tty": false
            },
            "mounts": {
                "rootfs_layers": [],
                "fs_backend": "Host",
                "mounts": []
            },
            "resources": {
                "max_traps": 100,
                "debug_state_path": null
            }
        }"#;

        let spec: RunSpec = serde_json::from_str(json).expect("spec should deserialize");
        assert_eq!(spec.network.namespace.mode, NetworkMode::Host);
        assert!(spec.network.namespace.namespace_id.is_none());
        assert!(spec.network.namespace.published_ports.is_empty());
        // No `stdio` key: the serde default is the streaming CLI mode.
        assert_eq!(spec.process.stdio, StdioMode::Inherit);
        // Specs persisted before named initial identity was introduced retain
        // their resolved uid/gid authority.
        assert_eq!(spec.process.initial_identity, InitialIdentity::Resolved);
        // A container spec without the field is docker-shaped: the launch-time
        // default seccomp model applies.
        assert_eq!(
            spec.security.seccomp_policy,
            SeccompPolicy::ContainerDefault
        );
    }

    #[test]
    fn stdio_mode_defaults_to_inherit_and_serializes_snake_case() {
        // `Inherit` is the docker-shaped CLI default; the wire spelling is
        // snake_case like `PidMode`/`NetworkMode`.
        assert_eq!(StdioMode::default(), StdioMode::Inherit);
        assert_eq!(
            serde_json::to_string(&StdioMode::Captured).expect("serialize"),
            r#""captured""#
        );
        assert_eq!(
            serde_json::from_str::<StdioMode>(r#""piped""#).expect("deserialize"),
            StdioMode::Piped
        );
    }

    #[test]
    fn bridge_network_spec_round_trips() {
        let spec = NetworkNamespaceSpec::bridge_default(
            Some("web".to_string()),
            vec!["api".to_string()],
            vec![PortMapping {
                host_ip: None,
                host_port: Some(8080),
                container_port: 80,
                protocol: PortProtocol::Tcp,
            }],
        );

        let encoded = serde_json::to_string(&spec).expect("serialize");
        let decoded: NetworkNamespaceSpec = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded.mode, NetworkMode::Bridge);
        assert_eq!(decoded.bridge_id.as_str(), "carrick0");
        assert_eq!(decoded.ipv4.octets()[0..2], [172, 31]);
        assert_eq!(decoded.gateway_v4.to_string(), "172.31.0.1");
        assert_eq!(decoded.aliases, vec!["api"]);
        assert_eq!(decoded.published_ports[0].container_port, 80);
    }

    #[test]
    fn named_bridge_specs_get_stable_distinct_ipv4_addresses() {
        let db = NetworkNamespaceSpec::bridge_default(Some("db".to_string()), vec![], vec![]);
        let db_again = NetworkNamespaceSpec::bridge_default(Some("db".to_string()), vec![], vec![]);
        let web = NetworkNamespaceSpec::bridge_default(Some("web".to_string()), vec![], vec![]);

        assert_eq!(db.ipv4, db_again.ipv4);
        assert_ne!(db.ipv4, web.ipv4);
        assert_ne!(db.ipv4, Ipv4Addr::new(172, 31, 0, 2));
        assert_eq!(db.ipv4.octets()[0..2], [172, 31]);
        assert_eq!(web.ipv4.octets()[0..2], [172, 31]);
    }

    /// The runtime treats a `172.31.0.0/24` bridge endpoint as private to one
    /// instance. That is only sound because no *name* can ever be hashed into
    /// that /24 -- otherwise realm-qualifying it would quietly make a named,
    /// DNS-advertised container unreachable from a peer instance. Cover the
    /// whole bucket space rather than a couple of samples.
    #[test]
    fn unnamed_container_address_is_disjoint_from_every_named_one() {
        assert!(is_bridge_placeholder_ipv4(bridge_ipv4_for_name(None)));
        assert!(is_bridge_placeholder_ipv4(bridge_ipv4_for_name(Some(""))));
        assert!(is_bridge_placeholder_ipv4(Ipv4Addr::new(172, 31, 0, 1)));

        let mut seen_third = std::collections::HashSet::new();
        for index in 0..20_000u32 {
            let name = format!("container-{index}");
            let ipv4 = bridge_ipv4_for_name(Some(&name));
            assert!(
                !is_bridge_placeholder_ipv4(ipv4),
                "name {name:?} hashed into the placeholder /24: {ipv4}"
            );
            let octets = ipv4.octets();
            assert_eq!(octets[0..2], [172, 31]);
            assert!((1..=253).contains(&octets[2]), "third octet {octets:?}");
            assert!((2..=254).contains(&octets[3]), "fourth octet {octets:?}");
            seen_third.insert(octets[2]);
        }
        // Non-vacuity: the sample really did exercise the third-octet range,
        // rather than landing on one bucket that happens to avoid the /24.
        assert!(seen_third.len() > 200, "sampled {} rows", seen_third.len());
    }

    /// `bridge_default` must not name the namespace. A constant id there is a
    /// machine-wide constant, and the endpoint namespace is machine-global.
    #[test]
    fn bridge_default_leaves_the_namespace_unnamed() {
        let spec = NetworkNamespaceSpec::bridge_default(None, vec![], vec![]);
        assert!(spec.namespace_id.is_none());
        let named = NetworkNamespaceSpec::bridge_default(Some("db".to_string()), vec![], vec![]);
        assert!(named.namespace_id.is_none());
    }

    #[test]
    fn anonymous_namespace_ids_round_trip_their_owner_pid() {
        let id = NetworkNamespaceId::anonymous(4321);
        assert_eq!(id.as_str(), "anon-4321");
        assert_eq!(id.anonymous_owner_pid(), Some(4321));
        assert_ne!(id, NetworkNamespaceId::anonymous(4322));
        assert_eq!(NetworkNamespaceId::new("db").anonymous_owner_pid(), None);
        assert_eq!(
            NetworkNamespaceId::new(NetworkNamespaceId::LEGACY_SHARED).anonymous_owner_pid(),
            None
        );
    }

    #[test]
    fn test_image_reference_parsing_and_serialization() {
        let reference = ImageReference::parse("ubuntu:latest").expect("valid parsing");
        assert_eq!(reference.registry(), "docker.io");
        assert_eq!(reference.repository(), "library/ubuntu");
        assert_eq!(reference.tag(), Some("latest"));
        assert_eq!(reference.canonical(), "docker.io/library/ubuntu:latest");

        let serialized = serde_json::to_string(&reference).expect("serialize");
        assert_eq!(serialized, "\"docker.io/library/ubuntu:latest\"");

        let deserialized: ImageReference = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(deserialized, reference);
    }

    #[test]
    fn test_image_reference_ascii_fast_path_matches_oci_spec() {
        let long_tag_ok = format!("ubuntu:{}", "a".repeat(128));
        let long_tag_bad = format!("ubuntu:{}", "a".repeat(129));
        let long_repo_ok = format!("docker.io/library/{}", "a".repeat(255 - 8));
        let long_repo_bad = format!("docker.io/library/{}", "a".repeat(256 - 8));
        let cases = [
            "x86-kvm-hello:latest",
            "ubuntu",
            "ubuntu:24.04",
            "busybox",
            "test.com:tag",
            "test.com:5000",
            "test.com/repo:tag",
            "docker.io/library/ubuntu:latest",
            "docker.io/ubuntu",
            "index.docker.io/busybox",
            "index.docker.io/library/busybox:1.36",
            "localhost/repo:v1",
            "ghcr.io/org/sub/app:V1_2.3-4",
            "a__b/c._d:tag",
            "a--b/c---d:_tag.1-2",
            "lowercase:Uppercase",
            "test:5000/repo:tag",
            "repo@sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "a.b/c",
            "a.b/c:tag",
            "a/b/c:tag",
            "",
            "ubuntu:",
            ":tag",
            "foo..bar",
            "foo___bar",
            "foo._bar",
            "foo_.bar",
            "foo.-bar",
            "-foo",
            "foo-",
            ".foo",
            "foo.",
            "UPPER/foo",
            "localhost/UPPER",
            "bad..host/repo:tag",
            "-bad.host/repo:tag",
            "bad-.host/repo:tag",
            &long_tag_ok,
            &long_tag_bad,
            &long_repo_ok,
            &long_repo_bad,
        ];
        for case in cases {
            let expected = case.parse::<Reference>();
            let actual = ImageReference::parse(case);
            match (expected, actual) {
                (Ok(exp), Ok(act)) => {
                    assert_eq!(act.registry(), exp.registry(), "registry for {case:?}");
                    assert_eq!(
                        act.repository(),
                        exp.repository(),
                        "repository for {case:?}"
                    );
                    assert_eq!(act.tag(), exp.tag(), "tag for {case:?}");
                    assert_eq!(act.digest(), exp.digest(), "digest for {case:?}");
                    assert_eq!(act.canonical(), exp.whole(), "canonical for {case:?}");
                }
                (Err(_), Err(_)) => {}
                (exp, act) => panic!("mismatch for {case:?}: expected {exp:?}, got {act:?}"),
            }
        }
        // Confirm the fast path itself handles the common case without falling back.
        assert!(parse_ascii_tagged_reference("x86-kvm-hello:latest").is_some());
        assert!(parse_ascii_tagged_reference("ubuntu:24.04").is_some());
        assert!(parse_ascii_tagged_reference("docker.io/library/ubuntu:latest").is_some());
        assert!(parse_ascii_tagged_reference("localhost/app:1").is_some());
    }

    #[test]
    fn native_code_mode_is_ignored_legacy_state() {
        let json = r#"{
            "process": {
                "executable": "/bin/sh",
                "argv": ["/bin/sh"],
                "envp": [],
                "cwd": "/",
                "tty": false
            },
            "mounts": {
                "rootfs_layers": [],
                "fs_backend": "Host",
                "mounts": []
            },
            "resources": {
                "max_traps": 100,
                "debug_state_path": null
            }
        }"#;

        let mut value: serde_json::Value = serde_json::from_str(json).expect("valid spec JSON");
        value["native_code_mode"] = serde_json::Value::String("brk".to_string());
        let spec: RunSpec = serde_json::from_value(value).expect("legacy spec should deserialize");
        let serialized = serde_json::to_value(spec).expect("serialize current spec");
        assert!(serialized.get("native_code_mode").is_none());
    }

    #[test]
    fn page_profile_vocabulary_round_trips() {
        let geometry = NativePageGeometry {
            host_page_size: 16_384,
            linux_page_size: 4096,
            profile: NativePageProfile::Linux4kOn16k,
        };

        let encoded = serde_json::to_string(&geometry).expect("serialize geometry");
        assert_eq!(
            encoded,
            r#"{"host_page_size":16384,"linux_page_size":4096,"profile":"linux4k_on16k"}"#
        );
        let decoded: NativePageGeometry =
            serde_json::from_str(&encoded).expect("deserialize geometry");
        assert_eq!(decoded, geometry);
    }

    #[test]
    fn test_platform_from_oci_str() {
        assert_eq!(Platform::from_oci_str("linux/amd64"), Some(Platform::Amd64));
        assert_eq!(
            Platform::from_oci_str("linux/x86_64"),
            Some(Platform::Amd64)
        );
        assert_eq!(Platform::from_oci_str("amd64"), Some(Platform::Amd64));
        assert_eq!(
            Platform::from_oci_str("linux/arm64"),
            Some(Platform::Aarch64)
        );
        assert_eq!(
            Platform::from_oci_str("linux/aarch64"),
            Some(Platform::Aarch64)
        );
        assert_eq!(Platform::from_oci_str("linux/riscv64"), None);
        assert_eq!(Platform::default(), Platform::host_native());
        assert_eq!(Platform::Amd64.oci_arch(), "amd64");
    }

    #[test]
    fn test_host_native_and_execution() {
        // `Default` follows the host architecture, and the native guest always
        // runs without translation through the current backend capabilities. (The
        // full host_os × isa × guest matrix is in the backend_caps_* tests; here
        // we pin the compiled host's own defaults.)
        let caps = BackendCapabilities::current();
        assert_eq!(Platform::default(), Platform::host_native());
        assert_eq!(
            caps.host_execution(Platform::host_native()),
            HostExecution::Native
        );

        #[cfg(target_arch = "aarch64")]
        {
            assert_eq!(Platform::default(), Platform::Aarch64);
            assert_eq!(
                caps.host_execution(Platform::Aarch64),
                HostExecution::Native
            );
            // x86_64 guest on an Apple-Silicon macOS/Linux host → Rosetta path.
            assert_eq!(
                caps.host_execution(Platform::Amd64),
                HostExecution::RosettaTranslated
            );
        }

        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(Platform::default(), Platform::Amd64);
            assert_eq!(caps.host_execution(Platform::Amd64), HostExecution::Native);
            // arm64 guest on an x86_64 host → no reverse translation.
            assert_eq!(
                caps.host_execution(Platform::Aarch64),
                HostExecution::Unsupported
            );
        }
    }

    #[test]
    fn backend_caps_native_when_guest_isa_matches_host() {
        for host_os in [
            HostOs::Macos,
            HostOs::Linux,
            HostOs::FreeBsd,
            HostOs::NetBsd,
        ] {
            for isa in [Platform::Aarch64, Platform::Amd64] {
                let caps = BackendCapabilities {
                    host_os,
                    host_isa: isa,
                };
                assert_eq!(
                    caps.host_execution(isa),
                    HostExecution::Native,
                    "{host_os:?}/{isa:?} runs its own ISA natively"
                );
            }
        }
    }

    #[test]
    fn backend_caps_amd64_on_arm_is_rosetta_only_on_macos_and_linux() {
        let on = |host_os| BackendCapabilities {
            host_os,
            host_isa: Platform::Aarch64,
        };
        // Apple Rosetta 2 (macOS) and Rosetta-for-Linux translate amd64 → arm64.
        assert_eq!(
            on(HostOs::Macos).host_execution(Platform::Amd64),
            HostExecution::RosettaTranslated
        );
        assert_eq!(
            on(HostOs::Linux).host_execution(Platform::Amd64),
            HostExecution::RosettaTranslated
        );
        // The BSD arm lanes have no translator → reject, not a false "translatable".
        assert_eq!(
            on(HostOs::FreeBsd).host_execution(Platform::Amd64),
            HostExecution::Unsupported
        );
        assert_eq!(
            on(HostOs::NetBsd).host_execution(Platform::Amd64),
            HostExecution::Unsupported
        );
    }

    #[test]
    fn backend_caps_arm64_on_x86_is_unsupported_on_every_host_os() {
        for host_os in [
            HostOs::Macos,
            HostOs::Linux,
            HostOs::FreeBsd,
            HostOs::NetBsd,
        ] {
            let caps = BackendCapabilities {
                host_os,
                host_isa: Platform::Amd64,
            };
            assert_eq!(
                caps.host_execution(Platform::Aarch64),
                HostExecution::Unsupported,
                "no reverse arm64-on-x86_64 translation on {host_os:?}"
            );
        }
    }

    #[test]
    fn backend_caps_current_reflects_the_compiled_host() {
        let caps = BackendCapabilities::current();
        assert_eq!(caps.host_isa, Platform::host_native());
        assert_eq!(caps.host_os, HostOs::current());
        // Whatever host this is, it runs its own native ISA without translation.
        assert_eq!(
            caps.host_execution(Platform::host_native()),
            HostExecution::Native
        );
    }

    #[test]
    fn test_image_config_default() {
        let config = ImageConfig::default();
        assert!(config.entrypoint.is_none());
        assert!(config.cmd.is_none());
        assert!(config.env.is_empty());
        assert!(config.stop_signal.is_none());
    }

    #[test]
    fn image_config_stop_signal_round_trips_and_defaults() {
        // Additive: a config JSON without stop_signal still loads.
        let legacy: ImageConfig = serde_json::from_str("{}").expect("legacy loads");
        assert!(legacy.stop_signal.is_none());
        let c = ImageConfig {
            stop_signal: Some("SIGQUIT".to_string()),
            ..Default::default()
        };
        let round: ImageConfig = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(round.stop_signal.as_deref(), Some("SIGQUIT"));
    }

    #[test]
    fn image_source_round_trips_and_defaults() {
        let oci = ImageSource::Oci("alpine:latest".to_string());
        let json = serde_json::to_string(&oci).unwrap();
        let round: ImageSource = serde_json::from_str(&json).unwrap();
        assert_eq!(round, oci);

        let elf = ImageSource::HostElf {
            path: Utf8PathBuf::from("/bin/hello"),
            rootfs_layers: vec![Utf8PathBuf::from("/rootfs.tar.gz")],
        };
        let json = serde_json::to_string(&elf).unwrap();
        let round: ImageSource = serde_json::from_str(&json).unwrap();
        assert_eq!(round, elf);

        assert_eq!(ImageSource::default(), ImageSource::Oci(String::new()));
        assert_eq!(
            ImageSource::from("ubuntu"),
            ImageSource::Oci("ubuntu".to_string())
        );
    }
}

pub mod syscall_census;

/// The one root every piece of carrick host state lives under: the image
/// store (`images/`, `blobs/`), per-run scratch (`scratch/`), the layer cache
/// and scratch trash. `carrick_home` is `$CARRICK_HOME`, `home` is `$HOME`;
/// with neither set the root is `/tmp/carrick`.
pub fn carrick_home_from(
    carrick_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> std::path::PathBuf {
    carrick_home
        .map(std::path::PathBuf::from)
        .or_else(|| home.map(|home| std::path::PathBuf::from(home).join(".carrick")))
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp/carrick"))
}

/// [`carrick_home_from`] over the process environment.
pub fn carrick_home() -> std::path::PathBuf {
    carrick_home_from(std::env::var_os("CARRICK_HOME"), std::env::var_os("HOME"))
}
