//! The container as a kernel-graph object.
//!
//! Linux has no "container" object; a container is a tree of namespaces plus
//! the run identity that created it. Carrick makes that tree explicit because
//! under HVPatch every guest process is a thread of ONE carrier, so anything
//! that used to be "the run's" — the PID-namespace root, the realtime offset,
//! the `--cap-add` grant, the root net/UTS namespaces — is per-container, and a
//! `static` holding it aliases the moment a second container appears in the
//! carrier (`docs/identity-and-scope-domains-embed-census.md`).
//!
//! Phase B1 (this landing) carries IDENTITY only: the typed [`ContainerId`],
//! the [`RunId`] stamp, the [`LaunchContext`] the CLI built from its process
//! environment, the root task key, and an empty [`ClockDomain`]. Nothing here
//! replaces a static yet — B2 moves the pid region and the SysV IPC scope in;
//! B3 moves the realtime offset + vvar epoch, the granted capabilities and the
//! UTS/net namespaces. Every task reaches its container through its
//! `NsProxy`, never through a static.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use camino::Utf8PathBuf;
use carrick_guest_mem::{CurrentMmMemory, MemoryError};

use super::netns::{NetNs, UtsNs};
use super::objects::TaskKey;
use crate::namespace::process::{CapabilitySet, alloc_ns_id, capability_mask_for_names};
use crate::network::model::{HostWireSnapshot, LinuxNetworkModel};
use crate::run_result::RuntimeError;

pub use carrick_hal::ContainerId;

/// Immutable process-cleanup identity for one carrier. A shared carrier can
/// host many container [`RunId`] values, but `scripts/sudo/kill.sh` must always
/// have one stable token that names the host process itself.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CarrierScopeId(String);

impl CarrierScopeId {
    pub fn new(scope: impl Into<String>) -> Result<Self, RuntimeError> {
        let scope = scope.into();
        if scope.is_empty() {
            return Err(RuntimeError::Configuration(
                "carrier cleanup scope cannot be empty".to_owned(),
            ));
        }
        Ok(Self(scope))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Resolve the process-level cleanup identity at the launch boundary.
    /// An operator-supplied id remains byte-for-byte compatible with the
    /// scoped reaper; otherwise cryptographic host entropy prevents two
    /// embedders from accidentally sharing a cleanup target.
    pub fn from_process_env_or_random() -> Result<Self, RuntimeError> {
        if let Some(scope) = std::env::var("CARRICK_RUN_ID")
            .ok()
            .filter(|scope| !scope.is_empty())
        {
            return Self::new(scope);
        }
        let mut entropy = [0_u8; 16];
        getrandom::fill(&mut entropy).map_err(|error| {
            RuntimeError::Configuration(format!(
                "failed to generate carrier cleanup scope: {error}"
            ))
        })?;
        let scope = entropy
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        Self::new(scope)
    }
}

/// The `CARRICK_RUN_ID` stamp: the operator-visible scope every per-run
/// directory, process title and reaper (`scripts/sudo/kill.sh <run-id>`) keys
/// on.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RunId(String);

impl RunId {
    pub fn new(stamp: impl Into<String>) -> Self {
        Self(stamp.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The stamp as ONE filesystem path component: every character outside
    /// `[0-9A-Za-z_-]` becomes `_`. This is the sanitizer
    /// `runtime::kernel_arena_run_scope` (`runtime.rs:723-731`) and
    /// `dispatch::sysv::sysv_run_scope` (`sysv.rs:895-903`) both apply today —
    /// verified byte-identical at `3dc6cc72` — lifted here so B2 (Task 16)
    /// can route the SysV IPC scope through one function without changing a
    /// single path. (`kernel_arena_run_scope` itself is deleted by B2: the
    /// arena becomes an unlinked temp file with no scope path.)
    pub fn scope_component(&self) -> String {
        self.0
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }
}

/// The 64-hex id of an entry in the on-disk lifecycle registry
/// (`crate::container::ContainerState`) — what `CARRICK_CONTAINER_ID` carries
/// for a detached carrier. Distinct from [`ContainerId`], which names the
/// kernel-graph object: a registry entry is what `carrick ps`/`stop`/`rm`
/// address; a foreground run has none.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RegistryContainerId(String);

impl RegistryContainerId {
    /// Accepts only a bare `[0-9A-Za-z_-]+` token (the CWE-22 guard
    /// `crate::container::is_safe_id` enforces before any path join). Refusing
    /// here is fail-closed: the previous readers silently returned `None` for
    /// an unsafe id and let a later `ContainerState::load` fail instead.
    pub fn new(id: impl Into<String>) -> Result<Self, RuntimeError> {
        let id = id.into();
        if !crate::container::is_safe_id(&id) {
            return Err(RuntimeError::Configuration(format!(
                "CARRICK_CONTAINER_ID {id:?} is not a safe registry id"
            )));
        }
        Ok(Self(id))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The one-shot launch ticket a detached carrier presents to
/// `ManagedCarrierControl::start` to prove it is the exact re-exec allowed to
/// become its registry entry's carrier (`CARRICK_LAUNCH_AUTHORIZATION`).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct LaunchAuthorization(String);

impl LaunchAuthorization {
    pub fn new(ticket: impl Into<String>) -> Self {
        Self(ticket.into())
    }

    pub fn ticket(&self) -> &str {
        &self.0
    }
}

/// Everything the runtime used to read from the process environment to know
/// WHICH container it is running, as one typed value the CLI builds and the
/// runtime consumes. An embedding host application builds it with
/// [`LaunchContext::unmanaged`]; the CLI builds it with
/// [`LaunchContext::from_process_env`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchContext {
    /// Kernel-graph identity of the container this run becomes.
    pub container_id: ContainerId,
    /// Host-process cleanup identity. Explicit carriers replace the
    /// constructor default with their immutable scope when reserving a run.
    pub carrier_scope_id: CarrierScopeId,
    /// The run stamp (`CARRICK_RUN_ID`).
    pub run_id: RunId,
    /// An existing overlay to ATTACH instead of extracting the image
    /// (`CARRICK_EXEC_OVERLAY`; a detached carrier's stable scratch).
    pub exec_overlay: Option<Utf8PathBuf>,
    /// The launch ticket for a managed detached carrier
    /// (`CARRICK_LAUNCH_AUTHORIZATION`).
    pub launch_authorization: Option<LaunchAuthorization>,
    /// The lifecycle-registry entry this run is the carrier of
    /// (`CARRICK_CONTAINER_ID`); `None` for a foreground run.
    pub registry_id: Option<RegistryContainerId>,
}

impl LaunchContext {
    /// A run with no registry entry, no overlay to attach and no launch
    /// ticket: the shape of a foreground `carrick run`, of `run-elf`, of an
    /// embedded `PreparedContainer`, and of every in-crate reference-model
    /// kernel. Allocates a fresh [`ContainerId`].
    pub fn unmanaged(run_id: RunId) -> Self {
        let carrier_scope_id = CarrierScopeId(run_id.as_str().to_owned());
        Self {
            container_id: ContainerId::allocate(),
            carrier_scope_id,
            run_id,
            exec_overlay: None,
            launch_authorization: None,
            registry_id: None,
        }
    }

    /// Build an unmanaged launch at the process-identity boundary, preserving
    /// an explicit operator run id and otherwise using the caller's freshly
    /// generated default. Keeping the environment read here prevents embed
    /// preparation and execution code from rediscovering ambient identity.
    pub fn unmanaged_from_process_run_id(default_run_id: RunId) -> Self {
        let run_id = std::env::var("CARRICK_RUN_ID")
            .ok()
            .filter(|stamp| !stamp.is_empty())
            .map(RunId::new)
            .unwrap_or(default_run_id);
        Self::unmanaged(run_id)
    }

    /// The lifecycle-registry id as a `&str`, for the callers that key the
    /// on-disk registry (`container::mark_exited`, `ContainerState::load`).
    pub fn registry_id(&self) -> Option<&str> {
        self.registry_id.as_ref().map(RegistryContainerId::as_str)
    }

    /// Build the context from the CLI's process environment — the one place
    /// the runtime is allowed to read `CARRICK_*` identity: the CLI (or the
    /// detached carrier's `run_detached_carrier`) stamps these before calling
    /// `Runtime::execute`, and everything downstream takes the typed value.
    ///
    /// This SUCCEEDS with no identity environment at all — a foreground run,
    /// `run-elf`, and the in-crate tests get `pid-<carrier pid>` as their run
    /// id and no registry entry. Run-id precedence: `CARRICK_RUN_ID` when set
    /// and non-empty, else `pid-<carrier pid>`. Two deliberate tightenings
    /// over the readers this replaces (`runtime::kernel_arena_run_scope`,
    /// `dispatch::sysv::sysv_run_scope`): an EMPTY `CARRICK_RUN_ID` counts as
    /// absent (the process-title reader already filtered it; the arena reader
    /// would have built a `carrick-kernel//arena` path from it), and the
    /// registry id is never reused as the run id — the CLI stamps both, and
    /// conflating them made `kill.sh <run-id>` and `carrick rm <id>` share a
    /// namespace they do not share.
    ///
    /// The only error is an unsafe `CARRICK_CONTAINER_ID`.
    ///
    /// The `std::process::id` call is `HA-CATALOG-PROCESS-ID` in
    /// `clippy.toml`; it is reviewed in
    /// `scripts/migrate/host-authority-transition-inventory.json` as
    /// `declared_backing` (the run-scoped fallback run id — the same
    /// classification as `kernel_arena_run_scope`'s call, which B2 deletes,
    /// leaving this as the one surviving row), see Step 15.
    pub fn from_process_env() -> Result<Self, RuntimeError> {
        let registry_id = match std::env::var("CARRICK_CONTAINER_ID") {
            Ok(id) => Some(RegistryContainerId::new(id)?),
            Err(_) => None,
        };
        let run_id = std::env::var("CARRICK_RUN_ID")
            .ok()
            .filter(|stamp| !stamp.is_empty())
            .map(RunId::new)
            .unwrap_or_else(|| RunId::new(format!("pid-{}", std::process::id())));
        let exec_overlay = std::env::var("CARRICK_EXEC_OVERLAY")
            .ok()
            .map(Utf8PathBuf::from);
        let launch_authorization = std::env::var("CARRICK_LAUNCH_AUTHORIZATION")
            .ok()
            .map(LaunchAuthorization::new);
        Ok(Self {
            container_id: ContainerId::allocate(),
            carrier_scope_id: CarrierScopeId(run_id.as_str().to_owned()),
            run_id,
            exec_overlay,
            launch_authorization,
            registry_id,
        })
    }
}

/// A signed duration in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SignedDuration(i128);

impl SignedDuration {
    pub const ZERO: Self = Self(0);

    pub const fn from_nanos(nanos: i64) -> Self {
        Self(nanos as i128)
    }

    pub const fn from_nanos_i128(nanos: i128) -> Self {
        Self(nanos)
    }

    pub const fn from_secs(secs: i64) -> Self {
        Self((secs as i128) * 1_000_000_000)
    }

    pub const fn from_millis(millis: i64) -> Self {
        Self((millis as i128) * 1_000_000)
    }

    pub const fn from_micros(micros: i64) -> Self {
        Self((micros as i128) * 1_000)
    }

    pub fn from_std(duration: Duration) -> Self {
        Self(duration.as_nanos() as i128)
    }

    pub const fn as_nanos(&self) -> i128 {
        self.0
    }

    pub const fn as_nanos_i64(&self) -> Option<i64> {
        if self.0 >= i64::MIN as i128 && self.0 <= i64::MAX as i128 {
            Some(self.0 as i64)
        } else {
            None
        }
    }

    pub const fn as_secs(&self) -> i64 {
        (self.0 / 1_000_000_000) as i64
    }

    pub const fn is_positive(&self) -> bool {
        self.0 > 0
    }

    pub const fn is_negative(&self) -> bool {
        self.0 < 0
    }

    pub const fn is_zero(&self) -> bool {
        self.0 == 0
    }
}

impl From<Duration> for SignedDuration {
    fn from(d: Duration) -> Self {
        Self::from_std(d)
    }
}

/// Time control mode for a container domain.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TimeControl {
    /// Real host time (default).
    #[default]
    System,
    /// Wall clock shifted by a fixed signed offset; monotonic advances with host.
    Offset(SignedDuration),
    /// Wall clock frozen at a fixed time; monotonic advances with host.
    Frozen(SystemTime),
    /// Time passes at rational factor `num / den`.
    Scaled {
        base: SystemTime,
        num: u32,
        den: u32,
    },
    /// Strictly incrementing virtual time, reproducible across runs.
    Deterministic { epoch: SystemTime },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TimeError {
    #[error("zero denominator is invalid for scaled time")]
    ZeroDenominator,
    #[error("cannot advance time in mode {0:?}; advance is only supported in Deterministic mode")]
    UnsupportedMode(String),
}

#[derive(Debug, Default)]
struct DeterministicWaiters {
    next_id: u64,
    waiters: std::collections::BTreeMap<u64, DeterministicWaiter>,
}

type DeterministicWakeCallback = Arc<dyn Fn() + Send + Sync + 'static>;

#[derive(Clone)]
struct DeterministicWaiter {
    due_monotonic: Option<Duration>,
    pair: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    callback: Option<DeterministicWakeCallback>,
}

impl std::fmt::Debug for DeterministicWaiter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeterministicWaiter")
            .field("due_monotonic", &self.due_monotonic)
            .field("has_callback", &self.callback.is_some())
            .finish_non_exhaustive()
    }
}

pub type ClockChangeCallback = Arc<dyn Fn() + Send + Sync + 'static>;

#[derive(Default)]
struct ClockChangeState {
    generation: u64,
    next_listener: u64,
    listeners: std::collections::BTreeMap<u64, ClockChangeCallback>,
}

impl std::fmt::Debug for ClockChangeState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClockChangeState")
            .field("generation", &self.generation)
            .field("listeners", &self.listeners.len())
            .finish()
    }
}

/// A versioned subscription to one [`ClockDomain`] change publication.
///
/// Dropping it removes the callback from later publications.  A callback
/// already cloned by an in-flight publication remains possible; consumers use
/// their continuation token to make that late delivery harmless.
#[derive(Debug)]
pub struct ClockChangeSubscription {
    id: u64,
    state: Weak<Mutex<ClockChangeState>>,
}

impl Drop for ClockChangeSubscription {
    fn drop(&mut self) {
        if let Some(state) = self.state.upgrade() {
            state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .listeners
                .remove(&self.id);
        }
    }
}

/// The result of atomically checking a clock-change generation and enrolling.
pub enum ClockChangeEnrollment {
    Ready(u64),
    Subscribed(ClockChangeSubscription),
}

impl std::fmt::Debug for ClockChangeEnrollment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready(generation) => formatter.debug_tuple("Ready").field(generation).finish(),
            Self::Subscribed(_) => formatter.write_str("Subscribed(ClockChangeSubscription)"),
        }
    }
}

/// A deterministic scheduler enrollment owned by a parked continuation.
///
/// Drop removes its exact waiter, so closing/rearming/cancelling a timer cannot
/// leave an obsolete deadline eligible for virtual-time auto-advance.
#[derive(Debug)]
pub struct DeterministicWaiterSubscription {
    id: u64,
    clock: Weak<ClockDomain>,
}

impl Drop for DeterministicWaiterSubscription {
    fn drop(&mut self) {
        if let Some(clock) = self.clock.upgrade() {
            clock.remove_waiter(self.id);
            // Removing an untimed continuation can make the remaining parked
            // timers all timed.  Reconsider immediately so cancellation does
            // not leave deterministic time stopped until an unrelated event.
            clock.maybe_auto_advance();
        }
    }
}

/// Compatibility name for the shared vvar realtime-word computation.
pub use crate::vdso::vvar_realtime_off_ns as vvar_realtime_word;
pub use carrick_time_core::AdjtimexState;

/// The carrier's ring copy of the guest realtime word: the zone word ring
/// `clock_gettime(CLOCK_REALTIME)`, `gettimeofday` and x86 `time` add to the
/// guest counter. The word is carrier-wide and a carrier runs one container,
/// so a carrier binds exactly that container's [`ClockDomain`] once, and the
/// domain re-publishes the word on every change of its realtime offset.
pub struct RingRealtimeWord {
    /// The carrier's delta-free calibration (`unix_ns - counter_ns`).
    host_off_ns: u64,
    publish: Box<dyn Fn(u64) + Send + Sync>,
}

impl RingRealtimeWord {
    pub fn new(host_off_ns: u64, publish: impl Fn(u64) + Send + Sync + 'static) -> Self {
        Self {
            host_off_ns,
            publish: Box::new(publish),
        }
    }
}

impl std::fmt::Debug for RingRealtimeWord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingRealtimeWord")
            .field("host_off_ns", &self.host_off_ns)
            .finish_non_exhaustive()
    }
}

/// The guest realtime offset together with everything that must move with
/// it. The fields are private to this module, so no [`ClockDomain`] path can
/// store an offset without bumping the vvar epoch and re-publishing the
/// carrier's ring realtime word: `GuestRealtime::commit` is the one writer,
/// and it takes the held `clock_changes` state as proof of serialization.
mod guest_realtime {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

    use super::{ClockChangeState, RingRealtimeWord};

    #[derive(Debug)]
    pub(super) struct GuestRealtime {
        /// Guest `CLOCK_REALTIME` minus host realtime, in nanoseconds.
        offset_ns: AtomicI64,
        /// Bumped (Release) on every offset change, AFTER the new delta is
        /// stored, so a reader that observes the new epoch (Acquire) also
        /// observes the new delta. Each Linux MM records the epoch its vvar
        /// word was stamped under and re-stamps itself when it falls behind.
        epoch: AtomicU64,
        /// The carrier's ring realtime word, re-published with every offset
        /// store so the ring never serves a moved clock's old value after
        /// the change returns.
        ring: OnceLock<RingRealtimeWord>,
    }

    impl GuestRealtime {
        pub(super) fn new(initial_offset_ns: i64) -> Self {
            Self {
                offset_ns: AtomicI64::new(initial_offset_ns),
                epoch: AtomicU64::new(0),
                ring: OnceLock::new(),
            }
        }

        pub(super) fn offset_ns(&self) -> i64 {
            self.offset_ns.load(Ordering::SeqCst)
        }

        pub(super) fn epoch(&self) -> u64 {
            self.epoch.load(Ordering::Acquire)
        }

        pub(super) fn ring_host_off_ns(&self) -> Option<u64> {
            self.ring.get().map(|word| word.host_off_ns)
        }

        /// Move the offset to `next(current)`, bump the epoch and re-publish
        /// the bound ring word, all before `changes` is released.
        pub(super) fn commit(
            &self,
            _changes: &mut ClockChangeState,
            next: impl FnOnce(i64) -> i64,
        ) {
            let offset = next(self.offset_ns.load(Ordering::SeqCst));
            self.offset_ns.store(offset, Ordering::SeqCst);
            self.epoch.fetch_add(1, Ordering::Release);
            self.publish_ring(offset);
        }

        /// Bind the carrier's ring word once and publish the current offset.
        pub(super) fn bind_ring(
            &self,
            _changes: &mut ClockChangeState,
            word: RingRealtimeWord,
        ) -> Result<(), RingRealtimeWord> {
            self.ring.set(word)?;
            self.publish_ring(self.offset_ns());
            Ok(())
        }

        fn publish_ring(&self, offset_ns: i64) {
            if let Some(word) = self.ring.get() {
                (word.publish)(crate::vdso::vvar_realtime_off_ns(
                    word.host_off_ns,
                    offset_ns,
                ));
            }
        }
    }
}

/// The container's time authority. Supports standard system time tracking
/// plus embedder-controlled modes (`Offset`, `Frozen`, `Scaled`, and
/// `Deterministic`).
#[derive(Debug)]
pub struct ClockDomain {
    control: TimeControl,
    /// The guest realtime offset, its vvar epoch and the carrier's ring word.
    realtime: guest_realtime::GuestRealtime,
    start_host_instant: Instant,
    virtual_monotonic_ns: AtomicU64,
    /// Publishes virtual-clock progress and guest-controlled realtime steps to
    /// timerfd continuations without a host-time polling loop.
    clock_wait_queue: Arc<crate::kernel::WaitQueue>,
    /// Serializes a clock snapshot with every change publication.  A timer
    /// continuation takes this lock while deriving its deadline and generation;
    /// a concurrent step therefore either precedes that snapshot or produces a
    /// generation mismatch at subscription, never an invisible edge.
    clock_changes: Arc<Mutex<ClockChangeState>>,
    waiters: Arc<Mutex<DeterministicWaiters>>,
    adjtimex: Mutex<AdjtimexState>,
}

impl Default for ClockDomain {
    fn default() -> Self {
        Self::new(TimeControl::System)
    }
}

impl ClockDomain {
    /// Create a new clock domain with the given `TimeControl`.
    pub fn new(control: TimeControl) -> Self {
        let initial_offset_ns = match &control {
            TimeControl::Offset(delta) => delta.as_nanos_i64().unwrap_or(0),
            _ => 0,
        };
        Self {
            control,
            realtime: guest_realtime::GuestRealtime::new(initial_offset_ns),
            start_host_instant: Instant::now(),
            virtual_monotonic_ns: AtomicU64::new(0),
            clock_wait_queue: Arc::new(crate::kernel::WaitQueue::new()),
            clock_changes: Arc::new(Mutex::new(ClockChangeState {
                generation: 0,
                next_listener: 1,
                listeners: std::collections::BTreeMap::new(),
            })),
            waiters: Arc::new(Mutex::new(DeterministicWaiters::default())),
            adjtimex: Mutex::new(AdjtimexState::default()),
        }
    }

    /// Construct a standard `System` clock domain (real host time).
    pub fn system() -> Self {
        Self::new(TimeControl::System)
    }

    /// Construct an `Offset` clock domain with a fixed wall-clock delta.
    pub fn offset(delta: SignedDuration) -> Self {
        Self::new(TimeControl::Offset(delta))
    }

    /// Construct a `Frozen` clock domain pinned at `base`.
    pub fn frozen(base: SystemTime) -> Self {
        Self::new(TimeControl::Frozen(base))
    }

    /// Construct a `Scaled` clock domain with rational speedup factor `num / den`.
    pub fn scaled(base: SystemTime, num: u32, den: u32) -> Result<Self, TimeError> {
        if den == 0 {
            return Err(TimeError::ZeroDenominator);
        }
        Ok(Self::new(TimeControl::Scaled { base, num, den }))
    }

    /// Construct a `Deterministic` clock domain with `epoch` virtual base.
    pub fn deterministic(epoch: SystemTime) -> Self {
        Self::new(TimeControl::Deterministic { epoch })
    }

    /// The time control mode of this domain.
    pub fn control(&self) -> &TimeControl {
        &self.control
    }

    /// Whether this clock domain is controlled by an embedder (not live System time).
    pub fn is_controlled(&self) -> bool {
        !matches!(self.control, TimeControl::System)
    }

    /// Whether realtime is frozen.
    pub fn is_frozen(&self) -> bool {
        matches!(self.control, TimeControl::Frozen(_))
    }

    /// Whether time is scaled rationally.
    pub fn is_scaled(&self) -> bool {
        matches!(self.control, TimeControl::Scaled { .. })
    }

    /// Whether virtual time is deterministic.
    pub fn is_deterministic(&self) -> bool {
        matches!(self.control, TimeControl::Deterministic { .. })
    }

    /// Guest `CLOCK_REALTIME` minus host realtime, in nanoseconds.
    pub fn realtime_offset_ns(&self) -> i64 {
        match &self.control {
            TimeControl::Offset(delta) => delta.as_nanos_i64().unwrap_or(0),
            _ => self.realtime.offset_ns(),
        }
    }

    /// The domain's generation counter; bumped on every offset change.
    pub fn epoch(&self) -> u64 {
        self.realtime.epoch()
    }

    pub fn wait_queue(&self) -> Arc<crate::kernel::WaitQueue> {
        Arc::clone(&self.clock_wait_queue)
    }

    /// Run `snapshot` while excluding a clock mutation and return the exact
    /// generation that describes the values it observed.
    ///
    /// Timerfd uses this to bind its derived deadline to an enrollment
    /// generation.  Taking a generation after deriving a deadline is not
    /// enough: a realtime step could otherwise land between those operations
    /// and make the old deadline look current forever.
    pub(crate) fn with_clock_change_snapshot<T>(&self, snapshot: impl FnOnce() -> T) -> (u64, T) {
        let state = self
            .clock_changes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let value = snapshot();
        (state.generation, value)
    }

    /// Atomically compare a snapshot generation and install a callback for the
    /// next clock change.  `Ready` means the caller must re-drive its operation
    /// instead of parking on a stale deadline.
    pub(crate) fn subscribe_clock_change(
        &self,
        expected_generation: u64,
        callback: ClockChangeCallback,
    ) -> ClockChangeEnrollment {
        let mut state = self
            .clock_changes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.generation != expected_generation {
            return ClockChangeEnrollment::Ready(state.generation);
        }
        let id = state.next_listener;
        state.next_listener = state.next_listener.wrapping_add(1);
        if id == 0 {
            return ClockChangeEnrollment::Ready(state.generation);
        }
        state.listeners.insert(id, callback);
        ClockChangeEnrollment::Subscribed(ClockChangeSubscription {
            id,
            state: Arc::downgrade(&self.clock_changes),
        })
    }

    fn begin_clock_change(
        &self,
        change: impl FnOnce(&mut ClockChangeState),
    ) -> Vec<ClockChangeCallback> {
        let mut state = self
            .clock_changes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        change(&mut state);
        state.generation = state.generation.wrapping_add(1);
        state.listeners.values().cloned().collect()
    }

    fn finish_clock_change(&self, callbacks: Vec<ClockChangeCallback>) {
        // Neither the version-listener mutex nor a deterministic-waiter mutex
        // is held here.  A callback may cancel its continuation, drop this
        // subscription, or install another timer without lock inversion.
        self.clock_wait_queue.wake_all();
        for callback in callbacks {
            callback();
        }
    }

    /// Attempt to set the guest realtime offset. Returns EPERM if embedder time control is active.
    pub fn try_set_realtime_offset_ns(&self, delta_ns: i64) -> Result<(), carrick_abi::LinuxErrno> {
        if self.is_controlled() {
            return Err(carrick_abi::LINUX_EPERM);
        }
        let callbacks = self.begin_clock_change(|changes| {
            self.realtime.commit(changes, |_| delta_ns);
        });
        self.finish_clock_change(callbacks);
        Ok(())
    }

    pub fn set_realtime_offset_ns(&self, delta_ns: i64) {
        let _ = self.try_set_realtime_offset_ns(delta_ns);
    }

    /// Step the guest realtime offset by `step_ns`.
    /// Returns `EPERM` if embedder time control is active.
    pub fn try_step_realtime_offset_ns(&self, step_ns: i64) -> Result<(), carrick_abi::LinuxErrno> {
        if self.is_controlled() {
            return Err(carrick_abi::LINUX_EPERM);
        }
        // Every offset writer holds clock_changes, so a step is one bounded
        // read-modify-write rather than a compare/exchange retry loop.
        let callbacks = self.begin_clock_change(|changes| {
            self.realtime
                .commit(changes, |current| current.saturating_add(step_ns));
        });
        self.finish_clock_change(callbacks);
        Ok(())
    }

    /// The current `adjtimex(2)` discipline state for this domain.
    pub fn adjtimex_state(&self) -> AdjtimexState {
        self.adjtimex
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Execute one validated discipline request against this clock authority.
    ///
    /// The caller prepares guest output before a modifying request. A preflight
    /// validation may reject before preparation, but its derived step must not
    /// be reused: concurrent requests can change the implicit SETOFFSET units.
    /// Lock order is clock changes, then discipline. No user-memory operation
    /// runs under either lock, and notifications run after both are released.
    pub fn apply_timex(
        &self,
        request: &carrick_time_core::TimexRequest<'_>,
        output: &mut carrick_abi::LinuxTimex,
    ) -> Result<i64, carrick_abi::LinuxErrno> {
        let mut changes = self
            .clock_changes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut discipline = self.adjtimex.lock().unwrap_or_else(|p| p.into_inner());
        let step = request
            .realtime_step(|| carrick_abi::LinuxTimexStatus::from_bits_retain(discipline.status))?;
        if step.is_some() && self.is_controlled() {
            return Err(carrick_abi::LINUX_EPERM);
        }
        if let Some(delta) = step {
            // All offset writers hold clock_changes, so this is one bounded
            // update rather than a compare/exchange retry loop.
            self.realtime
                .commit(&mut changes, |current| current.saturating_add(delta));
        }
        request.apply_fields(&mut discipline);
        let value = request.write_reply(&discipline, self.realtime_now(), output);
        let callbacks = step.map(|_| {
            changes.generation = changes.generation.wrapping_add(1);
            changes.listeners.values().cloned().collect()
        });
        drop(discipline);
        drop(changes);
        if let Some(callbacks) = callbacks {
            self.finish_clock_change(callbacks);
        }
        Ok(value)
    }

    /// CLOCK_REALTIME before this domain's offset: `uptime + vvar base` when
    /// the VMM has calibrated the vvar (so the syscall path and the vDSO agree
    /// to the nanosecond, clock_gettime04), else a live wall-clock read.
    pub fn realtime_base_now(&self) -> Duration {
        #[cfg(not(target_os = "linux"))]
        {
            if let Some(off_ns) = crate::vdso::realtime_off_ns()
                && let Some(uptime) =
                    crate::dispatch::host_clock_duration(carrick_portable::CLOCK_UPTIME_RAW)
            {
                return Duration::from_nanos((uptime.as_nanos() as u64).wrapping_add(off_ns));
            }
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
    }

    /// Snapshot the creator-domain transformation. This is ordinary Rust
    /// policy, not a published ring clock record. Timer owners capture it
    /// under `with_clock_change_snapshot` before deriving a wait plan.
    pub(crate) fn timer_clock_view(&self) -> carrick_timer_core::timerfd::clock::ClockView {
        use carrick_timer_core::timerfd::clock::ClockView;
        let since_epoch =
            |base: &SystemTime| base.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
        match &self.control {
            TimeControl::System | TimeControl::Offset(_) => {
                ClockView::native_sources(self.realtime_offset_ns())
            }
            TimeControl::Frozen(base) => ClockView::frozen(since_epoch(base)),
            TimeControl::Scaled { base, num, den } => {
                ClockView::scaled(since_epoch(base), *num, *den)
            }
            TimeControl::Deterministic { epoch } => ClockView::deterministic(
                since_epoch(epoch),
                Duration::from_nanos(self.virtual_monotonic_ns.load(Ordering::SeqCst)),
            ),
        }
    }

    pub(crate) fn sample_timer_host_clock(
        &self,
        clock: carrick_timer_core::timerfd::clock::HostClock,
    ) -> Duration {
        use carrick_timer_core::timerfd::clock::HostClock;
        match clock {
            HostClock::Realtime => self.realtime_base_now(),
            HostClock::Monotonic => crate::dispatch::monotonic_duration(),
            HostClock::Boottime => crate::dispatch::boottime_duration(),
            HostClock::Elapsed => self.start_host_instant.elapsed(),
        }
    }

    /// CLOCK_REALTIME as this container sees it.
    pub fn realtime_now(&self) -> Duration {
        self.timer_clock_view().now(
            carrick_timer_core::timerfd::clock::Clock::Realtime,
            |clock| self.sample_timer_host_clock(clock),
        )
    }

    /// CLOCK_MONOTONIC as this container sees it.
    pub fn monotonic_now(&self) -> Duration {
        self.timer_clock_view().now(
            carrick_timer_core::timerfd::clock::Clock::Monotonic,
            |clock| self.sample_timer_host_clock(clock),
        )
    }

    /// CLOCK_BOOTTIME as this container sees it.
    pub fn boottime_now(&self) -> Duration {
        self.timer_clock_view().now(
            carrick_timer_core::timerfd::clock::Clock::Boottime,
            |clock| self.sample_timer_host_clock(clock),
        )
    }

    /// Scale a guest timeout into the duration to wait on the host.
    pub fn scale_timeout(&self, timeout: Duration) -> Duration {
        self.timer_clock_view().scale_timeout(timeout)
    }

    /// Advance virtual time in Deterministic mode by `delta`.
    pub fn advance(&self, delta: Duration) -> Result<(), TimeError> {
        if !self.is_deterministic() {
            return Err(TimeError::UnsupportedMode(format!("{:?}", self.control)));
        }
        let mut old_ns = 0;
        let callbacks = self.begin_clock_change(|_| {
            old_ns = self
                .virtual_monotonic_ns
                .fetch_add(delta.as_nanos() as u64, Ordering::SeqCst);
        });
        let new_now = Duration::from_nanos(old_ns.saturating_add(delta.as_nanos() as u64));
        let timer_callbacks = self.wake_due_waiters(new_now);
        self.finish_clock_change(callbacks);
        for callback in timer_callbacks {
            callback();
        }
        Ok(())
    }

    /// The base epoch duration for Deterministic mode.
    pub fn realtime_epoch_duration(&self) -> Duration {
        match &self.control {
            TimeControl::Deterministic { epoch } => {
                epoch.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO)
            }
            _ => Duration::ZERO,
        }
    }

    /// Enroll a waiter on the virtual scheduler in Deterministic mode.
    pub fn enroll_waiter(&self, due_monotonic: Option<Duration>) -> u64 {
        let mut state = self
            .waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let id = state.next_id;
        state.next_id += 1;
        state.waiters.insert(
            id,
            DeterministicWaiter {
                due_monotonic,
                pair: Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new())),
                callback: None,
            },
        );
        id
    }

    /// Enroll a timer continuation in the deterministic scheduler.
    ///
    /// The returned guard owns precisely this due time.  It is deliberately
    /// separate from the synchronous `wait_virtual` id API: continuation
    /// cancellation must remove the waiter without blocking an executor.
    pub(crate) fn enroll_deterministic_waiter(
        self: &Arc<Self>,
        due_monotonic: Option<Duration>,
        callback: impl Fn() + Send + Sync + 'static,
    ) -> Option<DeterministicWaiterSubscription> {
        if !self.is_deterministic() {
            return None;
        }
        let id = {
            let mut state = self
                .waiters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let id = state.next_id;
            state.next_id += 1;
            state.waiters.insert(
                id,
                DeterministicWaiter {
                    due_monotonic,
                    pair: Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new())),
                    callback: Some(Arc::new(callback)),
                },
            );
            id
        };
        let subscription = DeterministicWaiterSubscription {
            id,
            clock: Arc::downgrade(self),
        };
        self.maybe_auto_advance();
        Some(subscription)
    }

    /// Remove an enrolled waiter from the virtual scheduler.
    pub fn remove_waiter(&self, id: u64) {
        let mut state = self
            .waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.waiters.remove(&id);
    }

    fn wake_due_waiters(&self, current_time: Duration) -> Vec<DeterministicWakeCallback> {
        let state = self
            .waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut callbacks = Vec::new();
        for waiter in state.waiters.values() {
            if let Some(due) = waiter.due_monotonic {
                if due <= current_time {
                    let (lock, cvar) = &*waiter.pair;
                    let mut done = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    if !*done {
                        *done = true;
                        cvar.notify_all();
                        if let Some(callback) = &waiter.callback {
                            callbacks.push(Arc::clone(callback));
                        }
                    }
                }
            }
        }
        callbacks
    }

    /// In Deterministic mode, wait on the virtual clock until due time or host deadline.
    pub fn wait_virtual(&self, waiter_id: u64, host_deadline: Option<Instant>) -> bool {
        let pair = {
            let state = self
                .waiters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(w) = state.waiters.get(&waiter_id) else {
                return true;
            };
            Arc::clone(&w.pair)
        };

        self.maybe_auto_advance();

        let (lock, cvar) = &*pair;
        let mut done = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        while !*done {
            if let Some(dl) = host_deadline {
                let now = Instant::now();
                if now >= dl {
                    return false;
                }
                let rem = dl - now;
                let (g, res) = cvar
                    .wait_timeout(done, rem)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                done = g;
                if res.timed_out() {
                    break;
                }
            } else {
                done = cvar
                    .wait(done)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }
        *done
    }

    /// Delay execution by `duration` using the container's clock domain.
    ///
    /// Under `Deterministic` mode this enrolls a due time on the virtual clock,
    /// triggering virtual time auto-advance when all tasks are blocked. Under
    /// `Scaled` mode the timeout is scaled by the rational factor. Never issues
    /// a bare host `thread::sleep` that would block the carrier.
    pub fn delay(&self, duration: Duration) {
        if duration.is_zero() {
            return;
        }
        let due = self.monotonic_now().saturating_add(duration);
        let waiter_id = self.enroll_waiter(Some(due));
        if self.is_deterministic() {
            self.wait_virtual(waiter_id, None);
        } else {
            let scaled = self.scale_timeout(duration);
            let pair = (std::sync::Mutex::new(false), std::sync::Condvar::new());
            let (lock, cvar) = &pair;
            let done = lock.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cvar.wait_timeout(done, scaled);
        }
        self.remove_waiter(waiter_id);
    }

    /// Auto-advance virtual time if all enrolled waiters have a due deadline.
    pub fn maybe_auto_advance(&self) {
        if !self.is_deterministic() {
            return;
        }
        let (clock_callbacks, timer_callbacks) = {
            // The version lock comes before the scheduler lock everywhere in
            // this method.  A timer plan holds timer.inner then takes this
            // lock, while clock mutation never takes timer.inner, so a plan
            // sees either side of the virtual-time update as one snapshot.
            let mut changes = self
                .clock_changes
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let state = self
                .waiters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut min_due: Option<Duration> = None;
            let mut all_timed = true;
            let mut active_count = 0;
            for waiter in state.waiters.values() {
                let (lock, _) = &*waiter.pair;
                if *lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) {
                    continue;
                }
                active_count += 1;
                match waiter.due_monotonic {
                    Some(due) => min_due = Some(min_due.map_or(due, |earliest| earliest.min(due))),
                    None => all_timed = false,
                }
            }
            if !all_timed || active_count == 0 {
                return;
            }
            let current = Duration::from_nanos(self.virtual_monotonic_ns.load(Ordering::SeqCst));
            let Some(due) = min_due else {
                return;
            };
            let target = current.max(due);
            let advanced = target > current;
            if advanced {
                self.virtual_monotonic_ns
                    .store(target.as_nanos() as u64, Ordering::SeqCst);
                changes.generation = changes.generation.wrapping_add(1);
            }

            let mut timer_callbacks = Vec::new();
            for waiter in state.waiters.values() {
                if waiter
                    .due_monotonic
                    .is_some_and(|waiter_due| waiter_due <= target)
                {
                    let (lock, cvar) = &*waiter.pair;
                    let mut done = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    if !*done {
                        *done = true;
                        cvar.notify_all();
                        if let Some(callback) = &waiter.callback {
                            timer_callbacks.push(Arc::clone(callback));
                        }
                    }
                }
            }
            let clock_callbacks = advanced.then(|| changes.listeners.values().cloned().collect());
            (clock_callbacks, timer_callbacks)
        };
        if let Some(clock_callbacks) = clock_callbacks {
            self.finish_clock_change(clock_callbacks);
        }
        for callback in timer_callbacks {
            callback();
        }
    }

    /// The vvar realtime word this domain wants published, or `None` before
    /// the VMM has calibrated the base (no vDSO in this lane / unit tests).
    /// A bound carrier's own calibration wins over the process-wide one.
    pub fn vvar_realtime_off_ns(&self) -> Option<u64> {
        self.realtime
            .ring_host_off_ns()
            .or_else(crate::vdso::realtime_off_ns)
            .map(|base| crate::vdso::vvar_realtime_off_ns(base, self.realtime_offset_ns()))
    }

    /// Bind the carrier's ring realtime word to this domain and publish the
    /// current offset into it. Every later offset change re-publishes it
    /// before the change returns. A second binding is refused: the word
    /// serves one container.
    pub fn bind_ring_realtime(&self, word: RingRealtimeWord) -> Result<(), RingRealtimeWord> {
        let mut changes = self
            .clock_changes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.realtime.bind_ring(&mut changes, word)
    }

    /// Publish this domain's realtime word into the calling process's vvar
    /// page so the userspace vDSO fast path and the syscall path agree. The
    /// vvar is guest-read-only, hence the carrick-internal unchecked writer.
    pub fn publish_vvar_realtime_offset(
        &self,
        memory: &mut impl CurrentMmMemory,
    ) -> Result<(), MemoryError> {
        let Some(word) = self.vvar_realtime_off_ns() else {
            return Ok(());
        };
        match memory.write_bytes_unchecked(
            crate::vdso::LINUX_VVAR_BASE + crate::vdso::VVAR_OFF_REALTIME_OFF_NS as u64,
            &word.to_le_bytes(),
        ) {
            Ok(()) | Err(MemoryError::OutOfBounds { .. }) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

/// One container on the kernel graph.
///
/// Reached from a task through its `NsProxy` (`Task::container`) and from a
/// syscall through `KernelContext::container`. The kernel owns the table of
/// live containers (`Kernel::container`, `Kernel::create_container`); the
/// caller that builds one (`Runtime::execute`, later `Runtime::prepare`)
/// wraps it in an `Arc` and hands that same `Arc` to the dispatcher, the root
/// bootstrap and the kernel table.
#[derive(Debug)]
pub struct Container {
    id: ContainerId,
    launch: LaunchContext,
    /// Launch-owned terminal authority survives adapter-to-carrier handoff.
    tty_registry: Arc<super::tty::TtyRegistry>,
    /// Initial network and UTS namespaces for this container. Each task's
    /// `NsProxy` clones these exact Arcs at publication; a later container can
    /// therefore never rename or republish an already-running sibling.
    net_ns: Arc<NetNs>,
    uts_ns: Arc<UtsNs>,
    /// The task that is this container's PID-namespace init. Published once,
    /// by the bootstrap that creates the root task. B2 adds the pid-namespace
    /// REGION (`pid_ns`) beside it; the two are different domains (a task key
    /// versus an arena slot) and both stay.
    pid_root: Mutex<Option<TaskKey>>,
    /// The PID namespace root's region (`None` = the container shares the
    /// host pid namespace, `PidMode::Host`). Installed once by
    /// `Runtime::execute` before the root task boots; every task reaches it
    /// through `Task::pid_ns_region`. `Container::retire` (Task 23) retires
    /// the namespace's members and releases its arena slot through
    /// `NsSharedRegion::retire`; dropping the last `Arc` is the safety net.
    pid_ns: OnceLock<Arc<crate::namespace::pid::NsSharedRegion>>,
    kernel: Mutex<Option<std::sync::Weak<super::Kernel>>>,
    clock: Arc<ClockDomain>,
    budget: Option<Arc<crate::observe::ResourceBudget>>,
    /// The capability set every process of this container starts from: the
    /// Docker default raised by the launch-time `--cap-add` grant. A launch
    /// constant — set once through `with_launch_capabilities` before the
    /// root task is bootstrapped, then read-only; forks copy it per task.
    granted_caps: CapabilitySet,
    generation: u64,
    /// Admission closes before retirement starts driving task exits. This is
    /// distinct from `retired`: a failed settlement remains closed and may be
    /// retried, but must never admit a new fork into the retiring container.
    retirement_started: AtomicBool,
    retired: Arc<AtomicBool>,
}

impl Container {
    /// Build a container from its launch identity. `pub(crate)`: the
    /// runtime's entry points (`execute.rs`, `hvpatch::initialize_root_process`,
    /// later `prepare.rs`) construct it; embedders go through `LaunchContext`.
    pub fn new(launch: LaunchContext) -> Self {
        let hostname = super::netns::default_nodename();
        Self::new_with_namespaces(
            launch,
            LinuxNetworkModel::host_mirror(&HostWireSnapshot::probe()),
            hostname,
        )
    }

    /// Build directly from already-resolved launch namespaces. Preparation
    /// uses this path so a bridge/none container does not probe and allocate a
    /// discarded host-mirror model before installing its final model.
    pub fn new_with_namespaces(
        launch: LaunchContext,
        network: LinuxNetworkModel,
        hostname: impl Into<String>,
    ) -> Self {
        Self {
            id: launch.container_id,
            tty_registry: Arc::new(super::tty::TtyRegistry::default()),
            launch,
            net_ns: Arc::new(NetNs::from_model(alloc_ns_id(), network)),
            uts_ns: Arc::new(UtsNs::new(alloc_ns_id(), hostname.into())),
            pid_root: Mutex::new(None),
            pid_ns: OnceLock::new(),
            kernel: Mutex::new(None),
            clock: Arc::new(ClockDomain::default()),
            budget: None,
            granted_caps: CapabilitySet::docker_default(),
            generation: 1,
            retirement_started: AtomicBool::new(false),
            retired: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Replace this unpublished container's initial network view with the
    /// final launch model. Builder-only so publication cannot change a live
    /// task's namespace by swapping the container field underneath it.
    #[cfg(test)]
    pub(crate) fn with_network_model(mut self, model: LinuxNetworkModel) -> Self {
        self.net_ns = Arc::new(NetNs::from_model(alloc_ns_id(), model));
        self
    }

    /// Replace this unpublished container's initial UTS nodename.
    #[cfg(test)]
    pub(crate) fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        self.uts_ns = Arc::new(UtsNs::new(alloc_ns_id(), hostname));
        self
    }

    pub(crate) fn net_ns(&self) -> &Arc<NetNs> {
        &self.net_ns
    }

    pub fn uts_ns(&self) -> &Arc<UtsNs> {
        &self.uts_ns
    }

    /// Attach a resource budget quota and counter set to the container.
    pub fn with_resource_budget(mut self, budget: Arc<crate::observe::ResourceBudget>) -> Self {
        self.budget = Some(budget);
        self
    }

    /// The container's resource budget, if configured.
    pub fn budget(&self) -> Option<&Arc<crate::observe::ResourceBudget>> {
        self.budget.as_ref()
    }

    /// Record the launch-time `--cap-add` grant. Unknown names are logged and
    /// ignored, exactly as the dispatcher did when the grant was a static.
    pub fn with_launch_capabilities(mut self, cap_add: &[String]) -> Self {
        let (granted, unknown) = capability_mask_for_names(cap_add);
        for name in &unknown {
            tracing::warn!(capability = %name, "ignoring unknown --cap-add name");
        }
        self.granted_caps = CapabilitySet::docker_default_with_grants(granted);
        self
    }

    /// The set this container's root task boots with (and every descendant
    /// inherits by fork copy until it changes its own).
    pub fn granted_caps(&self) -> CapabilitySet {
        self.granted_caps
    }

    /// Configure time control for the container.
    pub fn with_time_control(mut self, control: TimeControl) -> Self {
        self.clock = Arc::new(ClockDomain::new(control));
        self
    }

    /// Attach an explicit [`ClockDomain`] to the container.
    pub fn with_clock(mut self, clock: Arc<ClockDomain>) -> Self {
        self.clock = clock;
        self
    }

    /// The container every in-crate reference-model kernel and the
    /// `"hvpatch-test-root"` / `"adapter-root"` bootstraps boot into: an
    /// unmanaged launch with a fixed stamp. Returned un-`Arc`'d so builders
    /// can chain further defaults (B3 adds `with_launch_capabilities`).
    pub fn for_reference_model() -> Self {
        Self::new(LaunchContext::unmanaged(RunId::new("reference-model")))
    }

    /// Build the reference-model container around an already-resolved network
    /// view. Unlike [`Self::for_reference_model`], this does not probe the host
    /// network only to discard that model immediately.
    pub(crate) fn for_reference_model_with_network(network: LinuxNetworkModel) -> Self {
        let hostname = super::netns::default_nodename();
        Self::new_with_namespaces(
            LaunchContext::unmanaged(RunId::new("reference-model")),
            network,
            hostname,
        )
    }

    /// Install the container's PID namespace region. Exactly once, before any
    /// task of the container runs; a second install is refused and hands the
    /// region back so the caller cannot silently leak a claimed slot.
    pub fn install_pid_ns(
        &self,
        region: Arc<crate::namespace::pid::NsSharedRegion>,
    ) -> Result<(), Arc<crate::namespace::pid::NsSharedRegion>> {
        let root = self
            .pid_root
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(key) = *root {
            if let Ok(pid) = u32::try_from(key.id.raw())
                && !region.set_kernel_init(pid)
            {
                return Err(region);
            }
        }
        let result = self.pid_ns.set(region);
        drop(root);
        result
    }

    /// Give this container its own PID namespace (`PidMode::Private`, the
    /// `carrick run` default): claim a region in the carrier's kernel arena
    /// and install it, so the root task that boots here is PID 1. Before
    /// any task of the container runs.
    pub fn install_private_pid_ns(&self) -> Result<(), crate::run_result::RuntimeError> {
        let region = crate::namespace::pid::NsSharedRegion::allocate(
            carrick_kernel_arena::arena::KernelArena::global(),
        )
        .map_err(|e| {
            crate::run_result::RuntimeError::Configuration(format!(
                "all 64 arena PID namespace slots are claimed: {e:?}"
            ))
        })?;
        self.install_pid_ns(region).map_err(|_| {
            crate::run_result::RuntimeError::Configuration("pid namespace already installed".into())
        })
    }

    /// The container's PID namespace region, `None` under `PidMode::Host`.
    pub fn pid_region(&self) -> Option<Arc<crate::namespace::pid::NsSharedRegion>> {
        self.pid_ns.get().cloned()
    }

    pub fn id(&self) -> ContainerId {
        self.id
    }

    pub fn run_id(&self) -> &RunId {
        &self.launch.run_id
    }

    pub fn tty_registry(&self) -> &Arc<super::tty::TtyRegistry> {
        &self.tty_registry
    }

    pub fn launch(&self) -> &LaunchContext {
        &self.launch
    }

    /// The container's init task, once bootstrapped.
    pub fn pid_root(&self) -> Option<TaskKey> {
        *self
            .pid_root
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Reserve the namespace membership needed by a root publication while
    /// the kernel graph remains unpublished. The prepared-root guard removes
    /// this exact member on every abort path.
    pub(super) fn prepare_pid_root(
        &self,
        key: TaskKey,
        identities: &super::IdRegistry,
    ) -> Result<Option<crate::namespace::pid::PreparedNamespaceIdentity>, super::KernelError> {
        if self.pid_root().is_some() {
            return Err(super::KernelError::ContainerRootAlreadyPublished(self.id));
        }
        let Some(region) = self.pid_region() else {
            identities.bind_visible_domain(
                key.id,
                carrick_sched_core::process::identity_allocator::VisibleNamespace::unmapped(),
            )?;
            return Ok(None);
        };
        let pid = u32::try_from(key.id.raw())
            .map_err(|_| super::KernelError::PidNamespaceMembership(self.id))?;
        region
            .reserve_init_identity(identities, pid)?
            .map(Some)
            .ok_or(super::KernelError::PidNamespaceMembership(self.id))
    }

    pub(super) fn rollback_prepared_pid_root(&self, key: TaskKey) {
        if self.pid_root() != Some(key)
            && let Some(region) = self.pid_region()
            && let Ok(pid) = u32::try_from(key.id.raw())
        {
            region.rollback_kernel_init(pid);
        }
    }

    /// Publish the init task. A container has exactly one; a second
    /// publication is a graph error, never a silent overwrite.
    pub(super) fn publish_pid_root(
        &self,
        key: TaskKey,
        prepared_identity: Option<crate::namespace::pid::PreparedNamespaceIdentity>,
    ) -> Result<(), super::KernelError> {
        let mut publication = self
            .pid_root
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if publication.is_some() {
            return Err(super::KernelError::ContainerRootAlreadyPublished(self.id));
        }
        if prepared_identity.is_some_and(|identity| !identity.commit()) {
            return Err(super::KernelError::PidNamespaceMembership(self.id));
        }
        *publication = Some(key);
        Ok(())
    }

    pub fn rollback_pid_root(&self, key: TaskKey) {
        let mut root = self
            .pid_root
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *root == Some(key) {
            *root = None;
            if let Some(region) = self.pid_region() {
                let _ = region.retire();
            }
        }
    }

    pub(super) fn bind_kernel(&self, kernel: &Arc<super::Kernel>) {
        *self
            .kernel
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::downgrade(kernel));
    }

    pub fn clock(&self) -> &Arc<ClockDomain> {
        &self.clock
    }

    /// The execution and lifecycle generation of this container.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether this container has completed execution and been retired.
    pub fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    /// Whether task-creation admission remains open for this container.
    pub(super) fn accepts_new_tasks(&self) -> bool {
        !self.retirement_started.load(Ordering::Acquire)
    }

    /// Close task-creation admission. Idempotent so a partially settled
    /// retirement can safely be retried without reopening the container.
    pub(super) fn begin_retirement(&self) {
        self.retirement_started.store(true, Ordering::Release);
    }

    pub(super) fn mark_retired(&self) {
        self.retired.store(true, Ordering::Release);
    }

    /// A shared token observing this container's retirement status.
    pub fn retirement_token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.retired)
    }

    /// Retire this container after its run loop returned. Precondition: the
    /// run loop joined every executor of this container (`join_hvpatch_process_threads`
    /// and `take_process_terminal` in `threaded_loop::run_threaded_loop_inner`),
    /// so no task of this pid namespace can still be running. Releases the pid
    /// region back to the carrier arena.
    pub fn retire(
        self: std::sync::Arc<Self>,
    ) -> Result<super::control::ContainerTeardown, crate::run_result::RuntimeError> {
        let kernel = self
            .kernel
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .and_then(std::sync::Weak::upgrade);
        match kernel {
            Some(kernel) => kernel
                .retire_container_root(self.id(), None)
                .map_err(|error| crate::run_result::RuntimeError::Configuration(error.to_string())),
            None => {
                self.retired.store(true, Ordering::Release);
                let id = self.id();
                let pid_region_released = self
                    .pid_region()
                    .map(|region| region.retire())
                    .unwrap_or(false);
                Ok(super::control::ContainerTeardown {
                    id,
                    carrier_scope_id: self.launch.carrier_scope_id.clone(),
                    run_id: self.launch.run_id.clone(),
                    tasks_reaped: 0,
                    mounts_dropped: 0,
                    pid_region_released,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_ids_are_unique_and_never_a_host_pid() {
        let a = ContainerId::allocate();
        let b = ContainerId::allocate();
        assert_ne!(a, b);
        assert!(b.raw() > a.raw());
    }

    #[test]
    fn run_id_scope_component_matches_the_arena_sanitizer() {
        assert_eq!(RunId::new("abc-123_x").scope_component(), "abc-123_x");
        assert_eq!(RunId::new("a b/c:d").scope_component(), "a_b_c_d");
    }

    #[test]
    fn registry_id_refuses_path_traversal() {
        assert!(RegistryContainerId::new("../../etc").is_err());
        assert!(RegistryContainerId::new("").is_err());
        assert_eq!(
            RegistryContainerId::new("deadbeef")
                .expect("safe id")
                .as_str(),
            "deadbeef"
        );
    }

    #[test]
    fn unmanaged_context_has_no_registry_identity() {
        let launch = LaunchContext::unmanaged(RunId::new("r"));
        assert_eq!(launch.run_id.as_str(), "r");
        assert!(launch.registry_id.is_none());
        assert_eq!(launch.registry_id(), None);
        assert!(launch.exec_overlay.is_none());
        assert!(launch.launch_authorization.is_none());
    }

    #[test]
    fn reference_model_container_is_unmanaged_and_fresh() {
        let a = Container::for_reference_model();
        let b = Container::for_reference_model();
        assert_ne!(a.id(), b.id());
        assert!(a.launch().registry_id.is_none());
        assert_eq!(a.clock().realtime_offset_ns(), 0);
    }

    #[test]
    fn a_container_publishes_its_init_exactly_once() {
        let container = Container::new(LaunchContext::unmanaged(RunId::new("once")));
        assert_eq!(container.pid_root(), None);
        let key = TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(77).expect("task id"),
            serial: crate::kernel::ObjectIdRegistry::new()
                .task_serial()
                .expect("serial"),
        };
        container
            .publish_pid_root(key, None)
            .expect("first publication");
        assert_eq!(container.pid_root(), Some(key));
        assert!(matches!(
            container.publish_pid_root(key, None),
            Err(super::super::KernelError::ContainerRootAlreadyPublished(id)) if id == container.id()
        ));
    }

    /// The env tests write the process environment, so they take one lock
    /// even though `just test` already runs this crate serially.
    mod serial_host {
        use super::*;

        static ENV_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

        fn with_env<T>(vars: &[(&str, Option<&str>)], body: impl FnOnce() -> T) -> T {
            let _guard = ENV_LOCK.lock();
            let saved: Vec<(String, Option<String>)> = vars
                .iter()
                .map(|(key, _)| ((*key).to_owned(), std::env::var(key).ok()))
                .collect();
            for (key, value) in vars {
                // SAFETY: serialized by ENV_LOCK; no other thread reads the
                // environment while a test holds it.
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                }
            }
            let result = body();
            for (key, value) in saved {
                // SAFETY: as above.
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(&key, value),
                        None => std::env::remove_var(&key),
                    }
                }
            }
            result
        }

        const IDENTITY_ENV: [&str; 4] = [
            "CARRICK_RUN_ID",
            "CARRICK_CONTAINER_ID",
            "CARRICK_LAUNCH_AUTHORIZATION",
            "CARRICK_EXEC_OVERLAY",
        ];

        #[test]
        fn from_process_env_reads_a_managed_detached_carrier() {
            with_env(
                &[
                    ("CARRICK_RUN_ID", Some("run-7")),
                    ("CARRICK_CONTAINER_ID", Some("deadbeefcafe")),
                    ("CARRICK_LAUNCH_AUTHORIZATION", Some("ticket-1")),
                    ("CARRICK_EXEC_OVERLAY", Some("/tmp/overlay")),
                ],
                || {
                    let launch = LaunchContext::from_process_env().expect("managed context");
                    assert_eq!(launch.run_id.as_str(), "run-7");
                    assert_eq!(launch.registry_id(), Some("deadbeefcafe"));
                    assert_eq!(
                        launch
                            .launch_authorization
                            .as_ref()
                            .map(LaunchAuthorization::ticket),
                        Some("ticket-1")
                    );
                    assert_eq!(
                        launch.exec_overlay.as_deref().map(camino::Utf8Path::as_str),
                        Some("/tmp/overlay")
                    );
                },
            );
        }

        #[test]
        fn from_process_env_treats_an_empty_run_id_as_absent() {
            with_env(
                &[
                    ("CARRICK_RUN_ID", Some("")),
                    ("CARRICK_CONTAINER_ID", Some("deadbeefcafe")),
                    ("CARRICK_LAUNCH_AUTHORIZATION", None),
                    ("CARRICK_EXEC_OVERLAY", None),
                ],
                || {
                    let launch = LaunchContext::from_process_env().expect("managed context");
                    assert_eq!(
                        launch.run_id.as_str(),
                        format!("pid-{}", std::process::id()),
                        "an EMPTY run id is absent: the carrier-pid scope, never a \
                         `carrick-kernel//arena`-shaped path"
                    );
                    assert_eq!(launch.registry_id(), Some("deadbeefcafe"));
                },
            );
        }

        #[test]
        fn from_process_env_falls_back_to_the_carrier_pid_scope() {
            with_env(&IDENTITY_ENV.map(|key| (key, None)), || {
                let launch = LaunchContext::from_process_env().expect("unmanaged context");
                assert_eq!(
                    launch.run_id.as_str(),
                    format!("pid-{}", std::process::id())
                );
                assert!(launch.registry_id.is_none());
                assert!(launch.launch_authorization.is_none());
                assert!(launch.exec_overlay.is_none());
            });
        }

        #[test]
        fn from_process_env_refuses_an_unsafe_registry_id() {
            with_env(
                &[
                    ("CARRICK_RUN_ID", None),
                    ("CARRICK_CONTAINER_ID", Some("../../etc")),
                    ("CARRICK_LAUNCH_AUTHORIZATION", None),
                    ("CARRICK_EXEC_OVERLAY", None),
                ],
                || {
                    assert!(matches!(
                        LaunchContext::from_process_env(),
                        Err(RuntimeError::Configuration(message)) if message.contains("CARRICK_CONTAINER_ID")
                    ));
                },
            );
        }
    }
}

#[cfg(test)]
mod clock_domain_tests {
    use super::{
        ClockChangeEnrollment, ClockDomain, SignedDuration, TimeError, vvar_realtime_word,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn wall_now() -> Duration {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
    }

    #[test]
    fn system_domain_starts_unshifted() {
        let clock = ClockDomain::system();
        assert_eq!(clock.realtime_offset_ns(), 0);
        assert!(!clock.is_controlled());
        assert!(!clock.is_frozen());
        assert!(!clock.is_scaled());
        assert!(!clock.is_deterministic());
        assert!(
            clock.realtime_now().abs_diff(wall_now()) < Duration::from_secs(5),
            "an unshifted System domain reports the host wall clock"
        );
        assert!(clock.try_set_realtime_offset_ns(1_000_000).is_ok());
        assert_eq!(clock.realtime_offset_ns(), 1_000_000);
        assert_eq!(clock.epoch(), 1);
    }

    #[test]
    fn two_domains_hold_independent_offsets() {
        let a = ClockDomain::system();
        let b = ClockDomain::system();
        a.set_realtime_offset_ns(600_000_000_000);
        b.set_realtime_offset_ns(-600_000_000_000);
        assert_eq!(a.realtime_offset_ns(), 600_000_000_000);
        assert_eq!(b.realtime_offset_ns(), -600_000_000_000);
        let gap = a.realtime_now() - b.realtime_now();
        assert!(
            (Duration::from_secs(1199)..=Duration::from_secs(1201)).contains(&gap),
            "domains are 20 minutes apart, got {gap:?}"
        );
        // The base (host calibration) is shared; only the offset is per domain.
        assert!(a.realtime_base_now().abs_diff(b.realtime_base_now()) < Duration::from_secs(1));
    }

    #[test]
    fn offset_domain_refuses_guest_shift() {
        let delta = SignedDuration::from_secs(3600);
        let clock = ClockDomain::offset(delta);
        assert!(clock.is_controlled());
        assert_eq!(clock.realtime_offset_ns(), 3600 * 1_000_000_000);
        assert_eq!(
            clock.try_set_realtime_offset_ns(100),
            Err(carrick_abi::LINUX_EPERM)
        );
    }

    #[test]
    fn frozen_domain_reports_exact_base_and_refuses_guest_shift() {
        let target = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let clock = ClockDomain::frozen(target);
        assert!(clock.is_controlled());
        assert!(clock.is_frozen());
        assert_eq!(clock.realtime_now(), Duration::from_secs(1_700_000_000));
        assert_eq!(
            clock.try_set_realtime_offset_ns(50),
            Err(carrick_abi::LINUX_EPERM)
        );
    }

    #[test]
    fn scaled_domain_scales_timeout_and_time_rationally() {
        let base = UNIX_EPOCH + Duration::from_secs(1_000_000);
        // 2x speed (num: 2, den: 1)
        let clock = ClockDomain::scaled(base, 2, 1).expect("valid scale");
        assert!(clock.is_controlled());
        assert!(clock.is_scaled());
        assert_eq!(
            clock.scale_timeout(Duration::from_millis(100)),
            Duration::from_millis(50)
        );
        assert_eq!(
            clock.try_set_realtime_offset_ns(10),
            Err(carrick_abi::LINUX_EPERM)
        );

        // 0.5x speed (num: 1, den: 2)
        let slow = ClockDomain::scaled(base, 1, 2).expect("valid scale");
        assert_eq!(
            slow.scale_timeout(Duration::from_millis(100)),
            Duration::from_millis(200)
        );

        assert!(matches!(
            ClockDomain::scaled(base, 1, 0),
            Err(TimeError::ZeroDenominator)
        ));
    }

    #[test]
    fn deterministic_domain_starts_at_zero_and_advances() {
        let epoch = UNIX_EPOCH + Duration::from_secs(500);
        let clock = ClockDomain::deterministic(epoch);
        assert!(clock.is_controlled());
        assert!(clock.is_deterministic());
        assert_eq!(clock.monotonic_now(), Duration::ZERO);
        assert_eq!(clock.realtime_now(), Duration::from_secs(500));

        let waiter_id = clock.enroll_waiter(Some(Duration::from_millis(100)));
        assert!(clock.advance(Duration::from_millis(50)).is_ok());
        assert_eq!(clock.monotonic_now(), Duration::from_millis(50));
        assert_eq!(
            clock.realtime_now(),
            Duration::from_secs(500) + Duration::from_millis(50)
        );

        // Advance past due time
        assert!(clock.advance(Duration::from_millis(60)).is_ok());
        assert_eq!(clock.monotonic_now(), Duration::from_millis(110));
        clock.remove_waiter(waiter_id);
    }

    #[test]
    fn vvar_word_adds_the_signed_offset_with_wrapping() {
        // The vDSO computes realtime_ns = CNTVCT/freq + word (u64 wrapping),
        // so a negative offset must be published as two's complement.
        assert_eq!(vvar_realtime_word(1_000, 5), 1_005);
        assert_eq!(vvar_realtime_word(1_000, -400), 600);
        assert_eq!(vvar_realtime_word(u64::MAX, 1), 0);
    }

    #[test]
    fn deterministic_auto_advance_wakes_waiters_in_deadline_order() {
        let epoch = UNIX_EPOCH + Duration::from_secs(1000);
        let clock = ClockDomain::deterministic(epoch);

        let w1 = clock.enroll_waiter(Some(Duration::from_millis(100)));
        let w2 = clock.enroll_waiter(Some(Duration::from_millis(200)));

        assert_eq!(clock.monotonic_now(), Duration::ZERO);

        // Auto-advance should jump to 100ms and wake w1
        clock.maybe_auto_advance();
        assert_eq!(clock.monotonic_now(), Duration::from_millis(100));

        // w1 wait_virtual should return true immediately
        assert!(clock.wait_virtual(w1, None));

        // Auto-advance again should jump to 200ms and wake w2
        clock.maybe_auto_advance();
        assert_eq!(clock.monotonic_now(), Duration::from_millis(200));
        assert!(clock.wait_virtual(w2, None));

        clock.remove_waiter(w1);
        clock.remove_waiter(w2);
    }

    #[test]
    fn clock_change_subscription_rejects_a_stale_snapshot() {
        let clock = ClockDomain::system();
        let (observed, ()) = clock.with_clock_change_snapshot(|| ());
        clock
            .try_step_realtime_offset_ns(Duration::from_secs(1).as_nanos() as i64)
            .expect("system clock accepts a realtime step");

        assert!(matches!(
            clock.subscribe_clock_change(observed, Arc::new(|| panic!("stale callback installed"))),
            ClockChangeEnrollment::Ready(current) if current != observed
        ));
    }

    #[test]
    fn clock_change_callback_can_reenter_and_drop_its_subscription() {
        let clock = Arc::new(ClockDomain::system());
        let (observed, ()) = clock.with_clock_change_snapshot(|| ());
        let calls = Arc::new(AtomicUsize::new(0));
        let subscription = Arc::new(Mutex::new(None));
        let callback_clock = Arc::clone(&clock);
        let callback_calls = Arc::clone(&calls);
        let callback_subscription = Arc::clone(&subscription);
        let enrollment = clock.subscribe_clock_change(
            observed,
            Arc::new(move || {
                callback_calls.fetch_add(1, Ordering::SeqCst);
                let _ = callback_clock.with_clock_change_snapshot(|| callback_clock.realtime_now());
                callback_subscription
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
            }),
        );
        let ClockChangeEnrollment::Subscribed(enrollment) = enrollment else {
            panic!("unchanged snapshot must subscribe");
        };
        *subscription
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(enrollment);

        clock
            .try_step_realtime_offset_ns(1)
            .expect("system clock accepts a realtime step");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        clock
            .try_step_realtime_offset_ns(1)
            .expect("system clock accepts a second realtime step");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "dropped callback stays removed"
        );
    }

    #[test]
    fn deterministic_subscription_auto_advance_publishes_callback_and_drop_disarms() {
        let clock = Arc::new(ClockDomain::deterministic(UNIX_EPOCH));
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_clock = Arc::clone(&clock);
        let callback_calls = Arc::clone(&calls);
        let _subscription = clock
            .enroll_deterministic_waiter(Some(Duration::from_millis(50)), move || {
                callback_calls.fetch_add(1, Ordering::SeqCst);
                let _ =
                    callback_clock.with_clock_change_snapshot(|| callback_clock.monotonic_now());
            })
            .expect("deterministic clock owns a scheduler enrollment");
        assert_eq!(clock.monotonic_now(), Duration::from_millis(50));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let blocker = clock
            .enroll_deterministic_waiter(None, || {})
            .expect("deterministic clock owns an untimed scheduler enrollment");
        let resumed_calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&resumed_calls);
        let _timed = clock
            .enroll_deterministic_waiter(Some(Duration::from_millis(100)), move || {
                callback_calls.fetch_add(1, Ordering::SeqCst);
            })
            .expect("deterministic clock owns a scheduler enrollment");
        assert_eq!(clock.monotonic_now(), Duration::from_millis(50));
        drop(blocker);
        assert_eq!(clock.monotonic_now(), Duration::from_millis(100));
        assert_eq!(resumed_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn deterministic_threads_wait_and_wake_on_advance() {
        use std::sync::Arc;
        let epoch = UNIX_EPOCH + Duration::from_secs(100);
        let clock = Arc::new(ClockDomain::deterministic(epoch));

        let clock_clone = Arc::clone(&clock);
        let waiter_id = clock.enroll_waiter(Some(Duration::from_millis(50)));

        let handle = std::thread::spawn(move || {
            let woke = clock_clone.wait_virtual(waiter_id, None);
            assert!(woke);
            assert!(clock_clone.monotonic_now() >= Duration::from_millis(50));
        });

        // Sleep briefly on host to ensure the thread is waiting, then advance
        std::thread::sleep(Duration::from_millis(10));
        assert!(clock.advance(Duration::from_millis(50)).is_ok());

        handle.join().expect("thread joined");
        clock.remove_waiter(waiter_id);
    }

    #[test]
    fn deterministic_wait_virtual_respects_host_deadline() {
        let epoch = UNIX_EPOCH + Duration::from_secs(100);
        let clock = ClockDomain::deterministic(epoch);
        // An indefinite waiter (e.g. task blocked on I/O) prevents auto-advance
        let indefinite = clock.enroll_waiter(None);
        let waiter_id = clock.enroll_waiter(Some(Duration::from_secs(3600)));

        let host_deadline = std::time::Instant::now() + Duration::from_millis(20);
        let woke = clock.wait_virtual(waiter_id, Some(host_deadline));
        assert!(
            !woke,
            "virtual wait should time out when host deadline passes"
        );
        clock.remove_waiter(indefinite);
        clock.remove_waiter(waiter_id);
    }

    #[test]
    fn advance_on_non_deterministic_returns_unsupported_mode() {
        let clock = ClockDomain::system();
        assert!(matches!(
            clock.advance(Duration::from_secs(1)),
            Err(TimeError::UnsupportedMode(_))
        ));

        let frozen = ClockDomain::frozen(UNIX_EPOCH);
        assert!(matches!(
            frozen.advance(Duration::from_secs(1)),
            Err(TimeError::UnsupportedMode(_))
        ));
    }

    #[test]
    fn signed_duration_arithmetic() {
        let pos = SignedDuration::from_secs(10);
        assert!(!pos.is_negative());
        assert!(!pos.is_zero());
        assert_eq!(pos.as_nanos_i64(), Some(10_000_000_000));

        let neg = SignedDuration::from_secs(-10);
        assert!(neg.is_negative());
        assert!(!neg.is_zero());
        assert_eq!(neg.as_nanos_i64(), Some(-10_000_000_000));

        let zero = SignedDuration::ZERO;
        assert!(!zero.is_negative());
        assert!(zero.is_zero());
        assert_eq!(zero.as_nanos_i64(), Some(0));

        let from_std: SignedDuration = Duration::from_secs(5).into();
        assert_eq!(from_std.as_nanos_i64(), Some(5_000_000_000));
    }

    #[test]
    fn guest_observed_monotonic_under_deterministic_and_scaled() {
        use crate::vdso_policy::with_optional_vdso_for_clock;
        use carrick_hal::aarch64_arch::Aarch64GuestArch;
        use carrick_mem::memory::AddressSpace;

        // 1. Deterministic container
        let det_clock = ClockDomain::deterministic(UNIX_EPOCH);
        // Ensure vDSO routes to syscalls
        let det_space = with_optional_vdso_for_clock::<Aarch64GuestArch>(
            AddressSpace::from_regions(0, Vec::new()).unwrap(),
            &det_clock,
        )
        .unwrap();
        let det_vdso = det_space
            .regions()
            .iter()
            .find(|r| r.start == carrick_mem::vdso::LINUX_VDSO_BASE)
            .unwrap()
            .bytes()
            .to_vec();
        let syscall_bytes = carrick_mem::vdso::vdso_image_bytes_with_clock_syscalls();
        assert_eq!(
            &det_vdso[..syscall_bytes.len()],
            syscall_bytes.as_slice(),
            "deterministic mode must map syscall-stub vDSO to prevent unscaled hardware counter reads"
        );

        // Guest reads CLOCK_MONOTONIC via syscall
        let t0 = det_clock.monotonic_now();
        assert_eq!(t0, Duration::ZERO);
        // Sleep on host - monotonic time must not advance
        std::thread::sleep(Duration::from_millis(5));
        let t1 = det_clock.monotonic_now();
        assert_eq!(
            t1,
            Duration::ZERO,
            "deterministic monotonic time must not drift on host time"
        );

        // Advance virtual time by 500ms
        det_clock.advance(Duration::from_millis(500)).unwrap();
        let t2 = det_clock.monotonic_now();
        assert_eq!(
            t2,
            Duration::from_millis(500),
            "deterministic monotonic time must step by exact advance delta"
        );

        // 2. Scaled container (10x speedup)
        let scaled_clock = ClockDomain::scaled(UNIX_EPOCH, 10, 1).unwrap();
        let scaled_space = with_optional_vdso_for_clock::<Aarch64GuestArch>(
            AddressSpace::from_regions(0, Vec::new()).unwrap(),
            &scaled_clock,
        )
        .unwrap();
        let scaled_vdso = scaled_space
            .regions()
            .iter()
            .find(|r| r.start == carrick_mem::vdso::LINUX_VDSO_BASE)
            .unwrap()
            .bytes()
            .to_vec();
        assert_eq!(
            &scaled_vdso[..syscall_bytes.len()],
            syscall_bytes.as_slice(),
            "scaled mode must map syscall-stub vDSO to prevent unscaled hardware counter reads"
        );
        // Timeouts are compressed by 10x
        assert_eq!(
            scaled_clock.scale_timeout(Duration::from_secs(10)),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn adjtimex_state_defaults_and_mutation() {
        let clock = ClockDomain::system();
        let state = clock.adjtimex_state();
        assert_eq!(state.offset, 0);
        assert_eq!(state.freq, 0);
        assert_eq!(state.maxerror, 16_000_000);
        assert_eq!(state.esterror, 16_000_000);
        assert_eq!(state.status, 0);
        assert_eq!(state.constant, 2);
        assert_eq!(state.tick, 10_000);
        assert_eq!(state.tai, 0);
        assert_eq!(state.singleshot_offset, 0);

        let mut input =
            carrick_abi::LinuxTimex::new_read_state(carrick_abi::LinuxTimeval::new(0, 0));
        input.modes = carrick_abi::LINUX_ADJ_FREQUENCY
            | carrick_abi::LINUX_ADJ_STATUS
            | carrick_abi::LINUX_ADJ_TIMECONST;
        input.freq = 12345;
        input.status = carrick_abi::LINUX_STA_PLL;
        input.constant = 5;
        let request = carrick_time_core::TimexRequest::validate(
            &input,
            carrick_time_core::TimexAccess::Adjust,
        )
        .unwrap();
        let mut output =
            carrick_abi::LinuxTimex::new_read_state(carrick_abi::LinuxTimeval::new(0, 0));
        clock.apply_timex(&request, &mut output).unwrap();
        let modified = clock.adjtimex_state();
        assert_eq!(modified.freq, 12345);
        assert_eq!(modified.status, carrick_abi::LINUX_STA_PLL);
        assert_eq!(modified.constant, 5);
        assert_eq!(modified.tai, 0);
    }

    #[test]
    fn timex_controlled_step_leaves_discipline_and_reply_untouched() {
        use carrick_abi::{KernelAbi, LinuxTimeval, LinuxTimex};
        use carrick_time_core::{TimexAccess, TimexRequest};
        for clock in [
            ClockDomain::offset(SignedDuration::from_secs(10)),
            ClockDomain::frozen(UNIX_EPOCH),
            ClockDomain::scaled(UNIX_EPOCH, 2, 1).unwrap(),
            ClockDomain::deterministic(UNIX_EPOCH),
        ] {
            let before = clock.adjtimex_state();
            let offset = clock.realtime_offset_ns();
            let (generation, ()) = clock.with_clock_change_snapshot(|| ());
            let mut input = LinuxTimex::new_read_state(LinuxTimeval::new(0, 123));
            input.modes = carrick_abi::LINUX_ADJ_SETOFFSET
                | carrick_abi::LINUX_ADJ_NANO
                | carrick_abi::LINUX_ADJ_TICK;
            input.tick = 10_500;
            let request = TimexRequest::validate(&input, TimexAccess::Adjust).unwrap();
            let mut output = LinuxTimex::invalid_mode_error_state();
            let output_before = output.abi_bytes().to_vec();
            assert_eq!(
                clock.apply_timex(&request, &mut output),
                Err(carrick_abi::LINUX_EPERM)
            );
            assert_eq!(clock.adjtimex_state(), before);
            assert_eq!(clock.realtime_offset_ns(), offset);
            assert_eq!(clock.epoch(), 0);
            assert_eq!(clock.with_clock_change_snapshot(|| ()).0, generation);
            assert_eq!(output.abi_bytes(), output_before);
        }
    }

    /// A leaked all-zero carrier zone of one ISA's parked-context shape; all
    /// zero bytes are the valid empty zone.
    fn leaked_zone<C>() -> &'static carrick_sched_core::ZoneTables<C>
    where
        C: Copy + Send + Sync + zerocopy::FromZeros,
    {
        let layout = std::alloc::Layout::new::<carrick_sched_core::ZoneTables<C>>();
        // SAFETY: the layout is the zone's own; all-zero is a valid zone and
        // the allocation is leaked, so the reference never dangles.
        unsafe {
            let zone = std::alloc::alloc_zeroed(layout).cast::<carrick_sched_core::ZoneTables<C>>();
            assert!(!zone.is_null());
            &*zone
        }
    }

    /// Every way the container clock moves (`clock_settime`/`settimeofday`
    /// through `try_set`, a step, and `adjtimex` ADJ_SETOFFSET) re-publishes
    /// the carrier zone's ring realtime word before it returns, on the ARM
    /// (`ThreadCtx`) and the x86 CPL0 (`ParkedContextWords`) zone alike. The
    /// offset has one writer, so a future `clock_settime` server cannot move
    /// the clock and leave the ring serving the old value.
    fn assert_clock_changes_republish_zone_word<C>()
    where
        C: Copy + Send + Sync + zerocopy::FromZeros + 'static,
    {
        use carrick_abi::{LinuxTimeval, LinuxTimex};
        use carrick_time_core::{TimexAccess, TimexRequest};
        const HOST_OFF: u64 = 1_700_000_000_000_000_000;
        let zone = leaked_zone::<C>();
        let clock = ClockDomain::system();
        assert_eq!(zone.realtime_offset(), None, "uncalibrated zone");
        clock
            .bind_ring_realtime(super::RingRealtimeWord::new(HOST_OFF, move |word| {
                zone.publish_realtime_offset(word)
            }))
            .expect("first binding");
        assert_eq!(zone.realtime_offset(), Some(HOST_OFF), "bound at offset 0");
        let ring = || zone.realtime_offset().expect("calibrated");
        let expected = |offset: i64| vvar_realtime_word(HOST_OFF, offset);

        clock.try_set_realtime_offset_ns(7_200_000_000_000).unwrap();
        assert_eq!(ring(), expected(7_200_000_000_000), "set republished");

        clock.try_step_realtime_offset_ns(-60_000_000_000).unwrap();
        assert_eq!(ring(), expected(7_140_000_000_000), "step republished");

        let mut input = LinuxTimex::new_read_state(LinuxTimeval::new(-7_200, 0));
        input.modes = carrick_abi::LINUX_ADJ_SETOFFSET;
        let request = TimexRequest::validate(&input, TimexAccess::Adjust).unwrap();
        let mut output = LinuxTimex::new_read_state(LinuxTimeval::new(0, 0));
        clock.apply_timex(&request, &mut output).unwrap();
        assert_eq!(clock.realtime_offset_ns(), -60_000_000_000);
        assert_eq!(ring(), expected(-60_000_000_000), "adjtimex republished");
        assert_eq!(clock.epoch(), 3, "one epoch per change");
    }

    #[test]
    fn clock_changes_republish_the_arm_zone_realtime_word() {
        assert_clock_changes_republish_zone_word::<carrick_sched_core::ThreadCtx>();
    }

    #[test]
    fn clock_changes_republish_the_x86_zone_realtime_word() {
        assert_clock_changes_republish_zone_word::<carrick_sched_core::ParkedContextWords>();
    }

    #[test]
    fn step_realtime_offset_ns_advances_clock_and_bumps_epoch() {
        let clock = ClockDomain::system();
        assert_eq!(clock.realtime_offset_ns(), 0);
        assert_eq!(clock.epoch(), 0);

        assert!(clock.try_step_realtime_offset_ns(5_000_000_000).is_ok());
        assert_eq!(clock.realtime_offset_ns(), 5_000_000_000);
        assert_eq!(clock.epoch(), 1);

        assert!(clock.try_step_realtime_offset_ns(-2_000_000_000).is_ok());
        assert_eq!(clock.realtime_offset_ns(), 3_000_000_000);
        assert_eq!(clock.epoch(), 2);
    }

    #[test]
    fn controlled_domain_refuses_realtime_step() {
        let delta = SignedDuration::from_secs(3600);
        let clock = ClockDomain::offset(delta);
        assert_eq!(
            clock.try_step_realtime_offset_ns(1_000_000_000),
            Err(carrick_abi::LINUX_EPERM)
        );
    }
}
