//! Identity types an alias row carries: guest sharing class, container
//! root, inventory backing and the exact stage-2 replay key.

use super::*;

/// How guest-visible sharing maps onto the host and HVPatch's one VM.
///
/// `ForkSharedAnonymous` deliberately shares only the host backing and explicit
/// fork-child descriptor. It stays in the owning mm's IPA scope and does not
/// acquire shared-file futex identity. `GlobalShared` is the existing shared
/// aperture / MAP_SHARED-file behavior whose IPA is VM-global.
#[allow(dead_code)] // Stage-2 mapping is compiled out by the host-test support feature.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum GuestMappingSharing {
    Private,
    ForkSharedAnonymous,
    GlobalShared,
}

impl GuestMappingSharing {
    pub fn shares_across_fork(self) -> bool {
        self != Self::Private
    }

    pub fn uses_global_ipa(self) -> bool {
        self == Self::GlobalShared
    }

    pub fn has_shared_futex_identity(self) -> bool {
        self != Self::Private
    }
}

/// Process-global registry of dynamic alias mappings, so a vCPU can
/// re-establish one in ITS shared VM after fork dropped it.
///
/// Threads share ONE hv_vm, but `fork()` tears that VM down and rebuilds it from
/// ONLY the forking thread's per-thread `mappings` list (see `HvfInner::fork`).
/// A global-shared alias mapped by a SIBLING thread is therefore lost from the
/// rebuilt VM, and any later access stage-2-faults (the go-build telemetry
/// counter: a counter file `mmap(MAP_SHARED)`'d on one thread, read via LDAR on
/// another after `go` forks `compile`). arm64 HVF has no stage-2 TLB shootdown,
/// so we cannot push the map to siblings eagerly; instead each vCPU LAZILY
/// re-maps on the fault, keyed off this registry.
///
/// Every alias is registered for thread fallback. The sharing classification
/// decides whether its IPA is process-scoped or global and whether fork reuses
/// the backing; those decisions must not be inferred from host `MAP_SHARED`.
/// A high-VA alias's IPA window → host backing, registered PROCESS-GLOBALLY. Two
/// roles: (1) the stage-2 lazy on-fault re-map (a vCPU whose forked VM lost an
/// alias re-establishes it), and (2) the SYSCALL-PATH cross-thread fallback —
/// `mapping_for_range` consults this when a guest buffer lives in a high-VA alias
/// ANOTHER thread mapped (each `HvfInner.mappings` is per-thread; Go's heap arenas
/// are shared across goroutines, so a sibling-mapped arena was invisible to a
/// thread's syscall and EFAULTed). The VA→IPA half is already process-shared
/// (`translate_va` over the Arc-shared page tables); this supplies the IPA→host
/// half. Stores a NON-OWNING raw `host_addr` only (never an OwnedHostMapping), so
/// it never participates in Drop / double-free; the backing's lifetime stays with
/// the owning thread's `mappings` Vec and this entry is removed on `munmap`
/// (`unregister_alias`).
/// A unique monotonic token identifying a container root address space within
/// the carrier.
///
/// This distinguishes private alias ownership across independent containers
/// sharing the single VM carrier, without conflating ownership scope with
/// stage-1 page table root slot allocations. It identifies container instance
/// scope in the VMM layer; it is not a guest PID or a security boundary.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
    ::core::cmp::Ord,
    ::core::cmp::PartialOrd,
    ::core::hash::Hash,
)]
pub struct ContainerRootToken(u64);

impl ContainerRootToken {
    /// The sentinel used by fixtures and by contexts that predate container
    /// minting. Minted tokens never take this value — see [`Self::next`].
    pub const ROOT: Self = Self(1);

    /// Mints a fresh, distinct token for a new container root.
    ///
    /// Starts ABOVE [`Self::ROOT`] deliberately: a minted token that aliased
    /// the sentinel would make the first container's private aliases match
    /// every ROOT-scoped alias again, which is the exact collision this type
    /// exists to remove.
    pub fn next() -> Self {
        static NEXT_ID: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(ContainerRootToken::ROOT.0 + 1);
        Self(NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    }

    pub fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub fn raw(self) -> u64 {
        self.0
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::Ord,
    ::core::cmp::PartialEq,
    ::core::cmp::PartialOrd,
)]
pub enum InventoryBackingIdentity {
    Private(u64),
    /// One unique anonymous object whose host mapping is inherited through an
    /// explicit fork-child descriptor. Unlike `SharedFile`, this identity is
    /// never looked up globally or deduplicated across independently-created
    /// mappings.
    SharedAnon(u64),
    /// One guest `MAP_PRIVATE` file mapping. Mutable files use a writable host
    /// `MAP_SHARED` page-cache view; immutable lowers use host `MAP_PRIVATE`.
    /// A maintenance write must still materialize a private replacement rather
    /// than write through either view, and every guest page starts fork-COW
    /// armed at 4 KiB granularity. Like `SharedAnon` it is never deduplicated.
    PrivateFileView(u64),
    SharedFile {
        device: u64,
        inode: u64,
        offset: u64,
        length: u64,
    },
}

/// Exact installed stage-2 replay identity: physical IPA, size, host address,
/// permissions and reusable-owner generation. The generation is load-bearing:
/// after an old COW releases an IPA, delayed semantic cleanup must not erase a
/// successor incarnation that reused the same extent (or even the same host VA).
pub type ReplayMappingKey = (u64, usize, usize, u64, u64);

pub fn replay_mapping_key<O>(backing: AliasBacking<O>) -> ReplayMappingKey {
    (
        backing.physical_ipa,
        backing.physical_size,
        backing.physical_host_addr,
        backing.perms,
        backing.owner_generation,
    )
}
