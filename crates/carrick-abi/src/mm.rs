//! Linux virtual-address layout constants shared across the guest loader,
//! memory manager, and Linux personality.

pub const LINUX_HEAP_BASE: u64 = 0x40_0000_0000;
pub const LINUX_HEAP_SIZE: u64 = 128 * 1024 * 1024;
pub const LINUX_MMAP_BASE: u64 = 0x60_0000_0000;
pub const LINUX_MMAP_SIZE: u64 = 32 * 1024 * 1024 * 1024;
pub const LINUX_MMAP_SIZE_MAX: u64 = LINUX_PIE_DEFAULT_BASE - LINUX_MMAP_BASE;

/// Default load base for ET_DYN (PIE) main executables. Linux places an
/// ET_DYN image high (`ELF_ET_DYN_BASE = 2/3 * TASK_SIZE`), leaving the low
/// gigabytes FREE for the program's own fixed mappings. The old 4 GiB base
/// violated that: a glibc binary that `MAP_FIXED`s at 0x1_0000_0000 (the
/// `aliassize` probe pins this) clobbered its own image and SIGSEGV'd where
/// Linux succeeds. The Linux-proportional 2/3 point of the 1 TiB guest task
/// size (~683 GiB) is unavailable — it falls inside the HVPatch global-frame
/// IPA arena (620..1016 GiB) — so the base sits in the free identity window
/// below the interpreter image (`LINUX_INTERPRETER_BASE`, 560 GiB) and the
/// shared aperture (`LINUX_SHARED_FILE_BASE`, 576 GiB), 2 MiB-aligned for
/// stage-1 block mappings. The exact value is guest-observable only through
/// /proc/*/maps; the freed low region is what conformance measures.
pub const LINUX_PIE_DEFAULT_BASE: u64 = 0x88_0000_0000;

// Stable shared aperture for guest MAP_SHARED mmaps. The whole window is
// hv_vm_map'd ONCE at boot (host MAP_ANON|MAP_SHARED|MAP_NORESERVE; see
// `linux_runtime_regions`), then guest MAP_SHARED|MAP_ANON and MAP_SHARED file
// mmaps sub-allocate sub-ranges via `shared_aperture::SharedAperture` — no
// post-vCPU hv_vm_map. Kept disjoint from the private anonymous mmap arena.
pub const LINUX_SHARED_FILE_BASE: u64 = 0x90_0000_0000; // 576 GiB
pub const LINUX_SHARED_FILE_SIZE: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB

pub const LINUX_STACK_TOP: u64 = 0xff_ffff_0000; // just under 1 TiB
pub const LINUX_STACK_SIZE: u64 = 8 * 1024 * 1024; // 8 MiB (Linux default RLIMIT_STACK)

// ── Rosetta 2 high-VA alias ──────────────────────────────────────────────────
// Apple's Rosetta Linux interpreter is a non-relocatable ET_EXEC fixed-linked at
// 2^47. M-series HVF caps the guest IPA at 40 bits, so we cannot hv_vm_map at
// that address. Instead — exactly as Apple's Virtualization.framework does via
// the guest kernel's own page tables — we alias the Rosetta VA window down to a
// low IPA: the guest's stage-1 tables translate VA 2^47.. to this low IPA, which
// is what actually gets hv_vm_map'd (well within 40 bits). This is the ONLY
// region whose VA differs from its IPA; everything else stays identity-mapped.
pub const LINUX_ROSETTA_VA_BASE: u64 = 0x8000_0000_0000; // 2^47, Rosetta's link base
pub const LINUX_ROSETTA_WINDOW_SIZE: u64 = 0x20_0000; // 2 MiB (one L2 block; Rosetta ~1.7 MiB)

/// Guest VAs at or above this are aliased to a low IPA rather than mapped
/// identity. Above every identity region (stack top is just under 1 TiB).
pub const LINUX_HIGH_VA_THRESHOLD: u64 = 0x100_0000_0000; // 1 TiB (2^40)
