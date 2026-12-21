//! The Linux kernel-ABI wire-format boundary.
//!
//! # The problem this crate exists to solve
//!
//! Carrick runs unmodified Linux ELF binaries without a guest Linux kernel:
//! when the guest issues a syscall, the trap lands in carrick's dispatcher,
//! which must produce *exactly* the bytes the real Linux kernel would have
//! produced. The guest's libc (glibc, musl), its language runtime (the Go
//! scheduler, the CPython interpreter), and the guest program itself were all
//! compiled against the Linux UAPI headers and will read carrick's output back
//! with `#[repr(C)]`-equivalent struct definitions they baked in at *their*
//! compile time. We do not control that read; we only control the write. So
//! this crate's single job is to define, once and authoritatively, the Linux ABI
//! side of every value that crosses the syscall boundary — the constants the
//! guest passes in (`O_*`, `AF_*`, `SIG*`,
//! errno numbers, ioctl request codes, `CLONE_*` flags) and the structs the
//! guest reads back (`struct stat`, `struct termios`, `siginfo_t`, the
//! `rt_sigframe`, the io_uring rings).
//!
//! # The mental model: the byte count IS the ABI
//!
//! The load-bearing idea in this file is that **a UAPI struct's identity, for
//! ABI purposes, is the exact number of bytes the Linux kernel reads from or
//! writes to the guest's buffer — not the `size_of` of the Rust struct we use
//! to model it.** Those two numbers are usually equal, and it is tempting to
//! treat them as interchangeable. They are not, and conflating them is a memory
//! corruption bug in the *guest*, which is the worst possible place for it.
//!
//! The canonical scar is `struct termios` (see [`LINUX_TERMIOS_KERNEL_SIZE`] and
//! [`LinuxTermios`]). Our Rust model carries the `c_ispeed`/`c_ospeed` fields,
//! making it 44 bytes — but those two fields belong to `struct termios2`
//! (`TCGETS2`); the kernel's `TCGETS` writes exactly **36** bytes. glibc's
//! `tcgetattr` (reached through `isatty`) passes a 36-byte on-stack buffer.
//! Writing 44 bytes overflowed it by 8, trampling the stack canary; the program
//! ran on, then aborted later inside `__stack_chk_fail` — so *every* glibc
//! binary that touched a tty (`ls`, `dpkg`, …) crashed, far from the actual
//! fault. The fix is not "make the struct smaller" (the extra fields are real,
//! for `TCGETS2`); it is to record the wire size separately and copy only that
//! many bytes. That is what [`KernelAbi`] encodes for the whole struct surface.
//!
//! # The two enforcement mechanisms
//!
//! Knowing the right byte count does no good if a future edit silently breaks
//! it. This crate pushes every ABI invariant it can to the *compiler*, so a
//! drift fails the build with a named message instead of corrupting guest
//! memory at runtime. There are two layers, both detailed at their definitions:
//!
//! 1. **[`KernelAbi`] + `ABI_SIZE`** — every struct that the dispatcher copies
//!    into guest memory implements [`KernelAbi`], whose associated const
//!    `ABI_SIZE` is the kernel wire size. `abi_bytes()` returns a slice of
//!    exactly that length, so a caller *cannot* pick the wrong count: the wire
//!    size is baked into the type. The `kernel_abi!` macro pairs each impl with
//!    a `const _` assert that `ABI_SIZE <= size_of::<Self>()` (so `abi_bytes()`
//!    never over-reads) and that `ABI_SIZE` equals the documented kernel value.
//!
//! 2. **`assert_layout!` + the `const _: ()` invariant blocks** — for structs
//!    whose Rust layout is *supposed* to be byte-identical to the kernel's
//!    (`siginfo_t`, the `rt_sigframe`, the io_uring rings, `msghdr`, …),
//!    `assert_layout!` pins `size_of` and individual field offsets via
//!    `core::mem::offset_of!`. A separate set of `const _: ()` blocks pins the
//!    *constant tables*: the `SIG*` numbers are unique and within 1..=31, the
//!    `AF_*` / `SOCK_*` values are pairwise distinct, and the `SA_*` and
//!    `CLONE_NEW*` flag bits are pairwise disjoint. A duplicate signal number or
//!    two overlapping flag bits is otherwise an invisible logic bug; here it is
//!    a compile error. (See the "Compile-time struct layout & constant
//!    invariants" section near the end of the file.)
//!
//! Together these are the *compile-time half* of carrick's conformance
//! strategy. The runtime half is the differential probe suite that runs the
//! same code under carrick and under a real Linux Docker oracle and diffs the
//! observable behavior (see `docs/conformance-testing.md`).
//!
//! # Provenance, and what these values are NOT derived from
//!
//! Every constant and layout here is the *Linux* value, named with a `LINUX_`
//! prefix to keep it visibly distinct from the macOS host value it will be
//! translated to (they collide for some families and diverge for others —
//! `AF_INET6` is 10 on Linux, 30 on macOS; `SOL_SOCKET` is 1 on Linux,
//! `0xffff` on macOS; several `SIG*` numbers are renumbered, see the
//! authoritative `SIGxxx` table). The trailing comment on a `LINUX_*` line
//! gives the macOS counterpart only when it differs.
//!
//! Per the project's clean-room rule, these are sourced from man-pages, the
//! published UAPI numbers (`include/uapi/asm-generic/*.h` plus the aarch64 arch
//! overrides), and observed-oracle behavior — cross-checked with `pahole`
//! against a Debian kernel when a layout is in doubt — and never copied from
//! Linux kernel / glibc source. The fixed-layout UAPI structs are the
//! asm-generic layouts, which are identical on aarch64 and x86_64 (both
//! little-endian LP64); arch-specific overrides are called out inline.
//!
//! # Why this is its own leaf crate
//!
//! `carrick-abi` has no dependency on the dispatcher, the VFS, or HVF — it is
//! pure data: `const`s, `#[repr(C, packed)]` structs deriving zerocopy's
//! `FromBytes`/`IntoBytes`, and the two const-assert macros. That keeps the ABI
//! definitions a stable leaf that the runtime, the HVF engine, and the probe
//! suite all share, and keeps an ABI edit from recompiling the ~40k-line
//! runtime. The structs are `packed` because the kernel ABI is a packed byte
//! stream with explicit padding fields; the zerocopy derives let the dispatcher
//! reinterpret guest bytes as these types without an unaligned-read UB hazard.

#![no_std]

pub use carrick_syscall_abi::*;

/// Native x86_64 `write` number restored after the private host-object
/// crossing has transported an interrupted guest write.
pub const LINUX_X86_64_NR_WRITE: NativeNr = NativeNr(1);

/// Fixed guest address of the Carrick vDSO timekeeping page.
pub const LINUX_VVAR_BASE: u64 = 0x2E_0000_0000;
/// Offset of the little-endian counter frequency word in vvar.
pub const VVAR_OFF_FREQ: usize = 8;
/// Offset of the little-endian realtime base word in vvar.
pub const VVAR_OFF_REALTIME_OFF_NS: usize = 16;

use ::zerocopy::{Immutable, IntoBytes};
use bitflags::bitflags;

#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::serde::Serialize,
)]
pub enum LinuxGuestAbi {
    Aarch64,
    X86_64,
}

/// Static AArch64 syscall metadata (number → name/subsystem/support-level). Pure
/// compile-time ABI data shared by every backend's compat reporter + the CLI's
/// `syscalls` command; was carrick-vmm-hvf-private (so the Linux/KVM arm only had a
/// `lookup → None` stub). See `syscall` module docs.
pub mod syscall;

/// x86_64 syscall number table + canonical remap. Also defines [`SyscallRemap`],
/// which lives here (the leaf crate) so it can be shared by both `carrick-abi`
/// and `carrick-hal` without a cycle. `carrick-hal::guest_arch` re-exports
/// `SyscallRemap` from here.
/// Linux getrandom takes an unsigned int and rejects unknown or conflicting
/// source flags before accessing output memory.
pub const fn getrandom_flags_valid(flags: u32) -> bool {
    flags & !7 == 0 && flags & 6 != 6
}

#[cfg(test)]
mod x86_syscall_crosscheck;

/// Re-export [`SyscallRemap`] at the crate root for ergonomic use by consumers
/// that `use carrick_abi::SyscallRemap`.
pub use syscall_x86_64::SyscallRemap;

// Linux kernel-keyring ABI (`add_key(2)`, `request_key(2)`, `keyctl(2)`,
// `keyrings(7)`): serials, special keyring selectors, keyctl commands and the
// permission word. Its own module because the keyring wire format is a set of
// interlocking domains (a serial is either an allocated id OR a negative
// special selector) that only stay separated if they are separate types. The
// rendered docs live in the module itself (`keyring.rs`), so the intra-doc
// links there resolve in that module's own scope.
pub mod bpf;
pub mod keyring;
pub mod mm;

/// What `sched_rr_get_interval(2)` reports for a SCHED_OTHER task.
///
/// A `LinuxTimespec` rather than a bare nanosecond integer: a scheduling
/// interval crossing into a guest `struct timespec` as a loose `i64` is the
/// poll int-vs-timespec timeout shape that motivated the typed-domain
/// migration, and the value is written straight to guest memory.
///
/// It is NOT the RR quantum above and it is NOT zero: Linux answers a non-RR
/// task with its CFS/EEVDF base slice, and the native-arm64 Docker oracle
/// returns `tv_sec = 0, tv_nsec = 2000000` while its `sched_rr_timeslice_ms`
/// leaf reads 100. `sched_rr_get_interval01` asserts those two AGREE and so
/// fails on real Linux too — reproducing that disagreement is what makes
/// carrick match the oracle.
///
/// carrick reports SCHED_OTHER for every task (`sched_getscheduler`), so this
/// is the only branch reachable today.
pub const LINUX_SCHED_OTHER_SLICE: LinuxTimespec = LinuxTimespec::new(0, 2_000_000);

pub const LINUX_DT_FIFO: u8 = 1;
pub const LINUX_DT_CHR: u8 = 2;
pub const LINUX_DT_DIR: u8 = 4;
pub const LINUX_DT_REG: u8 = 8;
pub const LINUX_DT_LNK: u8 = 10;
pub const LINUX_DT_SOCK: u8 = 12;

pub const LINUX_AT_NULL: u64 = 0;
pub const LINUX_AT_PHDR: u64 = 3;
pub const LINUX_AT_PHENT: u64 = 4;
pub const LINUX_AT_PHNUM: u64 = 5;
pub const LINUX_AT_PAGESZ: u64 = 6;
pub const LINUX_AT_BASE: u64 = 7;
pub const LINUX_AT_FLAGS: u64 = 8;
pub const LINUX_AT_ENTRY: u64 = 9;
pub const LINUX_AT_UID: u64 = 11;
pub const LINUX_AT_EUID: u64 = 12;
pub const LINUX_AT_GID: u64 = 13;
pub const LINUX_AT_EGID: u64 = 14;
pub const LINUX_AT_PLATFORM: u64 = 15;
pub const LINUX_AT_HWCAP: u64 = 16;
pub const LINUX_AT_CLKTCK: u64 = 17;
pub const LINUX_AT_SECURE: u64 = 23;
pub const LINUX_AT_RANDOM: u64 = 25;
pub const LINUX_AT_HWCAP2: u64 = 26;
pub const LINUX_AT_EXECFN: u64 = 31;
/// Base address of the kernel-provided vDSO ELF (carrick's fast clock page).
pub const LINUX_AT_SYSINFO_EHDR: u64 = 33;

bitflags! {
    /// AArch64 Linux `AT_HWCAP` feature bits published to the guest.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxAarch64Hwcap: u64 {
        const FP = 1 << 0;
        const ASIMD = 1 << 1;
        const EVTSTRM = 1 << 2;
        const AES = 1 << 3;
        const PMULL = 1 << 4;
        const SHA1 = 1 << 5;
        const SHA2 = 1 << 6;
        const CRC32 = 1 << 7;
        const ATOMICS = 1 << 8;
        const FPHP = 1 << 9;
        const ASIMDHP = 1 << 10;
        const CPUID = 1 << 11;
        const ASIMDRDM = 1 << 12;
        const JSCVT = 1 << 13;
        const FCMA = 1 << 14;
        const LRCPC = 1 << 15;
        const DCPOP = 1 << 16;
        const SHA3 = 1 << 17;
        const ASIMDDP = 1 << 20;
        const SHA512 = 1 << 21;
        const ASIMDFHM = 1 << 23;
        const DIT = 1 << 24;
        const USCAT = 1 << 25;
        const ILRCPC = 1 << 26;
        const FLAGM = 1 << 27;
        const SB = 1 << 29;
        /// Pointer-auth address keys. NOT advertised: enabling it makes
        /// guests emit non-hint PAC instructions that need EL1 key
        /// management carrick does not provide yet.
        const PACA = 1 << 30;
        /// Pointer-auth generic key — withheld with [`Self::PACA`].
        const PACG = 1 << 31;
    }
}

bitflags! {
    /// AArch64 Linux `AT_HWCAP2` feature bits published to the guest. Bit
    /// positions derived from the live oracle: the kernel prints
    /// `/proc/cpuinfo` Features in ascending bit order across HWCAP then
    /// HWCAP2, so pairing Docker's feature string with its raw
    /// `getauxval(AT_HWCAP2)` word (0x326181 on the native arm64 oracle)
    /// names each set bit exactly.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxAarch64Hwcap2: u64 {
        const DCPODP = 1 << 0;
        const FLAGM2 = 1 << 7;
        const FRINT = 1 << 8;
        const I8MM = 1 << 13;
        const BF16 = 1 << 14;
        /// Branch Target Identification. NOT advertised: honoring it needs
        /// PROT_BTI mappings and guarded-page bits in carrick's stage-1
        /// tables.
        const BTI = 1 << 17;
        const AFP = 1 << 20;
        const RPRES = 1 << 21;
    }
}

/// Round `value` up to the next multiple of `alignment`, returning `None` on
/// overflow. `alignment` must be non-zero. Replaces the ~half-dozen private
/// `align_up` copies that were scattered across the memory/IPC subsystems.
#[must_use]
pub const fn align_up_u64(value: u64, alignment: u64) -> Option<u64> {
    match value % alignment {
        0 => Some(value),
        rem => value.checked_add(alignment - rem),
    }
}

/// Round `value` down to the previous multiple of `alignment`. `alignment`
/// must be non-zero.
#[must_use]
pub const fn align_down_u64(value: u64, alignment: u64) -> u64 {
    value / alignment * alignment
}

/// `usize` analogue of [`align_up_u64`].
#[must_use]
pub const fn align_up_usize(value: usize, alignment: usize) -> Option<usize> {
    match value % alignment {
        0 => Some(value),
        rem => value.checked_add(alignment - rem),
    }
}

/// `usize` analogue of [`align_down_u64`].
#[must_use]
pub const fn align_down_usize(value: usize, alignment: usize) -> usize {
    value / alignment * alignment
}

pub const LINUX_UTSNAME_FIELD_SIZE: usize = 65;
/// A Linux signal SET: bit `signum - 1` for signums `1..=64` (the kernel's
/// `sigset_t` wire layout for `LINUX_RT_SIGSET_SIZE == 8`). A typed set
/// instead of a bare `u64` so "which signals" values can't be silently mixed
/// with counts, masks-of-other-things, or the wrong polarity (see
/// [`SigBlockMask`]).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
    ::serde::Serialize,
    ::serde::Deserialize,
)]
pub struct SigSet(u64);

impl SigSet {
    pub const EMPTY: SigSet = SigSet(0);

    /// From the kernel wire representation (a guest `sigset_t` read, a stored
    /// per-thread mask).
    #[inline]
    pub const fn from_raw(bits: u64) -> Self {
        SigSet(bits)
    }

    /// The kernel wire representation (to write a guest `sigset_t`, to hand a
    /// waiter/backend boundary that speaks raw bits).
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// True iff `signum` (1..=64) is in the set; out-of-range is never in.
    #[inline]
    pub fn contains(self, signum: i32) -> bool {
        match signum {
            1..=64 => self.0 & (1u64 << (signum - 1)) != 0,
            _ => false,
        }
    }

    #[inline]
    pub const fn union(self, other: SigSet) -> SigSet {
        SigSet(self.0 | other.0)
    }

    /// `self` plus `signum` (1..=64; out-of-range is a no-op — sigset_t has
    /// nowhere to put it).
    #[inline]
    pub fn with(self, signum: i32) -> SigSet {
        match signum {
            1..=64 => SigSet(self.0 | (1u64 << (signum - 1))),
            _ => self,
        }
    }

    /// `self` minus `signum` (1..=64; out-of-range is a no-op — it was never
    /// in the set).
    #[inline]
    pub fn without(self, signum: i32) -> SigSet {
        match signum {
            1..=64 => SigSet(self.0 & !(1u64 << (signum - 1))),
            _ => self,
        }
    }

    #[inline]
    pub const fn intersect(self, other: SigSet) -> SigSet {
        SigSet(self.0 & other.0)
    }

    /// The signals in `self` that are NOT in `other` (`self & !other`).
    #[inline]
    pub const fn difference(self, other: SigSet) -> SigSet {
        SigSet(self.0 & !other.0)
    }

    /// Every signal NOT in `self`.
    #[inline]
    pub const fn complement(self) -> SigSet {
        SigSet(!self.0)
    }

    /// The lowest-numbered signal in the set (Linux delivers lowest-first), or
    /// `None` when the set is empty.
    #[inline]
    pub const fn lowest_signum(self) -> Option<i32> {
        if self.0 == 0 {
            None
        } else {
            Some(self.0.trailing_zeros() as i32 + 1)
        }
    }
}

impl core::fmt::Debug for SigSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SigSet({:#x})", self.0)
    }
}

/// Signals that must NOT wake a parked signal wait — the OPPOSITE polarity of
/// [`SigSet`] as a wait/wake set, kept as a distinct type because confusing
/// the two is exactly how `rt_sigtimedwait(set=∅)` wedged forever (the park
/// blocked `!wait_set` = everything). There is deliberately NO general
/// `from_raw`: a block mask can only be built by the named semantic
/// constructors, so every construction site states what may and may not wake
/// the park.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
    ::serde::Serialize,
    ::serde::Deserialize,
)]
pub struct SigBlockMask(u64);

impl SigBlockMask {
    /// Nothing blocked: any pending signal wakes the park.
    pub const NONE: SigBlockMask = SigBlockMask(0);

    /// The park for `rt_sigtimedwait`/`sigwait`: a WAIT-SET signal always
    /// wakes (sigtimedwait dequeues signals even while blocked — the
    /// canonical block-then-wait usage); an unblocked CAUGHT signal outside
    /// the set wakes to EINTR the wait; a signal that is EITHER blocked by
    /// the thread's mask OR currently ignored-at-delivery must do neither.
    #[inline]
    pub const fn for_signal_wait(
        wait_set: SigSet,
        thread_mask: SigSet,
        ignored_dispositions: SigSet,
    ) -> SigBlockMask {
        Self::blocking_all_of(SigSet(
            !wait_set.0 & (thread_mask.0 | ignored_dispositions.0),
        ))
    }

    /// Everything that must NOT complete the wait with EINTR: the wait set
    /// itself (a wake for it re-dispatches and dequeues) plus this mask.
    /// `for_signal_wait`'s output is `!wait_set & …`, so the union is exactly
    /// `wait_set | thread_mask | ignored` restricted to non-set signals.
    #[inline]
    pub const fn non_eintr_union(self, wait_set: SigSet) -> SigSet {
        SigSet(self.0 | wait_set.0)
    }

    /// A park that must not be woken by EXACTLY the signals in `set` — the
    /// wait's complete effective block mask, already fully composed by the
    /// caller (a `sigsuspend` temporary thread mask, or a
    /// [`SigBlockMask::non_eintr_union`] product fed back into a pending
    /// check). Named so construction sites state that the whole set blocks;
    /// there is deliberately no bare `from_raw` (see the type docs).
    #[inline]
    pub const fn blocking_all_of(set: SigSet) -> SigBlockMask {
        SigBlockMask(set.0 & !((1u64 << (LINUX_SIGKILL - 1)) | (1u64 << (LINUX_SIGSTOP - 1))))
    }

    /// The waiter/backend boundary representation (bit `signum-1` blocked).
    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl core::fmt::Debug for SigBlockMask {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SigBlockMask({:#x})", self.0)
    }
}

/// The signal-masking POLICY of a blocking fd/child wait — replaces the
/// boolean-blind `(block_signals: u64, mask_replaces: bool)` pair whose
/// misuse produced the ppollunblock/maskfork bug class. The variant IS the
/// semantics: `Replace` is the ppoll/pselect6/epoll_pwait shape (the caller
/// sigmask REPLACES the thread's persistent mask for the wait — a signal the
/// temp mask unblocks must interrupt even if persistently blocked); `Additive`
/// is a plain blocking syscall (the thread's persistent mask gates the wait;
/// the carried set is ADDITIONALLY blocked, usually empty).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::fmt::Debug,
    ::serde::Serialize,
    ::serde::Deserialize,
)]
pub enum WaitSigMask {
    Additive(SigSet),
    Replace(SigSet),
}

impl WaitSigMask {
    /// Plain wait, nothing extra blocked (the overwhelmingly common case).
    pub const NONE: WaitSigMask = WaitSigMask::Additive(SigSet::EMPTY);

    /// The raw bits handed to the waiter boundary (ppoll/kqueue backends take
    /// bare `u64` block masks; bit `signum-1`).
    #[inline]
    pub const fn raw_block_bits(self) -> u64 {
        match self {
            WaitSigMask::Additive(s) | WaitSigMask::Replace(s) => s.raw(),
        }
    }

    /// The typed park block mask for the waiter boundary: in EITHER policy the
    /// waiter blocks the carried set for the duration of the park (the
    /// additive-vs-replace distinction only matters to the dispatcher's
    /// pending-signal predicate, which sees the full [`WaitSigMask`]). Same
    /// bits as [`raw_block_bits`](Self::raw_block_bits).
    #[inline]
    pub const fn block_mask(self) -> SigBlockMask {
        match self {
            WaitSigMask::Additive(s) | WaitSigMask::Replace(s) => SigBlockMask::blocking_all_of(s),
        }
    }
}

pub const LINUX_DIRENT64_HEADER_SIZE: usize = core::mem::size_of::<LinuxDirent64Header>();

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxStatfs {
    pub f_type: i64,
    pub f_bsize: i64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_fsid: [i32; 2],
    pub f_namelen: i64,
    pub f_frsize: i64,
    pub f_flags: i64,
    pub f_spare: [i64; 4],
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxWinsize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

impl LinuxWinsize {
    pub fn terminal_80x24() -> Self {
        Self {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }
}

/// `c_cflag` character-size mask, from Linux's asm-generic `termbits.h`
/// (`CSIZE` = `0o000060`; the values inside it are CS5 = `0`, CS6 = `0o000020`,
/// CS7 = `0o000040`, CS8 = `0o000060`). aarch64 uses the asm-generic table, so
/// this is what a guest sees on every arch carrick emulates.
pub const LINUX_CSIZE: u32 = 0o000060;
/// `c_cflag` 8-bit character size (`CS8` = `0o000060` = the whole
/// [`LINUX_CSIZE`] mask).
///
/// This pair lives in the ABI crate rather than in a host termios translation
/// table because forcing CS8 at store time is *guest* semantics, not a
/// Linux↔Darwin bit translation: Linux's pty line discipline has no UART and
/// never stores CS5-CS7, so the readback must report CS8 whatever the guest
/// asked for, on every host carrick runs on. The Darwin-side CSIZE/CS6/CS7/CS8
/// bit positions differ and stay in the macOS-only translation table in
/// `carrick-kernel`'s `host_tty`.
pub const LINUX_CS8: u32 = 0o000060;

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxTermios {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_line: u8,
    pub c_cc: [u8; 19],
    pub c_ispeed: u32,
    pub c_ospeed: u32,
}

impl LinuxTermios {
    pub fn default_cooked() -> Self {
        let mut c_cc = [0u8; 19];
        c_cc[0] = 0x03; // VINTR  (Ctrl+C)
        c_cc[1] = 0x1c; // VQUIT  (Ctrl+\)
        c_cc[2] = 0x7f; // VERASE (DEL)
        c_cc[3] = 0x15; // VKILL  (Ctrl+U)
        c_cc[4] = 0x04; // VEOF   (Ctrl+D)
        c_cc[5] = 0; // VTIME
        c_cc[6] = 1; // VMIN
        c_cc[7] = 0; // VSWTC
        c_cc[8] = 0x11; // VSTART  (Ctrl+Q)
        c_cc[9] = 0x13; // VSTOP   (Ctrl+S)
        c_cc[10] = 0x1a; // VSUSP   (Ctrl+Z)
        c_cc[11] = 0; // VEOL
        c_cc[12] = 0x12; // VREPRINT (Ctrl+R)
        c_cc[13] = 0x0f; // VDISCARD (Ctrl+O)
        c_cc[14] = 0x17; // VWERASE  (Ctrl+W)
        c_cc[15] = 0x16; // VLNEXT   (Ctrl+V)
        c_cc[16] = 0; // VEOL2
        // indices 17 and 18 reserved, remain 0
        Self {
            c_iflag: 0x4502,
            c_oflag: 0x0005,
            c_cflag: 0x04bf,
            c_lflag: 0x803b,
            c_line: 0,
            c_cc,
            c_ispeed: 38400,
            c_ospeed: 38400,
        }
    }
}

/// Linux `struct termio` (TCGETA/TCSETA) wire format (18 bytes).
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxTermio {
    pub c_iflag: u16,
    pub c_oflag: u16,
    pub c_cflag: u16,
    pub c_lflag: u16,
    pub c_line: u8,
    pub c_cc: [u8; 8],
}

/// Linux x86 FXSAVE 32-byte header wire layout.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxFxsaveHeader {
    pub fcw: u16,
    pub fsw: u16,
    pub ftwx: u8,
    pub _reserved1: u8,
    pub last_opcode: u16,
    pub last_ip: u64,
    pub last_dp: u64,
    pub mxcsr: u32,
    pub mxcsr_mask: u32,
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxEventfdValue {
    pub value: u64,
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxEpollEvent {
    pub events: u32,
    pub _pad: u32,
    pub data: EpollUserData,
}

impl LinuxEpollEvent {
    pub const fn new(events: u32, data: EpollUserData) -> Self {
        Self {
            events,
            _pad: 0,
            data,
        }
    }

    pub fn decode_aarch64(bytes: [u8; 16]) -> Self {
        Self {
            events: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            _pad: 0,
            data: EpollUserData::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
        }
    }

    pub const fn encode_aarch64(self) -> [u8; 16] {
        let ev = self.events.to_le_bytes();
        let data = self.data.to_le_bytes();
        [
            ev[0], ev[1], ev[2], ev[3], 0, 0, 0, 0, data[0], data[1], data[2], data[3], data[4],
            data[5], data[6], data[7],
        ]
    }
}

/// Linux/x86_64 `struct epoll_event`.
///
/// The x86_64 UAPI packs `data` immediately after the 32-bit event mask, so
/// guest-visible epoll arrays have a 12-byte stride. Keep this separate from
/// [`LinuxEpollEvent`], whose 16-byte asm-generic/aarch64 layout remains the
/// internal canonical representation for dispatcher state.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxX8664EpollEvent {
    pub events: u32,
    pub data: EpollUserData,
}

impl LinuxX8664EpollEvent {
    pub fn decode_event(bytes: [u8; 12]) -> LinuxEpollEvent {
        LinuxEpollEvent::new(
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            EpollUserData::from_le_bytes([
                bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
            ]),
        )
    }

    pub const fn encode_event(event: LinuxEpollEvent) -> [u8; 12] {
        let ev = event.events.to_le_bytes();
        let data = event.data.to_le_bytes();
        [
            ev[0], ev[1], ev[2], ev[3], data[0], data[1], data[2], data[3], data[4], data[5],
            data[6], data[7],
        ]
    }
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxMsghdr {
    pub name: u64,
    pub namelen: u32,
    pub _pad0: u32,
    pub iov: u64,
    pub iovlen: u64,
    pub control: u64,
    pub controllen: u64,
    pub flags: u32,
    pub _pad1: u32,
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxMmsghdr {
    pub msg_hdr: LinuxMsghdr,
    pub msg_len: u32,
    pub _pad: u32,
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxCapabilityHeader {
    pub version: u32,
    pub pid: i32,
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxCapabilityData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

impl LinuxCapabilityData {
    pub const fn empty() -> Self {
        Self {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }
    }

    pub const fn is_empty(self) -> bool {
        self.effective == 0 && self.permitted == 0 && self.inheritable == 0
    }
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxFdPair {
    pub read_fd: i32,
    pub write_fd: i32,
}

/// Guest-Linux `struct ip_mreq_source`, the optval of the source-specific
/// multicast options ([`LINUX_IP_ADD_SOURCE_MEMBERSHIP`] and friends).
///
/// The field ORDER is the ABI here, and it is NOT universal: Linux orders it
/// `multiaddr, interface, sourceaddr` while Darwin orders it
/// `multiaddr, sourceaddr, interface`. This type exists so that difference is
/// carried by named fields with a typed conversion instead of an untyped byte
/// swap — the same reason the rest of this crate models wire layouts rather
/// than indexing into buffers.
///
/// All three are `struct in_addr` in NETWORK byte order, so they are held as
/// raw octets: there is no host-endian value here to convert, and calling one
/// a `u32` would invite exactly that mistake.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxIpMreqSource {
    pub multiaddr: [u8; 4],
    pub interface: [u8; 4],
    pub sourceaddr: [u8; 4],
}

// ----- Netlink (AF_NETLINK / NETLINK_ROUTE) ABI ---------------------------
//
// macOS has no AF_NETLINK, so carrick synthesises just enough of the
// rtnetlink wire format for glibc's __check_pf / getaddrinfo and the
// `ip`/`ss` tools to enumerate a loopback interface and stop. These are
// the kernel uapi layouts (all little-endian on aarch64).

/// `struct nlmsghdr` — header on every netlink message.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxNlMsgHdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

/// `struct ifinfomsg` — payload of an RTM_NEWLINK message.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxIfInfoMsg {
    pub ifi_family: u8,
    pub ifi_pad: u8,
    pub ifi_type: u16,
    pub ifi_index: i32,
    pub ifi_flags: u32,
    pub ifi_change: u32,
}

/// `struct ifaddrmsg` — payload of an RTM_NEWADDR message.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxIfAddrMsg {
    pub ifa_family: u8,
    pub ifa_prefixlen: u8,
    pub ifa_flags: u8,
    pub ifa_scope: u8,
    pub ifa_index: u32,
}

/// `struct rtmsg` — payload of an RTM_NEWROUTE message (a routing-table entry).
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxRtMsg {
    pub rtm_family: u8,
    pub rtm_dst_len: u8,
    pub rtm_src_len: u8,
    pub rtm_tos: u8,
    pub rtm_table: u8,
    pub rtm_protocol: u8,
    pub rtm_scope: u8,
    pub rtm_type: u8,
    pub rtm_flags: u32,
}

/// `struct ndmsg` — payload of an RTM_NEWNEIGH message (a neighbour entry).
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxNdMsg {
    pub ndm_family: u8,
    pub ndm_pad1: u8,
    pub ndm_pad2: u16,
    pub ndm_ifindex: i32,
    pub ndm_state: u16,
    pub ndm_flags: u8,
    pub ndm_type: u8,
}

/// `struct rtattr` — TLV attribute header used inside rtnetlink payloads.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxRtAttr {
    pub rta_len: u16,
    pub rta_type: u16,
}

// nlmsg_type values.
pub const LINUX_NLMSG_NOOP: u16 = 1;
pub const LINUX_NLMSG_ERROR: u16 = 2;
pub const LINUX_NLMSG_DONE: u16 = 3;
pub const LINUX_RTM_GETLINK: u16 = 18;
pub const LINUX_RTM_NEWLINK: u16 = 16;
pub const LINUX_RTM_GETADDR: u16 = 22;
pub const LINUX_RTM_NEWADDR: u16 = 20;
pub const LINUX_RTM_NEWROUTE: u16 = 24;
pub const LINUX_RTM_GETROUTE: u16 = 26;
pub const LINUX_RTM_NEWNEIGH: u16 = 28;
pub const LINUX_RTM_GETNEIGH: u16 = 30;

// rtattr types inside an rtmsg (RTM_*ROUTE).
pub const LINUX_RTA_DST: u16 = 1;
pub const LINUX_RTA_OIF: u16 = 4;
pub const LINUX_RTA_GATEWAY: u16 = 5;
// rtm_table / rtm_protocol / rtm_type / rtm_scope values for a connected route.
pub const LINUX_RT_TABLE_MAIN: u8 = 254;
pub const LINUX_RTPROT_KERNEL: u8 = 2;
pub const LINUX_RTN_UNICAST: u8 = 1;

// nlmsg_flags.
pub const LINUX_NLM_F_MULTI: u16 = 0x2;

// Interface flags / types we report for `lo`.
pub const LINUX_IFF_UP: u32 = 0x1;
pub const LINUX_IFF_BROADCAST: u32 = 0x2;
pub const LINUX_IFF_DEBUG: u32 = 0x4;
pub const LINUX_IFF_LOOPBACK: u32 = 0x8;
pub const LINUX_IFF_POINTOPOINT: u32 = 0x10;
pub const LINUX_IFF_RUNNING: u32 = 0x40;
pub const LINUX_IFF_NOARP: u32 = 0x80;
pub const LINUX_IFF_PROMISC: u32 = 0x100;
pub const LINUX_IFF_MULTICAST: u32 = 0x1000;
pub const LINUX_ARPHRD_ETHER: u16 = 1;
pub const LINUX_ARPHRD_LOOPBACK: u16 = 772;
// rtnetlink address scopes (rtnetlink.h rt_scope_t).
pub const LINUX_RT_SCOPE_UNIVERSE: u8 = 0;
pub const LINUX_RT_SCOPE_LINK: u8 = 253;
pub const LINUX_RT_SCOPE_HOST: u8 = 254;

// rtattr types.
pub const LINUX_IFLA_ADDRESS: u16 = 1;
pub const LINUX_IFLA_IFNAME: u16 = 3;
pub const LINUX_IFA_ADDRESS: u16 = 1;
pub const LINUX_IFA_LOCAL: u16 = 2;
pub const LINUX_IFA_LABEL: u16 = 3;
pub const LINUX_IFA_BROADCAST: u16 = 4;
/// `IFA_CACHEINFO`: `struct ifa_cacheinfo { prefered, valid, cstamp, tstamp }`,
/// four `u32`s. Linux emits it on every address; `INFINITY_LIFE_TIME` is `~0`.
pub const LINUX_IFA_CACHEINFO: u16 = 6;
/// `IFA_FLAGS`: the 32-bit flag word that supersedes `ifaddrmsg.ifa_flags`.
pub const LINUX_IFA_FLAGS: u16 = 8;
/// `IFA_F_PERMANENT`: a statically configured address, which is what every
/// address in a container netns is.
pub const LINUX_IFA_F_PERMANENT: u32 = 0x80;
/// `INFINITY_LIFE_TIME`, the lifetime a permanent address reports.
pub const LINUX_IFA_INFINITY_LIFE_TIME: u32 = u32::MAX;

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxDirent64Header {
    pub d_ino: u64,
    pub d_off: i64,
    pub d_reclen: u16,
    pub d_type: u8,
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxAuxvEntry {
    pub a_type: u64,
    pub a_val: u64,
}

impl LinuxAuxvEntry {
    pub const fn new(a_type: u64, a_val: u64) -> Self {
        Self { a_type, a_val }
    }

    pub fn tag(self) -> u64 {
        self.a_type
    }

    pub fn value(self) -> u64 {
        self.a_val
    }
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxIovec {
    pub iov_base: u64,
    pub iov_len: u64,
}

impl LinuxIovec {
    pub const fn new(iov_base: u64, iov_len: u64) -> Self {
        Self { iov_base, iov_len }
    }
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxOpenHow {
    pub flags: u64,
    pub mode: u64,
    pub resolve: u64,
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxCloneArgs {
    pub flags: u64,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxTimespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

impl LinuxTimespec {
    pub const fn new(tv_sec: i64, tv_nsec: i64) -> Self {
        Self { tv_sec, tv_nsec }
    }
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxItimerspec {
    pub it_interval: LinuxTimespec,
    pub it_value: LinuxTimespec,
}

impl LinuxItimerspec {
    pub const fn new(it_interval: LinuxTimespec, it_value: LinuxTimespec) -> Self {
        Self {
            it_interval,
            it_value,
        }
    }
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxTimerfdExpirations {
    pub expirations: u64,
}

/// Linux `struct mq_attr` (mq_getattr(3)/mq_setattr(3)). On a 64-bit kernel it
/// is `long mq_flags, mq_maxmsg, mq_msgsize, mq_curmsgs` followed by `long
/// __reserved[4]` — eight `long`s total = 64 bytes. carrick fills the four named
/// fields and zeroes the reserved tail.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxMqAttr {
    /// O_NONBLOCK iff the queue description is non-blocking (the only bit Linux
    /// reports/accepts here). mq_open's `attr` argument ignores this field.
    pub mq_flags: i64,
    /// Max number of messages the queue can hold.
    pub mq_maxmsg: i64,
    /// Max byte size of a single message.
    pub mq_msgsize: i64,
    /// Messages currently queued.
    pub mq_curmsgs: i64,
    /// Kernel-reserved padding (`long __reserved[4]`), always zero.
    pub __reserved: [i64; 4],
}

/// Linux aarch64 `struct sigevent` as the kernel reads it for `mq_notify(3)`.
/// The kernel only consults the first three members (`sigev_value`,
/// `sigev_signo`, `sigev_notify`); the trailing `_sigev_un` union is padding for
/// the cases the kernel surface needs (SIGEV_SIGNAL / SIGEV_NONE), so the whole
/// struct is modelled as a 64-byte blob. `sigev_value` is the `union sigval`
/// (a pointer-or-int, 8 bytes on aarch64). The named members sit at fixed
/// offsets: value@0, signo@8, notify@12.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxSigevent {
    /// `union sigval` — the value delivered with a SIGEV_SIGNAL notification.
    pub sigev_value: u64,
    /// Signal number to deliver for SIGEV_SIGNAL.
    pub sigev_signo: i32,
    /// SIGEV_SIGNAL(0) / SIGEV_NONE(1) / SIGEV_THREAD(2).
    pub sigev_notify: i32,
    /// `_sigev_un` union tail (sigev_notify_function/_attribute/_tid + pad). The
    /// kernel surface never reads these, so they are opaque padding here.
    pub _sigev_un: [u8; 48],
}

/// `sigev_notify` values (sigevent(7)).
pub const LINUX_SIGEV_SIGNAL: i32 = 0;
pub const LINUX_SIGEV_NONE: i32 = 1;
pub const LINUX_SIGEV_THREAD: i32 = 2;

pub const LINUX_TIME_OK: i64 = 0;
pub const LINUX_TIME_INS: i64 = 1;
pub const LINUX_TIME_DEL: i64 = 2;
pub const LINUX_TIME_OOP: i64 = 3;
pub const LINUX_TIME_WAIT: i64 = 4;
pub const LINUX_TIME_ERROR: i64 = 5;

pub const LINUX_STA_PLL: i32 = 0x0001;
pub const LINUX_STA_PPSFREQ: i32 = 0x0002;
pub const LINUX_STA_PPSTIME: i32 = 0x0004;
pub const LINUX_STA_FLL: i32 = 0x0008;
pub const LINUX_STA_INS: i32 = 0x0010;
pub const LINUX_STA_DEL: i32 = 0x0020;
pub const LINUX_STA_UNSYNC: i32 = 0x0040;
pub const LINUX_STA_FREQHOLD: i32 = 0x0080;
pub const LINUX_STA_PPSSIGNAL: i32 = 0x0100;
pub const LINUX_STA_PPSJITTER: i32 = 0x0200;
pub const LINUX_STA_PPSWANDER: i32 = 0x0400;
pub const LINUX_STA_PPSERROR: i32 = 0x0800;
pub const LINUX_STA_CLOCKERR: i32 = 0x1000;
pub const LINUX_STA_NANO: i32 = 0x2000;
pub const LINUX_STA_MODE: i32 = 0x4000;
pub const LINUX_STA_CLK: i32 = 0x8000;
pub const LINUX_STA_RONLY: i32 = LINUX_STA_PPSSIGNAL
    | LINUX_STA_PPSJITTER
    | LINUX_STA_PPSWANDER
    | LINUX_STA_PPSERROR
    | LINUX_STA_CLOCKERR
    | LINUX_STA_NANO
    | LINUX_STA_MODE
    | LINUX_STA_CLK;

pub const LINUX_ADJ_OFFSET: u32 = 0x0001;
pub const LINUX_ADJ_FREQUENCY: u32 = 0x0002;
pub const LINUX_ADJ_MAXERROR: u32 = 0x0004;
pub const LINUX_ADJ_ESTERROR: u32 = 0x0008;
pub const LINUX_ADJ_STATUS: u32 = 0x0010;
pub const LINUX_ADJ_TIMECONST: u32 = 0x0020;
pub const LINUX_ADJ_TAI: u32 = 0x0080;
pub const LINUX_ADJ_SETOFFSET: u32 = 0x0100;
pub const LINUX_ADJ_MICRO: u32 = 0x1000;
pub const LINUX_ADJ_NANO: u32 = 0x2000;
pub const LINUX_ADJ_TICK: u32 = 0x4000;
pub const LINUX_ADJ_OFFSET_SINGLESHOT: u32 = 0x8001;
pub const LINUX_ADJ_OFFSET_SS_READ: u32 = 0xa001;
pub const LINUX_ADJ_OFFSET_SINGLESHOT_FLAG_ONLY: u32 = 0x8000;

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxTimex {
    pub modes: u32,
    pub _pad0: u32,
    pub offset: i64,
    pub freq: i64,
    pub maxerror: i64,
    pub esterror: i64,
    pub status: i32,
    pub _pad1: u32,
    pub constant: i64,
    pub precision: i64,
    pub tolerance: i64,
    pub time: LinuxTimeval,
    pub tick: i64,
    pub ppsfreq: i64,
    pub jitter: i64,
    pub shift: i32,
    pub _pad2: u32,
    pub stabil: i64,
    pub jitcnt: i64,
    pub calcnt: i64,
    pub errcnt: i64,
    pub stbcnt: i64,
    pub tai: i32,
    pub _pad3: [u32; 11],
}

impl LinuxTimex {
    pub const fn new_read_state(time: LinuxTimeval) -> Self {
        Self {
            modes: 0,
            _pad0: 0,
            offset: 0,
            freq: 0,
            maxerror: 16_000_000,
            esterror: 16_000_000,
            status: LINUX_STA_UNSYNC,
            _pad1: 0,
            constant: 2,
            precision: 1,
            tolerance: 32_768_000,
            time,
            tick: 10_000,
            ppsfreq: 0,
            jitter: 0,
            shift: 0,
            _pad2: 0,
            stabil: 0,
            jitcnt: 0,
            calcnt: 0,
            errcnt: 0,
            stbcnt: 0,
            tai: 0,
            _pad3: [0; 11],
        }
    }

    pub const fn invalid_mode_error_state() -> Self {
        Self::new_read_state(LinuxTimeval::new(0, 0))
    }
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxItimerval {
    pub it_interval: LinuxTimeval,
    pub it_value: LinuxTimeval,
}

impl LinuxItimerval {
    pub const fn new(it_interval: LinuxTimeval, it_value: LinuxTimeval) -> Self {
        Self {
            it_interval,
            it_value,
        }
    }

    pub const fn zeroed() -> Self {
        Self {
            it_interval: LinuxTimeval::new(0, 0),
            it_value: LinuxTimeval::new(0, 0),
        }
    }
}

/// The guest's default UTS hostname and NIS domainname. SINGLE SOURCE OF TRUTH:
/// `uname(2)` nodename/domainname, `/proc/sys/kernel/hostname`, and the
/// synthesized `/etc/hosts` self-mapping all read from here, so the guest's own
/// name resolves consistently (`gethostbyname(gethostname())` works) and there
/// is no drift between subsystems. Under the current `--net=host` contract there
/// is exactly one global hostname; when UTS namespaces land, a per-namespace
/// hostname store replaces these constants at a single accessor instead of
/// scattered string literals.
pub const CARRICK_HOSTNAME: &str = "carrick";
pub const CARRICK_DOMAINNAME: &str = "localdomain";

/// The guest kernel release and version strings. SAME single-source rule as the
/// hostname above, for the same reason: `uname(2)`,
/// `/proc/sys/kernel/osrelease`, `/proc/sys/kernel/version` and `/proc/version`
/// are all cross-checked against each other by `newuname01`, and they had
/// drifted — `uname` said `6.12.0-carrick` / `#1 Carrick` while the procfs
/// leaves said `6.6.0-carrick` / `#1 SMP PREEMPT_DYNAMIC`.
///
/// The release is also LTP's `.min_kver` gate (`tst_kvercmp`), so raising it
/// un-TCONFs whole tests: change it only together with the feature work that
/// earns the new floor.
pub const CARRICK_KERNEL_RELEASE: &str = "6.12.0-carrick";
pub const CARRICK_KERNEL_VERSION: &str = "#1 SMP PREEMPT_DYNAMIC";

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxUtsname {
    pub sysname: [u8; LINUX_UTSNAME_FIELD_SIZE],
    pub nodename: [u8; LINUX_UTSNAME_FIELD_SIZE],
    pub release: [u8; LINUX_UTSNAME_FIELD_SIZE],
    pub version: [u8; LINUX_UTSNAME_FIELD_SIZE],
    pub machine: [u8; LINUX_UTSNAME_FIELD_SIZE],
    pub domainname: [u8; LINUX_UTSNAME_FIELD_SIZE],
}

impl LinuxUtsname {
    pub fn carrick_aarch64() -> Self {
        let mut utsname = Self {
            sysname: [0; LINUX_UTSNAME_FIELD_SIZE],
            nodename: [0; LINUX_UTSNAME_FIELD_SIZE],
            release: [0; LINUX_UTSNAME_FIELD_SIZE],
            version: [0; LINUX_UTSNAME_FIELD_SIZE],
            machine: [0; LINUX_UTSNAME_FIELD_SIZE],
            domainname: [0; LINUX_UTSNAME_FIELD_SIZE],
        };
        write_linux_c_field(&mut utsname.sysname, b"Linux");
        write_linux_c_field(&mut utsname.nodename, CARRICK_HOSTNAME.as_bytes());
        write_linux_c_field(&mut utsname.release, CARRICK_KERNEL_RELEASE.as_bytes());
        write_linux_c_field(&mut utsname.version, CARRICK_KERNEL_VERSION.as_bytes());
        write_linux_c_field(&mut utsname.machine, b"aarch64");
        write_linux_c_field(&mut utsname.domainname, CARRICK_DOMAINNAME.as_bytes());
        utsname
    }

    /// Like [`carrick_aarch64`](Self::carrick_aarch64) but with a runtime-resolved
    /// `nodename` (the guest's hostname — the macOS host's short name under
    /// `--net=host`, or the `carrick` fallback). `uname(2)` uses this so the
    /// reported nodename stays in lockstep with `/proc/sys/kernel/hostname` and
    /// the `/etc/hosts` self-mapping. A nodename longer than the UTS field is
    /// truncated to fit (NUL-terminated within the fixed buffer).
    pub fn carrick_aarch64_with_nodename(nodename: &str) -> Self {
        let mut utsname = Self::carrick_aarch64();
        // Re-zero before writing: `write_linux_c_field` only copies the value
        // bytes (it does not clear the tail), so overwriting the longer default
        // nodename in place would leave a stale suffix (e.g. "Mac" over "carrick"
        // → "Macrick").
        utsname.nodename = [0; LINUX_UTSNAME_FIELD_SIZE];
        write_linux_c_field(&mut utsname.nodename, nodename.as_bytes());
        utsname
    }

    /// Same as [`Self::carrick_aarch64`] but reports `machine = x86_64`. Used
    /// for amd64 containers running under Rosetta translation, so the x86_64
    /// guest — and Rosetta itself — sees its real emulated architecture.
    pub fn carrick_x86_64() -> Self {
        let mut utsname = Self::carrick_aarch64();
        utsname.machine = [0; LINUX_UTSNAME_FIELD_SIZE];
        write_linux_c_field(&mut utsname.machine, b"x86_64");
        utsname
    }

    /// [`carrick_x86_64`](Self::carrick_x86_64) with a runtime-resolved
    /// `nodename` — the Rosetta (amd64) counterpart of
    /// [`carrick_aarch64_with_nodename`](Self::carrick_aarch64_with_nodename),
    /// so an x86_64 guest's `uname(2)` reports both its emulated machine and the
    /// resolved guest hostname (kept in lockstep with
    /// `/proc/sys/kernel/hostname`).
    pub fn carrick_x86_64_with_nodename(nodename: &str) -> Self {
        let mut utsname = Self::carrick_x86_64();
        utsname.nodename = [0; LINUX_UTSNAME_FIELD_SIZE];
        write_linux_c_field(&mut utsname.nodename, nodename.as_bytes());
        utsname
    }
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxRlimit {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

impl LinuxRlimit {
    pub const fn new(rlim_cur: u64, rlim_max: u64) -> Self {
        Self { rlim_cur, rlim_max }
    }
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxRusage {
    pub ru_utime: LinuxTimeval,
    pub ru_stime: LinuxTimeval,
    pub ru_maxrss: i64,
    pub ru_ixrss: i64,
    pub ru_idrss: i64,
    pub ru_isrss: i64,
    pub ru_minflt: i64,
    pub ru_majflt: i64,
    pub ru_nswap: i64,
    pub ru_inblock: i64,
    pub ru_oublock: i64,
    pub ru_msgsnd: i64,
    pub ru_msgrcv: i64,
    pub ru_nsignals: i64,
    pub ru_nvcsw: i64,
    pub ru_nivcsw: i64,
}

const _: () =
    assert!(core::mem::size_of::<LinuxRusage>() == carrick_syscall_abi::LINUX_RUSAGE_BYTES);

impl LinuxRusage {
    /// Render the shared process accounting counters in the Linux wire format.
    pub const fn from_accounting(
        user_us: u64,
        system_us: u64,
        maxrss_bytes: u64,
        majflt: u64,
    ) -> Self {
        let mut usage = Self::zeroed();
        usage.ru_utime =
            LinuxTimeval::new((user_us / 1_000_000) as i64, (user_us % 1_000_000) as i64);
        usage.ru_stime = LinuxTimeval::new(
            (system_us / 1_000_000) as i64,
            (system_us % 1_000_000) as i64,
        );
        usage.ru_maxrss = (maxrss_bytes / 1024) as i64;
        usage.ru_majflt = majflt as i64;
        usage
    }

    pub const fn zeroed() -> Self {
        Self {
            ru_utime: LinuxTimeval::new(0, 0),
            ru_stime: LinuxTimeval::new(0, 0),
            ru_maxrss: 0,
            ru_ixrss: 0,
            ru_idrss: 0,
            ru_isrss: 0,
            ru_minflt: 0,
            ru_majflt: 0,
            ru_nswap: 0,
            ru_inblock: 0,
            ru_oublock: 0,
            ru_msgsnd: 0,
            ru_msgrcv: 0,
            ru_nsignals: 0,
            ru_nvcsw: 0,
            ru_nivcsw: 0,
        }
    }
}

#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxSysinfo {
    pub uptime: i64,
    pub loads: [u64; 3],
    pub totalram: u64,
    pub freeram: u64,
    pub sharedram: u64,
    pub bufferram: u64,
    pub totalswap: u64,
    pub freeswap: u64,
    pub procs: u16,
    // Reproduce the naturally-aligned kernel `struct sysinfo` (aarch64) under
    // repr(C,packed): a 2-byte explicit pad after `procs` + 4 implicit-alignment
    // bytes before the next u64, then a 4-byte trailing pad. The old single
    // `_padding: [u8; 8]` shifted totalhigh/freehigh/mem_unit by 2 bytes (the
    // guest read mem_unit as 65536). Size is now 112, matching Linux. (audit M4)
    pub pad: u16,
    pub _pad_align: [u8; 4],
    pub totalhigh: u64,
    pub freehigh: u64,
    pub mem_unit: u32,
    pub _f: [u8; 4],
}

/// Linux 64-bit `struct flock` / `struct flock64` used by `fcntl` locking (`F_GETLK`, `F_SETLK`, `F_SETLKW`, `F_OFD_*`).
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxFlock64 {
    pub l_type: i16,
    pub l_whence: i16,
    pub __pad1: [u8; 4],
    pub l_start: i64,
    pub l_len: i64,
    pub l_pid: i32,
    pub __pad2: [u8; 4],
}

/// Linux `struct f_owner_ex` used by `fcntl(F_GETOWN_EX, F_SETOWN_EX)`.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxFOwnerEx {
    pub owner_type: i32,
    pub owner_pid: i32,
}

/// Linux `struct ifreq` used by network ioctl requests (`SIOCGIFNAME`, `SIOCGIFINDEX`, `SIOCGIFFLAGS`, etc.).
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxIfreq {
    pub ifr_name: [u8; LINUX_IFNAMSIZ],
    pub ifr_ifru: [u8; 24],
}

/// Linux `struct ifconf` used by `SIOCGIFCONF`.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxIfconf {
    pub ifc_len: i32,
    pub __pad: [u8; 4],
    pub ifc_buf: u64,
}

/// Linux `struct procmap_query` used by `ioctl(PROCMAP_QUERY)` on a
/// `/proc/<pid>/maps` descriptor.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxProcmapQuery {
    pub size: u64,
    pub query_flags: u64,
    pub query_addr: u64,
    pub vma_start: u64,
    pub vma_end: u64,
    pub vma_flags: u64,
    pub vma_page_size: u64,
    pub vma_offset: u64,
    pub inode: u64,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub vma_name_size: u32,
    pub build_id_size: u32,
    pub vma_name_addr: u64,
    pub build_id_addr: u64,
}

/// Current Linux `struct pidfd_info`. `PIDFD_GET_INFO` is size-versioned: the
/// 64-byte prefix ends at `exit_code`, older LTP headers use a 72-byte form,
/// and current headers use all 88 bytes.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxPidfdInfo {
    pub mask: u64,
    pub cgroupid: u64,
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub ruid: u32,
    pub rgid: u32,
    pub euid: u32,
    pub egid: u32,
    pub suid: u32,
    pub sgid: u32,
    pub fsuid: u32,
    pub fsgid: u32,
    pub exit_code: i32,
    pub coredump_mask: u32,
    pub coredump_signal: u32,
    pub coredump_code: u32,
    pub coredump_pad: u32,
    pub supported_mask: u64,
}

/// Linux sigset argument pack passed to `pselect6`, `ppoll`, and `epoll_pwait`.
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxSigsetArgpack {
    pub ss: u64,
    pub ss_len: u64,
}

/// Linux `struct inotify_event` fixed header (16 bytes).
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxInotifyEventHeader {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub len: u32,
}

/// Linux `struct iocb` for legacy async I/O (`io_submit`).
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxIocb {
    pub aio_data: u64,
    pub aio_key: u32,
    pub aio_reserved1: u32,
    pub aio_lio_opcode: u16,
    pub aio_reqprio: i16,
    pub aio_fildes: u32,
    pub aio_buf: u64,
    pub aio_nbytes: u64,
    pub aio_offset: i64,
    pub aio_reserved2: u64,
    pub aio_flags: u32,
    pub aio_resfd: u32,
}

/// Linux `struct io_event` for legacy async I/O (`io_getevents`).
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::default::Default,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxIoEvent {
    pub data: u64,
    pub obj: u64,
    pub result: i64,
    pub result2: i64,
}

fn write_linux_c_field<const N: usize>(field: &mut [u8; N], value: &[u8]) {
    let len = value.len().min(N.saturating_sub(1));
    field[..len].copy_from_slice(&value[..len]);
}

// =============================================================================
//                            Kernel ABI boundary
// =============================================================================
//
// THEORY (full narrative in the crate-level docs above). Every UAPI struct that
// crosses the syscall boundary has an EXACT byte count the Linux kernel
// writes/reads — and that count, not `size_of` of our Rust model, is what
// defines "the ABI". The 44-vs-36 TCGETS termios overflow (see `LinuxTermios`)
// is the canonical scar this trait exists to make impossible to repeat.
//
// `KernelAbi` separates the two numbers structurally: the associated const
// `ABI_SIZE` is the kernel wire size, and `abi_bytes()` hands back a slice of
// exactly that length — so a caller physically cannot copy the wrong count, the
// wire size travels with the type. The dispatcher's guest-memory writers take
// `&impl KernelAbi` and copy `abi_bytes()`, never `as_bytes()`.
//
// The `kernel_abi!` macro is deliberately the ONLY way to add an impl, so the
// two guard rails are always written together with it:
//   * `ABI_SIZE <= size_of::<Self>()`  — so `abi_bytes()` can never over-read
//     past the live struct (a slice out of bounds would itself be UB / a panic).
//   * `ABI_SIZE == <the documented kernel size>` — drift from the spec'd value
//     fails the *build* with the human-readable `$why` string, rather than
//     silently shipping wrong-length writes to every guest.
// For structs whose Rust layout is intentionally byte-identical to the kernel's,
// `ABI_SIZE` is written as `size_of::<Self>()` and `assert_layout!` (below)
// independently pins the offsets, so the equality check still bites if a field
// reorders.

pub trait KernelAbi: IntoBytes + Immutable {
    /// Wire size the Linux kernel uses when the kernel reads/writes
    /// this struct via syscall. Must be `<= size_of::<Self>()`.
    const ABI_SIZE: usize;

    /// Bytes to copy into guest memory for an ABI-shaped syscall
    /// argument. Always exactly `ABI_SIZE` bytes regardless of the
    /// Rust struct's true layout.
    fn abi_bytes(&self) -> &[u8] {
        &self.as_bytes()[..Self::ABI_SIZE]
    }
}

// One macro per `KernelAbi` impl so the trait and the
// `ABI_SIZE <= sizeof(Self)` assert are always written together.
macro_rules! kernel_abi {
    ($ty:ty, $size:expr, $why:expr) => {
        impl KernelAbi for $ty {
            const ABI_SIZE: usize = $size;
        }
        const _: () = assert!(
            <$ty as KernelAbi>::ABI_SIZE <= core::mem::size_of::<$ty>(),
            concat!(
                stringify!($ty),
                ": ABI_SIZE > size_of::<Self>() — would over-read"
            )
        );
        const _: () = assert!(<$ty as KernelAbi>::ABI_SIZE == $size, $why);
    };
}

/// Compile-time struct-layout assertion. Pins `size_of` (optional) and any
/// number of field offsets to the EXACT Linux kernel-ABI values, so a drift in
/// field order, type, or padding fails the *build* with a named message instead
/// of silently corrupting guest memory at runtime.
///
/// Two forms — with a leading `size = N`, or offsets only:
/// ```ignore
/// assert_layout!(LinuxMsghdr, size = 56, name @ 0, namelen @ 8, iov @ 16);
/// assert_layout!(LinuxUcontext, uc_sigmask @ 40);
/// ```
///
/// Field offsets use the const-stable `core::mem::offset_of!`. Every check is a
/// `const _: ()` item, evaluated by the compiler and never reachable at
/// runtime, so the crate-wide no-panic clippy gate is unaffected (these are the
/// same mechanism the [`kernel_abi!`] macro already uses for `ABI_SIZE`). Two
/// arms instead of one optional `size` group avoid the `macro_rules!`
/// leading-comma ambiguity (both `size` and a field start with `,`).
macro_rules! assert_layout {
    // size + zero-or-more field offsets
    ($ty:ty, size = $size:expr $(, $field:ident @ $off:expr)*) => {
        const _: () = assert!(
            core::mem::size_of::<$ty>() == $size,
            concat!(stringify!($ty), ": size_of mismatch vs Linux aarch64 ABI"),
        );
        $( assert_layout!(@offset $ty, $field, $off); )*
    };
    // offsets only (no size pin — e.g. carrick-internal frames)
    ($ty:ty $(, $field:ident @ $off:expr)+) => {
        $( assert_layout!(@offset $ty, $field, $off); )+
    };
    // internal: a single field-offset assertion
    (@offset $ty:ty, $field:ident, $off:expr) => {
        const _: () = assert!(
            core::mem::offset_of!($ty, $field) == $off,
            concat!(
                stringify!($ty), ".", stringify!($field),
                ": field offset mismatch vs Linux aarch64 ABI",
            ),
        );
    };
}

kernel_abi!(LinuxStat, 128, "Linux struct stat for aarch64 is 128 bytes");
kernel_abi!(LinuxX8664Stat, 144, "Linux x86_64 struct stat is 144 bytes");
const _: () = assert!(
    core::mem::offset_of!(LinuxX8664Stat, st_nlink) == 16,
    "LinuxX8664Stat.st_nlink offset mismatch"
);
const _: () = assert!(
    core::mem::offset_of!(LinuxX8664Stat, st_mode) == 24,
    "LinuxX8664Stat.st_mode offset mismatch"
);
const _: () = assert!(
    core::mem::offset_of!(LinuxX8664Stat, st_size) == 48,
    "LinuxX8664Stat.st_size offset mismatch"
);
const _: () = assert!(
    core::mem::offset_of!(LinuxX8664Stat, st_atime) == 72,
    "LinuxX8664Stat.st_atime offset mismatch"
);
kernel_abi!(LinuxStatfs, 120, "Linux struct statfs64 is 120 bytes");
kernel_abi!(LinuxStatx, 256, "Linux struct statx is 256 bytes");
kernel_abi!(LinuxWinsize, 8, "TIOCGWINSZ struct is 8 bytes");
kernel_abi!(
    LinuxTermios,
    LINUX_TERMIOS_KERNEL_SIZE,
    "TCGETS kernel termios is 36 bytes; the trailing 8 bytes of LinuxTermios (c_ispeed/c_ospeed) belong to termios2/TCGETS2"
);
kernel_abi!(LinuxEventfdValue, 8, "eventfd_t is u64");
kernel_abi!(
    LinuxEpollEvent,
    16,
    "aarch64 epoll_event = u32 events + u32 pad + u64 data"
);
kernel_abi!(
    LinuxX8664EpollEvent,
    12,
    "x86_64 epoll_event = packed u32 events + u64 data"
);
kernel_abi!(
    LinuxPollFd,
    8,
    "pollfd is fd:i32 + events:i16 + revents:i16"
);
kernel_abi!(
    LinuxMsghdr,
    56,
    "msghdr is name+namelen+pad+iov+iovlen+control+controllen+flags+pad"
);
kernel_abi!(
    LinuxMmsghdr,
    64,
    "mmsghdr is msghdr plus msg_len:u32 plus pad:u32"
);
kernel_abi!(LinuxFdPair, 8, "two-int fd pair (pipe2 etc.)");
kernel_abi!(LinuxAuxvEntry, 16, "ELF auxv entry is two u64");
kernel_abi!(LinuxIovec, 16, "struct iovec is base:u64 + len:u64");
kernel_abi!(LinuxOpenHow, 24, "openat2 how is 3 u64s");
kernel_abi!(LinuxCloneArgs, 88, "clone_args has eleven u64 fields");
kernel_abi!(LinuxTimespec, 16, "timespec is tv_sec:i64 + tv_nsec:i64");
kernel_abi!(LinuxItimerspec, 32, "itimerspec is two timespecs");
kernel_abi!(LinuxTimeval, 16, "timeval is tv_sec:i64 + tv_usec:i64");
kernel_abi!(
    LinuxTimex,
    208,
    "timex is the 64-bit kernel time discipline ABI"
);
kernel_abi!(LinuxItimerval, 32, "itimerval is two timevals");
kernel_abi!(
    LinuxTimezone,
    8,
    "timezone is tz_minuteswest:i32 + tz_dsttime:i32"
);
kernel_abi!(LinuxRlimit, 16, "rlimit is cur:u64 + max:u64");
kernel_abi!(LinuxTms, 32, "tms is four clock_t (long) = 4 * 8");
kernel_abi!(
    LinuxSigaction,
    32,
    "k_sigaction is handler+flags+restorer+mask[1]"
);
kernel_abi!(LinuxTimerfdExpirations, 8, "timerfd_read result is u64");
kernel_abi!(
    LinuxCapabilityHeader,
    8,
    "capget header is version:u32 + pid:i32"
);
kernel_abi!(LinuxCapabilityData, 12, "capget data is three u32");
kernel_abi!(
    LinuxStatxTimestamp,
    16,
    "statx_timestamp is sec:i64 + nsec:u32 + pad"
);
kernel_abi!(
    LinuxSysinfo,
    core::mem::size_of::<LinuxSysinfo>(),
    "sysinfo (packed) matches its layout"
);
kernel_abi!(
    LinuxUtsname,
    LINUX_UTSNAME_FIELD_SIZE * 6,
    "utsname is 6 char[65] fields"
);
kernel_abi!(
    LinuxRusage,
    core::mem::size_of::<LinuxRusage>(),
    "rusage layout matches kernel ABI"
);
kernel_abi!(
    LinuxSigaltstack,
    24,
    "stack_t is ss_sp:u64 + ss_flags:i32 + ss_size:u64 (with 4-byte pad)"
);
kernel_abi!(
    LinuxDirent64Header,
    19,
    "dirent64 fixed header is d_ino+d_off+d_reclen+d_type"
);
kernel_abi!(
    LinuxMqAttr,
    64,
    "mq_attr is eight long (4 named + 4 reserved) on a 64-bit kernel"
);
const _: () = assert!(
    core::mem::size_of::<LinuxMqAttr>() == 64,
    "LinuxMqAttr must be exactly 64 bytes (8 * i64)"
);
kernel_abi!(
    LinuxSigevent,
    64,
    "sigevent is value:u64 + signo:i32 + notify:i32 + 48-byte _sigev_un tail"
);
const _: () = assert!(
    core::mem::size_of::<LinuxSigevent>() == 64,
    "LinuxSigevent must be exactly 64 bytes"
);
assert_layout!(LinuxSigevent, sigev_value @ 0, sigev_signo @ 8, sigev_notify @ 12);

kernel_abi!(
    LinuxFlock64,
    32,
    "struct flock64 on 64-bit Linux is 32 bytes"
);
assert_layout!(LinuxFlock64, size = 32, l_type @ 0, l_whence @ 2, l_start @ 8, l_len @ 16, l_pid @ 24);

kernel_abi!(
    LinuxFOwnerEx,
    8,
    "struct f_owner_ex is 8 bytes (type:i32 + pid:i32)"
);
assert_layout!(LinuxFOwnerEx, size = 8, owner_type @ 0, owner_pid @ 4);

kernel_abi!(LinuxIfreq, 40, "struct ifreq on 64-bit Linux is 40 bytes");
assert_layout!(LinuxIfreq, size = 40, ifr_name @ 0, ifr_ifru @ 16);

kernel_abi!(LinuxIfconf, 16, "struct ifconf on 64-bit Linux is 16 bytes");
assert_layout!(LinuxIfconf, size = 16, ifc_len @ 0, ifc_buf @ 8);
kernel_abi!(
    LinuxProcmapQuery,
    104,
    "struct procmap_query on 64-bit Linux is 104 bytes"
);
assert_layout!(LinuxProcmapQuery, size = 104, size @ 0, query_flags @ 8, query_addr @ 16, vma_start @ 24, vma_end @ 32, vma_flags @ 40, vma_page_size @ 48, vma_offset @ 56, inode @ 64, dev_major @ 72, dev_minor @ 76, vma_name_size @ 80, build_id_size @ 84, vma_name_addr @ 88, build_id_addr @ 96);

kernel_abi!(LinuxPidfdInfo, 88, "current pidfd_info is 88 bytes");
assert_layout!(LinuxPidfdInfo, size = 88, mask @ 0, cgroupid @ 8, pid @ 16, exit_code @ 60, coredump_mask @ 64, supported_mask @ 80);

kernel_abi!(
    LinuxSigsetArgpack,
    16,
    "sigset argpack is 16 bytes (ss:u64 + len:u64)"
);
assert_layout!(LinuxSigsetArgpack, size = 16, ss @ 0, ss_len @ 8);

kernel_abi!(
    LinuxInotifyEventHeader,
    16,
    "struct inotify_event fixed header is 16 bytes"
);
assert_layout!(LinuxInotifyEventHeader, size = 16, wd @ 0, mask @ 4, cookie @ 8, len @ 12);

kernel_abi!(LinuxIocb, 64, "struct iocb is 64 bytes");
assert_layout!(LinuxIocb, size = 64, aio_data @ 0, aio_key @ 8, aio_lio_opcode @ 16, aio_fildes @ 20, aio_buf @ 24, aio_nbytes @ 32, aio_offset @ 40, aio_flags @ 56, aio_resfd @ 60);

kernel_abi!(LinuxIoEvent, 32, "struct io_event is 32 bytes");
assert_layout!(LinuxIoEvent, size = 32, data @ 0, obj @ 8, result @ 16, result2 @ 24);

/// A host-level User ID (e.g. Darwin / host Linux UID returned by `geteuid(2)`).
#[repr(transparent)]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::cmp::PartialOrd,
    ::core::cmp::Ord,
    ::core::hash::Hash,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::serde::Serialize,
    ::serde::Deserialize,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct HostUid(pub u32);

impl HostUid {
    pub const ROOT: Self = Self(0);

    #[inline]
    pub const fn new(uid: u32) -> Self {
        Self(uid)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn is_root(self) -> bool {
        self.0 == 0
    }
}

impl core::fmt::Display for HostUid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u32> for HostUid {
    #[inline]
    fn from(v: u32) -> Self {
        Self(v)
    }
}

impl From<HostUid> for u32 {
    #[inline]
    fn from(v: HostUid) -> Self {
        v.0
    }
}

/// A guest namespace / Linux User ID (the UID inside a Linux user/pid namespace).
#[repr(transparent)]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::cmp::PartialOrd,
    ::core::cmp::Ord,
    ::core::hash::Hash,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::serde::Serialize,
    ::serde::Deserialize,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct NsUid(pub u32);

impl NsUid {
    pub const ROOT: Self = Self(0);

    #[inline]
    pub const fn new(uid: u32) -> Self {
        Self(uid)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn is_root(self) -> bool {
        self.0 == 0
    }
}

impl core::fmt::Display for NsUid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u32> for NsUid {
    #[inline]
    fn from(v: u32) -> Self {
        Self(v)
    }
}

impl From<NsUid> for u32 {
    #[inline]
    fn from(v: NsUid) -> Self {
        v.0
    }
}

/// Whether a `ptrace(2)` access check inspects or attaches to the target.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum PtraceAccessLevel {
    /// `PTRACE_MODE_READ`: inspection operations (`kcmp(2)`).
    Read,
    /// `PTRACE_MODE_ATTACH`: attach, register, or memory operations
    /// (`ptrace(2)`, `pidfd_getfd(2)`, `process_vm_readv/writev(2)`,
    /// `/proc/<pid>/syscall`).
    Attach,
}

/// Which caller credential pair a `ptrace(2)` access check compares against the target.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum PtraceCredMode {
    /// `PTRACE_MODE_REALCREDS`: caller's `(ruid, rgid)`.
    Realcreds,
    /// `PTRACE_MODE_FSCREDS`: caller's `(fsuid, fsgid)`.
    Fscreds,
}

/// Combined `ptrace(2)` access mode (level and credential modifier).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct PtraceAccessMode {
    pub level: PtraceAccessLevel,
    pub creds: PtraceCredMode,
}

impl PtraceAccessMode {
    pub const READ_REALCREDS: Self = Self {
        level: PtraceAccessLevel::Read,
        creds: PtraceCredMode::Realcreds,
    };
    pub const READ_FSCREDS: Self = Self {
        level: PtraceAccessLevel::Read,
        creds: PtraceCredMode::Fscreds,
    };
    pub const ATTACH_REALCREDS: Self = Self {
        level: PtraceAccessLevel::Attach,
        creds: PtraceCredMode::Realcreds,
    };
    pub const ATTACH_FSCREDS: Self = Self {
        level: PtraceAccessLevel::Attach,
        creds: PtraceCredMode::Fscreds,
    };
}

/// Process dumpable attribute (`prctl(PR_SET_DUMPABLE)`) consulted by `ptrace(2)` step 4.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum PtraceDumpable {
    /// `SUID_DUMP_DISABLE` (`0`).
    Disable,
    /// `SUID_DUMP_USER` (`1`): the only value allowing access without `CAP_SYS_PTRACE`.
    User,
    /// `SUID_DUMP_ROOT` (`2`) or any other non-`1` value.
    Root,
}

impl PtraceDumpable {
    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::Disable,
            1 => Self::User,
            _ => Self::Root,
        }
    }

    #[inline]
    pub const fn is_user(self) -> bool {
        matches!(self, Self::User)
    }
}

/// Caller credentials supplied to [`ptrace_may_access`].
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct PtraceCallerCreds {
    pub ruid: NsUid,
    pub rgid: NsGid,
    pub fsuid: NsUid,
    pub fsgid: NsGid,
    pub has_cap_sys_ptrace: bool,
}

/// Target credentials and dumpable attribute supplied to [`ptrace_may_access`].
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub struct PtraceTargetCreds {
    pub ruid: NsUid,
    pub euid: NsUid,
    pub suid: NsUid,
    pub rgid: NsGid,
    pub egid: NsGid,
    pub sgid: NsGid,
    pub dumpable: PtraceDumpable,
}

impl PtraceTargetCreds {
    /// Owner `(uid, gid)` of a `/proc/<pid>/*` file such as `syscall`:
    /// `(euid, egid)` while dumpable (`SUID_DUMP_USER`), `(0, 0)` otherwise.
    #[inline]
    pub const fn proc_inode_owner(self) -> (NsUid, NsGid) {
        if self.dumpable.is_user() {
            (self.euid, self.egid)
        } else {
            (NsUid::ROOT, NsGid::ROOT)
        }
    }
}

/// Verdict returned by [`ptrace_may_access`].
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum PtraceAccessVerdict {
    Allow,
    Deny,
}

impl PtraceAccessVerdict {
    #[inline]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Single `ptrace(2)` "Ptrace access mode checking" decision (steps 1–4).
///
/// 1. Same thread group is always allowed.
/// 2. Unpublished target credentials (`None`) fail closed (`Deny`).
/// 3. Select caller `(uid, gid)` from `mode.creds`: `(ruid, rgid)` for
///    [`PtraceCredMode::Realcreds`], `(fsuid, fsgid)` for
///    [`PtraceCredMode::Fscreds`].
/// 4. Allow when the caller holds effective `CAP_SYS_PTRACE` (never inferred
///    from `euid == 0`), OR when target `(ruid, euid, suid)` all equal caller
///    `uid`, target `(rgid, egid, sgid)` all equal caller `gid`, and target
///    `dumpable` is [`PtraceDumpable::User`] (`1`).
#[inline]
pub fn ptrace_may_access(
    mode: PtraceAccessMode,
    caller: PtraceCallerCreds,
    target: Option<PtraceTargetCreds>,
    same_thread_group: bool,
) -> PtraceAccessVerdict {
    let _ = mode.level; // Reserved for future LSM / Yama hooks.
    if same_thread_group {
        return PtraceAccessVerdict::Allow;
    }
    let Some(target) = target else {
        return PtraceAccessVerdict::Deny;
    };
    if caller.has_cap_sys_ptrace {
        return PtraceAccessVerdict::Allow;
    }
    let (caller_uid, caller_gid) = match mode.creds {
        PtraceCredMode::Realcreds => (caller.ruid, caller.rgid),
        PtraceCredMode::Fscreds => (caller.fsuid, caller.fsgid),
    };
    let ids_match = target.ruid == caller_uid
        && target.euid == caller_uid
        && target.suid == caller_uid
        && target.rgid == caller_gid
        && target.egid == caller_gid
        && target.sgid == caller_gid;
    if ids_match && target.dumpable.is_user() {
        PtraceAccessVerdict::Allow
    } else {
        PtraceAccessVerdict::Deny
    }
}

/// A host-level Group ID.
#[repr(transparent)]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::cmp::PartialOrd,
    ::core::cmp::Ord,
    ::core::hash::Hash,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::serde::Serialize,
    ::serde::Deserialize,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct HostGid(pub u32);

impl HostGid {
    pub const ROOT: Self = Self(0);

    #[inline]
    pub const fn new(gid: u32) -> Self {
        Self(gid)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn is_root(self) -> bool {
        self.0 == 0
    }
}

impl core::fmt::Display for HostGid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u32> for HostGid {
    #[inline]
    fn from(v: u32) -> Self {
        Self(v)
    }
}

impl From<HostGid> for u32 {
    #[inline]
    fn from(v: HostGid) -> Self {
        v.0
    }
}

/// A guest namespace / Linux Group ID (the GID inside a Linux user namespace).
#[repr(transparent)]
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::cmp::PartialOrd,
    ::core::cmp::Ord,
    ::core::hash::Hash,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::serde::Serialize,
    ::serde::Deserialize,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct NsGid(pub u32);

impl NsGid {
    pub const ROOT: Self = Self(0);

    #[inline]
    pub const fn new(gid: u32) -> Self {
        Self(gid)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn is_root(self) -> bool {
        self.0 == 0
    }
}

impl core::fmt::Display for NsGid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u32> for NsGid {
    #[inline]
    fn from(v: u32) -> Self {
        Self(v)
    }
}

impl From<NsGid> for u32 {
    #[inline]
    fn from(v: NsGid) -> Self {
        v.0
    }
}

pub use carrick_syscall_abi::PollEvents;
pub use carrick_syscall_abi::{
    LINUX_EAGAIN, LINUX_EBADF, LINUX_ECHILD, LINUX_EFAULT, LINUX_EINVAL, LINUX_EIO, LINUX_EMFILE,
    LINUX_ENOSYS, LinuxErrno,
};

// ===== ABI constants moved from dispatch.rs (Goal #3, pub set) =====
pub const LINUX_ENOENT: LinuxErrno = LinuxErrno::new(2);
/// No such device or address — e.g. `open("/dev/tty")` with no controlling tty.
pub const LINUX_ENXIO: LinuxErrno = LinuxErrno::new(6);
/// Non-blocking `connect(2)` in progress / already in progress / completed.
pub const LINUX_EINPROGRESS: LinuxErrno = LinuxErrno::new(115);
pub const LINUX_EALREADY: LinuxErrno = LinuxErrno::new(114);
pub const LINUX_EISCONN: LinuxErrno = LinuxErrno::new(106);
pub const LINUX_ENOMEM: LinuxErrno = LinuxErrno::new(12);
pub const LINUX_EACCES: LinuxErrno = LinuxErrno::new(13);
pub const LINUX_EEXIST: LinuxErrno = LinuxErrno::new(17);
pub const LINUX_ESPIPE: LinuxErrno = LinuxErrno::new(29);
pub const LINUX_EROFS: LinuxErrno = LinuxErrno::new(30);
pub const LINUX_ENOTSUP: LinuxErrno = LinuxErrno::new(95);
pub const LINUX_ENOTSOCK: LinuxErrno = LinuxErrno::new(88);
pub const LINUX_ENOPROTOOPT: LinuxErrno = LinuxErrno::new(92);
pub const LINUX_ESOCKTNOSUPPORT: LinuxErrno = LinuxErrno::new(94);
// Linux's `type & SOCK_NONBLOCK` and `& SOCK_CLOEXEC` bits sit in the
// type argument to socket(2)/socketpair(2)/accept4(2). macOS doesn't
// have these; we strip them before calling libc and apply the effect
// (O_NONBLOCK, FD_CLOEXEC) by hand.
pub const LINUX_SOCK_NONBLOCK: i32 = 0o4000;
pub const LINUX_SOCK_CLOEXEC: i32 = 0o2000000;
// Linux `sockaddr_storage` is 128 bytes. We use the same upper bound
// when round-tripping addresses through host syscalls.
pub const LINUX_SOCKADDR_STORAGE_SIZE: usize = 128;
pub const LINUX_FALLOC_FL_KEEP_SIZE: u64 = 0x01;
pub const LINUX_FALLOC_FL_PUNCH_HOLE: u64 = 0x02;
pub const LINUX_FALLOC_FL_COLLAPSE_RANGE: u64 = 0x08;
pub const LINUX_FALLOC_FL_ZERO_RANGE: u64 = 0x10;
pub const LINUX_FALLOC_FL_INSERT_RANGE: u64 = 0x20;
pub const LINUX_FALLOC_FL_UNSHARE_RANGE: u64 = 0x40;
pub const LINUX_FALLOC_FL_SUPPORTED: u64 = LINUX_FALLOC_FL_KEEP_SIZE
    | LINUX_FALLOC_FL_PUNCH_HOLE
    | LINUX_FALLOC_FL_COLLAPSE_RANGE
    | LINUX_FALLOC_FL_ZERO_RANGE
    | LINUX_FALLOC_FL_INSERT_RANGE
    | LINUX_FALLOC_FL_UNSHARE_RANGE;
pub const LINUX_ENOTDIR: LinuxErrno = LinuxErrno::new(20);
pub const LINUX_EISDIR: LinuxErrno = LinuxErrno::new(21);
pub const LINUX_ENOTTY: LinuxErrno = LinuxErrno::new(25);
pub const LINUX_EFBIG: LinuxErrno = LinuxErrno::new(27);
pub const LINUX_ERANGE: LinuxErrno = LinuxErrno::new(34);
pub const LINUX_ENAMETOOLONG: LinuxErrno = LinuxErrno::new(36);
pub const LINUX_ENOTEMPTY: LinuxErrno = LinuxErrno::new(39);
pub const LINUX_ENODATA: LinuxErrno = LinuxErrno::new(61);
pub const LINUX_E2BIG: LinuxErrno = LinuxErrno::new(7);
// Remaining Linux UAPI errno values (asm-generic/errno-base.h + errno.h),
// canonical home for the `linux_errno` re-export table in dispatch/mod.rs.
pub const LINUX_ENOEXEC: LinuxErrno = LinuxErrno::new(8);
pub const LINUX_ELIBBAD: LinuxErrno = LinuxErrno::new(80);
pub const LINUX_ENOTBLK: LinuxErrno = LinuxErrno::new(15);
pub const LINUX_EBUSY: LinuxErrno = LinuxErrno::new(16);
pub const LINUX_EXDEV: LinuxErrno = LinuxErrno::new(18);
pub const LINUX_ENODEV: LinuxErrno = LinuxErrno::new(19);
pub const LINUX_ENFILE: LinuxErrno = LinuxErrno::new(23);
pub const LINUX_ETXTBSY: LinuxErrno = LinuxErrno::new(26);
pub const LINUX_ENOSPC: LinuxErrno = LinuxErrno::new(28);
pub const LINUX_EMLINK: LinuxErrno = LinuxErrno::new(31);
pub const LINUX_EDOM: LinuxErrno = LinuxErrno::new(33);
// ----- Linux SysV-style codes; macOS diverges -----
pub const LINUX_EDEADLK: LinuxErrno = LinuxErrno::new(35);
pub const LINUX_ENOLCK: LinuxErrno = LinuxErrno::new(37);
pub const LINUX_ELOOP: LinuxErrno = LinuxErrno::new(40);
pub const LINUX_ENOMSG: LinuxErrno = LinuxErrno::new(42);
pub const LINUX_EIDRM: LinuxErrno = LinuxErrno::new(43);
pub const LINUX_ENOLINK: LinuxErrno = LinuxErrno::new(67);
pub const LINUX_EBADMSG: LinuxErrno = LinuxErrno::new(74);
pub const LINUX_EOVERFLOW: LinuxErrno = LinuxErrno::new(75);
pub const LINUX_EILSEQ: LinuxErrno = LinuxErrno::new(84);
pub const LINUX_EDESTADDRREQ: LinuxErrno = LinuxErrno::new(89);
pub const LINUX_EPROTOTYPE: LinuxErrno = LinuxErrno::new(91);
pub const LINUX_EPROTONOSUPPORT: LinuxErrno = LinuxErrno::new(93);
pub const LINUX_EPFNOSUPPORT: LinuxErrno = LinuxErrno::new(96);
pub const LINUX_EADDRINUSE: LinuxErrno = LinuxErrno::new(98);
pub const LINUX_EADDRNOTAVAIL: LinuxErrno = LinuxErrno::new(99);
pub const LINUX_ENETDOWN: LinuxErrno = LinuxErrno::new(100);
pub const LINUX_ENETUNREACH: LinuxErrno = LinuxErrno::new(101);
pub const LINUX_ENETRESET: LinuxErrno = LinuxErrno::new(102);
pub const LINUX_ECONNABORTED: LinuxErrno = LinuxErrno::new(103);
pub const LINUX_ECONNRESET: LinuxErrno = LinuxErrno::new(104);
pub const LINUX_ENOBUFS: LinuxErrno = LinuxErrno::new(105);
pub const LINUX_ENOTCONN: LinuxErrno = LinuxErrno::new(107);
pub const LINUX_ESHUTDOWN: LinuxErrno = LinuxErrno::new(108);
pub const LINUX_ETOOMANYREFS: LinuxErrno = LinuxErrno::new(109);
pub const LINUX_ECONNREFUSED: LinuxErrno = LinuxErrno::new(111);
pub const LINUX_EHOSTDOWN: LinuxErrno = LinuxErrno::new(112);
pub const LINUX_EHOSTUNREACH: LinuxErrno = LinuxErrno::new(113);
pub const LINUX_ESTALE: LinuxErrno = LinuxErrno::new(116);
pub const LINUX_EUCLEAN: LinuxErrno = LinuxErrno::new(117);
pub const LINUX_EREMOTE: LinuxErrno = LinuxErrno::new(121);
pub const LINUX_EDQUOT: LinuxErrno = LinuxErrno::new(122);
pub const LINUX_ECANCELED: LinuxErrno = LinuxErrno::new(125);
// The keyring errno block (`keyctl(2)`, `request_key(2)`). ENOKEY is the one a
// guest sees most: `request_key(2)` for a key that does not exist and cannot be
// constructed reports it, and the Docker-unconfined differential recorded in
// `container_policy.rs` pins it at 126.
pub const LINUX_ENOKEY: LinuxErrno = LinuxErrno::new(126);
pub const LINUX_EKEYEXPIRED: LinuxErrno = LinuxErrno::new(127);
pub const LINUX_EKEYREVOKED: LinuxErrno = LinuxErrno::new(128);
pub const LINUX_EKEYREJECTED: LinuxErrno = LinuxErrno::new(129);
// Linux setxattr(2) flags. Same semantics as the macOS XATTR_CREATE/
// XATTR_REPLACE options (which carry different numeric values).
pub const LINUX_XATTR_CREATE: i32 = 0x1;
pub const LINUX_XATTR_REPLACE: i32 = 0x2;
pub const LINUX_ETIMEDOUT: LinuxErrno = LinuxErrno::new(110);

/// Symbolic names for the typed errno constants. Name↔value linkage goes
/// through the `LINUX_E*` constants themselves (no bare numeric literals),
/// so the table cannot drift from the ABI values.
const ERRNO_NAMES: &[(LinuxErrno, &str)] = &[
    (LINUX_EPERM, "EPERM"),
    (LINUX_ENOENT, "ENOENT"),
    (LINUX_ESRCH, "ESRCH"),
    (LINUX_EINTR, "EINTR"),
    (LINUX_EIO, "EIO"),
    (LINUX_ENXIO, "ENXIO"),
    (LINUX_E2BIG, "E2BIG"),
    (LINUX_ENOEXEC, "ENOEXEC"),
    (LINUX_ELIBBAD, "ELIBBAD"),
    (LINUX_EBADF, "EBADF"),
    (LINUX_ECHILD, "ECHILD"),
    (LINUX_EAGAIN, "EAGAIN"),
    (LINUX_ENOMEM, "ENOMEM"),
    (LINUX_EACCES, "EACCES"),
    (LINUX_EFAULT, "EFAULT"),
    (LINUX_ENOTBLK, "ENOTBLK"),
    (LINUX_EBUSY, "EBUSY"),
    (LINUX_EEXIST, "EEXIST"),
    (LINUX_EXDEV, "EXDEV"),
    (LINUX_ENODEV, "ENODEV"),
    (LINUX_ENOTDIR, "ENOTDIR"),
    (LINUX_EISDIR, "EISDIR"),
    (LINUX_EINVAL, "EINVAL"),
    (LINUX_ENFILE, "ENFILE"),
    (LINUX_EMFILE, "EMFILE"),
    (LINUX_ENOTTY, "ENOTTY"),
    (LINUX_ETXTBSY, "ETXTBSY"),
    (LINUX_EFBIG, "EFBIG"),
    (LINUX_ENOSPC, "ENOSPC"),
    (LINUX_ESPIPE, "ESPIPE"),
    (LINUX_EROFS, "EROFS"),
    (LINUX_EMLINK, "EMLINK"),
    (LINUX_EPIPE, "EPIPE"),
    (LINUX_EDOM, "EDOM"),
    (LINUX_ERANGE, "ERANGE"),
    (LINUX_EDEADLK, "EDEADLK"),
    (LINUX_ENAMETOOLONG, "ENAMETOOLONG"),
    (LINUX_ENOLCK, "ENOLCK"),
    (LINUX_ENOSYS, "ENOSYS"),
    (LINUX_ENOTEMPTY, "ENOTEMPTY"),
    (LINUX_ELOOP, "ELOOP"),
    (LINUX_ENOMSG, "ENOMSG"),
    (LINUX_EIDRM, "EIDRM"),
    (LINUX_ENODATA, "ENODATA"),
    (LINUX_ENOLINK, "ENOLINK"),
    (LINUX_EBADMSG, "EBADMSG"),
    (LINUX_EOVERFLOW, "EOVERFLOW"),
    (LINUX_EILSEQ, "EILSEQ"),
    (LINUX_ENOTSOCK, "ENOTSOCK"),
    (LINUX_EDESTADDRREQ, "EDESTADDRREQ"),
    (LINUX_EMSGSIZE, "EMSGSIZE"),
    (LINUX_EPROTOTYPE, "EPROTOTYPE"),
    (LINUX_ENOPROTOOPT, "ENOPROTOOPT"),
    (LINUX_EPROTONOSUPPORT, "EPROTONOSUPPORT"),
    (LINUX_ESOCKTNOSUPPORT, "ESOCKTNOSUPPORT"),
    (LINUX_EOPNOTSUPP, "EOPNOTSUPP"),
    (LINUX_EPFNOSUPPORT, "EPFNOSUPPORT"),
    (LINUX_EADDRINUSE, "EADDRINUSE"),
    (LINUX_EADDRNOTAVAIL, "EADDRNOTAVAIL"),
    (LINUX_ENETDOWN, "ENETDOWN"),
    (LINUX_ENETUNREACH, "ENETUNREACH"),
    (LINUX_ENETRESET, "ENETRESET"),
    (LINUX_ECONNABORTED, "ECONNABORTED"),
    (LINUX_ECONNRESET, "ECONNRESET"),
    (LINUX_ENOBUFS, "ENOBUFS"),
    (LINUX_EISCONN, "EISCONN"),
    (LINUX_ENOTCONN, "ENOTCONN"),
    (LINUX_ESHUTDOWN, "ESHUTDOWN"),
    (LINUX_ETOOMANYREFS, "ETOOMANYREFS"),
    (LINUX_ETIMEDOUT, "ETIMEDOUT"),
    (LINUX_ECONNREFUSED, "ECONNREFUSED"),
    (LINUX_EHOSTDOWN, "EHOSTDOWN"),
    (LINUX_EHOSTUNREACH, "EHOSTUNREACH"),
    (LINUX_EALREADY, "EALREADY"),
    (LINUX_EINPROGRESS, "EINPROGRESS"),
    (LINUX_ESTALE, "ESTALE"),
    (LINUX_EUCLEAN, "EUCLEAN"),
    (LINUX_EREMOTE, "EREMOTE"),
    (LINUX_EDQUOT, "EDQUOT"),
    (LINUX_ECANCELED, "ECANCELED"),
];

/// Map a Linux (aarch64 generic) errno to its symbolic name, for
/// human-readable trace/diagnostic output. Returns None for unknown values.
/// Numbers follow asm-generic/errno{,-base}.h, which aarch64 uses verbatim.
/// Diagnostics-only, so the linear scan is fine.
pub fn errno_name(e: LinuxErrno) -> Option<&'static str> {
    ERRNO_NAMES
        .iter()
        .find(|(value, _)| *value == e)
        .map(|(_, name)| *name)
}
pub use carrick_syscall_abi::LINUX_AT_FDCWD;
pub use carrick_syscall_abi::LINUX_AT_SYMLINK_FOLLOW;
pub use carrick_syscall_abi::LINUX_AT_SYMLINK_NOFOLLOW;
/// Request an identity-only file handle that need not be decodable by
/// `open_by_handle_at(2)`.
pub const LINUX_AT_HANDLE_FID: u64 = 0x200;
/// Return the mount's 64-bit unique id rather than its legacy 32-bit id.
pub const LINUX_AT_HANDLE_MNT_ID_UNIQUE: u64 = 0x001;
/// Request a handle that can later reconnect a non-directory to its parent.
pub const LINUX_AT_HANDLE_CONNECTABLE: u64 = 0x002;
pub const LINUX_AT_EACCESS: u64 = 0x200;
pub const LINUX_AT_EMPTY_PATH: u64 = 0x1000;
pub use carrick_syscall_abi::LINUX_AT_REMOVEDIR;
pub const LINUX_AT_NO_AUTOMOUNT: u64 = 0x800;
pub const LINUX_AT_STATX_FORCE_SYNC: u64 = 0x2000;
pub const LINUX_AT_STATX_DONT_SYNC: u64 = 0x4000;
/// Owner name of Linux-specific ELF notes, including AArch64 `NT_ARM_TLS`.
pub const LINUX_ELF_NOTE_OWNER: &[u8] = b"LINUX\0";
/// `open_tree(2)`/`mount_setattr(2)` "apply to the whole subtree" flag
/// (shares the AT_* numbering space with the statx sync bits above).
pub const LINUX_AT_RECURSIVE: u64 = 0x8000;

// --- New mount API (fsopen/fsconfig/fsmount/fspick/move_mount/open_tree,
// mount_setattr) — constants from the respective man pages. ---

/// `fsopen(2)` flags: only close-on-exec is defined.
pub const LINUX_FSOPEN_CLOEXEC: u64 = 0x1;

/// `fsmount(2)` flags: only close-on-exec is defined.
pub const LINUX_FSMOUNT_CLOEXEC: u64 = 0x1;

/// `fspick(2)` flags.
pub const LINUX_FSPICK_CLOEXEC: u64 = 0x1;
pub const LINUX_FSPICK_SYMLINK_NOFOLLOW: u64 = 0x2;
pub const LINUX_FSPICK_NO_AUTOMOUNT: u64 = 0x4;
pub const LINUX_FSPICK_EMPTY_PATH: u64 = 0x8;
/// Every valid `fspick(2)` flag; anything else is EINVAL.
pub const LINUX_FSPICK_VALID_FLAGS: u64 = LINUX_FSPICK_CLOEXEC
    | LINUX_FSPICK_SYMLINK_NOFOLLOW
    | LINUX_FSPICK_NO_AUTOMOUNT
    | LINUX_FSPICK_EMPTY_PATH;

/// `open_tree(2)` flags: OPEN_TREE_* plus a subset of the AT_* space.
pub const LINUX_OPEN_TREE_CLONE: u64 = 0x1;
/// OPEN_TREE_CLOEXEC is defined as O_CLOEXEC (open_tree(2)).
pub const LINUX_OPEN_TREE_CLOEXEC: u64 = 0o2000000;
/// Every valid `open_tree(2)` flag; anything else is EINVAL.
pub const LINUX_OPEN_TREE_VALID_FLAGS: u64 = LINUX_OPEN_TREE_CLONE
    | LINUX_OPEN_TREE_CLOEXEC
    | LINUX_AT_EMPTY_PATH
    | LINUX_AT_NO_AUTOMOUNT
    | LINUX_AT_RECURSIVE
    | LINUX_AT_SYMLINK_NOFOLLOW;

/// `move_mount(2)` flags.
pub const LINUX_MOVE_MOUNT_F_SYMLINKS: u64 = 0x1;
pub const LINUX_MOVE_MOUNT_F_AUTOMOUNTS: u64 = 0x2;
pub const LINUX_MOVE_MOUNT_F_EMPTY_PATH: u64 = 0x4;
pub const LINUX_MOVE_MOUNT_T_SYMLINKS: u64 = 0x10;
pub const LINUX_MOVE_MOUNT_T_AUTOMOUNTS: u64 = 0x20;
pub const LINUX_MOVE_MOUNT_T_EMPTY_PATH: u64 = 0x40;
pub const LINUX_MOVE_MOUNT_SET_GROUP: u64 = 0x100;
pub const LINUX_MOVE_MOUNT_BENEATH: u64 = 0x200;
/// Every valid `move_mount(2)` flag; anything else is EINVAL.
pub const LINUX_MOVE_MOUNT_VALID_FLAGS: u64 = LINUX_MOVE_MOUNT_F_SYMLINKS
    | LINUX_MOVE_MOUNT_F_AUTOMOUNTS
    | LINUX_MOVE_MOUNT_F_EMPTY_PATH
    | LINUX_MOVE_MOUNT_T_SYMLINKS
    | LINUX_MOVE_MOUNT_T_AUTOMOUNTS
    | LINUX_MOVE_MOUNT_T_EMPTY_PATH
    | LINUX_MOVE_MOUNT_SET_GROUP
    | LINUX_MOVE_MOUNT_BENEATH;

/// `mount_setattr(2)` / `fsmount(2)` MOUNT_ATTR_* attribute bits.
pub const LINUX_MOUNT_ATTR_RDONLY: u64 = 0x1;
pub const LINUX_MOUNT_ATTR_NOSUID: u64 = 0x2;
pub const LINUX_MOUNT_ATTR_NODEV: u64 = 0x4;
pub const LINUX_MOUNT_ATTR_NOEXEC: u64 = 0x8;
/// Mask over the three atime modes (RELATIME=0 is the all-clear value).
pub const LINUX_MOUNT_ATTR_ATIME_MASK: u64 = 0x70;
pub const LINUX_MOUNT_ATTR_NOATIME: u64 = 0x10;
pub const LINUX_MOUNT_ATTR_STRICTATIME: u64 = 0x20;
pub const LINUX_MOUNT_ATTR_NODIRATIME: u64 = 0x80;
pub const LINUX_MOUNT_ATTR_IDMAP: u64 = 0x100000;
pub const LINUX_MOUNT_ATTR_NOSYMFOLLOW: u64 = 0x200000;
/// Attribute bits `fsmount(2)` accepts in `attr_flags` (no IDMAP there —
/// oracle: `fsmount(-1, 0, MOUNT_ATTR_IDMAP)` is EINVAL before the fd check).
pub const LINUX_FSMOUNT_VALID_ATTRS: u64 = LINUX_MOUNT_ATTR_RDONLY
    | LINUX_MOUNT_ATTR_NOSUID
    | LINUX_MOUNT_ATTR_NODEV
    | LINUX_MOUNT_ATTR_NOEXEC
    | LINUX_MOUNT_ATTR_ATIME_MASK
    | LINUX_MOUNT_ATTR_NODIRATIME
    | LINUX_MOUNT_ATTR_NOSYMFOLLOW;
/// Attribute bits `mount_setattr(2)` accepts (adds IDMAP).
pub const LINUX_MOUNT_SETATTR_VALID_ATTRS: u64 = LINUX_FSMOUNT_VALID_ATTRS | LINUX_MOUNT_ATTR_IDMAP;
/// `sizeof(struct mount_attr)` v0 (MOUNT_ATTR_SIZE_VER0, mount_setattr(2)).
pub const LINUX_MOUNT_ATTR_SIZE_VER0: u64 = 32;

/// `fsconfig(2)` commands (ordinal enum per the typed-domain rules — never
/// hand-numbered match arms). `from_raw` is total over the kernel's known
/// range; an unknown raw command is the caller's EOPNOTSUPP case (oracle:
/// `fsconfig(fd, 100, …)` is EOPNOTSUPP even on a non-fscontext or closed fd).
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
#[repr(u32)]
pub enum FsconfigCmd {
    SetFlag = 0,
    SetString = 1,
    SetBinary = 2,
    SetPath = 3,
    SetPathEmpty = 4,
    SetFd = 5,
    CmdCreate = 6,
    CmdReconfigure = 7,
    CmdCreateExcl = 8,
}

impl FsconfigCmd {
    pub fn from_raw(raw: u64) -> Option<Self> {
        Some(match raw {
            0 => Self::SetFlag,
            1 => Self::SetString,
            2 => Self::SetBinary,
            3 => Self::SetPath,
            4 => Self::SetPathEmpty,
            5 => Self::SetFd,
            6 => Self::CmdCreate,
            7 => Self::CmdReconfigure,
            8 => Self::CmdCreateExcl,
            _ => return None,
        })
    }
}
pub use carrick_syscall_abi::{LINUX_UTIME_NOW, LINUX_UTIME_OMIT};
pub const LINUX_F_OK: u64 = 0;
pub const LINUX_R_OK: u64 = 4;
pub const LINUX_W_OK: u64 = 2;
pub const LINUX_X_OK: u64 = 1;
pub const LINUX_F_DUPFD: u64 = 0;
pub const LINUX_F_GETFD: u64 = 1;
pub const LINUX_F_SETFD: u64 = 2;
pub const LINUX_F_GETFL: u64 = 3;
pub const LINUX_F_SETFL: u64 = 4;
pub const LINUX_F_GETLK: u64 = 5;
pub const LINUX_F_SETLK: u64 = 6;
pub const LINUX_F_SETLKW: u64 = 7;
/// Async-I/O owner (SIGIO/SIGURG target) and signal commands.
pub const LINUX_F_SETOWN: u64 = 8;
pub const LINUX_F_GETOWN: u64 = 9;
pub const LINUX_F_SETSIG: u64 = 10;
pub const LINUX_F_GETSIG: u64 = 11;
pub const LINUX_F_SETOWN_EX: u64 = 15;
pub const LINUX_F_GETOWN_EX: u64 = 16;
/// `f_owner_ex.type` values for F_{SET,GET}OWN_EX.
pub const LINUX_F_OWNER_TID: i32 = 0;
pub const LINUX_F_OWNER_PID: i32 = 1;
pub const LINUX_F_OWNER_PGRP: i32 = 2;
pub const LINUX_F_OFD_GETLK: u64 = 36;
pub const LINUX_F_OFD_SETLK: u64 = 37;
pub const LINUX_F_OFD_SETLKW: u64 = 38;
pub const LINUX_F_SETLEASE: u64 = 1024;
pub const LINUX_F_GETLEASE: u64 = 1025;
/// Directory-change notification (dnotify).
pub const LINUX_F_NOTIFY: u64 = 1026;
/// Query whether the open file description created the file (Linux 6.12+).
pub const LINUX_F_CREATED_QUERY: u64 = 1028;
/// `F_NOTIFY` masks from fcntl(2).
pub const LINUX_DN_ACCESS: u64 = 0x0000_0001;
pub const LINUX_DN_MODIFY: u64 = 0x0000_0002;
pub const LINUX_DN_CREATE: u64 = 0x0000_0004;
pub const LINUX_DN_DELETE: u64 = 0x0000_0008;
pub const LINUX_DN_RENAME: u64 = 0x0000_0010;
pub const LINUX_DN_ATTRIB: u64 = 0x0000_0020;
pub const LINUX_DN_MULTISHOT: u64 = 0x8000_0000;
/// fcntl lock/lease type args (also l_type in struct flock).
pub const LINUX_F_RDLCK: i32 = 0;
pub const LINUX_F_WRLCK: i32 = 1;
pub const LINUX_F_UNLCK: i32 = 2;
pub const LINUX_F_DUPFD_CLOEXEC: u64 = 1030;
pub const LINUX_F_SETPIPE_SZ: u64 = 1031;
pub const LINUX_F_GETPIPE_SZ: u64 = 1032;
/// `close_range(2)` flags.
pub const LINUX_CLOSE_RANGE_UNSHARE: u32 = 2;
pub const LINUX_CLOSE_RANGE_CLOEXEC: u32 = 4;
pub const LINUX_F_ADD_SEALS: u64 = 1033;
pub const LINUX_F_GET_SEALS: u64 = 1034;
/// File seals (memfd_create(2)/fcntl F_ADD_SEALS). Each is a bit in the seal
/// set carried by a sealable in-memory (memfd) inode.
pub const LINUX_F_SEAL_SEAL: u32 = 0x0001;
pub const LINUX_F_SEAL_SHRINK: u32 = 0x0002;
pub const LINUX_F_SEAL_GROW: u32 = 0x0004;
pub const LINUX_F_SEAL_WRITE: u32 = 0x0008;
pub const LINUX_F_SEAL_FUTURE_WRITE: u32 = 0x0010;
pub const LINUX_F_SEAL_EXEC: u32 = 0x0020;
/// The set of valid seal bits accepted by F_ADD_SEALS (anything else → EINVAL).
pub const LINUX_F_SEAL_ALL: u32 = LINUX_F_SEAL_SEAL
    | LINUX_F_SEAL_SHRINK
    | LINUX_F_SEAL_GROW
    | LINUX_F_SEAL_WRITE
    | LINUX_F_SEAL_FUTURE_WRITE
    | LINUX_F_SEAL_EXEC;
pub const LINUX_FD_CLOEXEC: u64 = 1;
pub const LINUX_SEEK_SET: u64 = 0;
pub const LINUX_SEEK_CUR: u64 = 1;
pub const LINUX_SEEK_END: u64 = 2;
pub const LINUX_SEEK_DATA: u64 = 3;
pub const LINUX_SEEK_HOLE: u64 = 4;
pub const LINUX_O_ACCMODE: u64 = 0b11;
pub const LINUX_O_RDONLY: u64 = 0;
pub const LINUX_O_WRONLY: u64 = 1;
pub const LINUX_O_RDWR: u64 = 2;
pub const LINUX_O_NONBLOCK: u64 = 0o4000;
pub const LINUX_O_CLOEXEC: u64 = 0o2000000;
pub const LINUX_O_CREAT: u64 = 0o100;
pub const LINUX_O_EXCL: u64 = 0o200;
pub const LINUX_O_TRUNC: u64 = 0o1000;
pub const LINUX_O_APPEND: u64 = 0o2000;
/// `O_ASYNC` / `FASYNC` (asm-generic `020000`): enables signal-driven I/O. When
/// set on an fd that has an `F_SETOWN` owner, the kernel sends a signal (the
/// `F_SETSIG` signal, default `SIGIO`) to the owner whenever the fd becomes
/// ready. A mutable file-status flag toggled via `fcntl(F_SETFL)` (LTP fcntl31).
pub const LINUX_O_ASYNC: u64 = 0o20000;
// aarch64 fcntl flag values (asm-generic): O_DIRECTORY=0o40000,
// O_NOFOLLOW=0o100000, O_DIRECT=0o200000, O_LARGEFILE=0o400000. carrick had
// O_DIRECTORY/O_DIRECT swapped (and O_NOFOLLOW wrong), so O_DIRECTORY never
// triggered the directory-required path and an O_DIRECT open was mistaken for
// it. Verified against a real aarch64-musl binary.
pub const LINUX_O_DIRECTORY: u64 = 0o40000;
pub const LINUX_O_NOFOLLOW: u64 = 0o100000;
/// `__O_TMPFILE` — the distinguishing bit of `O_TMPFILE` (which is
/// `__O_TMPFILE | O_DIRECTORY`). The `pathname` names the parent directory and
/// the kernel returns an unnamed regular file in it.
pub const LINUX_O_TMPFILE: u64 = 0o20000000;
/// `O_PATH` (asm-generic `010000000`): obtain a descriptor that names a location
/// in the filesystem tree without opening the file. read/write/fchmod/fchown/
/// ioctl/fgetxattr on such a descriptor all fail with EBADF (LTP open13).
pub const LINUX_O_PATH: u64 = 0o10000000;
pub const LINUX_PROT_READ: u64 = 0x1;
pub const LINUX_PROT_WRITE: u64 = 0x2;
pub const LINUX_PROT_EXEC: u64 = 0x4;
pub const LINUX_MAP_SHARED: u64 = 0x01;
pub const LINUX_MAP_PRIVATE: u64 = 0x02;
pub const LINUX_MAP_FIXED: u64 = 0x10;
pub const LINUX_MAP_ANONYMOUS: u64 = 0x20;
// Advisory mmap flags. On Linux these are placement/swap/perf hints that the
// kernel honours best-effort and that do not change the observable *contents*
// of an anonymous or file mapping; software relies on the kernel accepting
// them rather than failing. carrick accepts them and treats them as no-ops
// (see `LINUX_MAP_HINT_MASK`).
pub const LINUX_MAP_GROWSDOWN: u64 = 0x0100;
pub const LINUX_MAP_DENYWRITE: u64 = 0x0800;
pub const LINUX_MAP_EXECUTABLE: u64 = 0x1000;
pub const LINUX_MAP_LOCKED: u64 = 0x2000;
pub const LINUX_MAP_NORESERVE: u64 = 0x4000;
pub const LINUX_MAP_POPULATE: u64 = 0x8000;
pub const LINUX_MAP_NONBLOCK: u64 = 0x1_0000;
pub const LINUX_MAP_STACK: u64 = 0x2_0000;
pub const LINUX_MAP_HUGETLB: u64 = 0x4_0000;
/// `MAP_FIXED_NOREPLACE`: like `MAP_FIXED` but the kernel refuses (EEXIST) to
/// clobber an existing mapping. carrick honours the requested address exactly
/// as it does for `MAP_FIXED` (the bootstrap FIXED path never clobbers an
/// existing stage-2 mapping — it returns the address and relies on a
/// pre-existing mapping or an on-access fault), so it is normalised to
/// `MAP_FIXED` at dispatch.
pub const LINUX_MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
/// `MAP_DROPPABLE` (Linux 6.11): the kernel may silently drop (zero-fill) the
/// page under memory pressure. glibc's vDSO getrandom maps its per-thread state
/// with `MAP_ANONYMOUS|MAP_DROPPABLE` (flags 0x28); carrick accepts it and
/// treats it as a normal private-anon mapping — the drop-under-pressure
/// semantics are not needed for correctness (docs/archive/vdso-getrandom-design.md).
pub const LINUX_MAP_DROPPABLE: u64 = 0x8;
/// Advisory hint flags carrick accepts and ignores (no observable effect on
/// the mapping's contents): stack/grows-down placement, swap reservation,
/// prefault, page-locking and huge-page hints. Rust std's stack-overflow
/// guard maps `MAP_STACK`, the Go runtime maps `MAP_STACK|MAP_NORESERVE`, and
/// glibc uses `MAP_DENYWRITE|MAP_EXECUTABLE` — all previously rejected with a
/// spurious EINVAL.
pub const LINUX_MAP_HINT_MASK: u64 = LINUX_MAP_GROWSDOWN
    | LINUX_MAP_DENYWRITE
    | LINUX_MAP_EXECUTABLE
    | LINUX_MAP_LOCKED
    | LINUX_MAP_NORESERVE
    | LINUX_MAP_POPULATE
    | LINUX_MAP_NONBLOCK
    | LINUX_MAP_STACK
    | LINUX_MAP_HUGETLB
    | LINUX_MAP_DROPPABLE;

/// Fork copy policy axis for a semantic VMA.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::hash::Hash,
)]
pub enum VmaForkCopyPolicy {
    #[default]
    Inherit,
    Omit,
}

/// Fork child-contents policy axis for a semantic VMA.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::hash::Hash,
)]
pub enum VmaForkChildPolicy {
    #[default]
    Preserve,
    ZeroInChild,
}

/// Core-dump inclusion policy for a semantic VMA (`MADV_DONTDUMP` /
/// `MADV_DODUMP`).
///
/// Linux keeps a `DONTDUMP` VMA in the core's program headers but writes no
/// contents for it (`p_filesz == 0`), which is the same shape carrick already
/// produces for executable file-backed mappings.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::hash::Hash,
)]
pub enum VmaDumpPolicy {
    #[default]
    Include,
    Omit,
}

/// Two-axis fork inheritance policy for a semantic VMA.
/// `copy` and `child_contents` are independent axes: DONTFORK and WIPEONFORK
/// may coexist; DOFORK clears only `copy = Omit`; KEEPONFORK clears only
/// `child_contents = ZeroInChild`.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::hash::Hash,
)]
pub struct VmaForkPolicy {
    pub copy: VmaForkCopyPolicy,
    pub child_contents: VmaForkChildPolicy,
}

impl VmaForkPolicy {
    pub const DEFAULT: Self = Self {
        copy: VmaForkCopyPolicy::Inherit,
        child_contents: VmaForkChildPolicy::Preserve,
    };

    pub const fn is_default(self) -> bool {
        matches!(self.copy, VmaForkCopyPolicy::Inherit)
            && matches!(self.child_contents, VmaForkChildPolicy::Preserve)
    }
}
pub const LINUX_MS_ASYNC: u64 = 0x01;
pub const LINUX_MS_INVALIDATE: u64 = 0x02;
pub const LINUX_MS_SYNC: u64 = 0x04;
pub const LINUX_MCL_CURRENT: u64 = 0x01;
pub const LINUX_MCL_FUTURE: u64 = 0x02;
pub const LINUX_MCL_ONFAULT: u64 = 0x04;
pub const LINUX_DEFAULT_UMASK: u32 = 0o022;
pub const LINUX_RLIM_INFINITY: u64 = u64::MAX;
/// A `getrlimit`/`setrlimit`/`prlimit64` resource (asm-generic `resource.h`,
/// shared by aarch64 and x86_64).
///
/// An ordinal enum rather than the bare `u64` the syscall carries, for the
/// reason `docs/typed-interfaces-audit.md` gives: the previous shape indexed a
/// 16-slot array with `resource as usize` straight off a guest register, so the
/// bounds check and the meaning lived in different places. Every one of the
/// sixteen is named here — including the six carrick never treats specially —
/// because an unnamed resource is exactly what made `RLIM_NLIMITS` a
/// hand-maintained count that could drift from the array it guards.
///
/// [`Self::from_guest_arg`] is the ONLY constructor from a guest value, so an
/// out-of-range resource cannot become an index; it becomes `EINVAL`.
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::core::cmp::PartialOrd,
    ::core::cmp::Ord,
    ::core::hash::Hash,
)]
#[repr(u8)]
pub enum LinuxResource {
    Cpu = 0,
    Fsize = 1,
    Data = 2,
    Stack = 3,
    Core = 4,
    Rss = 5,
    Nproc = 6,
    Nofile = 7,
    Memlock = 8,
    As = 9,
    Locks = 10,
    Sigpending = 11,
    Msgqueue = 12,
    Nice = 13,
    Rtprio = 14,
    Rttime = 15,
}

impl LinuxResource {
    /// Every resource, in ordinal order. The array a limit set indexes.
    pub const ALL: [Self; Self::COUNT] = [
        Self::Cpu,
        Self::Fsize,
        Self::Data,
        Self::Stack,
        Self::Core,
        Self::Rss,
        Self::Nproc,
        Self::Nofile,
        Self::Memlock,
        Self::As,
        Self::Locks,
        Self::Sigpending,
        Self::Msgqueue,
        Self::Nice,
        Self::Rtprio,
        Self::Rttime,
    ];

    /// `RLIM_NLIMITS`. Derived from the enum rather than hand-numbered.
    pub const COUNT: usize = 16;

    /// Decode the resource argument of `getrlimit`/`setrlimit`/`prlimit64`.
    /// A value at or above `RLIM_NLIMITS` is `EINVAL`, which is what Linux
    /// answers and what LTP `getrlimit02` pins.
    pub fn from_guest_arg(raw: u64) -> Result<Self, LinuxErrno> {
        Self::ALL
            .get(usize::try_from(raw).map_err(|_| LINUX_EINVAL)?)
            .copied()
            .ok_or(LINUX_EINVAL)
    }

    /// Position in a limit set. Total by construction — no bounds check needed
    /// at the use site, which is the point of the type.
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The `/proc/<pid>/limits` row label (proc(5)), so that file is rendered
    /// from the same table the syscalls answer from instead of a frozen
    /// literal that drifts away from it.
    pub const fn proc_limits_name(self) -> &'static str {
        match self {
            Self::Cpu => "Max cpu time",
            Self::Fsize => "Max file size",
            Self::Data => "Max data size",
            Self::Stack => "Max stack size",
            Self::Core => "Max core file size",
            Self::Rss => "Max resident set",
            Self::Nproc => "Max processes",
            Self::Nofile => "Max open files",
            Self::Memlock => "Max locked memory",
            Self::As => "Max address space",
            Self::Locks => "Max file locks",
            Self::Sigpending => "Max pending signals",
            Self::Msgqueue => "Max msgqueue size",
            Self::Nice => "Max nice priority",
            Self::Rtprio => "Max realtime priority",
            Self::Rttime => "Max realtime timeout",
        }
    }

    /// The units column of `/proc/<pid>/limits`, or `None` where Linux leaves
    /// it blank.
    pub const fn proc_limits_units(self) -> Option<&'static str> {
        match self {
            Self::Cpu => Some("seconds"),
            Self::Fsize
            | Self::Data
            | Self::Stack
            | Self::Core
            | Self::Rss
            | Self::Memlock
            | Self::As
            | Self::Msgqueue => Some("bytes"),
            Self::Nproc => Some("processes"),
            Self::Nofile => Some("files"),
            Self::Locks => Some("locks"),
            Self::Sigpending => Some("signals"),
            Self::Rttime => Some("us"),
            Self::Nice | Self::Rtprio => None,
        }
    }
}

// getrlimit/setrlimit/prlimit64 resource numbers (asm-generic resource.h;
// shared by aarch64 and x86_64). Only the resources carrick treats specially
// are named; a resource >= RLIM_NLIMITS is EINVAL.
pub const LINUX_RLIMIT_CPU: u64 = 0;
pub const LINUX_RLIMIT_FSIZE: u64 = 1;
pub const LINUX_RLIMIT_DATA: u64 = 2;
pub const LINUX_RLIMIT_CORE: u64 = 4;
pub const LINUX_RLIMIT_STACK: u64 = 3;
pub const LINUX_RLIMIT_NPROC: u64 = 6;
pub const LINUX_RLIMIT_NOFILE: u64 = 7;
pub const LINUX_RLIMIT_MEMLOCK: u64 = 8;
pub const LINUX_RLIMIT_AS: u64 = 9;
pub const LINUX_RLIMIT_SIGPENDING: u64 = 11;
pub const LINUX_RLIM_NLIMITS: u64 = 16;

#[cfg(test)]
mod linux_resource_tests {
    use super::*;

    /// The ordinal enum must agree with the hand-numbered constants it
    /// replaces, and with `RLIM_NLIMITS`. This is the assertion that lets the
    /// constants be deleted later without re-deriving the numbering.
    #[test]
    fn ordinals_match_the_abi_constants() {
        for (resource, expected) in [
            (LinuxResource::Cpu, LINUX_RLIMIT_CPU),
            (LinuxResource::Fsize, LINUX_RLIMIT_FSIZE),
            (LinuxResource::Data, LINUX_RLIMIT_DATA),
            (LinuxResource::Stack, LINUX_RLIMIT_STACK),
            (LinuxResource::Core, LINUX_RLIMIT_CORE),
            (LinuxResource::Nproc, LINUX_RLIMIT_NPROC),
            (LinuxResource::Nofile, LINUX_RLIMIT_NOFILE),
            (LinuxResource::Memlock, LINUX_RLIMIT_MEMLOCK),
            (LinuxResource::As, LINUX_RLIMIT_AS),
            (LinuxResource::Sigpending, LINUX_RLIMIT_SIGPENDING),
        ] {
            assert_eq!(resource.index() as u64, expected, "{resource:?}");
        }
        assert_eq!(LinuxResource::COUNT as u64, LINUX_RLIM_NLIMITS);
        assert_eq!(LinuxResource::ALL.len(), LinuxResource::COUNT);
    }

    /// `ALL` is dense and ordered, so `index()` really is a position.
    #[test]
    fn all_is_dense_and_ordered() {
        for (position, resource) in LinuxResource::ALL.iter().enumerate() {
            assert_eq!(resource.index(), position, "{resource:?}");
        }
    }

    /// A guest register is decoded, never cast. Out of range is EINVAL, which
    /// is what Linux answers (LTP getrlimit02's invalid-resource case).
    #[test]
    fn out_of_range_is_einval_not_an_index() {
        assert_eq!(LinuxResource::from_guest_arg(0), Ok(LinuxResource::Cpu));
        assert_eq!(LinuxResource::from_guest_arg(15), Ok(LinuxResource::Rttime));
        assert_eq!(LinuxResource::from_guest_arg(16), Err(LINUX_EINVAL));
        assert_eq!(LinuxResource::from_guest_arg(u64::MAX), Err(LINUX_EINVAL));
        // -1 as the guest sees it.
        assert_eq!(
            LinuxResource::from_guest_arg(u64::from(u32::MAX)),
            Err(LINUX_EINVAL)
        );
    }

    /// Every resource renders a `/proc/<pid>/limits` row, so that file can be
    /// generated from the limit set instead of frozen as a literal.
    #[test]
    fn every_resource_renders_a_proc_limits_row() {
        for resource in LinuxResource::ALL {
            assert!(!resource.proc_limits_name().is_empty(), "{resource:?}");
        }
    }
}

pub const LINUX_RUSAGE_SELF: i32 = 0;
pub const LINUX_RUSAGE_CHILDREN: i32 = -1;
pub const LINUX_RUSAGE_THREAD: i32 = 1;
pub const LINUX_OVERLAYFS_SUPER_MAGIC: i64 = 0x794c7630;
pub const LINUX_PROC_SUPER_MAGIC: i64 = 0x9fa0;
pub const LINUX_PIPEFS_MAGIC: i64 = 0x50495045;
pub const LINUX_SOCKFS_MAGIC: i64 = 0x534f434b;
pub const LINUX_TMPFS_MAGIC: i64 = 0x01021994;
pub const LINUX_SECRETMEM_MAGIC: i64 = 0x5345434d;
pub const LINUX_ANON_INODE_FS_MAGIC: i64 = 0x09041934;
pub const LINUX_DEVPTS_SUPER_MAGIC: i64 = 0x1cd1;
pub const LINUX_SYSFS_MAGIC: i64 = 0x62656572;
pub const LINUX_EAFNOSUPPORT: LinuxErrno = LinuxErrno::new(97);

// ===== ABI constants moved from dispatch.rs (Goal #3, private set, now pub) =====
pub const LINUX_EFD_SEMAPHORE: u64 = 0x1;
pub const LINUX_EFD_NONBLOCK: u64 = LINUX_O_NONBLOCK;
pub const LINUX_EFD_CLOEXEC: u64 = LINUX_O_CLOEXEC;
pub const LINUX_EPOLL_CLOEXEC: u64 = LINUX_O_CLOEXEC;
pub const LINUX_EPOLL_CTL_ADD: u64 = 1;
pub const LINUX_EPOLL_CTL_DEL: u64 = 2;
pub const LINUX_EPOLL_CTL_MOD: u64 = 3;
pub const LINUX_EPOLLIN: u32 = 0x001;
pub const LINUX_EPOLLPRI: u32 = 0x002;
pub const LINUX_EPOLLOUT: u32 = 0x004;
pub const LINUX_EPOLLERR: u32 = 0x008;
pub const LINUX_EPOLLHUP: u32 = 0x010;
pub const LINUX_EPOLLRDHUP: u32 = 0x2000;
pub const LINUX_EPOLLET: u32 = 0x8000_0000;
pub const LINUX_EPOLLONESHOT: u32 = 0x4000_0000;
pub const LINUX_EPOLLEXCLUSIVE: u32 = 0x1000_0000;
pub const LINUX_EPOLLWAKEUP: u32 = 0x2000_0000;
// inotify(7) event-mask bits (asm-generic `linux/inotify.h`; shared by every
// arch carrick targets). Both the watch mask passed to `inotify_add_watch` and
// the `mask` field of a returned `struct inotify_event` use this layout.
pub const LINUX_IN_ACCESS: u32 = 0x0000_0001;
pub const LINUX_IN_MODIFY: u32 = 0x0000_0002;
pub const LINUX_IN_ATTRIB: u32 = 0x0000_0004;
pub const LINUX_IN_CLOSE_WRITE: u32 = 0x0000_0008;
pub const LINUX_IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
pub const LINUX_IN_OPEN: u32 = 0x0000_0020;
pub const LINUX_IN_MOVED_FROM: u32 = 0x0000_0040;
pub const LINUX_IN_MOVED_TO: u32 = 0x0000_0080;
pub const LINUX_IN_CREATE: u32 = 0x0000_0100;
pub const LINUX_IN_DELETE: u32 = 0x0000_0200;
pub const LINUX_IN_DELETE_SELF: u32 = 0x0000_0400;
pub const LINUX_IN_MOVE_SELF: u32 = 0x0000_0800;
// Events the kernel sends regardless of the watch mask, plus read-side info bits.
pub const LINUX_IN_UNMOUNT: u32 = 0x0000_2000;
pub const LINUX_IN_Q_OVERFLOW: u32 = 0x0000_4000;
pub const LINUX_IN_IGNORED: u32 = 0x0000_8000;
// Helper / control bits OR'd into a watch mask (not delivered as event masks,
// except IN_ISDIR which the kernel sets on a returned event for a directory).
pub const LINUX_IN_ONLYDIR: u32 = 0x0100_0000;
pub const LINUX_IN_DONT_FOLLOW: u32 = 0x0200_0000;
pub const LINUX_IN_EXCL_UNLINK: u32 = 0x0400_0000;
pub const LINUX_IN_MASK_CREATE: u32 = 0x1000_0000;
pub const LINUX_IN_MASK_ADD: u32 = 0x2000_0000;
pub const LINUX_IN_ISDIR: u32 = 0x4000_0000;
pub const LINUX_IN_ONESHOT: u32 = 0x8000_0000;
/// `IN_CLOSE = IN_CLOSE_WRITE | IN_CLOSE_NOWRITE`, `IN_MOVE = IN_MOVED_FROM |
/// IN_MOVED_TO` (convenience aggregates from `linux/inotify.h`).
pub const LINUX_IN_CLOSE: u32 = LINUX_IN_CLOSE_WRITE | LINUX_IN_CLOSE_NOWRITE;
pub const LINUX_IN_MOVE: u32 = LINUX_IN_MOVED_FROM | LINUX_IN_MOVED_TO;
/// `IN_ALL_EVENTS`: every event-generating bit (the set `inotify_add_watch`
/// accepts as "watch for everything"). Excludes the control/info bits above.
pub const LINUX_IN_ALL_EVENTS: u32 = LINUX_IN_ACCESS
    | LINUX_IN_MODIFY
    | LINUX_IN_ATTRIB
    | LINUX_IN_CLOSE_WRITE
    | LINUX_IN_CLOSE_NOWRITE
    | LINUX_IN_OPEN
    | LINUX_IN_MOVED_FROM
    | LINUX_IN_MOVED_TO
    | LINUX_IN_CREATE
    | LINUX_IN_DELETE
    | LINUX_IN_DELETE_SELF
    | LINUX_IN_MOVE_SELF;
/// Wire size of the fixed header of `struct inotify_event { __s32 wd; __u32
/// mask; __u32 cookie; __u32 len; char name[]; }` — 16 bytes, name follows,
/// NUL-padded so the next record is 4-byte aligned.
pub const LINUX_INOTIFY_EVENT_HEADER_SIZE: usize = 16;
// fanotify(7) ABI. Values are the published Linux UAPI numbers, taken from the
// BSD-licensed `golang.org/x/sys/unix` constant table and cross-checked against
// `fanotify_init(2)`/`fanotify_mark(2)`/`fanotify(7)`, so no GPL kernel header
// was consulted. Event bits are 64-bit (the `mask` argument of `fanotify_mark`
// and the `mask` field of `struct fanotify_event_metadata` are both `__u64`);
// the init and mark FLAG words are 32-bit `unsigned int`.
//
// Event bits (also valid in a delivered event mask).
pub const LINUX_FAN_ACCESS: u64 = 0x0000_0001;
pub const LINUX_FAN_MODIFY: u64 = 0x0000_0002;
pub const LINUX_FAN_ATTRIB: u64 = 0x0000_0004;
pub const LINUX_FAN_CLOSE_WRITE: u64 = 0x0000_0008;
pub const LINUX_FAN_CLOSE_NOWRITE: u64 = 0x0000_0010;
pub const LINUX_FAN_OPEN: u64 = 0x0000_0020;
pub const LINUX_FAN_MOVED_FROM: u64 = 0x0000_0040;
pub const LINUX_FAN_MOVED_TO: u64 = 0x0000_0080;
pub const LINUX_FAN_CREATE: u64 = 0x0000_0100;
pub const LINUX_FAN_DELETE: u64 = 0x0000_0200;
pub const LINUX_FAN_DELETE_SELF: u64 = 0x0000_0400;
pub const LINUX_FAN_MOVE_SELF: u64 = 0x0000_0800;
pub const LINUX_FAN_OPEN_EXEC: u64 = 0x0000_1000;
/// Queue-overflow notice; delivered regardless of the mark mask, with no fd.
pub const LINUX_FAN_Q_OVERFLOW: u64 = 0x0000_4000;
pub const LINUX_FAN_FS_ERROR: u64 = 0x0000_8000;
// Permission events (FAN_CLASS_CONTENT / FAN_CLASS_PRE_CONTENT). carrick
// declines these classes at `fanotify_init`, but the bits are named so the
// mark-mask validator can reject them explicitly instead of by omission.
pub const LINUX_FAN_OPEN_PERM: u64 = 0x0001_0000;
pub const LINUX_FAN_ACCESS_PERM: u64 = 0x0002_0000;
pub const LINUX_FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
pub const LINUX_FAN_RENAME: u64 = 0x1000_0000;
/// Mark-mask modifier: also report events for children of a marked directory.
/// Never appears in a delivered event mask.
pub const LINUX_FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;
/// Mark-mask modifier: also report events whose object is a directory. Never
/// appears in a delivered event mask for a `FAN_CLASS_NOTIF` group without
/// `FAN_REPORT_FID` (fanotify04 asserts `event->mask == FAN_OPEN` exactly for a
/// directory open under a `FAN_OPEN | FAN_ONDIR` mark).
pub const LINUX_FAN_ONDIR: u64 = 0x4000_0000;
/// `FAN_CLOSE = FAN_CLOSE_WRITE | FAN_CLOSE_NOWRITE`,
/// `FAN_MOVE = FAN_MOVED_FROM | FAN_MOVED_TO` (convenience aggregates).
pub const LINUX_FAN_CLOSE: u64 = LINUX_FAN_CLOSE_WRITE | LINUX_FAN_CLOSE_NOWRITE;
pub const LINUX_FAN_MOVE: u64 = LINUX_FAN_MOVED_FROM | LINUX_FAN_MOVED_TO;
// `fanotify_init` flags word.
pub const LINUX_FAN_CLOEXEC: u64 = 0x0000_0001;
pub const LINUX_FAN_NONBLOCK: u64 = 0x0000_0002;
/// Notification class selector. `FAN_CLASS_NOTIF` is 0 (the default), so the
/// class is read as a 2-bit FIELD (`flags & FAN_ALL_CLASS_BITS`), never as a
/// set bit — testing `flags & FAN_CLASS_NOTIF` is always false and would let
/// every class through.
pub const LINUX_FAN_CLASS_NOTIF: u64 = 0x0000_0000;
pub const LINUX_FAN_CLASS_CONTENT: u64 = 0x0000_0004;
pub const LINUX_FAN_CLASS_PRE_CONTENT: u64 = 0x0000_0008;
/// The class FIELD mask: `FAN_CLASS_CONTENT | FAN_CLASS_PRE_CONTENT`. The
/// fourth encoding (both bits set) is invalid and must yield EINVAL.
pub const LINUX_FAN_ALL_CLASS_BITS: u64 = LINUX_FAN_CLASS_CONTENT | LINUX_FAN_CLASS_PRE_CONTENT;
pub const LINUX_FAN_UNLIMITED_QUEUE: u64 = 0x0000_0010;
pub const LINUX_FAN_UNLIMITED_MARKS: u64 = 0x0000_0020;
pub const LINUX_FAN_ENABLE_AUDIT: u64 = 0x0000_0040;
pub const LINUX_FAN_REPORT_PIDFD: u64 = 0x0000_0080;
/// Report the acting THREAD id in `fanotify_event_metadata.pid` instead of the
/// thread-group id (fanotify11).
pub const LINUX_FAN_REPORT_TID: u64 = 0x0000_0100;
pub const LINUX_FAN_REPORT_FID: u64 = 0x0000_0200;
pub const LINUX_FAN_REPORT_DIR_FID: u64 = 0x0000_0400;
pub const LINUX_FAN_REPORT_NAME: u64 = 0x0000_0800;
pub const LINUX_FAN_REPORT_TARGET_FID: u64 = 0x0000_1000;
pub const LINUX_FAN_REPORT_FD_ERROR: u64 = 0x0000_2000;
// `fanotify_mark` flags word: exactly one command, at most one object type,
// plus modifiers.
pub const LINUX_FAN_MARK_ADD: u64 = 0x0000_0001;
pub const LINUX_FAN_MARK_REMOVE: u64 = 0x0000_0002;
pub const LINUX_FAN_MARK_DONT_FOLLOW: u64 = 0x0000_0004;
pub const LINUX_FAN_MARK_ONLYDIR: u64 = 0x0000_0008;
pub const LINUX_FAN_MARK_MOUNT: u64 = 0x0000_0010;
pub const LINUX_FAN_MARK_IGNORED_MASK: u64 = 0x0000_0020;
pub const LINUX_FAN_MARK_IGNORED_SURV_MODIFY: u64 = 0x0000_0040;
pub const LINUX_FAN_MARK_FLUSH: u64 = 0x0000_0080;
pub const LINUX_FAN_MARK_FILESYSTEM: u64 = 0x0000_0100;
pub const LINUX_FAN_MARK_EVICTABLE: u64 = 0x0000_0200;
pub const LINUX_FAN_MARK_IGNORE: u64 = 0x0000_0400;
/// Object-type FIELD of the mark flags. Like the init class this is a field,
/// not a bit: `FAN_MARK_INODE` is 0, so the type is
/// `flags & FAN_MARK_TYPES` and more than one set bit is EINVAL.
pub const LINUX_FAN_MARK_INODE: u64 = 0x0000_0000;
pub const LINUX_FAN_MARK_TYPES: u64 = LINUX_FAN_MARK_MOUNT | LINUX_FAN_MARK_FILESYSTEM;
/// `FAN_NOFD` (-1): the `fd` field of an event that carries no descriptor
/// (`FAN_Q_OVERFLOW`, or an FID-reporting group).
pub const LINUX_FAN_NOFD: i32 = -1;
/// `FANOTIFY_METADATA_VERSION`: the `vers` byte every event carries. Userspace
/// aborts on a mismatch, so this is a hard ABI constant, not a carrick choice.
pub const LINUX_FANOTIFY_METADATA_VERSION: u8 = 3;
/// `FAN_EVENT_METADATA_LEN` — the wire size of
/// `struct fanotify_event_metadata { __u32 event_len; __u8 vers; __u8 reserved;
/// __u16 metadata_len; __aligned_u64 mask; __s32 fd; __s32 pid; }` = 24 bytes.
pub const LINUX_FANOTIFY_EVENT_METADATA_LEN: usize = 24;
pub const LINUX_LOCK_SH: u64 = 1;
pub const LINUX_LOCK_EX: u64 = 2;
pub const LINUX_LOCK_NB: u64 = 4;
pub const LINUX_LOCK_UN: u64 = 8;
pub use carrick_syscall_abi::{
    LINUX_POLLERR, LINUX_POLLHUP, LINUX_POLLIN, LINUX_POLLNVAL, LINUX_POLLOUT, LINUX_POLLRDBAND,
    LINUX_POLLRDHUP, LINUX_POLLRDNORM, LINUX_POLLWRBAND, LINUX_POLLWRNORM,
};
pub const LINUX_TFD_NONBLOCK: u64 = LINUX_O_NONBLOCK;
pub const LINUX_TFD_CLOEXEC: u64 = LINUX_O_CLOEXEC;
/// `TFD_TIMER_CANCEL_ON_SET` (timerfd_settime): cancel a CLOCK_REALTIME timer if
/// the realtime clock is discontinuously reset. carrick's virtual clock never
/// triggers such a discontinuity, so this is accepted and ignored — but it IS a
/// valid flag and must not be rejected as EINVAL.
pub const LINUX_TFD_TIMER_CANCEL_ON_SET: u64 = 0x2;
// preadv2/pwritev2 per-call RWF_* flags. Linux's kiocb_set_rw_flags() rejects
// any bit outside RWF_SUPPORTED with EOPNOTSUPP (NOT EINVAL — preadv202/
// pwritev202 pass flag=-1 and expect EOPNOTSUPP).
pub const LINUX_RWF_HIPRI: u64 = 0x1;
pub const LINUX_RWF_DSYNC: u64 = 0x2;
pub const LINUX_RWF_SYNC: u64 = 0x4;
pub const LINUX_RWF_NOWAIT: u64 = 0x8;
pub const LINUX_RWF_APPEND: u64 = 0x10;
pub const LINUX_RWF_SUPPORTED: u64 =
    LINUX_RWF_HIPRI | LINUX_RWF_DSYNC | LINUX_RWF_SYNC | LINUX_RWF_NOWAIT | LINUX_RWF_APPEND;
pub const LINUX_SPLICE_F_MOVE: u64 = 0x1;
pub const LINUX_SPLICE_F_NONBLOCK: u64 = 0x2;
pub const LINUX_SPLICE_F_MORE: u64 = 0x4;
pub const LINUX_SPLICE_F_GIFT: u64 = 0x8;
pub const LINUX_SPLICE_SUPPORTED_FLAGS: u64 =
    LINUX_SPLICE_F_MOVE | LINUX_SPLICE_F_NONBLOCK | LINUX_SPLICE_F_MORE | LINUX_SPLICE_F_GIFT;
pub const LINUX_FUTEX_WAIT: u64 = 0;
pub const LINUX_FUTEX_WAKE: u64 = 1;
pub const LINUX_FUTEX_REQUEUE: u64 = 3;
pub const LINUX_FUTEX_CMP_REQUEUE: u64 = 4;
pub const LINUX_FUTEX_LOCK_PI: u64 = 6;
pub const LINUX_FUTEX_UNLOCK_PI: u64 = 7;
pub const LINUX_FUTEX_TRYLOCK_PI: u64 = 8;
/// Bitset variants of WAIT/WAKE: identical semantics with a 32-bit wake mask in
/// arg6. carrick treats a full-mask bitset op as its plain counterpart.
pub const LINUX_FUTEX_WAIT_BITSET: u64 = 9;
pub const LINUX_FUTEX_WAKE_BITSET: u64 = 10;
pub const LINUX_FUTEX_CMD_MASK: u64 = 0x7f;
pub const LINUX_FUTEX_PRIVATE_FLAG: u64 = 128;
pub const LINUX_FUTEX_CLOCK_REALTIME: u64 = 256;
pub const LINUX_FUTEX_32: u64 = 0x2;
pub const LINUX_FUTEX_WAITV_MAX: u64 = 128;
/// PI-futex owner-TID mask: the low 30 bits of the lock word hold the owner tid;
/// the top two bits are FUTEX_WAITERS / FUTEX_OWNER_DIED.
pub const LINUX_FUTEX_TID_MASK: u32 = 0x3fff_ffff;
/// `ptrace(2)` PEEK/POKE request numbers (`enum __ptrace_request` 1..=6).
/// Declared in the shared ABI crate so dispatch modules import rather than
/// redeclare them (the dispatch ABI-constant gate forbids local LINUX_* consts).
pub const LINUX_PTRACE_PEEKTEXT: u64 = 1;
pub const LINUX_PTRACE_PEEKDATA: u64 = 2;
pub const LINUX_PTRACE_PEEKUSER: u64 = 3;
pub const LINUX_PTRACE_POKETEXT: u64 = 4;
pub const LINUX_PTRACE_POKEDATA: u64 = 5;
pub const LINUX_PTRACE_POKEUSER: u64 = 6;
pub const LINUX_PTRACE_ATTACH: u64 = 16;
pub const LINUX_MEMBARRIER_CMD_QUERY: u64 = 0;
// Line-discipline control ioctls (tty_ioctl(4)). glibc maps the tc* helpers
// onto these: tcdrain → TCSBRK(arg=1), tcsendbreak(dur!=0) → TCSBRKP,
// tcflush → TCFLSH(queue), tcflow → TCXONC(action).
pub const LINUX_TCSBRK: u64 = 0x5409;
pub const LINUX_TCXONC: u64 = 0x540A;
pub const LINUX_TCFLSH: u64 = 0x540B;
pub const LINUX_TCSBRKP: u64 = 0x5425;
pub const LINUX_FICLONE: u64 = 0x4004_9409;
pub const LINUX_PROCMAP_QUERY: u64 = 0xc068_6611;
/// `_IOWR(PIDFS_IOCTL_MAGIC=0xff, 11, struct pidfd_info)` for current headers.
pub const LINUX_PIDFD_GET_INFO: u64 = 0xc058_ff0b;
pub const LINUX_PIDFD_INFO_EXIT: u64 = 1 << 3;
pub const LINUX_PROCMAP_QUERY_VMA_READABLE: u64 = 0x01;
pub const LINUX_PROCMAP_QUERY_VMA_WRITABLE: u64 = 0x02;
pub const LINUX_PROCMAP_QUERY_VMA_EXECUTABLE: u64 = 0x04;
pub const LINUX_PROCMAP_QUERY_VMA_SHARED: u64 = 0x08;
pub const LINUX_PROCMAP_QUERY_COVERING_OR_NEXT_VMA: u64 = 0x10;
pub const LINUX_PROCMAP_QUERY_FILE_BACKED_VMA: u64 = 0x20;
pub const LINUX_KCMP_FILE: u64 = 0;
pub const LINUX_RNDGETENTCNT: u64 = 0x8004_5200;
// TCXONC actions (tcflow): suspend/resume output/input.
pub const LINUX_TCOOFF: u64 = 0;
pub const LINUX_TCOON: u64 = 1;
pub const LINUX_TCIOFF: u64 = 2;
pub const LINUX_TCION: u64 = 3;
// TCFLSH queue selectors (tcflush): discard input/output/both.
pub const LINUX_TCIFLUSH: u64 = 0;
pub const LINUX_TCOFLUSH: u64 = 1;
pub const LINUX_TCIOFLUSH: u64 = 2;
pub const LINUX_TIOCSCTTY: u64 = 0x540E;
pub const LINUX_TIOCGPGRP: u64 = 0x540F;
pub const LINUX_TIOCSPGRP: u64 = 0x5410;
pub const LINUX_TIOCGPTN: u64 = 0x8004_5430;
pub const LINUX_TIOCSPTLCK: u64 = 0x4004_5431;
pub const LINUX_FIOCLEX: u64 = 0x5451;
pub const LINUX_FIONCLEX: u64 = 0x5450;
pub const LINUX_TIOCNOTTY: u64 = 0x5422;
pub const LINUX_TIOCGSID: u64 = 0x5429;
pub const LINUX_TIOCSIG: u64 = 0x4004_5436;
pub const LINUX_SIOCGIFNAME: u64 = 0x8910;
pub const LINUX_SIOCGIFINDEX: u64 = 0x8933;
/// `SIOCATMARK` — is the read pointer at the out-of-band mark? (`<asm-generic/sockios.h>`)
pub const LINUX_SIOCATMARK: u64 = 0x8905;
/// `SIOCGIFCONF` — return a list of interface (transport-layer) addresses. (`<linux/sockios.h>`)
pub const LINUX_SIOCGIFCONF: u64 = 0x8912;
/// `SIOCGIFFLAGS` — get interface active flags. (`<linux/sockios.h>`)
pub const LINUX_SIOCGIFFLAGS: u64 = 0x8913;
/// `SIOCSIFFLAGS` — set interface active flags. (`<linux/sockios.h>`)
pub const LINUX_SIOCSIFFLAGS: u64 = 0x8914;
/// `SIOCGIFADDR` — get interface address. (`<linux/sockios.h>`)
pub const LINUX_SIOCGIFADDR: u64 = 0x8915;
/// `SIOCGIFBRDADDR` — get broadcast address. (`<linux/sockios.h>`)
pub const LINUX_SIOCGIFBRDADDR: u64 = 0x8919;
/// `SIOCGIFNETMASK` — get network mask. (`<linux/sockios.h>`)
pub const LINUX_SIOCGIFNETMASK: u64 = 0x891b;
/// `SIOCGIFMTU` — get interface MTU. (`<linux/sockios.h>`)
pub const LINUX_SIOCGIFMTU: u64 = 0x8921;
/// Linux `struct ifreq` size (16-byte name + 24-byte union) on 64-bit. (`<net/if.h>`)
pub const LINUX_IFREQ_SIZE: usize = 40;
/// Linux `IFNAMSIZ` — interface-name field width in `struct ifreq`. (`<net/if.h>`)
pub const LINUX_IFNAMSIZ: usize = 16;
/// Linux `struct ifconf` size (4-byte len + 4 pad + 8-byte pointer) on 64-bit. (`<net/if.h>`)
pub const LINUX_IFCONF_SIZE: usize = 16;
pub const LINUX_BOOTSTRAP_PGID: i32 = 1;
pub const LINUX_BOOTSTRAP_SID: i32 = 1;
pub const LINUX_PIPE_BUF_SIZE: i64 = 65_536;
pub const LINUX_MAX_SIGNUM: u64 = 64;
// Signal numbers are defined once in the authoritative SIGxxx table above.
// Semantic groupings that other modules rely on:
//   - DEFAULT-ignore set (man 7 signal `Ign`): SIGCHLD, SIGURG, SIGWINCH — a
//     no-handler instance is silently dropped, NOT a terminating default.
//   - Timer-expiry: ITIMER_REAL→SIGALRM, ITIMER_VIRTUAL→SIGVTALRM,
//     ITIMER_PROF→SIGPROF.
/// `how` argument values for `rt_sigprocmask`.
pub const LINUX_SIG_BLOCK: u64 = 0;
pub const LINUX_SIG_UNBLOCK: u64 = 1;
pub const LINUX_SIG_SETMASK: u64 = 2;
pub const LINUX_BOOTSTRAP_PID: u64 = 1;
pub const LINUX_MINSIGSTKSZ: u64 = 2048;
pub const LINUX_ITIMER_REAL: u64 = 0;
pub const LINUX_ITIMER_VIRTUAL: u64 = 1;
pub const LINUX_ITIMER_PROF: u64 = 2;
pub const LINUX_TASK_COMM_LEN: usize = 16;
pub const LINUX_CAPABILITY_VERSION_1: u32 = 0x1998_0330;
pub const LINUX_CAPABILITY_VERSION_2: u32 = 0x2007_1026;
pub const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
pub const LINUX_PERSONALITY_QUERY: u64 = 0xffff_ffff;
pub const LINUX_PR_SET_PDEATHSIG: u64 = 1;
pub const LINUX_PR_GET_PDEATHSIG: u64 = 2;
pub const LINUX_PR_GET_DUMPABLE: u64 = 3;
pub const LINUX_PR_SET_DUMPABLE: u64 = 4;
pub const LINUX_PR_SET_NAME: u64 = 15;
pub const LINUX_PR_GET_NAME: u64 = 16;
/// `prctl(PR_CAPBSET_READ, cap)` — is `cap` in the calling thread's capability
/// bounding set? Returns 1/0. `PR_CAPBSET_DROP` removes a cap from the set.
/// carrick models these against the per-process capability set
/// (docs/namespaces-design.md §4.4); not enforced, but libcap tools query them.
pub const LINUX_PR_CAPBSET_READ: u64 = 23;
pub const LINUX_PR_CAPBSET_DROP: u64 = 24;
pub const LINUX_PR_SET_SECUREBITS: u64 = 28;
/// `prctl(PR_GET_KEEPCAPS)` / `PR_SET_KEEPCAPS` — preserve capabilities across a
/// uid transition that would otherwise clear them. Recorded and echoed back.
pub const LINUX_PR_GET_KEEPCAPS: u64 = 7;
pub const LINUX_PR_SET_KEEPCAPS: u64 = 8;
/// `prctl(PR_GET_SECCOMP)` / `PR_SET_SECCOMP` — query/install the seccomp mode.
/// `PR_SET_SECCOMP(SECCOMP_MODE_FILTER=2, prog)` is the legacy entry point for
/// the same cBPF install as `seccomp(2)`'s `SECCOMP_SET_MODE_FILTER`.
pub const LINUX_PR_GET_SECCOMP: u64 = 21;
pub const LINUX_PR_SET_SECCOMP: u64 = 22;
pub const LINUX_SECCOMP_MODE_STRICT: u64 = 1;
pub const LINUX_SECCOMP_MODE_FILTER: u64 = 2;
/// `prctl(PR_SET_TIMERSLACK)` / `PR_GET_TIMERSLACK` — per-process timer-slack in
/// nanoseconds (the rounding window the kernel may apply to select/poll/futex
/// timeouts). Recorded and echoed back; default 50µs (50000 ns). `SET` with 0
/// resets to the default. carrick does not actually coarsen its waits.
pub const LINUX_PR_SET_TIMERSLACK: u64 = 29;
pub const LINUX_PR_GET_TIMERSLACK: u64 = 30;
pub const LINUX_DEFAULT_TIMERSLACK_NS: u64 = 50_000;
/// `prctl(PR_SET_CHILD_SUBREAPER)` / `PR_GET_CHILD_SUBREAPER` — mark this process
/// as a subreaper so orphaned descendants reparent to it. Recorded and echoed
/// back (GET writes the value to `*(int *)arg2`); reparent semantics are a
/// follow-up — the value round-trips so init systems' feature checks pass.
pub const LINUX_PR_SET_CHILD_SUBREAPER: u64 = 36;
pub const LINUX_PR_GET_CHILD_SUBREAPER: u64 = 37;
/// `prctl(PR_SET_NO_NEW_PRIVS)` / `PR_GET_NO_NEW_PRIVS` — the no-new-privileges
/// bit. Once set to 1 it cannot be cleared (one-way latch), and it is the
/// precondition for an unprivileged `seccomp(2)`/`PR_SET_SECCOMP` filter install
/// (Docker, systemd, Go `os/exec`, Chrome's sandbox all set it). `SET` requires
/// `arg2 == 1` and `arg3..arg5 == 0`; `GET` returns the bit as the return value.
pub const LINUX_PR_SET_NO_NEW_PRIVS: u64 = 38;
pub const LINUX_PR_GET_NO_NEW_PRIVS: u64 = 39;
/// Transparent hugepage enable/disable state. Carrick has no THP backing, but
/// the valid forms are recognized so feature probes can exercise their errno
/// paths instead of treating the option as unsupported.
pub const LINUX_PR_SET_THP_DISABLE: u64 = 41;
pub const LINUX_PR_GET_THP_DISABLE: u64 = 42;
/// Ambient capability prctl sub-API (`prctl(PR_CAP_AMBIENT, subcmd, cap, ...)`).
pub const LINUX_PR_CAP_AMBIENT: u64 = 47;
pub const LINUX_PR_CAP_AMBIENT_IS_SET: u64 = 1;
pub const LINUX_PR_CAP_AMBIENT_RAISE: u64 = 2;
pub const LINUX_PR_CAP_AMBIENT_LOWER: u64 = 3;
pub const LINUX_PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;
/// Speculation-control query API. Carrick records no mitigations, but supports
/// the valid selectors so invalid selector/argument errno checks run.
pub const LINUX_PR_GET_SPECULATION_CTRL: u64 = 52;
pub const LINUX_PR_SPEC_STORE_BYPASS: u64 = 0;
pub const LINUX_PR_SPEC_INDIRECT_BRANCH: u64 = 1;
pub const LINUX_PR_SPEC_L1D_FLUSH: u64 = 2;
/// `prctl(PR_GET_MEM_MODEL, …)` / `prctl(PR_SET_MEM_MODEL, …)` — query or set
/// the CPU memory-ordering model. Apple Rosetta 2 issues
/// `PR_SET_MEM_MODEL(PR_SET_MEM_MODEL_TSO)` at startup to request hardware
/// x86_64 TSO ordering. These are the magic ASCII ("mMDL"/"MMDL") option values
/// from the Apple-Silicon/Asahi downstream kernel ABI that Apple's Rosetta was
/// built against — NOT small integers (the spec's "70/71" guess collides with
/// upstream PR_RISCV_V_* / PR_SET_MEMORY_CONSISTENCY_MODEL).
pub const LINUX_PR_GET_MEM_MODEL: u64 = 0x6d4d444c;
pub const LINUX_PR_SET_MEM_MODEL: u64 = 0x4d4d444c;
/// `arg2` values for PR_SET_MEM_MODEL.
pub const LINUX_PR_SET_MEM_MODEL_DEFAULT: u64 = 0;
pub const LINUX_PR_SET_MEM_MODEL_TSO: u64 = 1;
pub const LINUX_P_ALL: u64 = 0;
pub const LINUX_P_PID: u64 = 1;
pub const LINUX_P_PGID: u64 = 2;
pub const LINUX_P_PIDFD: u64 = 3;

pub const LINUX_MFD_CLOEXEC: u64 = 0x0001;
pub const LINUX_MFD_ALLOW_SEALING: u64 = 0x0002;
pub const LINUX_MFD_HUGETLB: u64 = 0x0004;
pub const LINUX_MFD_NOEXEC_SEAL: u64 = 0x0008;
pub const LINUX_MFD_EXEC: u64 = 0x0010;

pub use carrick_syscall_abi::{
    LINUX_RENAME_EXCHANGE, LINUX_RENAME_NOREPLACE, LINUX_RENAME_WHITEOUT,
};

pub const LINUX_PTRACE_O_TRACESYSGOOD: u64 = 0x0000_0001;
pub const LINUX_PTRACE_O_TRACEFORK: u64 = 0x0000_0002;
pub const LINUX_PTRACE_O_TRACEVFORK: u64 = 0x0000_0004;
pub const LINUX_PTRACE_O_TRACECLONE: u64 = 0x0000_0008;
pub const LINUX_PTRACE_O_TRACEEXEC: u64 = 0x0000_0010;
pub const LINUX_PTRACE_O_TRACEVFORKDONE: u64 = 0x0000_0020;
pub const LINUX_PTRACE_O_TRACEEXIT: u64 = 0x0000_0040;
pub const LINUX_PTRACE_O_TRACESECCOMP: u64 = 0x0000_0080;
pub const LINUX_PTRACE_O_EXITKILL: u64 = 0x0010_0000;
pub const LINUX_PTRACE_O_SUSPEND_SECCOMP: u64 = 0x0020_0000;
pub const LINUX_IOV_MAX: usize = 1024;
/// Linux's conventional maximum aggregate argv+env payload for `execve(2)`.
pub const LINUX_ARG_MAX: usize = 2 * 1024 * 1024;
pub const LINUX_OPEN_HOW_SIZE: u64 = core::mem::size_of::<LinuxOpenHow>() as u64;

pub const LINUX_CLONE_VM: u64 = 0x0000_0100;
pub const LINUX_CLONE_FS: u64 = 0x0000_0200;
pub const LINUX_CLONE_FILES: u64 = 0x0000_0400;
pub const LINUX_CLONE_SIGHAND: u64 = 0x0000_0800;
/// vfork(2)-style clone: the child shares the parent's address space
/// (`CLONE_VM`) and the parent is SUSPENDED until the child `execve`s or
/// `_exit`s. Go `os/exec` / glibc `posix_spawn` use `CLONE_VM|CLONE_VFORK[|CLONE_PIDFD]`.
/// Deliberately NOT part of `THREAD_MASK`.
pub const LINUX_CLONE_VFORK: u64 = 0x0000_4000;
pub const LINUX_CLONE_PARENT: u64 = 0x0000_8000;
// `LINUX_CLONE_THREAD` is re-exported from `carrick_syscall_abi`.
pub const LINUX_CLONE_SETTLS: u64 = 0x0008_0000;
pub const LINUX_CLONE_PARENT_SETTID: u64 = 0x0010_0000;
pub const LINUX_CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
pub const LINUX_CLONE_CHILD_SETTID: u64 = 0x0100_0000;
// Namespace-creation flags (clone(2) / unshare(2)). carrick uses these to
// place a container in a uid/pid namespace and to honor a guest that creates
// its own (docs/namespaces-design.md §2.3). Values are man-page-documented.
// NEWNET is parsed only to reject/ignore — network namespaces are out of scope.
pub const LINUX_CLONE_NEWNS: u64 = 0x0002_0000;
pub const LINUX_CLONE_NEWCGROUP: u64 = 0x0200_0000;
pub const LINUX_CLONE_NEWUTS: u64 = 0x0400_0000;
pub const LINUX_CLONE_NEWIPC: u64 = 0x0800_0000;
pub const LINUX_CLONE_NEWUSER: u64 = 0x1000_0000;
pub const LINUX_CLONE_NEWPID: u64 = 0x2000_0000;
pub const LINUX_CLONE_NEWNET: u64 = 0x4000_0000;
pub const LINUX_CLONE_NEWTIME: u64 = 0x0000_0080;

// `nsfs` `NS_GET_*` ioctls (ioctl_ns(2)). These use the `0xb7` type byte in the
// `_IO(type, nr)` form — no size/direction bits, so the request is just
// `(0xb7 << 8) | nr`. They operate on an fd obtained by opening a
// `/proc/<pid>/ns/<type>` magic link. carrick models exactly one initial
// namespace per type, so the answers are synthetic but stable: NS_GET_NSTYPE
// returns the CLONE_NEW* flag for the link's type, NS_GET_OWNER_UID is the
// initial user namespace's owner (root, uid 0), NS_GET_USERNS returns the one
// initial user namespace, and NS_GET_PARENT has no accessible parent.
pub const LINUX_NS_GET_USERNS: u64 = 0xb701;
pub const LINUX_NS_GET_PARENT: u64 = 0xb702;
pub const LINUX_NS_GET_NSTYPE: u64 = 0xb703;
pub const LINUX_NS_GET_OWNER_UID: u64 = 0xb704;

// ── perf_event_open(2) ABI ──────────────────────────────────────────────────
// Derived clean-room from perf_event_open(2) (man-pages) and differential runs
// against the native arm64 Docker oracle (errno shapes: E2BIG size-versioning,
// ENOENT for unavailable generic events, ENOSPC for short counter reads).

/// `perf_event_attr.type` selectors (the man page's PERF_TYPE_* ordinals).
pub const LINUX_PERF_TYPE_HARDWARE: u32 = 0;
pub const LINUX_PERF_TYPE_SOFTWARE: u32 = 1;

/// `PERF_TYPE_SOFTWARE` config ordinals carrick can honestly back.
pub const LINUX_PERF_COUNT_SW_CPU_CLOCK: u64 = 0;
pub const LINUX_PERF_COUNT_SW_TASK_CLOCK: u64 = 1;
pub const LINUX_PERF_COUNT_SW_DUMMY: u64 = 9;

/// First published `perf_event_attr` size (`PERF_ATTR_SIZE_VER0`); a smaller
/// non-zero `attr.size` is E2BIG. `attr.size == 0` is read as VER0.
pub const LINUX_PERF_ATTR_SIZE_VER0: u32 = 64;
/// The `perf_event_attr` size carrick knows (through the VER8 `sig_data`
/// field). A larger guest struct is accepted iff the tail beyond this is
/// all-zero, else E2BIG with this value written back into `attr.size` —
/// the man page's forward/backward size-versioning contract.
pub const LINUX_PERF_ATTR_SIZE_SUPPORTED: u32 = 136;

// perf_event ioctls: `'$'` (0x24) type byte in the `_IO*` encodings.
pub const LINUX_PERF_EVENT_IOC_ENABLE: u64 = 0x2400;
pub const LINUX_PERF_EVENT_IOC_DISABLE: u64 = 0x2401;
pub const LINUX_PERF_EVENT_IOC_REFRESH: u64 = 0x2402;
pub const LINUX_PERF_EVENT_IOC_RESET: u64 = 0x2403;
pub const LINUX_PERF_EVENT_IOC_PERIOD: u64 = 0x4008_2404;
pub const LINUX_PERF_EVENT_IOC_SET_OUTPUT: u64 = 0x2405;
pub const LINUX_PERF_EVENT_IOC_SET_FILTER: u64 = 0x4008_2406;
pub const LINUX_PERF_EVENT_IOC_ID: u64 = 0x8008_2407;
pub const LINUX_PERF_EVENT_IOC_SET_BPF: u64 = 0x4004_2408;
pub const LINUX_PERF_EVENT_IOC_PAUSE_OUTPUT: u64 = 0x4004_2409;
/// `PERF_IOC_FLAG_GROUP`: apply an enable/disable/reset to the whole group.
pub const LINUX_PERF_IOC_FLAG_GROUP: u64 = 1;

bitflags! {
    /// `perf_event_open(2)` `flags` argument bits. Unknown bits are EINVAL.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct PerfEventOpenFlags: u64 {
        const FD_NO_GROUP = 1 << 0;
        const FD_OUTPUT = 1 << 1;
        const PID_CGROUP = 1 << 2;
        const FD_CLOEXEC = 1 << 3;
    }

    /// `perf_event_attr.read_format` bits. Unknown bits are EINVAL.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct PerfEventReadFormat: u64 {
        const TOTAL_TIME_ENABLED = 1 << 0;
        const TOTAL_TIME_RUNNING = 1 << 1;
        const ID = 1 << 2;
        const GROUP = 1 << 3;
        const LOST = 1 << 4;
    }

    /// The `perf_event_attr` packed flag word (the bitfield starting at
    /// `disabled`), bit numbers in the man page's field order. Bits above
    /// `SIGTRAP` are reserved (`__reserved_1`) and are EINVAL when set.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct PerfEventAttrFlags: u64 {
        const DISABLED = 1 << 0;
        const INHERIT = 1 << 1;
        const PINNED = 1 << 2;
        const EXCLUSIVE = 1 << 3;
        const EXCLUDE_USER = 1 << 4;
        const EXCLUDE_KERNEL = 1 << 5;
        const EXCLUDE_HV = 1 << 6;
        const EXCLUDE_IDLE = 1 << 7;
        const MMAP = 1 << 8;
        const COMM = 1 << 9;
        const FREQ = 1 << 10;
        const INHERIT_STAT = 1 << 11;
        const ENABLE_ON_EXEC = 1 << 12;
        const TASK = 1 << 13;
        const WATERMARK = 1 << 14;
        // `precise_ip` is a 2-bit field.
        const PRECISE_IP_LO = 1 << 15;
        const PRECISE_IP_HI = 1 << 16;
        const MMAP_DATA = 1 << 17;
        const SAMPLE_ID_ALL = 1 << 18;
        const EXCLUDE_HOST = 1 << 19;
        const EXCLUDE_GUEST = 1 << 20;
        const EXCLUDE_CALLCHAIN_KERNEL = 1 << 21;
        const EXCLUDE_CALLCHAIN_USER = 1 << 22;
        const MMAP2 = 1 << 23;
        const COMM_EXEC = 1 << 24;
        const USE_CLOCKID = 1 << 25;
        const CONTEXT_SWITCH = 1 << 26;
        const WRITE_BACKWARD = 1 << 27;
        const NAMESPACES = 1 << 28;
        const KSYMBOL = 1 << 29;
        const BPF_EVENT = 1 << 30;
        const AUX_OUTPUT = 1 << 31;
        const CGROUP = 1 << 32;
        const TEXT_POKE = 1 << 33;
        const BUILD_ID = 1 << 34;
        const INHERIT_THREAD = 1 << 35;
        const REMOVE_ON_EXEC = 1 << 36;
        const SIGTRAP = 1 << 37;
    }
}

bitflags! {
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxOpenFlags: u64 {
        const CREAT = LINUX_O_CREAT;
        const EXCL = LINUX_O_EXCL;
        const NOCTTY = 0o400;
        const TRUNC = LINUX_O_TRUNC;
        const APPEND = LINUX_O_APPEND;
        const NONBLOCK = LINUX_O_NONBLOCK;
        const DSYNC = 0o10000;
        const ASYNC = 0o20000;
        const DIRECT = 0o200000;
        const LARGEFILE = 0o400000;
        const DIRECTORY = LINUX_O_DIRECTORY;
        const NOFOLLOW = LINUX_O_NOFOLLOW;
        const NOATIME = 0o1000000;
        const CLOEXEC = LINUX_O_CLOEXEC;
        const SYNC = 0o4010000;
        const PATH = 0o010000000;
        const TMPFILE = 0o020000000;
    }

    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxAtFlags: u64 {
        const SYMLINK_NOFOLLOW = LINUX_AT_SYMLINK_NOFOLLOW;
        const EACCESS = LINUX_AT_EACCESS;
        const REMOVEDIR = LINUX_AT_REMOVEDIR;
        const NO_AUTOMOUNT = LINUX_AT_NO_AUTOMOUNT;
        const EMPTY_PATH = LINUX_AT_EMPTY_PATH;
        const STATX_FORCE_SYNC = LINUX_AT_STATX_FORCE_SYNC;
        const STATX_DONT_SYNC = LINUX_AT_STATX_DONT_SYNC;
    }

    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxMmapFlags: u64 {
        const SHARED = LINUX_MAP_SHARED;
        const PRIVATE = LINUX_MAP_PRIVATE;
        const FIXED = LINUX_MAP_FIXED;
        const ANONYMOUS = LINUX_MAP_ANONYMOUS;
        const GROWSDOWN = LINUX_MAP_GROWSDOWN;
        const DENYWRITE = LINUX_MAP_DENYWRITE;
        const EXECUTABLE = LINUX_MAP_EXECUTABLE;
        const LOCKED = LINUX_MAP_LOCKED;
        const NORESERVE = LINUX_MAP_NORESERVE;
        const POPULATE = LINUX_MAP_POPULATE;
        const NONBLOCK = LINUX_MAP_NONBLOCK;
        const STACK = LINUX_MAP_STACK;
        const HUGETLB = LINUX_MAP_HUGETLB;
        const FIXED_NOREPLACE = LINUX_MAP_FIXED_NOREPLACE;
        const DROPPABLE = LINUX_MAP_DROPPABLE;
    }

    /// `mlock2(2)` flag bits. The full supported set is just MLOCK_ONFAULT, so
    /// `from_bits(...)` returning `None` is the Linux unknown-flag EINVAL path.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxMlock2Flags: u64 {
        const ONFAULT = 0x01;
    }

    /// `mlockall(2)` flag bits. `MCL_ONFAULT` has a semantic precondition
    /// checked by the dispatcher: it must be paired with CURRENT and/or FUTURE.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxMlockallFlags: u64 {
        const CURRENT = LINUX_MCL_CURRENT;
        const FUTURE = LINUX_MCL_FUTURE;
        const ONFAULT = LINUX_MCL_ONFAULT;
    }

    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxFutexFlags: u64 {
        const PRIVATE = LINUX_FUTEX_PRIVATE_FLAG;
        const CLOCK_REALTIME = LINUX_FUTEX_CLOCK_REALTIME;
    }

    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxCloneFlags: u64 {
        const VM = LINUX_CLONE_VM;
        const FS = LINUX_CLONE_FS;
        const FILES = LINUX_CLONE_FILES;
        const SIGHAND = LINUX_CLONE_SIGHAND;
        /// Allocate a pidfd for the child. Legacy clone(2) returns it via the
        /// parent_tid pointer (arg2); clone3 via clone_args.pidfd.
        const PIDFD = 0x0000_1000;
        /// vfork: share the address space + suspend the parent until the child
        /// execve/_exit. Not in `THREAD_MASK` (a vfork child is a process, not a
        /// thread). See [`LINUX_CLONE_VFORK`].
        const VFORK = LINUX_CLONE_VFORK;
        const PARENT = LINUX_CLONE_PARENT;
        const THREAD = LINUX_CLONE_THREAD;
        /// Legacy pthread flag, accepted and ignored by Linux clone.
        const DETACHED = 0x0040_0000;
        /// Share System V semaphore undo state within a thread group.
        const SYSVSEM = 0x0004_0000;
        const SETTLS = LINUX_CLONE_SETTLS;
        const PARENT_SETTID = LINUX_CLONE_PARENT_SETTID;
        const CHILD_CLEARTID = LINUX_CLONE_CHILD_CLEARTID;
        const CHILD_SETTID = LINUX_CLONE_CHILD_SETTID;
        // Namespace flags (clone(2)/unshare(2)). NEWUSER/NEWPID are the
        // Docker-relevant pair; the rest are accept-and-ignore (the guest is
        // treated as already in a private instance) except NEWNET which is
        // out of scope (docs/namespaces-design.md §1.1, §2.3, §6).
        const NEWNS = LINUX_CLONE_NEWNS;
        const NEWCGROUP = LINUX_CLONE_NEWCGROUP;
        const NEWUTS = LINUX_CLONE_NEWUTS;
        const NEWIPC = LINUX_CLONE_NEWIPC;
        const NEWUSER = LINUX_CLONE_NEWUSER;
        const NEWPID = LINUX_CLONE_NEWPID;
        const NEWNET = LINUX_CLONE_NEWNET;
        const NEWTIME = LINUX_CLONE_NEWTIME;
    }

    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxSocketTypeFlags: i32 {
        const NONBLOCK = LINUX_SOCK_NONBLOCK;
        const CLOEXEC = LINUX_SOCK_CLOEXEC;
    }

    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxFdFlags: u64 {
        const CLOEXEC = LINUX_FD_CLOEXEC;
    }

    /// `F_NOTIFY` dnotify event bits. The raw `fcntl` argument is parsed at the
    /// syscall boundary with `from_bits`; dispatch state stores this typed mask
    /// so directory-change notifications cannot drift back into untyped `u64`
    /// comparisons.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxDnotifyMask: u64 {
        const ACCESS = LINUX_DN_ACCESS;
        const MODIFY = LINUX_DN_MODIFY;
        const CREATE = LINUX_DN_CREATE;
        const DELETE = LINUX_DN_DELETE;
        const RENAME = LINUX_DN_RENAME;
        const ATTRIB = LINUX_DN_ATTRIB;
        const MULTISHOT = LINUX_DN_MULTISHOT;
    }

    /// `mmap`/`mprotect` memory-protection bits. Previously tested as raw
    /// `prot & LINUX_PROT_* != 0`; the typed form makes the supported-bit check
    /// and the PROT_NONE predicate self-describing and drift-resistant.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxProtFlags: u64 {
        const READ = LINUX_PROT_READ;
        const WRITE = LINUX_PROT_WRITE;
        const EXEC = LINUX_PROT_EXEC;
    }

    /// `epoll_event.events` interest/readiness bits. The wire word stays a raw
    /// `u32` in [`LinuxEpollEvent`]; convert with `from_bits_retain` at the
    /// read/write seam — Linux epoll ACCEPTS unknown event bits (they are
    /// simply never reported) except in combination with EPOLLEXCLUSIVE.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxEpollEvents: u32 {
        const IN = LINUX_EPOLLIN;
        const PRI = LINUX_EPOLLPRI;
        const OUT = LINUX_EPOLLOUT;
        const ERR = LINUX_EPOLLERR;
        const HUP = LINUX_EPOLLHUP;
        const RDHUP = LINUX_EPOLLRDHUP;
        const EXCLUSIVE = LINUX_EPOLLEXCLUSIVE;
        const WAKEUP = LINUX_EPOLLWAKEUP;
        const ONESHOT = LINUX_EPOLLONESHOT;
        const ET = LINUX_EPOLLET;
    }

    /// `adjtimex(2)` / `clock_adjtime(2)` mode bits. The wire field remains a
    /// raw `u32` in [`LinuxTimex`], while dispatch converts at the syscall
    /// boundary and carries this typed domain for every mask operation.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxTimexModes: u32 {
        const OFFSET = LINUX_ADJ_OFFSET;
        const FREQUENCY = LINUX_ADJ_FREQUENCY;
        const MAXERROR = LINUX_ADJ_MAXERROR;
        const ESTERROR = LINUX_ADJ_ESTERROR;
        const STATUS = LINUX_ADJ_STATUS;
        const TIMECONST = LINUX_ADJ_TIMECONST;
        const TAI = LINUX_ADJ_TAI;
        const SETOFFSET = LINUX_ADJ_SETOFFSET;
        const MICRO = LINUX_ADJ_MICRO;
        const NANO = LINUX_ADJ_NANO;
        const TICK = LINUX_ADJ_TICK;
        const OFFSET_SINGLESHOT_FLAG = LINUX_ADJ_OFFSET_SINGLESHOT_FLAG_ONLY;
        const OFFSET_SINGLESHOT = LINUX_ADJ_OFFSET_SINGLESHOT;
        const OFFSET_SS_READ = LINUX_ADJ_OFFSET_SS_READ;
        const IDEMPOTENT_SUPPORTED = LINUX_ADJ_OFFSET
            | LINUX_ADJ_FREQUENCY
            | LINUX_ADJ_MAXERROR
            | LINUX_ADJ_ESTERROR
            | LINUX_ADJ_STATUS
            | LINUX_ADJ_TIMECONST
            | LINUX_ADJ_TAI
            | LINUX_ADJ_SETOFFSET
            | LINUX_ADJ_MICRO
            | LINUX_ADJ_NANO
            | LINUX_ADJ_TICK;
    }

    /// `timex.status` state bits consumed by Carrick's clock-discipline seam.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxTimexStatus: i32 {
        const PLL = LINUX_STA_PLL;
        const PPSFREQ = LINUX_STA_PPSFREQ;
        const PPSTIME = LINUX_STA_PPSTIME;
        const FLL = LINUX_STA_FLL;
        const INS = LINUX_STA_INS;
        const DEL = LINUX_STA_DEL;
        const UNSYNC = LINUX_STA_UNSYNC;
        const FREQHOLD = LINUX_STA_FREQHOLD;
        const PPSSIGNAL = LINUX_STA_PPSSIGNAL;
        const PPSJITTER = LINUX_STA_PPSJITTER;
        const PPSWANDER = LINUX_STA_PPSWANDER;
        const PPSERROR = LINUX_STA_PPSERROR;
        const CLOCKERR = LINUX_STA_CLOCKERR;
        const NANO = LINUX_STA_NANO;
        const MODE = LINUX_STA_MODE;
        const CLK = LINUX_STA_CLK;
        const RONLY = LINUX_STA_RONLY;
    }

    /// `splice`/`vmsplice`/`tee` flag bits. The full set IS the supported set
    /// (`LINUX_SPLICE_SUPPORTED_FLAGS`), so `from_bits(...)` returning `None`
    /// is exactly the historical `flags & !SUPPORTED != 0` EINVAL rejection.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxSpliceFlags: u64 {
        const MOVE = LINUX_SPLICE_F_MOVE;
        const NONBLOCK = LINUX_SPLICE_F_NONBLOCK;
        const MORE = LINUX_SPLICE_F_MORE;
        const GIFT = LINUX_SPLICE_F_GIFT;
    }

    /// `eventfd2` flag bits. The full set is the supported set, so
    /// `from_bits(...)` `None` is the historical unknown-bit EINVAL. NONBLOCK/
    /// CLOEXEC share the `O_*` values (Linux defines `EFD_*` from them).
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxEfdFlags: u64 {
        const SEMAPHORE = LINUX_EFD_SEMAPHORE;
        const NONBLOCK = LINUX_EFD_NONBLOCK;
        const CLOEXEC = LINUX_EFD_CLOEXEC;
    }

    /// `send*`/`recv*` `msg_flags` bits. Linux mostly IGNORES unknown flag
    /// bits on these syscalls, so sites convert with `from_bits_retain` and
    /// test with `.contains()` — never reject on unknown bits here.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxMsgFlags: i32 {
        const OOB = LINUX_MSG_OOB;
        const PEEK = LINUX_MSG_PEEK;
        const DONTROUTE = LINUX_MSG_DONTROUTE;
        const CTRUNC = LINUX_MSG_CTRUNC;
        const TRUNC = LINUX_MSG_TRUNC;
        const DONTWAIT = LINUX_MSG_DONTWAIT;
        const EOR = LINUX_MSG_EOR;
        const WAITALL = LINUX_MSG_WAITALL;
        const ERRQUEUE = LINUX_MSG_ERRQUEUE;
        const NOSIGNAL = LINUX_MSG_NOSIGNAL;
        const MORE = LINUX_MSG_MORE;
        const CMSG_CLOEXEC = LINUX_MSG_CMSG_CLOEXEC;
    }

    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxSaFlags: u64 {
        const NOCLDSTOP = LINUX_SA_NOCLDSTOP;
        const NOCLDWAIT = LINUX_SA_NOCLDWAIT;
        const SIGINFO = LINUX_SA_SIGINFO;
        const ONSTACK = LINUX_SA_ONSTACK;
        const RESTART = LINUX_SA_RESTART;
        const NODEFER = LINUX_SA_NODEFER;
        const RESETHAND = LINUX_SA_RESETHAND;
        const RESTORER = LINUX_SA_RESTORER;
    }

    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxXattrFlags: i32 {
        const CREATE = LINUX_XATTR_CREATE;
        const REPLACE = LINUX_XATTR_REPLACE;
    }

    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxIoUringEnterFlags: u32 {
        const GETEVENTS = LINUX_IORING_ENTER_GETEVENTS;
        const SQ_WAKEUP = LINUX_IORING_ENTER_SQ_WAKEUP;
        const SQ_WAIT = LINUX_IORING_ENTER_SQ_WAIT;
        const EXT_ARG = LINUX_IORING_ENTER_EXT_ARG;
        const REGISTERED_RING = LINUX_IORING_ENTER_REGISTERED_RING;
    }

    /// `inotify_add_watch` and `struct inotify_event.mask` event bits.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxInotifyFlags: u32 {
        const ACCESS = LINUX_IN_ACCESS;
        const MODIFY = LINUX_IN_MODIFY;
        const ATTRIB = LINUX_IN_ATTRIB;
        const CLOSE_WRITE = LINUX_IN_CLOSE_WRITE;
        const CLOSE_NOWRITE = LINUX_IN_CLOSE_NOWRITE;
        const OPEN = LINUX_IN_OPEN;
        const MOVED_FROM = LINUX_IN_MOVED_FROM;
        const MOVED_TO = LINUX_IN_MOVED_TO;
        const CREATE = LINUX_IN_CREATE;
        const DELETE = LINUX_IN_DELETE;
        const DELETE_SELF = LINUX_IN_DELETE_SELF;
        const MOVE_SELF = LINUX_IN_MOVE_SELF;
        const UNMOUNT = LINUX_IN_UNMOUNT;
        const Q_OVERFLOW = LINUX_IN_Q_OVERFLOW;
        const IGNORED = LINUX_IN_IGNORED;
        const ONLYDIR = LINUX_IN_ONLYDIR;
        const DONT_FOLLOW = LINUX_IN_DONT_FOLLOW;
        const EXCL_UNLINK = LINUX_IN_EXCL_UNLINK;
        const MASK_CREATE = LINUX_IN_MASK_CREATE;
        const MASK_ADD = LINUX_IN_MASK_ADD;
        const ISDIR = LINUX_IN_ISDIR;
        const ONESHOT = LINUX_IN_ONESHOT;
        const CLOSE = LINUX_IN_CLOSE;
        const MOVE = LINUX_IN_MOVE;
        const ALL_EVENTS = LINUX_IN_ALL_EVENTS;
    }

    /// fanotify event bits: the `mask` argument of `fanotify_mark(2)` and the
    /// `mask` field of a delivered `struct fanotify_event_metadata`.
    ///
    /// The two MODIFIER bits (`EVENT_ON_CHILD`, `ONDIR`) are legal in a mark
    /// mask but are NOT event bits: they steer which objects a mark covers and
    /// never appear in a delivered mask. Use [`Self::DELIVERABLE`] to separate
    /// them — masking with the raw mark mask would leak a modifier into the
    /// wire event and break `event->mask == FAN_OPEN` equality checks.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxFanotifyEvents: u64 {
        const ACCESS = LINUX_FAN_ACCESS;
        const MODIFY = LINUX_FAN_MODIFY;
        const ATTRIB = LINUX_FAN_ATTRIB;
        const CLOSE_WRITE = LINUX_FAN_CLOSE_WRITE;
        const CLOSE_NOWRITE = LINUX_FAN_CLOSE_NOWRITE;
        const OPEN = LINUX_FAN_OPEN;
        const MOVED_FROM = LINUX_FAN_MOVED_FROM;
        const MOVED_TO = LINUX_FAN_MOVED_TO;
        const CREATE = LINUX_FAN_CREATE;
        const DELETE = LINUX_FAN_DELETE;
        const DELETE_SELF = LINUX_FAN_DELETE_SELF;
        const MOVE_SELF = LINUX_FAN_MOVE_SELF;
        const OPEN_EXEC = LINUX_FAN_OPEN_EXEC;
        const Q_OVERFLOW = LINUX_FAN_Q_OVERFLOW;
        const FS_ERROR = LINUX_FAN_FS_ERROR;
        const OPEN_PERM = LINUX_FAN_OPEN_PERM;
        const ACCESS_PERM = LINUX_FAN_ACCESS_PERM;
        const OPEN_EXEC_PERM = LINUX_FAN_OPEN_EXEC_PERM;
        const RENAME = LINUX_FAN_RENAME;
        const EVENT_ON_CHILD = LINUX_FAN_EVENT_ON_CHILD;
        const ONDIR = LINUX_FAN_ONDIR;
        const CLOSE = LINUX_FAN_CLOSE;
        const MOVE = LINUX_FAN_MOVE;
    }

    /// `fanotify_init(2)` flags word.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxFanotifyInitFlags: u64 {
        const CLOEXEC = LINUX_FAN_CLOEXEC;
        const NONBLOCK = LINUX_FAN_NONBLOCK;
        const CLASS_CONTENT = LINUX_FAN_CLASS_CONTENT;
        const CLASS_PRE_CONTENT = LINUX_FAN_CLASS_PRE_CONTENT;
        const UNLIMITED_QUEUE = LINUX_FAN_UNLIMITED_QUEUE;
        const UNLIMITED_MARKS = LINUX_FAN_UNLIMITED_MARKS;
        const ENABLE_AUDIT = LINUX_FAN_ENABLE_AUDIT;
        const REPORT_PIDFD = LINUX_FAN_REPORT_PIDFD;
        const REPORT_TID = LINUX_FAN_REPORT_TID;
        const REPORT_FID = LINUX_FAN_REPORT_FID;
        const REPORT_DIR_FID = LINUX_FAN_REPORT_DIR_FID;
        const REPORT_NAME = LINUX_FAN_REPORT_NAME;
        const REPORT_TARGET_FID = LINUX_FAN_REPORT_TARGET_FID;
        const REPORT_FD_ERROR = LINUX_FAN_REPORT_FD_ERROR;
    }

    /// `fanotify_mark(2)` flags word.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxFanotifyMarkFlags: u64 {
        const ADD = LINUX_FAN_MARK_ADD;
        const REMOVE = LINUX_FAN_MARK_REMOVE;
        const DONT_FOLLOW = LINUX_FAN_MARK_DONT_FOLLOW;
        const ONLYDIR = LINUX_FAN_MARK_ONLYDIR;
        const MOUNT = LINUX_FAN_MARK_MOUNT;
        const IGNORED_MASK = LINUX_FAN_MARK_IGNORED_MASK;
        const IGNORED_SURV_MODIFY = LINUX_FAN_MARK_IGNORED_SURV_MODIFY;
        const FLUSH = LINUX_FAN_MARK_FLUSH;
        const FILESYSTEM = LINUX_FAN_MARK_FILESYSTEM;
        const EVICTABLE = LINUX_FAN_MARK_EVICTABLE;
        const IGNORE = LINUX_FAN_MARK_IGNORE;
    }

    /// `fallocate(2)` allocation mode flags.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxFallocateFlags: u64 {
        const KEEP_SIZE = LINUX_FALLOC_FL_KEEP_SIZE;
        const PUNCH_HOLE = LINUX_FALLOC_FL_PUNCH_HOLE;
        const COLLAPSE_RANGE = LINUX_FALLOC_FL_COLLAPSE_RANGE;
        const ZERO_RANGE = LINUX_FALLOC_FL_ZERO_RANGE;
        const INSERT_RANGE = LINUX_FALLOC_FL_INSERT_RANGE;
        const UNSHARE_RANGE = LINUX_FALLOC_FL_UNSHARE_RANGE;
    }

    /// `preadv2`/`pwritev2` per-call RWF_* flags.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxRwfFlags: u64 {
        const HIPRI = LINUX_RWF_HIPRI;
        const DSYNC = LINUX_RWF_DSYNC;
        const SYNC = LINUX_RWF_SYNC;
        const NOWAIT = LINUX_RWF_NOWAIT;
        const APPEND = LINUX_RWF_APPEND;
    }

    /// `memfd_create(2)` flag bits.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxMemfdFlags: u64 {
        const CLOEXEC = LINUX_MFD_CLOEXEC;
        const ALLOW_SEALING = LINUX_MFD_ALLOW_SEALING;
        const HUGETLB = LINUX_MFD_HUGETLB;
        const NOEXEC_SEAL = LINUX_MFD_NOEXEC_SEAL;
        const EXEC = LINUX_MFD_EXEC;
    }

    /// File seals for `memfd_create`/`fcntl(F_ADD_SEALS/F_GET_SEALS)`.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxMemfdSeals: u32 {
        const SEAL = LINUX_F_SEAL_SEAL;
        const SHRINK = LINUX_F_SEAL_SHRINK;
        const GROW = LINUX_F_SEAL_GROW;
        const WRITE = LINUX_F_SEAL_WRITE;
        const FUTURE_WRITE = LINUX_F_SEAL_FUTURE_WRITE;
        const EXEC = LINUX_F_SEAL_EXEC;
    }

    /// `flock(2)` file lock operations.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxFlockFlags: u64 {
        const SH = LINUX_LOCK_SH;
        const EX = LINUX_LOCK_EX;
        const NB = LINUX_LOCK_NB;
        const UN = LINUX_LOCK_UN;
    }

    /// `renameat2(2)` flags.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxRenameat2Flags: u64 {
        const NOREPLACE = LINUX_RENAME_NOREPLACE;
        const EXCHANGE = LINUX_RENAME_EXCHANGE;
        const WHITEOUT = LINUX_RENAME_WHITEOUT;
    }

    /// `access(2)` / `faccessat(2)` check mode bits.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxAccessMode: u64 {
        const F_OK = LINUX_F_OK;
        const R_OK = LINUX_R_OK;
        const W_OK = LINUX_W_OK;
        const X_OK = LINUX_X_OK;
    }

    /// `pipe2(2)` creation flags.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxPipe2Flags: u64 {
        const CLOEXEC = LINUX_O_CLOEXEC;
        const NONBLOCK = LINUX_O_NONBLOCK;
        const DIRECT = 0o200000;
    }

    /// `poll(2)` events / revents interest/readiness mask.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxPollEvents: i16 {
        const IN = LINUX_POLLIN;
        const OUT = LINUX_POLLOUT;
        const ERR = LINUX_POLLERR;
        const HUP = LINUX_POLLHUP;
        const NVAL = LINUX_POLLNVAL;
        const PRI = 0x0002;
        const RDHUP = 0x2000;
    }

    /// `timerfd_create` and `timerfd_settime` flags.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxTfdFlags: u64 {
        const NONBLOCK = LINUX_TFD_NONBLOCK;
        const CLOEXEC = LINUX_TFD_CLOEXEC;
        const TIMER_ABSTIME = LINUX_TIMER_ABSTIME;
        const TIMER_CANCEL_ON_SET = LINUX_TFD_TIMER_CANCEL_ON_SET;
    }

    /// `signalfd4(2)` creation flags.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxSignalfdFlags: u64 {
        const NONBLOCK = LINUX_O_NONBLOCK;
        const CLOEXEC = LINUX_O_CLOEXEC;
    }

    /// `sigaltstack(2)` flags.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxSigaltstackFlags: u64 {
        const ONSTACK = LINUX_SS_ONSTACK;
        const DISABLE = LINUX_SS_DISABLE;
        const AUTODISARM = LINUX_SS_AUTODISARM;
    }

    /// `statx(2)` request mask.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxStatxMask: u32 {
        const TYPE = LINUX_STATX_TYPE;
        const MODE = LINUX_STATX_MODE;
        const NLINK = LINUX_STATX_NLINK;
        const UID = LINUX_STATX_UID;
        const GID = LINUX_STATX_GID;
        const ATIME = LINUX_STATX_ATIME;
        const MTIME = LINUX_STATX_MTIME;
        const CTIME = LINUX_STATX_CTIME;
        const INO = LINUX_STATX_INO;
        const SIZE = LINUX_STATX_SIZE;
        const BLOCKS = LINUX_STATX_BLOCKS;
        const BASIC_STATS = LINUX_STATX_BASIC_STATS;
        const BTIME = LINUX_STATX_BTIME;
        const MNT_ID = LINUX_STATX_MNT_ID;
        const DIOALIGN = LINUX_STATX_DIOALIGN;
        const MNT_ID_UNIQUE = LINUX_STATX_MNT_ID_UNIQUE;
    }

    /// `ptrace(PTRACE_SETOPTIONS)` option bits.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxPtraceOptions: u64 {
        const TRACESYSGOOD = LINUX_PTRACE_O_TRACESYSGOOD;
        const TRACEFORK = LINUX_PTRACE_O_TRACEFORK;
        const TRACEVFORK = LINUX_PTRACE_O_TRACEVFORK;
        const TRACECLONE = LINUX_PTRACE_O_TRACECLONE;
        const TRACEEXEC = LINUX_PTRACE_O_TRACEEXEC;
        const TRACEVFORKDONE = LINUX_PTRACE_O_TRACEVFORKDONE;
        const TRACEEXIT = LINUX_PTRACE_O_TRACEEXIT;
        const TRACESECCOMP = LINUX_PTRACE_O_TRACESECCOMP;
        const EXITKILL = LINUX_PTRACE_O_EXITKILL;
        const SUSPEND_SECCOMP = LINUX_PTRACE_O_SUSPEND_SECCOMP;
    }

    /// `close_range(2)` flags.
    #[derive(::core::fmt::Debug, ::core::clone::Clone, ::core::marker::Copy, ::core::cmp::PartialEq, ::core::cmp::Eq)]
    pub struct LinuxCloseRangeFlags: u32 {
        const UNSHARE = LINUX_CLOSE_RANGE_UNSHARE;
        const CLOEXEC = LINUX_CLOSE_RANGE_CLOEXEC;
    }
}

impl LinuxProtFlags {
    /// The PROT_* bits carrick understands (READ | WRITE | EXEC). A guest
    /// `prot` with any other bit set is `EINVAL`.
    pub const SUPPORTED_MASK: u64 = Self::all().bits();
}

impl LinuxOpenFlags {
    pub const SUPPORTED_MASK: u64 = LINUX_O_ACCMODE | Self::all().bits();
}

impl LinuxAtFlags {
    pub const STATX_SYNC_AS_STAT: u64 = 0x800;
    pub const STATX_SUPPORTED_MASK: u64 = Self::EMPTY_PATH.bits()
        | Self::SYMLINK_NOFOLLOW.bits()
        | Self::NO_AUTOMOUNT.bits()
        | Self::STATX_SYNC_AS_STAT
        | Self::STATX_FORCE_SYNC.bits()
        | Self::STATX_DONT_SYNC.bits()
        | 0x6000;
}

impl LinuxMmapFlags {
    pub const SUPPORTED_MASK: u64 = Self::SHARED.bits()
        | Self::PRIVATE.bits()
        | Self::FIXED.bits()
        | Self::ANONYMOUS.bits()
        | Self::GROWSDOWN.bits()
        | Self::DENYWRITE.bits()
        | Self::EXECUTABLE.bits()
        | Self::LOCKED.bits()
        | Self::NORESERVE.bits()
        | Self::POPULATE.bits()
        | Self::NONBLOCK.bits()
        | Self::STACK.bits()
        | Self::HUGETLB.bits()
        | Self::DROPPABLE.bits()
        | LINUX_MAP_FIXED_NOREPLACE;
}

impl LinuxFutexFlags {
    pub const SUPPORTED_MASK: u64 = Self::PRIVATE.bits() | Self::CLOCK_REALTIME.bits();
}

impl LinuxCloneFlags {
    pub const THREAD_MASK: u64 = Self::VM.bits()
        | Self::FS.bits()
        | Self::FILES.bits()
        | Self::SIGHAND.bits()
        | Self::THREAD.bits();
}

impl LinuxSocketTypeFlags {
    pub const SUPPORTED_MASK: i32 = Self::NONBLOCK.bits() | Self::CLOEXEC.bits();
}

impl LinuxFallocateFlags {
    pub const SUPPORTED_MASK: u64 = LINUX_FALLOC_FL_SUPPORTED;
}

impl LinuxPollEvents {
    /// The epoll spelling of the same readiness. Linux gives POLL* and EPOLL*
    /// the same numeric values for the bits both define, but they are different
    /// domains — poll is `i16`, epoll is `u32` and carries ET/ONESHOT bits poll
    /// has no encoding for — so the conversion is explicit and bit-by-bit.
    /// Bits with no epoll encoding (POLLNVAL) are dropped.
    pub const fn to_epoll(self) -> LinuxEpollEvents {
        let mut epoll = LinuxEpollEvents::empty();
        if self.contains(Self::IN) {
            epoll = epoll.union(LinuxEpollEvents::IN);
        }
        if self.contains(Self::PRI) {
            epoll = epoll.union(LinuxEpollEvents::PRI);
        }
        if self.contains(Self::OUT) {
            epoll = epoll.union(LinuxEpollEvents::OUT);
        }
        if self.contains(Self::ERR) {
            epoll = epoll.union(LinuxEpollEvents::ERR);
        }
        if self.contains(Self::HUP) {
            epoll = epoll.union(LinuxEpollEvents::HUP);
        }
        if self.contains(Self::RDHUP) {
            epoll = epoll.union(LinuxEpollEvents::RDHUP);
        }
        epoll
    }
}

impl LinuxEpollEvents {
    /// Validate the EPOLLEXCLUSIVE restrictions on ADD (epoll_ctl(2)).
    pub const fn validate_add(self, target_is_epoll: bool) -> Result<(), LinuxErrno> {
        let allowed = Self::EXCLUSIVE
            .union(Self::IN)
            .union(Self::OUT)
            .union(Self::WAKEUP)
            .union(Self::ET)
            .union(Self::ERR)
            .union(Self::HUP);
        if self.contains(Self::EXCLUSIVE) && (target_is_epoll || self.bits() & !allowed.bits() != 0)
        {
            return Err(LINUX_EINVAL);
        }
        Ok(())
    }

    /// A MOD can neither set EPOLLEXCLUSIVE nor change an exclusive interest.
    pub const fn validate_modify(self, previous: Self) -> Result<(), LinuxErrno> {
        if self.union(previous).contains(Self::EXCLUSIVE) {
            return Err(LINUX_EINVAL);
        }
        Ok(())
    }

    /// The poll spelling of this readiness. Bits with no poll encoding
    /// (ET, ONESHOT, EXCLUSIVE, WAKEUP) are dropped.
    pub const fn to_poll(self) -> LinuxPollEvents {
        let mut poll = LinuxPollEvents::empty();
        if self.contains(Self::IN) {
            poll = poll.union(LinuxPollEvents::IN);
        }
        if self.contains(Self::PRI) {
            poll = poll.union(LinuxPollEvents::PRI);
        }
        if self.contains(Self::OUT) {
            poll = poll.union(LinuxPollEvents::OUT);
        }
        if self.contains(Self::ERR) {
            poll = poll.union(LinuxPollEvents::ERR);
        }
        if self.contains(Self::HUP) {
            poll = poll.union(LinuxPollEvents::HUP);
        }
        if self.contains(Self::RDHUP) {
            poll = poll.union(LinuxPollEvents::RDHUP);
        }
        poll
    }
}

/// Which kind of object a `fanotify_mark(2)` call marks. This is a FIELD of the
/// mark flags word, not a bit — `FAN_MARK_INODE` is 0, so a `flags &
/// FAN_MARK_INODE` test is always false. Decode through
/// [`LinuxFanotifyMarkFlags::mark_type`], which also rejects the illegal
/// both-bits-set encoding.
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum LinuxFanotifyMarkType {
    /// Mark this one inode (the default).
    Inode,
    /// Mark the whole mount the path resolves into.
    Mount,
    /// Mark the whole filesystem the path resolves into.
    Filesystem,
}

/// Which notification class a `fanotify_init(2)` group belongs to. Also a
/// FIELD, not a bit (`FAN_CLASS_NOTIF` is 0); decode through
/// [`LinuxFanotifyInitFlags::class`].
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
)]
pub enum LinuxFanotifyClass {
    /// Pure notification — the only class carrick implements.
    Notif,
    /// Permission decisions after content is available.
    Content,
    /// Permission decisions before content is available.
    PreContent,
}

impl LinuxFanotifyEvents {
    /// Event bits that may appear in a DELIVERED event mask. Excludes the two
    /// mark-mask modifiers (`FAN_EVENT_ON_CHILD`, `FAN_ONDIR`), which steer
    /// which objects a mark covers and are never reported back: fanotify04
    /// asserts `event->mask == FAN_OPEN` exactly for a directory opened under a
    /// `FAN_OPEN | FAN_ONDIR` mark, so leaking `ONDIR` into the wire mask is a
    /// visible ABI break rather than a harmless extra bit.
    pub const DELIVERABLE: Self = Self::from_bits_retain(
        LINUX_FAN_ACCESS
            | LINUX_FAN_MODIFY
            | LINUX_FAN_ATTRIB
            | LINUX_FAN_CLOSE_WRITE
            | LINUX_FAN_CLOSE_NOWRITE
            | LINUX_FAN_OPEN
            | LINUX_FAN_MOVED_FROM
            | LINUX_FAN_MOVED_TO
            | LINUX_FAN_CREATE
            | LINUX_FAN_DELETE
            | LINUX_FAN_DELETE_SELF
            | LINUX_FAN_MOVE_SELF
            | LINUX_FAN_OPEN_EXEC
            | LINUX_FAN_Q_OVERFLOW
            | LINUX_FAN_FS_ERROR
            | LINUX_FAN_RENAME,
    );

    /// Permission-event bits. Only legal on a `FAN_CLASS_CONTENT` /
    /// `FAN_CLASS_PRE_CONTENT` group, which carrick does not implement, so a
    /// mark requesting one of these is EINVAL rather than a silently ignored
    /// bit that would leave the guest waiting forever for a verdict.
    pub const PERM: Self = Self::from_bits_retain(
        LINUX_FAN_OPEN_PERM | LINUX_FAN_ACCESS_PERM | LINUX_FAN_OPEN_EXEC_PERM,
    );

    /// The subset of `self` that a `FAN_CLASS_NOTIF` mark may legally request:
    /// every deliverable event bit plus the two modifiers. Anything outside it
    /// (permission events, unknown bits) makes the mark EINVAL.
    pub const NOTIF_MARKABLE: Self = Self::from_bits_retain(
        Self::DELIVERABLE.bits() | LINUX_FAN_EVENT_ON_CHILD | LINUX_FAN_ONDIR,
    );
}

impl LinuxFanotifyInitFlags {
    /// Every flag bit `fanotify_init(2)` defines. An unknown bit is EINVAL.
    pub const KNOWN_MASK: u64 = LINUX_FAN_CLOEXEC
        | LINUX_FAN_NONBLOCK
        | LINUX_FAN_ALL_CLASS_BITS
        | LINUX_FAN_UNLIMITED_QUEUE
        | LINUX_FAN_UNLIMITED_MARKS
        | LINUX_FAN_ENABLE_AUDIT
        | LINUX_FAN_REPORT_PIDFD
        | LINUX_FAN_REPORT_TID
        | LINUX_FAN_REPORT_FID
        | LINUX_FAN_REPORT_DIR_FID
        | LINUX_FAN_REPORT_NAME
        | LINUX_FAN_REPORT_TARGET_FID
        | LINUX_FAN_REPORT_FD_ERROR;

    /// Decode the 2-bit notification-class FIELD. `None` is the reserved
    /// fourth encoding (both class bits set), which is EINVAL.
    pub fn class(self) -> Option<LinuxFanotifyClass> {
        match self.bits() & LINUX_FAN_ALL_CLASS_BITS {
            LINUX_FAN_CLASS_NOTIF => Some(LinuxFanotifyClass::Notif),
            LINUX_FAN_CLASS_CONTENT => Some(LinuxFanotifyClass::Content),
            LINUX_FAN_CLASS_PRE_CONTENT => Some(LinuxFanotifyClass::PreContent),
            _ => None,
        }
    }
}

impl LinuxFanotifyMarkFlags {
    /// Every flag bit `fanotify_mark(2)` defines. An unknown bit is EINVAL.
    pub const KNOWN_MASK: u64 = LINUX_FAN_MARK_ADD
        | LINUX_FAN_MARK_REMOVE
        | LINUX_FAN_MARK_DONT_FOLLOW
        | LINUX_FAN_MARK_ONLYDIR
        | LINUX_FAN_MARK_TYPES
        | LINUX_FAN_MARK_IGNORED_MASK
        | LINUX_FAN_MARK_IGNORED_SURV_MODIFY
        | LINUX_FAN_MARK_FLUSH
        | LINUX_FAN_MARK_EVICTABLE
        | LINUX_FAN_MARK_IGNORE;

    /// The three mutually exclusive commands. Exactly one must be present.
    pub const COMMANDS: Self =
        Self::from_bits_retain(LINUX_FAN_MARK_ADD | LINUX_FAN_MARK_REMOVE | LINUX_FAN_MARK_FLUSH);

    /// Decode the object-type FIELD. `None` is the illegal both-bits-set
    /// encoding (`FAN_MARK_MOUNT | FAN_MARK_FILESYSTEM`), which is EINVAL.
    pub fn mark_type(self) -> Option<LinuxFanotifyMarkType> {
        match self.bits() & LINUX_FAN_MARK_TYPES {
            LINUX_FAN_MARK_INODE => Some(LinuxFanotifyMarkType::Inode),
            LINUX_FAN_MARK_MOUNT => Some(LinuxFanotifyMarkType::Mount),
            LINUX_FAN_MARK_FILESYSTEM => Some(LinuxFanotifyMarkType::Filesystem),
            _ => None,
        }
    }

    /// The single command this call carries, or `None` when zero or more than
    /// one of `ADD`/`REMOVE`/`FLUSH` is set (both are EINVAL).
    pub fn command(self) -> Option<Self> {
        let cmd = self & Self::COMMANDS;
        (cmd.bits().count_ones() == 1).then_some(cmd)
    }
}

impl LinuxRwfFlags {
    pub const SUPPORTED_MASK: u64 = LINUX_RWF_SUPPORTED;
}

impl LinuxMemfdFlags {
    pub const KNOWN_MASK: u64 = LINUX_MFD_CLOEXEC | LINUX_MFD_ALLOW_SEALING | LINUX_MFD_HUGETLB;
    pub const HUGE_SHIFT: u64 = 26;
    pub const HUGE_MASK: u64 = 0x3f;
    pub const HUGE_BITS: u64 = Self::HUGE_MASK << Self::HUGE_SHIFT;
}

impl LinuxMemfdSeals {
    pub const ALL_SEALS: Self = Self::from_bits_retain(LINUX_F_SEAL_ALL);
}

impl LinuxFlockFlags {
    pub const SUPPORTED_MASK: u64 = LINUX_LOCK_SH | LINUX_LOCK_EX | LINUX_LOCK_NB | LINUX_LOCK_UN;
}

impl LinuxRenameat2Flags {
    pub const KNOWN_MASK: u64 =
        LINUX_RENAME_NOREPLACE | LINUX_RENAME_EXCHANGE | LINUX_RENAME_WHITEOUT;
}

impl LinuxAccessMode {
    pub const MASK: u64 = LINUX_R_OK | LINUX_W_OK | LINUX_X_OK;
}

impl LinuxPipe2Flags {
    pub const SUPPORTED_MASK: u64 = LINUX_O_CLOEXEC | LINUX_O_NONBLOCK | 0o200000;
}

impl LinuxTfdFlags {
    pub const CREATE_SUPPORTED: u64 = LINUX_TFD_NONBLOCK | LINUX_TFD_CLOEXEC;
    pub const SETTIME_SUPPORTED: u64 = LINUX_TIMER_ABSTIME | LINUX_TFD_TIMER_CANCEL_ON_SET;
}

impl LinuxSignalfdFlags {
    pub const SUPPORTED_MASK: u64 = LINUX_O_NONBLOCK | LINUX_O_CLOEXEC;
}

impl LinuxSigaltstackFlags {
    pub const SUPPORTED_MASK: u64 = LINUX_SS_ONSTACK | LINUX_SS_DISABLE | LINUX_SS_AUTODISARM;
}

pub const LINUX_SOCKET_TYPE_SUPPORTED_MASK: u64 = LinuxSocketTypeFlags::SUPPORTED_MASK as u64
    | LINUX_SOCK_STREAM as u64
    | LINUX_SOCK_DGRAM as u64
    | LINUX_SOCK_RAW as u64
    | LINUX_SOCK_RDM as u64
    | LINUX_SOCK_SEQPACKET as u64;

/// Validate a Linux `socket(2)` `(domain, base_type, protocol)` tuple where
/// `SOCK_NONBLOCK`/`SOCK_CLOEXEC` have already been stripped into `base_type`.
///
/// Shared by the in-ring native socket venue (ARM EL1 and x86 CPL0) and the
/// carrier host network dispatcher (`carrick-kernel`), so both ISAs and both
/// venues return identical typed [`LinuxErrno`] answers (`socket(2)`,
/// `address_families(7)`, `ip(7)`, `ipv6(7)`):
/// - unknown socket type or unknown type flag bits -> [`LINUX_EINVAL`]
/// - unserved or out-of-range address family -> [`LINUX_EAFNOSUPPORT`]
/// - negative `protocol` on `AF_INET`/`AF_INET6` (checked before type/protocol
///   dispatch on Linux) -> [`LINUX_EINVAL`]
/// - unsupported socket type for `AF_INET`/`AF_INET6` (`SOCK_RDM`,
///   `SOCK_SEQPACKET`) or `AF_NETLINK` -> [`LINUX_ESOCKTNOSUPPORT`]
/// - unsupported protocol within `AF_INET`, `AF_INET6` (including cross-family
///   ICMP/ICMPv6 on `SOCK_DGRAM`) or `AF_NETLINK` -> [`LINUX_EPROTONOSUPPORT`]
///   (or [`LINUX_EINVAL`] for raw IP protocols above `255`).
///
/// `AF_UNIX` and `AF_PACKET` pass family validation here: ARM's host route
/// serves them, while the native venue keeps them unrouted (`ENOSYS`) until
/// their in-ring owners exist (#2847).
pub fn validate_socket_tuple(domain: i32, base_type: i32, protocol: i32) -> Result<(), LinuxErrno> {
    // Linux validates `type` (including any unknown flag bits left after
    // stripping SOCK_NONBLOCK/SOCK_CLOEXEC) before checking the address family.
    if !matches!(
        base_type,
        LINUX_SOCK_STREAM
            | LINUX_SOCK_DGRAM
            | LINUX_SOCK_RAW
            | LINUX_SOCK_RDM
            | LINUX_SOCK_SEQPACKET
    ) {
        return Err(LINUX_EINVAL);
    }
    match domain {
        LINUX_AF_INET | LINUX_AF_INET6 => {
            // Linux rejects negative IP protocol numbers with EINVAL before
            // type/protocol dispatch (`socket(2)`, `ip(7)`, `ipv6(7)`).
            if protocol < 0 {
                return Err(LINUX_EINVAL);
            }
            match base_type {
                // Stream sockets accept default (0), TCP, or SCTP (Carrick backs
                // stream SCTP over TCP; CPython test_socket exercises it).
                LINUX_SOCK_STREAM => {
                    if !matches!(protocol, 0 | LINUX_IPPROTO_TCP | LINUX_IPPROTO_SCTP) {
                        return Err(LINUX_EPROTONOSUPPORT);
                    }
                }
                // Datagram sockets accept default (0), UDP, UDP-Lite, or the
                // family's own ICMP ping protocol (IPv4 ICMP on AF_INET,
                // ICMPv6 on AF_INET6; cross-family ICMP is EPROTONOSUPPORT per
                // `ip(7)` and `ipv6(7)`).
                LINUX_SOCK_DGRAM => {
                    let family_icmp = if domain == LINUX_AF_INET {
                        LINUX_IPPROTO_ICMP
                    } else {
                        LINUX_IPPROTO_ICMPV6
                    };
                    if protocol != 0
                        && protocol != LINUX_IPPROTO_UDP
                        && protocol != LINUX_IPPROTO_UDPLITE
                        && protocol != family_icmp
                    {
                        return Err(LINUX_EPROTONOSUPPORT);
                    }
                }
                // Raw sockets accept an 8-bit IP protocol (subject to CAP_NET_RAW),
                // never 0 (LTP `socket01` / `socketpair01`).
                LINUX_SOCK_RAW if protocol > u8::MAX as i32 => {
                    return Err(LINUX_EINVAL);
                }
                LINUX_SOCK_RAW if protocol == 0 => {
                    return Err(LINUX_EPROTONOSUPPORT);
                }
                LINUX_SOCK_RAW => {}
                // Carrick does not serve AF_INET/AF_INET6 SOCK_RDM or
                // SOCK_SEQPACKET (multi-streamed SCTP is deliberately unserved,
                // matching Linux without an SCTP seqpacket provider).
                LINUX_SOCK_RDM | LINUX_SOCK_SEQPACKET => return Err(LINUX_ESOCKTNOSUPPORT),
                _ => return Err(LINUX_EINVAL),
            }
        }
        LINUX_AF_NETLINK => {
            if !matches!(base_type, LINUX_SOCK_DGRAM | LINUX_SOCK_RAW) {
                return Err(LINUX_ESOCKTNOSUPPORT);
            }
            if !(0..LINUX_NETLINK_MAX_LINKS).contains(&protocol) {
                return Err(LINUX_EPROTONOSUPPORT);
            }
        }
        LINUX_AF_UNIX | LINUX_AF_PACKET => {}
        _ => return Err(LINUX_EAFNOSUPPORT),
    }
    Ok(())
}

/// Validate a raw Linux `socket(2)` `(domain, socket_type, protocol)` call
/// before stripping `SOCK_NONBLOCK`/`SOCK_CLOEXEC`.
pub fn validate_socket_create(
    domain: i32,
    socket_type: i32,
    protocol: i32,
) -> Result<(), LinuxErrno> {
    let base_type = socket_type & !LinuxSocketTypeFlags::SUPPORTED_MASK;
    validate_socket_tuple(domain, base_type, protocol)
}

/// `shutdown(2)` directions.
pub const LINUX_SHUT_RD: i32 = 0;
pub const LINUX_SHUT_WR: i32 = 1;
pub const LINUX_SHUT_RDWR: i32 = 2;

pub const LINUX_MSG_OOB: i32 = 0x0001;
pub const LINUX_MSG_PEEK: i32 = 0x0002;
pub const LINUX_MSG_DONTROUTE: i32 = 0x0004;
pub const LINUX_MSG_TRUNC: i32 = 0x0020;
pub const LINUX_MSG_DONTWAIT: i32 = 0x0040;
pub const LINUX_MSG_EOR: i32 = 0x0080;
pub const LINUX_MSG_CTRUNC: i32 = 0x0008;
pub const LINUX_MSG_WAITALL: i32 = 0x0100;
/// Read from the socket's error queue (`IP_RECVERR` timestamps etc.). carrick
/// keeps no error queue, so the queue is always empty.
pub const LINUX_MSG_ERRQUEUE: i32 = 0x2000;
pub const LINUX_MSG_NOSIGNAL: i32 = 0x4000;
pub const LINUX_MSG_MORE: i32 = 0x8000;
/// `recvmmsg`: wait for the first message only, then take what is queued.
pub const LINUX_MSG_WAITFORONE: i32 = 0x1_0000;
pub const LINUX_MSG_CMSG_CLOEXEC: i32 = 0x4000_0000_u32 as i32;
// Linux socket option levels and names. Linux numbers them as small
// integers (SOL_SOCKET=1) while macOS reuses the IPPROTO/SO scheme
// (SOL_SOCKET=0xffff). We translate explicitly for the most common
// options the guest will throw at us. Anything we don't recognise
// returns `None` and the caller surfaces ENOPROTOOPT.
pub const LINUX_SOL_SOCKET: i32 = 1;
/// `SCM_RIGHTS` ancillary-data type (pass open file descriptors over an AF_UNIX
/// socket). Same numeric value on Linux and macOS, but the surrounding
/// `cmsghdr` layout differs (Linux `cmsg_len` is `size_t`/8B, macOS is u32/4B),
/// so carrick translates the control buffer in sendmsg/recvmsg.
pub const LINUX_SCM_RIGHTS: i32 = 1;
/// `SCM_CREDENTIALS` ancillary type — carries `struct ucred { pid, uid, gid }`
/// (12 bytes). Synthesized on recvmsg when the receiving AF_UNIX socket has
/// `SO_PASSCRED` enabled (D-Bus/systemd/polkit peer auth). (audit M2)
pub const LINUX_SCM_CREDENTIALS: i32 = 2;
/// `SO_PASSCRED` socket option (Linux number 16) — enable receiving the peer's
/// credentials as an `SCM_CREDENTIALS` ancillary message. (audit M2)
pub const LINUX_SO_PASSCRED: i32 = 16;
/// Linux `struct cmsghdr` header bytes: `__kernel_size_t cmsg_len` (8) + `int
/// cmsg_level` (4) + `int cmsg_type` (4). CMSG data is then `CMSG_ALIGN`ed to 8.
pub const LINUX_CMSGHDR_LEN: usize = 16;
/// Linux `CMSG_ALIGN` boundary (sizeof(size_t) = 8 on aarch64).
pub const LINUX_CMSG_ALIGN: usize = 8;
pub const LINUX_SOL_IP: i32 = 0; // IPPROTO_IP
pub const LINUX_SOL_TCP: i32 = 6; // IPPROTO_TCP
pub const LINUX_IPPROTO_TCP: i32 = 6;
pub const LINUX_SOL_UDP: i32 = 17; // IPPROTO_UDP
pub const LINUX_IPPROTO_UDP: i32 = 17;
pub const LINUX_UDP_CORK: i32 = 1;
/// Linux protocol number for UDP-Lite (RFC 3828). macOS has no such protocol;
/// carrick backs it with a plain UDP socket (only the checksum-coverage
/// sockopts differ, accepted as no-ops).
pub const LINUX_IPPROTO_UDPLITE: i32 = 136;
/// `IPPROTO_SCTP`. Linux accepts it on `SOCK_STREAM`/`SOCK_SEQPACKET`; macOS has
/// no SCTP at all, so carrick backs a stream association with a plain TCP socket
/// (the same shape as `IPPROTO_UDPLITE` over UDP).
pub const LINUX_IPPROTO_SCTP: i32 = 132;
pub const LINUX_SOL_IPV6: i32 = 41; // IPPROTO_IPV6
/// Linux protocol number for ICMP (`IPPROTO_ICMP`), used by the raw-ICMP
/// socket emulation (ping-style `SOCK_DGRAM`/`SOCK_RAW` with this protocol).
pub const LINUX_IPPROTO_ICMP: i32 = 1;
/// `struct icmphdr.type` value for an echo request (ICMP_ECHO).
pub const LINUX_ICMP_ECHO_REQUEST: u8 = 8;
/// `struct icmphdr.type` value for an echo reply (ICMP_ECHOREPLY).
pub const LINUX_ICMP_ECHO_REPLY: u8 = 0;

// IPPROTO_IP / IPPROTO_IPV6 option numbers differ from macOS, so they must be
// translated (not passed through). Linux uapi values (include/uapi/linux/in.h,
// in6.h):
pub const LINUX_IP_TOS: i32 = 1;
pub const LINUX_IP_TTL: i32 = 2;
pub const LINUX_IP_HDRINCL: i32 = 3;
pub const LINUX_IP_OPTIONS: i32 = 4;
pub const LINUX_IP_RECVTOS: i32 = 13;
pub const LINUX_IP_RECVTTL: i32 = 12;
pub const LINUX_IP_PKTINFO: i32 = 8;
pub const LINUX_IP_MULTICAST_IF: i32 = 32;
pub const LINUX_IP_MULTICAST_TTL: i32 = 33;
pub const LINUX_IP_MULTICAST_LOOP: i32 = 34;
pub const LINUX_IP_ADD_MEMBERSHIP: i32 = 35;
pub const LINUX_IP_DROP_MEMBERSHIP: i32 = 36;
/// The source-specific multicast options (RFC 3376). These take a
/// `struct ip_mreq_source`, whose FIELD ORDER differs between Linux
/// (`multiaddr, interface, sourceaddr`) and Darwin
/// (`multiaddr, sourceaddr, interface`) — see
/// `dispatch::net::support::rewrite_optval_for_host`.
/// `IP_RECVERR` / `IPV6_RECVERR`: opt in to Linux's per-socket ERROR QUEUE, so
/// an ICMP error is reported even on an UNCONNECTED datagram socket and is
/// readable with `recvmsg(MSG_ERRQUEUE)` as a `sock_extended_err` cmsg. Darwin
/// has neither option nor queue — see `dispatch::net::recverr`.
pub const LINUX_IP_RECVERR: i32 = 11;
pub const LINUX_IPV6_RECVERR: i32 = 25;

/// `struct sock_extended_err` (`linux/errqueue.h`), the payload of an
/// `IP_RECVERR`/`IPV6_RECVERR` cmsg. The offending peer's `sockaddr` follows
/// IMMEDIATELY after this struct (`SO_EE_OFFENDER`).
#[repr(C, packed)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
    ::zerocopy::Unaligned,
)]
pub struct LinuxSockExtendedErr {
    pub ee_errno: u32,
    pub ee_origin: u8,
    pub ee_type: u8,
    pub ee_code: u8,
    pub ee_pad: u8,
    pub ee_info: u32,
    pub ee_data: u32,
}

/// `SO_EE_ORIGIN_ICMP` / `SO_EE_ORIGIN_ICMP6`.
pub const LINUX_SO_EE_ORIGIN_ICMP: u8 = 2;
pub const LINUX_SO_EE_ORIGIN_ICMP6: u8 = 3;
/// `ICMP_DEST_UNREACH` type with `ICMP_PORT_UNREACH` code.
pub const LINUX_ICMP_DEST_UNREACH: u8 = 3;
pub const LINUX_ICMP_PORT_UNREACH: u8 = 3;
/// `ICMPV6_DEST_UNREACH` type with `ICMPV6_PORT_UNREACH` code.
pub const LINUX_ICMPV6_DEST_UNREACH: u8 = 1;
pub const LINUX_ICMPV6_PORT_UNREACH: u8 = 4;

pub const LINUX_IP_UNBLOCK_SOURCE: i32 = 37;
pub const LINUX_IP_BLOCK_SOURCE: i32 = 38;
pub const LINUX_IP_ADD_SOURCE_MEMBERSHIP: i32 = 39;
pub const LINUX_IP_DROP_SOURCE_MEMBERSHIP: i32 = 40;

pub const LINUX_IPV6_ADDRFORM: i32 = 1;
pub const LINUX_IPV6_UNICAST_HOPS: i32 = 16;
pub const LINUX_IPV6_MULTICAST_IF: i32 = 17;
pub const LINUX_IPV6_MULTICAST_HOPS: i32 = 18;
pub const LINUX_IPV6_MULTICAST_LOOP: i32 = 19;
pub const LINUX_IPV6_JOIN_GROUP: i32 = 20;
pub const LINUX_IPV6_LEAVE_GROUP: i32 = 21;
pub const LINUX_IPV6_V6ONLY: i32 = 26;
pub const LINUX_IPV6_RECVPKTINFO: i32 = 49;
pub const LINUX_IPV6_PKTINFO: i32 = 50;
pub const LINUX_IPV6_RECVHOPLIMIT: i32 = 51;
pub const LINUX_IPV6_HOPLIMIT: i32 = 52;
pub const LINUX_IPV6_RECVTCLASS: i32 = 66;
pub const LINUX_IPV6_TCLASS: i32 = 67;

pub const LINUX_TCP_NODELAY: i32 = 1;
pub const LINUX_TCP_MAXSEG: i32 = 2;
pub const LINUX_TCP_CORK: i32 = 3;
pub const LINUX_TCP_KEEPIDLE: i32 = 4;
pub const LINUX_TCP_KEEPINTVL: i32 = 5;
pub const LINUX_TCP_KEEPCNT: i32 = 6;

pub const LINUX_SO_DEBUG: i32 = 1;
pub const LINUX_SO_REUSEADDR: i32 = 2;
pub const LINUX_SO_TYPE: i32 = 3;
pub const LINUX_SO_ERROR: i32 = 4;
pub const LINUX_SO_DONTROUTE: i32 = 5;
pub const LINUX_SO_BROADCAST: i32 = 6;
pub const LINUX_SO_SNDBUF: i32 = 7;
pub const LINUX_SO_RCVBUF: i32 = 8;
pub const LINUX_SO_KEEPALIVE: i32 = 9;
pub const LINUX_SO_OOBINLINE: i32 = 10;
pub const LINUX_SO_LINGER: i32 = 13;
pub const LINUX_SO_REUSEPORT: i32 = 15;
pub const LINUX_SO_PEERCRED: i32 = 17;
pub const LINUX_SO_RCVTIMEO: i32 = 20;
pub const LINUX_SO_SNDTIMEO: i32 = 21;
pub const LINUX_SO_ACCEPTCONN: i32 = 30;
/// Linux-only getsockopt options: SO_PROTOCOL reports the socket's protocol
/// number, SO_DOMAIN its address family. macOS has no equivalent, so carrick
/// answers them from its own per-fd socket bookkeeping. CPython's
/// `socket.socket(fileno=fd)` queries SO_PROTOCOL (and getsockname for the
/// family) to reconstruct a socket from an inherited fd — the multiprocessing
/// forkserver path. Values from include/uapi/asm-generic/socket.h.
pub const LINUX_SO_PROTOCOL: i32 = 38;
pub const LINUX_SO_DOMAIN: i32 = 39;

/// Wire size of Linux `struct ucred { pid_t pid; uid_t uid; gid_t gid; }`
/// (three u32s). What `getsockopt(SOL_SOCKET, SO_PEERCRED)` returns.
pub const LINUX_UCRED_SIZE: usize = 12;

// ===== AF_PACKET (packet(7)) =====
pub const LINUX_SOL_PACKET: i32 = 263;
pub const LINUX_PACKET_ADD_MEMBERSHIP: i32 = 1;
pub const LINUX_PACKET_DROP_MEMBERSHIP: i32 = 2;
pub const LINUX_PACKET_RECV_OUTPUT: i32 = 3;
pub const LINUX_PACKET_RX_RING: i32 = 5;
pub const LINUX_PACKET_STATISTICS: i32 = 6;
pub const LINUX_PACKET_COPY_THRESH: i32 = 7;
pub const LINUX_PACKET_AUXDATA: i32 = 8;
pub const LINUX_PACKET_ORIGDEV: i32 = 9;
pub const LINUX_PACKET_VERSION: i32 = 10;
pub const LINUX_PACKET_HDRLEN: i32 = 11;
pub const LINUX_PACKET_RESERVE: i32 = 12;
pub const LINUX_PACKET_TX_RING: i32 = 13;
pub const LINUX_PACKET_LOSS: i32 = 14;
pub const LINUX_PACKET_VNET_HDR: i32 = 15;
pub const LINUX_PACKET_TX_TIMESTAMP: i32 = 16;
pub const LINUX_PACKET_TIMESTAMP: i32 = 17;
pub const LINUX_PACKET_FANOUT: i32 = 18;
pub const LINUX_PACKET_TX_HAS_OFF: i32 = 19;
pub const LINUX_PACKET_QDISC_BYPASS: i32 = 20;
pub const LINUX_PACKET_ROLLOVER_STATS: i32 = 21;
pub const LINUX_PACKET_FANOUT_DATA: i32 = 22;
pub const LINUX_PACKET_IGNORE_OUTGOING: i32 = 23;

pub const LINUX_TPACKET_V1: i32 = 0;
pub const LINUX_TPACKET_V2: i32 = 1;
pub const LINUX_TPACKET_V3: i32 = 2;

pub const LINUX_TP_STATUS_KERNEL: u32 = 0;
pub const LINUX_TP_STATUS_USER: u32 = 1 << 0;
pub const LINUX_TP_STATUS_COPY: u32 = 1 << 1;
pub const LINUX_TP_STATUS_LOSING: u32 = 1 << 2;
pub const LINUX_TP_STATUS_CSUMNOTREADY: u32 = 1 << 3;
pub const LINUX_TP_STATUS_VNET_HDR: u32 = 1 << 4;
pub const LINUX_TP_STATUS_BLK_TMO: u32 = 1 << 5;

/// `struct sockaddr_ll` (`linux/if_packet.h`).
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxSockaddrLl {
    pub sll_family: u16,
    pub sll_protocol: u16,
    pub sll_ifindex: i32,
    pub sll_hatype: u16,
    pub sll_pkttype: u8,
    pub sll_halen: u8,
    pub sll_addr: [u8; 8],
}

/// `struct tpacket_req` (`linux/if_packet.h`) for TPACKET_V1 and TPACKET_V2.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxTpacketReq {
    pub tp_block_size: u32,
    pub tp_block_nr: u32,
    pub tp_frame_size: u32,
    pub tp_frame_nr: u32,
}

/// `struct tpacket_req3` (`linux/if_packet.h`) for TPACKET_V3.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxTpacketReq3 {
    pub tp_block_size: u32,
    pub tp_block_nr: u32,
    pub tp_frame_size: u32,
    pub tp_frame_nr: u32,
    pub tp_retire_blk_tov: u32,
    pub tp_sizeof_priv: u32,
    pub tp_feature_req_word: u32,
}

/// `struct tpacket_bd_ts` (`linux/if_packet.h`).
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxTpacketBdTs {
    pub ts_sec: u32,
    pub ts_usec: u32,
}

/// `struct tpacket_hdr_v1` (`linux/if_packet.h`).
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxTpacketHdrV1 {
    pub block_status: u32,
    pub num_pkts: u32,
    pub offset_to_first_pkt: u32,
    pub blk_len: u32,
    pub seq_num: u64,
    pub ts_first_pkt: LinuxTpacketBdTs,
    pub ts_last_pkt: LinuxTpacketBdTs,
}

/// `struct tpacket_block_desc` (`linux/if_packet.h`) for TPACKET_V3.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxTpacketBlockDesc {
    pub version: u32,
    pub offset_to_priv: u32,
    pub hdr: LinuxTpacketHdrV1,
}

/// `struct tpacket_hdr_variant1` (`linux/if_packet.h`).
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxTpacketHdrVariant1 {
    pub rxhash: u32,
    pub vlan_tci: u32,
    pub vlan_tpid: u16,
    pub padding: u16,
}

/// `struct tpacket3_hdr` (`linux/if_packet.h`) for TPACKET_V3 packet header.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxTpacket3Hdr {
    pub tp_next_offset: u32,
    pub tp_sec: u32,
    pub tp_nsec: u32,
    pub tp_snaplen: u32,
    pub tp_len: u32,
    pub tp_status: u32,
    pub tp_mac: u16,
    pub tp_net: u16,
    pub hv1: LinuxTpacketHdrVariant1,
    pub tp_padding: [u8; 8],
}

/// `struct tpacket2_hdr` (`linux/if_packet.h`) for TPACKET_V2 packet header.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxTpacket2Hdr {
    pub tp_status: u32,
    pub tp_len: u32,
    pub tp_snaplen: u32,
    pub tp_mac: u16,
    pub tp_net: u16,
    pub tp_sec: u32,
    pub tp_nsec: u32,
    pub tp_vlan_tci: u16,
    pub tp_vlan_tpid: u16,
    pub tp_padding: [u8; 4],
}

// ===== io_uring (WS-H4-B1) =====
// The submission/completion-queue-entry ABI is fixed (the guest fills SQEs and
// reads CQEs), so these structs must match the kernel byte-for-byte. The ring
// region offsets are flexible — carrick reports its own layout via the
// io_sqring/io_cqring offsets in io_uring_params.

/// `struct io_uring_sqe` — a 64-byte submission-queue entry. The kernel uses
/// unions for several fields; we flatten to the members carrick's phase-1
/// opcodes touch (`off`/`addr`/`len`/`op_flags` cover the rw + fsync ops).
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxIoUringSqe {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    pub off: u64,  // union: off / addr2
    pub addr: u64, // union: addr / splice_off_in
    pub len: u32,
    pub op_flags: u32, // union: rw_flags / fsync_flags / poll_events / …
    pub user_data: u64,
    pub buf_index: u16, // union: buf_index / buf_group
    pub personality: u16,
    pub splice_fd_in: i32, // union: splice_fd_in / file_index
    pub pad2: [u64; 2],
}

/// `struct io_uring_cqe` — a 16-byte completion-queue entry.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxIoUringCqe {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

/// `struct io_sqring_offsets` — where each SQ-ring field sits in the mmapped
/// SQ region, reported back to the guest by `io_uring_setup`.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxIoSqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub flags: u32,
    pub dropped: u32,
    pub array: u32,
    pub resv1: u32,
    pub resv2: u64,
}

/// `struct io_cqring_offsets`.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxIoCqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub overflow: u32,
    pub cqes: u32,
    pub flags: u32,
    pub resv1: u32,
    pub resv2: u64,
}

/// `struct io_uring_params` — in/out argument of `io_uring_setup`.
#[repr(C)]
#[derive(
    ::core::fmt::Debug,
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::default::Default,
    ::core::cmp::PartialEq,
    ::core::cmp::Eq,
    ::zerocopy::FromBytes,
    ::zerocopy::IntoBytes,
    ::zerocopy::KnownLayout,
    ::zerocopy::Immutable,
)]
pub struct LinuxIoUringParams {
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
    pub features: u32,
    pub wq_fd: u32,
    pub resv: [u32; 3],
    pub sq_off: LinuxIoSqringOffsets,
    pub cq_off: LinuxIoCqringOffsets,
}

// io_uring opcodes (subset carrick phase 1 services; others → CQE -EINVAL).
pub const LINUX_IORING_OP_NOP: u8 = 0;
pub const LINUX_IORING_OP_READV: u8 = 1;
pub const LINUX_IORING_OP_WRITEV: u8 = 2;
pub const LINUX_IORING_OP_FSYNC: u8 = 3;
pub const LINUX_IORING_OP_READ: u8 = 22;
pub const LINUX_IORING_OP_WRITE: u8 = 23;
pub const LINUX_IORING_OP_CLOSE: u8 = 19;
// Async (readiness-driven) ops — serviced via the kqueue/ThreadWaiter wait path.
pub const LINUX_IORING_OP_POLL_ADD: u8 = 6;
pub const LINUX_IORING_OP_ACCEPT: u8 = 13;
pub const LINUX_IORING_OP_CONNECT: u8 = 16;
pub const LINUX_IORING_OP_SENDMSG: u8 = 9;
pub const LINUX_IORING_OP_RECVMSG: u8 = 10;
pub const LINUX_IORING_OP_SEND: u8 = 26;
pub const LINUX_IORING_OP_RECV: u8 = 27;

// io_uring_enter `flags` bits Linux defines (uapi <linux/io_uring.h>). Any flag
// bit outside FLAGS_MASK is rejected with EINVAL at syscall entry. (audit M4)
pub const LINUX_IORING_ENTER_GETEVENTS: u32 = 1 << 0;
pub const LINUX_IORING_ENTER_SQ_WAKEUP: u32 = 1 << 1;
pub const LINUX_IORING_ENTER_SQ_WAIT: u32 = 1 << 2;
pub const LINUX_IORING_ENTER_EXT_ARG: u32 = 1 << 3;
pub const LINUX_IORING_ENTER_REGISTERED_RING: u32 = 1 << 4;
pub const LINUX_IORING_ENTER_ABS_TIMER: u32 = 1 << 5;
pub const LINUX_IORING_ENTER_EXT_ARG_REG: u32 = 1 << 6;
pub const LINUX_IORING_ENTER_FLAGS_MASK: u32 = LINUX_IORING_ENTER_GETEVENTS
    | LINUX_IORING_ENTER_SQ_WAKEUP
    | LINUX_IORING_ENTER_SQ_WAIT
    | LINUX_IORING_ENTER_EXT_ARG
    | LINUX_IORING_ENTER_REGISTERED_RING
    | LINUX_IORING_ENTER_ABS_TIMER
    | LINUX_IORING_ENTER_EXT_ARG_REG;

// mmap offsets the guest passes to map each ring region off the io_uring fd.
pub const LINUX_IORING_OFF_SQ_RING: u64 = 0;
pub const LINUX_IORING_OFF_CQ_RING: u64 = 0x0800_0000;
pub const LINUX_IORING_OFF_SQES: u64 = 0x1000_0000;

// io_uring_params.features bits carrick advertises.
pub const LINUX_IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;
pub const LINUX_IORING_FEAT_NODROP: u32 = 1 << 1;

// =============================================================================
//            Compile-time struct layout & constant invariants
// =============================================================================
//
// These `const _: ()` items are evaluated by the COMPILER. A struct whose field
// order, type, or padding drifts from the Linux aarch64 kernel ABI — or a
// constant table that loses its uniqueness / disjointness invariant — fails the
// *build* with a named message, long before any guest can observe the
// corruption. This is the compile-time half of carrick's conformance strategy;
// the runtime half is the differential probe suite (see
// docs/conformance-testing.md). None of these checks is reachable at runtime,
// so the crate-wide no-panic clippy gate is unaffected.
//
// The fixed-layout UAPI structs below are the asm-generic layouts unless an
// arch-specific companion type is called out inline.

// ----- message / clone / scatter-gather / poll structs -----
assert_layout!(LinuxMsghdr, size = 56,
    name @ 0, namelen @ 8, iov @ 16, iovlen @ 24,
    control @ 32, controllen @ 40, flags @ 48);
assert_layout!(LinuxMmsghdr, size = 64, msg_hdr @ 0, msg_len @ 56);
assert_layout!(LinuxCloneArgs, size = 88,
    flags @ 0, child_tid @ 16, parent_tid @ 24,
    stack @ 40, stack_size @ 48, tls @ 56);
assert_layout!(LinuxIovec, size = 16, iov_base @ 0, iov_len @ 8);
assert_layout!(LinuxEpollEvent, size = 16, events @ 0, _pad @ 4, data @ 8);
const _: () = assert!(core::mem::align_of::<LinuxEpollEvent>() == 1);
assert_layout!(LinuxX8664EpollEvent, size = 12, events @ 0, data @ 4);
const _: () = assert!(core::mem::align_of::<LinuxX8664EpollEvent>() == 1);
assert_layout!(LinuxPollFd, size = 8, fd @ 0, events @ 4, revents @ 6);

// ----- stat (the struct whose 44-vs-128-byte cousins crashed glibc) -----
assert_layout!(LinuxStat, size = 128,
    st_dev @ 0, st_ino @ 8, st_mode @ 16, st_size @ 48);

// ----- signal delivery frame (Linux aarch64 `struct rt_sigframe`) -----
assert_layout!(LinuxSiginfo, size = 128, si_addr @ 16);
assert_layout!(LinuxSignalContext, size = 4384,
    regs @ 8, sp @ 256, pc @ 264, pstate @ 272, __reserved @ 288);
assert_layout!(LinuxUcontext, size = 4560,
    uc_stack @ 16, uc_sigmask @ 40, _pad @ 48, _pad2 @ 168, uc_mcontext @ 176);

assert_layout!(LinuxFpsimdContext, size = 528,
    magic @ 0, size @ 4, fpsr @ 8, fpcr @ 12, vregs @ 16);
// The fpsimd_context record plus the 8-byte null-terminator record the guest
// expects after it must fit at the start of sigcontext.__reserved.
const _: () = assert!(
    LINUX_AARCH64_SIGCONTEXT_RESERVED_BYTES >= 528 + 8,
    "sigcontext.__reserved is too small for the fpsimd_context record + terminator",
);

// ----- io_uring shared-ring structs (a size drift silently corrupts the ring) -----
assert_layout!(LinuxIoUringSqe, size = 64);
assert_layout!(LinuxIoUringCqe, size = 16);
assert_layout!(LinuxIoSqringOffsets, size = 40);
assert_layout!(LinuxIoCqringOffsets, size = 40);
assert_layout!(LinuxIoUringParams, size = 120);

// ----- AF_PACKET wire structs -----
kernel_abi!(LinuxSockaddrLl, 20, "struct sockaddr_ll is 20 bytes");
assert_layout!(LinuxSockaddrLl, size = 20, sll_family @ 0, sll_protocol @ 2, sll_ifindex @ 4, sll_hatype @ 8, sll_pkttype @ 10, sll_halen @ 11, sll_addr @ 12);
kernel_abi!(LinuxTpacketReq, 16, "struct tpacket_req is 16 bytes");
assert_layout!(LinuxTpacketReq, size = 16, tp_block_size @ 0, tp_block_nr @ 4, tp_frame_size @ 8, tp_frame_nr @ 12);
kernel_abi!(LinuxTpacketReq3, 28, "struct tpacket_req3 is 28 bytes");
assert_layout!(LinuxTpacketReq3, size = 28, tp_block_size @ 0, tp_block_nr @ 4, tp_frame_size @ 8, tp_frame_nr @ 12, tp_retire_blk_tov @ 16, tp_sizeof_priv @ 20, tp_feature_req_word @ 24);
assert_layout!(LinuxTpacketBdTs, size = 8, ts_sec @ 0, ts_usec @ 4);
assert_layout!(LinuxTpacketHdrV1, size = 40, block_status @ 0, num_pkts @ 4, offset_to_first_pkt @ 8, blk_len @ 12, seq_num @ 16, ts_first_pkt @ 24, ts_last_pkt @ 32);
kernel_abi!(
    LinuxTpacketBlockDesc,
    48,
    "struct tpacket_block_desc is 48 bytes"
);
assert_layout!(LinuxTpacketBlockDesc, size = 48, version @ 0, offset_to_priv @ 4, hdr @ 8);
assert_layout!(LinuxTpacketHdrVariant1, size = 12, rxhash @ 0, vlan_tci @ 4, vlan_tpid @ 8, padding @ 10);
kernel_abi!(LinuxTpacket3Hdr, 48, "struct tpacket3_hdr is 48 bytes");
assert_layout!(LinuxTpacket3Hdr, size = 48, tp_next_offset @ 0, tp_sec @ 4, tp_nsec @ 8, tp_snaplen @ 12, tp_len @ 16, tp_status @ 20, tp_mac @ 24, tp_net @ 26, hv1 @ 28, tp_padding @ 40);
kernel_abi!(LinuxTpacket2Hdr, 32, "struct tpacket2_hdr is 32 bytes");
assert_layout!(LinuxTpacket2Hdr, size = 32, tp_status @ 0, tp_len @ 4, tp_snaplen @ 8, tp_mac @ 12, tp_net @ 14, tp_sec @ 16, tp_nsec @ 20, tp_vlan_tci @ 24, tp_vlan_tpid @ 26, tp_padding @ 28);

// ----- constant uniqueness / disjointness / boundary checks -----
//
// Each block is a self-contained const evaluation: a duplicate signal number, a
// collision between two address families, or two `sa_flags` bits that overlap
// would otherwise be an invisible logic bug. Pinning them here turns that class
// of mistake into a build failure.

// Linux SIGxxx numbers must be unique and within the kernel's 1..=31 range.
const _: () = {
    const SIGNALS: [i32; 31] = [
        LINUX_SIGHUP,
        LINUX_SIGINT,
        LINUX_SIGQUIT,
        LINUX_SIGILL,
        LINUX_SIGTRAP,
        LINUX_SIGABRT,
        LINUX_SIGBUS,
        LINUX_SIGFPE,
        LINUX_SIGKILL,
        LINUX_SIGUSR1,
        LINUX_SIGSEGV,
        LINUX_SIGUSR2,
        LINUX_SIGPIPE,
        LINUX_SIGALRM,
        LINUX_SIGTERM,
        LINUX_SIGSTKFLT,
        LINUX_SIGCHLD,
        LINUX_SIGCONT,
        LINUX_SIGSTOP,
        LINUX_SIGTSTP,
        LINUX_SIGTTIN,
        LINUX_SIGTTOU,
        LINUX_SIGURG,
        LINUX_SIGXCPU,
        LINUX_SIGXFSZ,
        LINUX_SIGVTALRM,
        LINUX_SIGPROF,
        LINUX_SIGWINCH,
        LINUX_SIGIO,
        LINUX_SIGPWR,
        LINUX_SIGSYS,
    ];
    let mut i = 0;
    while i < SIGNALS.len() {
        assert!(
            SIGNALS[i] >= 1 && SIGNALS[i] <= 31,
            "Linux signal number outside the kernel's 1..=31 range",
        );
        let mut j = i + 1;
        while j < SIGNALS.len() {
            assert!(SIGNALS[i] != SIGNALS[j], "duplicate Linux signal number");
            j += 1;
        }
        i += 1;
    }
};

// Address families carrick translates must be pairwise distinct.
const _: () = {
    const FAMILIES: [i32; 13] = [
        LINUX_AF_UNSPEC,
        LINUX_AF_UNIX,
        LINUX_AF_INET,
        LINUX_AF_INET6,
        LINUX_AF_NETLINK,
        LINUX_AF_PACKET,
        LINUX_AF_RDS,
        LINUX_AF_CAN,
        LINUX_AF_TIPC,
        LINUX_AF_BLUETOOTH,
        LINUX_AF_ALG,
        LINUX_AF_VSOCK,
        LINUX_AF_QIPCRTR,
    ];
    let mut i = 0;
    while i < FAMILIES.len() {
        let mut j = i + 1;
        while j < FAMILIES.len() {
            assert!(FAMILIES[i] != FAMILIES[j], "duplicate Linux AF_* value");
            j += 1;
        }
        i += 1;
    }
};

// Socket types must be pairwise distinct.
const _: () = {
    const TYPES: [i32; 5] = [
        LINUX_SOCK_STREAM,
        LINUX_SOCK_DGRAM,
        LINUX_SOCK_RAW,
        LINUX_SOCK_RDM,
        LINUX_SOCK_SEQPACKET,
    ];
    let mut i = 0;
    while i < TYPES.len() {
        let mut j = i + 1;
        while j < TYPES.len() {
            assert!(TYPES[i] != TYPES[j], "duplicate Linux SOCK_* value");
            j += 1;
        }
        i += 1;
    }
};

// `sa_flags` bits carrick honors must occupy disjoint bit positions — an
// overlap would make one flag silently imply another in rt_sigaction.
const _: () = {
    const SA_FLAGS: [u64; 6] = [
        LINUX_SA_SIGINFO,
        LINUX_SA_RESTORER,
        LINUX_SA_ONSTACK,
        LINUX_SA_RESTART,
        LINUX_SA_NODEFER,
        LINUX_SA_RESETHAND,
    ];
    let mut i = 0;
    while i < SA_FLAGS.len() {
        let mut j = i + 1;
        while j < SA_FLAGS.len() {
            assert!(
                SA_FLAGS[i] & SA_FLAGS[j] == 0,
                "Linux sa_flags bits overlap"
            );
            j += 1;
        }
        i += 1;
    }
};

// Namespace-creation clone flags must occupy disjoint bit positions.
const _: () = {
    const NS_FLAGS: [u64; 8] = [
        LINUX_CLONE_NEWNS,
        LINUX_CLONE_NEWCGROUP,
        LINUX_CLONE_NEWUTS,
        LINUX_CLONE_NEWIPC,
        LINUX_CLONE_NEWUSER,
        LINUX_CLONE_NEWPID,
        LINUX_CLONE_NEWNET,
        LINUX_CLONE_NEWTIME,
    ];
    let mut i = 0;
    while i < NS_FLAGS.len() {
        let mut j = i + 1;
        while j < NS_FLAGS.len() {
            assert!(
                NS_FLAGS[i] & NS_FLAGS[j] == 0,
                "Linux CLONE_NEW* namespace flag bits overlap",
            );
            j += 1;
        }
        i += 1;
    }
};

#[cfg(test)]
mod kernel_abi_tests {
    use super::*;

    // NOTE: the pure struct size / field-offset invariants and the constant
    // uniqueness/disjointness checks are now enforced at COMPILE TIME — see the
    // `assert_layout!(...)` and `const _: () = { ... }` blocks above this module
    // (e.g. LinuxMsghdr, LinuxCloneArgs, the rt_sigframe structs, the io_uring
    // ring structs, and the SIG*/AF_*/SOCK_*/SA_*/CLONE_NEW* tables). The tests
    // below cover the *behavioral* ABI (helper output, flag masks) that a const
    // assertion can't express.

    #[test]
    fn termios_kernel_abi_size_is_36_not_44() {
        // Regression for the bug that crashed ls/dpkg: LinuxTermios is
        // 44 bytes in Rust (it includes termios2's ispeed/ospeed) but
        // the kernel TCGETS write is exactly 36. `abi_bytes()` must
        // return 36 — anything more overflows the caller's stack.
        let t = LinuxTermios::default_cooked();
        assert_eq!(t.abi_bytes().len(), 36);
        assert_eq!(<LinuxTermios as KernelAbi>::ABI_SIZE, 36);
        assert!(core::mem::size_of::<LinuxTermios>() > <LinuxTermios as KernelAbi>::ABI_SIZE);
    }

    #[test]
    fn abi_size_never_exceeds_struct_size() {
        // Sample of structs across the surface — KernelAbi's const
        // assert guarantees this for every impl, but the test makes
        // the property runnable too.
        assert!(<LinuxStat as KernelAbi>::ABI_SIZE <= core::mem::size_of::<LinuxStat>());
        assert!(<LinuxStatfs as KernelAbi>::ABI_SIZE <= core::mem::size_of::<LinuxStatfs>());
        assert!(<LinuxStatx as KernelAbi>::ABI_SIZE <= core::mem::size_of::<LinuxStatx>());
        assert!(<LinuxRusage as KernelAbi>::ABI_SIZE <= core::mem::size_of::<LinuxRusage>());
        assert!(<LinuxUtsname as KernelAbi>::ABI_SIZE <= core::mem::size_of::<LinuxUtsname>());
        assert!(
            <LinuxX8664EpollEvent as KernelAbi>::ABI_SIZE
                <= core::mem::size_of::<LinuxX8664EpollEvent>()
        );
        assert!(
            <LinuxSigaltstack as KernelAbi>::ABI_SIZE <= core::mem::size_of::<LinuxSigaltstack>()
        );
        assert!(<LinuxSigaction as KernelAbi>::ABI_SIZE <= core::mem::size_of::<LinuxSigaction>());
    }

    #[test]
    fn linux_flag_groups_pin_supported_and_rejected_masks() {
        assert_ne!(LinuxOpenFlags::SUPPORTED_MASK & LINUX_O_CREAT, 0);
        assert_ne!(LinuxOpenFlags::SUPPORTED_MASK & LINUX_O_NONBLOCK, 0);
        assert_eq!(LinuxOpenFlags::SUPPORTED_MASK & (1u64 << 63), 0);

        assert_ne!(LinuxAtFlags::STATX_SUPPORTED_MASK & LINUX_AT_EMPTY_PATH, 0);
        assert_ne!(
            LinuxAtFlags::STATX_SUPPORTED_MASK & LinuxAtFlags::STATX_SYNC_AS_STAT,
            0
        );
        assert_eq!(LinuxAtFlags::STATX_SUPPORTED_MASK & (1u64 << 63), 0);

        assert_ne!(LinuxMmapFlags::SUPPORTED_MASK & LINUX_MAP_PRIVATE, 0);
        assert_eq!(LinuxMmapFlags::SUPPORTED_MASK & 0x8000_0000, 0);
        // Advisory hint flags must be accepted (Rust std maps MAP_STACK, Go
        // maps MAP_STACK|MAP_NORESERVE) — rejecting them is a spurious EINVAL.
        for hint in [
            LINUX_MAP_STACK,
            LINUX_MAP_NORESERVE,
            LINUX_MAP_POPULATE,
            LINUX_MAP_DENYWRITE,
            LINUX_MAP_EXECUTABLE,
            LINUX_MAP_GROWSDOWN,
            LINUX_MAP_LOCKED,
            LINUX_MAP_NONBLOCK,
            LINUX_MAP_HUGETLB,
            LINUX_MAP_FIXED_NOREPLACE,
        ] {
            assert_ne!(
                LinuxMmapFlags::SUPPORTED_MASK & hint,
                0,
                "mmap hint flag {hint:#x} must be accepted"
            );
        }

        assert_ne!(
            LinuxFutexFlags::SUPPORTED_MASK & LINUX_FUTEX_PRIVATE_FLAG,
            0
        );
        assert_eq!(LinuxFutexFlags::SUPPORTED_MASK & 0x8000_0000, 0);

        assert_ne!(LinuxCloneFlags::THREAD_MASK & LINUX_CLONE_THREAD, 0);
        assert_eq!(LinuxCloneFlags::THREAD_MASK & (1u64 << 63), 0);

        assert_ne!(
            LinuxSocketTypeFlags::SUPPORTED_MASK & LINUX_SOCK_NONBLOCK,
            0
        );
        assert_eq!(LinuxSocketTypeFlags::SUPPORTED_MASK & (1_i32 << 30), 0);

        assert_eq!(LinuxFdFlags::CLOEXEC.bits(), LINUX_FD_CLOEXEC);
    }

    #[test]
    fn stage11_flag_types_match_their_consts() {
        // Splice/eventfd: the type's FULL set is the supported set, so the
        // dispatch sites' `from_bits(...)`-is-None rejection is bit-identical
        // to the historical `flags & !SUPPORTED != 0` EINVAL test.
        assert_eq!(LinuxSpliceFlags::all().bits(), LINUX_SPLICE_SUPPORTED_FLAGS);
        assert_eq!(
            LinuxEfdFlags::all().bits(),
            LINUX_EFD_SEMAPHORE | LINUX_EFD_NONBLOCK | LINUX_EFD_CLOEXEC
        );
        // Wait options: the per-syscall supported masks stay bit-identical to
        // the raw consts the dispatch sites used to test against.
        assert_eq!(
            LinuxWaitOptions::WAITID_SUPPORTED.bits(),
            LINUX_WAITID_SUPPORTED_FLAGS
        );
        assert_eq!(
            LinuxWaitOptions::WAIT4_SUPPORTED.bits(),
            LINUX_WAIT4_SUPPORTED_FLAGS
        );
        assert_eq!(
            LinuxWaitOptions::WAITID_STATE_MASK.bits(),
            LINUX_WAITID_STATE_MASK
        );
        assert_eq!(LinuxWaitOptions::WSTOPPED, LinuxWaitOptions::WUNTRACED);
        // Epoll events / msg flags carry UNKNOWN bits through from_bits_retain
        // (both syscalls ignore unknown bits rather than reject them).
        assert_eq!(
            LinuxEpollEvents::from_bits_retain(u32::MAX).bits(),
            u32::MAX
        );
        assert_eq!(LinuxEpollEvents::ET.bits(), LINUX_EPOLLET);
        assert_eq!(LinuxMsgFlags::from_bits_retain(-1).bits(), -1);
        assert_eq!(LinuxMsgFlags::CMSG_CLOEXEC.bits(), LINUX_MSG_CMSG_CLOEXEC);
        assert_eq!(LinuxMsgFlags::ERRQUEUE.bits(), LINUX_MSG_ERRQUEUE);
        assert_eq!(LinuxMsgFlags::MORE.bits(), LINUX_MSG_MORE);

        // adjtimex/clock_adjtime modes and status cross the ABI as raw wire
        // words, but dispatch must reason about them through typed domains.
        assert_eq!(LinuxTimexModes::OFFSET.bits(), LINUX_ADJ_OFFSET);
        assert_eq!(LinuxTimexModes::TICK.bits(), LINUX_ADJ_TICK);
        assert_eq!(
            LinuxTimexModes::OFFSET_SINGLESHOT.bits(),
            LINUX_ADJ_OFFSET_SINGLESHOT
        );
        assert_eq!(
            LinuxTimexModes::OFFSET_SS_READ.bits(),
            LINUX_ADJ_OFFSET_SS_READ
        );
        assert_eq!(LinuxTimexModes::SETOFFSET.bits(), LINUX_ADJ_SETOFFSET);
        assert!(LinuxTimexModes::IDEMPOTENT_SUPPORTED.contains(
            LinuxTimexModes::OFFSET
                | LinuxTimexModes::FREQUENCY
                | LinuxTimexModes::TICK
                | LinuxTimexModes::SETOFFSET
        ));
        assert_eq!(LinuxTimexStatus::NANO.bits(), LINUX_STA_NANO);
        assert_eq!(LinuxTimexStatus::UNSYNC.bits(), LINUX_STA_UNSYNC);
        assert_eq!(LinuxTimexStatus::PLL.bits(), LINUX_STA_PLL);
    }

    #[test]
    fn fpsimd_context_empty_record_is_self_describing() {
        // The struct's size/offset layout — and the assertion that it fits in
        // sigcontext.__reserved — are pinned at compile time (above this
        // module). Here we check the *behavioral* contract of `empty()`: it
        // stamps the kernel magic and the self-size the guest's `rt_sigreturn`
        // validates.
        let fp = LinuxFpsimdContext::empty();
        let (magic, size) = (fp.magic, fp.size);
        assert_eq!(magic, LINUX_FPSIMD_MAGIC);
        assert_eq!(size, 528);
    }

    #[test]
    fn carrick_x86_64_reports_x86_64_machine() {
        let u = LinuxUtsname::carrick_x86_64();
        assert!(u.machine.starts_with(b"x86_64\0"));
        // Everything else matches the aarch64 utsname.
        let a = LinuxUtsname::carrick_aarch64();
        assert_eq!(u.sysname, a.sysname);
        assert_eq!(u.release, a.release);
    }

    #[test]
    fn poll_and_epoll_events_convert_losslessly_for_shared_bits_and_drop_epoll_only_bits() {
        let shared_poll = [
            (LinuxPollEvents::IN, LinuxEpollEvents::IN),
            (LinuxPollEvents::OUT, LinuxEpollEvents::OUT),
            (LinuxPollEvents::PRI, LinuxEpollEvents::PRI),
            (LinuxPollEvents::ERR, LinuxEpollEvents::ERR),
            (LinuxPollEvents::HUP, LinuxEpollEvents::HUP),
            (LinuxPollEvents::RDHUP, LinuxEpollEvents::RDHUP),
        ];
        for (poll, epoll) in shared_poll {
            assert_eq!(poll.to_epoll(), epoll);
            assert_eq!(epoll.to_poll(), poll);
            assert_eq!(poll.to_epoll().to_poll(), poll);
            assert_eq!(epoll.to_poll().to_epoll(), epoll);
        }

        let all_shared_poll = LinuxPollEvents::IN
            | LinuxPollEvents::OUT
            | LinuxPollEvents::PRI
            | LinuxPollEvents::ERR
            | LinuxPollEvents::HUP
            | LinuxPollEvents::RDHUP;
        let all_shared_epoll = LinuxEpollEvents::IN
            | LinuxEpollEvents::OUT
            | LinuxEpollEvents::PRI
            | LinuxEpollEvents::ERR
            | LinuxEpollEvents::HUP
            | LinuxEpollEvents::RDHUP;
        assert_eq!(all_shared_poll.to_epoll(), all_shared_epoll);
        assert_eq!(all_shared_epoll.to_poll(), all_shared_poll);

        // Poll-only bits drop on conversion to epoll.
        assert_eq!(LinuxPollEvents::NVAL.to_epoll(), LinuxEpollEvents::empty());
        assert_eq!(
            (LinuxPollEvents::IN | LinuxPollEvents::NVAL).to_epoll(),
            LinuxEpollEvents::IN
        );

        // Epoll-only bits drop on conversion to poll.
        assert_eq!(LinuxEpollEvents::ET.to_poll(), LinuxPollEvents::empty());
        assert_eq!(
            LinuxEpollEvents::ONESHOT.to_poll(),
            LinuxPollEvents::empty()
        );
        assert_eq!(
            LinuxEpollEvents::EXCLUSIVE.to_poll(),
            LinuxPollEvents::empty()
        );
        assert_eq!(LinuxEpollEvents::WAKEUP.to_poll(), LinuxPollEvents::empty());
        assert_eq!(
            (LinuxEpollEvents::IN | LinuxEpollEvents::ET | LinuxEpollEvents::ONESHOT).to_poll(),
            LinuxPollEvents::IN
        );
    }
}

#[cfg(test)]
mod signal_leaf_identity_tests {
    #[test]
    fn public_signal_records_are_the_canonical_guest_leaf_types() {
        let _: carrick_syscall_abi::LinuxSiginfo = super::LinuxSiginfo::empty();
        let _: carrick_syscall_abi::LinuxSigaction = super::LinuxSigaction::empty();
        let _: carrick_syscall_abi::X8664Ucontext = super::X8664Ucontext::empty();
        let _: carrick_syscall_abi::X8664Rtsigframe = super::X8664Rtsigframe::empty();
    }
}

#[cfg(test)]
mod unmaskable_signal_tests {
    #[test]
    fn every_scheduler_mask_constructor_keeps_kill_and_stop_unblocked() {
        let all = super::SigSet::from_raw(u64::MAX);
        let unmaskable = all
            .without(super::LINUX_SIGKILL)
            .without(super::LINUX_SIGSTOP)
            .raw();
        assert_eq!(super::SigBlockMask::blocking_all_of(all).raw(), unmaskable);
        assert_eq!(
            super::SigBlockMask::for_signal_wait(super::SigSet::EMPTY, all, all).raw(),
            unmaskable
        );
        assert_eq!(
            super::WaitSigMask::Replace(all).block_mask().raw(),
            unmaskable
        );
        assert_eq!(
            super::WaitSigMask::Additive(all).block_mask().raw(),
            unmaskable
        );
    }
}

#[cfg(test)]
mod ptrace_access_tests {
    use super::{
        NsGid, NsUid, PtraceAccessMode, PtraceAccessVerdict, PtraceCallerCreds, PtraceDumpable,
        PtraceTargetCreds, ptrace_may_access,
    };

    #[test]
    fn ptrace_may_access_enforces_mode_cap_dumpable_and_fail_closed() {
        let target = PtraceTargetCreds {
            ruid: NsUid::new(1000),
            euid: NsUid::new(1000),
            suid: NsUid::new(1000),
            rgid: NsGid::new(500),
            egid: NsGid::new(500),
            sgid: NsGid::new(500),
            dumpable: PtraceDumpable::User,
        };
        let root_nocap = PtraceCallerCreds {
            ruid: NsUid::ROOT,
            rgid: NsGid::ROOT,
            fsuid: NsUid::ROOT,
            fsgid: NsGid::ROOT,
            has_cap_sys_ptrace: false,
        };
        let root_with_cap = PtraceCallerCreds {
            has_cap_sys_ptrace: true,
            ..root_nocap
        };
        let fsuid_match = PtraceCallerCreds {
            ruid: NsUid::ROOT,
            rgid: NsGid::ROOT,
            fsuid: NsUid::new(1000),
            fsgid: NsGid::new(500),
            has_cap_sys_ptrace: false,
        };
        let ruid_match = PtraceCallerCreds {
            ruid: NsUid::new(1000),
            rgid: NsGid::new(500),
            fsuid: NsUid::ROOT,
            fsgid: NsGid::ROOT,
            has_cap_sys_ptrace: false,
        };

        for mode in [
            PtraceAccessMode::READ_REALCREDS,
            PtraceAccessMode::READ_FSCREDS,
            PtraceAccessMode::ATTACH_REALCREDS,
            PtraceAccessMode::ATTACH_FSCREDS,
        ] {
            assert_eq!(
                ptrace_may_access(mode, root_nocap, None, true),
                PtraceAccessVerdict::Allow
            );
            assert_eq!(
                ptrace_may_access(mode, root_with_cap, None, false),
                PtraceAccessVerdict::Deny
            );
            assert_eq!(
                ptrace_may_access(mode, root_nocap, Some(target), false),
                PtraceAccessVerdict::Deny
            );
            assert_eq!(
                ptrace_may_access(mode, root_with_cap, Some(target), false),
                PtraceAccessVerdict::Allow
            );
        }
        assert_eq!(
            ptrace_may_access(
                PtraceAccessMode::ATTACH_FSCREDS,
                fsuid_match,
                Some(target),
                false,
            ),
            PtraceAccessVerdict::Allow
        );
        assert_eq!(
            ptrace_may_access(
                PtraceAccessMode::ATTACH_REALCREDS,
                fsuid_match,
                Some(target),
                false,
            ),
            PtraceAccessVerdict::Deny
        );
        assert_eq!(
            ptrace_may_access(
                PtraceAccessMode::ATTACH_REALCREDS,
                ruid_match,
                Some(target),
                false,
            ),
            PtraceAccessVerdict::Allow
        );
        assert_eq!(
            ptrace_may_access(
                PtraceAccessMode::ATTACH_FSCREDS,
                ruid_match,
                Some(target),
                false,
            ),
            PtraceAccessVerdict::Deny
        );
        assert_eq!(
            target.proc_inode_owner(),
            (NsUid::new(1000), NsGid::new(500))
        );
        for dumpable in [PtraceDumpable::Disable, PtraceDumpable::Root] {
            let nondump = PtraceTargetCreds { dumpable, ..target };
            assert_eq!(nondump.proc_inode_owner(), (NsUid::ROOT, NsGid::ROOT));
            assert_eq!(
                ptrace_may_access(
                    PtraceAccessMode::ATTACH_FSCREDS,
                    fsuid_match,
                    Some(nondump),
                    false,
                ),
                PtraceAccessVerdict::Deny
            );
            assert_eq!(
                ptrace_may_access(
                    PtraceAccessMode::ATTACH_FSCREDS,
                    root_with_cap,
                    Some(nondump),
                    false,
                ),
                PtraceAccessVerdict::Allow
            );
        }
    }
}
