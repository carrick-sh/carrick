//! x86-64's page tables, as the CPU itself walks them, and the page faults that it raises.
//!
//! What the bits mean is in Intel's Software Developer's Manual, volume 3A, "Paging".

use crate::mmu::SoftMmuMemory;
use carrick_soft::{
    Access, AuthenticatedGpa, CpuAccessMode, DescriptorRefusal, FrameGpa, GuestVa, HostVa,
    LeafResolveError, LeafSpan, LiveDescriptorWords, OwnerGeneration, PAGE_SIZE_4K, PlacementError,
    ResolvedLeaf, RootGpa, SoftAdmitError, SoftTlb, SoftVcpu, Stage1Gpa, Stage1Leaf, Stage1Walker,
    WalkError, X86HostPage4K, X86Page4K, resolve_leaf,
};

pub const PRESENT: u64 = 1;
pub const WRITE: u64 = 1 << 1;
pub const USER: u64 = 1 << 2;
pub const ACCESSED: u64 = 1 << 5;
pub const DIRTY: u64 = 1 << 6;
/// This entry is the last: it maps 2 MiB or 1 GiB.
pub const HUGE: u64 = 1 << 7;
/// In an entry that maps 2 MiB or 1 GiB.
pub const PAT_LARGE: u64 = 1 << 12;
pub const NX: u64 = 1 << 63;
pub const ADDRESS: u64 = 0x000f_ffff_ffff_f000;

/// Default `MAXPHYADDR` for the pinned x86-64-v3 guest CPUID view (`48` physical address bits).
pub const DEFAULT_MAX_PHY_ADDR: u8 = 48;

/// Minimum architectural `MAXPHYADDR` in 64-bit paging (`32`).
pub const MIN_MAX_PHY_ADDR: u8 = 32;

/// Maximum architectural `MAXPHYADDR` in 64-bit 4-level paging (`52`).
pub const MAX_MAX_PHY_ADDR: u8 = 52;

/// Compute the mask of reserved physical-address bits `[51 : max_phy_addr]` for a given
/// `max_phy_addr` (`32..=52`), per Intel SDM Vol. 3A §4.5.
#[inline]
pub const fn reserved_phyaddr_mask(max_phy_addr: u8) -> u64 {
    let clamped = if max_phy_addr < MIN_MAX_PHY_ADDR {
        MIN_MAX_PHY_ADDR
    } else if max_phy_addr > MAX_MAX_PHY_ADDR {
        MAX_MAX_PHY_ADDR
    } else {
        max_phy_addr
    };
    if clamped >= MAX_MAX_PHY_ADDR {
        0
    } else {
        let width = (MAX_MAX_PHY_ADDR - clamped) as u32;
        ((1u64 << width) - 1) << (clamped as u32)
    }
}

/// Return `true` if a **present** (`P == 1`) paging-structure entry at `level` (`0 = PML4 .. 3 = PT`)
/// has any hardware-reserved bit set under `(max_phy_addr, nxe)` per Intel SDM Vol. 3A §4.5.
///
/// Hardware ignores software-available bits `8..=11` on both leaf and non-leaf entries and bits
/// `52..=62` on all entries (when `CR4.PKE == 0`).
#[inline]
pub const fn has_hardware_reserved_bits_when_present(
    entry: u64,
    level: usize,
    max_phy_addr: u8,
    nxe: bool,
) -> bool {
    if (entry & reserved_phyaddr_mask(max_phy_addr)) != 0 {
        return true;
    }
    if !nxe && (entry & NX) != 0 {
        return true;
    }
    if level == 0 && (entry & HUGE) != 0 {
        return true;
    }
    if (level == 1 || level == 2) && (entry & HUGE) != 0 {
        let unaligned_mask = (level_bytes(level) - 1) & ADDRESS & !PAT_LARGE;
        if (entry & unaligned_mask) != 0 {
            return true;
        }
    }
    false
}

/// Hardware walk configuration for [`translate_leaf_hardware`] (Intel SDM Vol. 3A §4.5–§4.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardwareWalkConfig {
    /// Physical address width (`32..=52`; bits `[51 : max_phy_addr]` are reserved on present entries).
    pub max_phy_addr: u8,
    /// `IA32_EFER.NXE` (`false` makes bit 63 reserved; `true` enables execute-disable).
    pub nxe: bool,
    /// `CR0.WP` (`false` allows supervisor writes to read-only pages).
    pub cr0_wp: bool,
    /// `CR4.SMEP` (`true` faults supervisor instruction fetches from effective-user pages).
    pub cr4_smep: bool,
    /// `CR4.SMAP` (`true` faults supervisor data accesses to effective-user pages when `rflags_ac == false`).
    pub cr4_smap: bool,
    /// `RFLAGS.AC` (`true` permits supervisor data accesses to user pages when `cr4_smap == true`).
    pub rflags_ac: bool,
    /// When `true`, atomically sets `ACCESSED` on every walked entry and `DIRTY` on leaf writes via CAS.
    pub update_ad: bool,
}

impl HardwareWalkConfig {
    /// Standard hardware walk configuration (`MAXPHYADDR = 48`, `NXE = WP = SMEP = SMAP = update_ad = true`, `AC = false`).
    #[inline]
    pub const fn new() -> Self {
        Self {
            max_phy_addr: DEFAULT_MAX_PHY_ADDR,
            nxe: true,
            cr0_wp: true,
            cr4_smep: true,
            cr4_smap: true,
            rflags_ac: false,
            update_ad: true,
        }
    }
}

impl Default for HardwareWalkConfig {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Detailed hardware translation stop classification returned by [`translate_leaf_hardware`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardwareFaultClass {
    /// Linear address is non-canonical under 48-bit 4-level paging (`#GP(0)` / `#SS(0)`, never `#PF`).
    NonCanonical,
    /// Descriptor word load or CAS failed in the underlying [`LiveDescriptorWords`] store.
    DescriptorLoad(DescriptorRefusal),
    /// Entry at some walked level had `PRESENT == 0` (`#PF` with `P = 0`).
    NotPresent,
    /// Present entry had a hardware-reserved bit set (`#PF` with `P = 1, RSVD = 1`).
    Reserved,
    /// Page-level `U/S` or `W/R` permission check failed (`#PF` with `P = 1`).
    Protection,
    /// Instruction fetch hit an entry with `NX == 1` when `EFER.NXE == 1` (`#PF` with `P = 1, I/D = 1`).
    Nx,
    /// Supervisor instruction fetch hit an effective-user page when `CR4.SMEP == 1` (`#PF` with `P = 1, I/D = 1`).
    Smep,
    /// Supervisor data access hit an effective-user page when `CR4.SMAP == 1 && RFLAGS.AC == 0` (`#PF` with `P = 1`).
    Smap,
    /// Atomic `ACCESSED`/`DIRTY` `compare_exchange` exceeded [`MAX_AD_CAS_RETRIES`] failed CAS attempts.
    AdCasRetryExhausted {
        /// Number of failed `A`/`D` CAS attempts (`MAX_AD_CAS_RETRIES`).
        retries: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TranslatedLeaf {
    pub output: FrameGpa,
    pub executable: bool,
    pub ancestors_writable: bool,
    pub effective_user: bool,
    pub effective_writable: bool,
    pub descriptor: u64,
    pub size: u64,
}

/// Total livelock/contention bound on failed `ACCESSED`/`DIRTY` `compare_exchange` attempts per walk.
///
/// When a failed CAS reloads a word whose `PRESENT`, output address, and permission/structural bits
/// (`WRITE | USER | HUGE | NX`) are unchanged (e.g., a peer toggling software-available bits `8..=11`
/// or `52..=62`), the walker retries the CAS in place on that word without restarting the 4-level
/// walk; when a material bit changed, it restarts from the root. Every failed CAS counts against
/// `MAX_AD_CAS_RETRIES` so an adversarial concurrent writer flipping software-available bits cannot
/// spin a soft-vCPU walk forever.
pub const MAX_AD_CAS_RETRIES: usize = 64;

fn walk_leaf_inner<W: LiveDescriptorWords + ?Sized>(
    words: &W,
    root: RootGpa,
    va: GuestVa,
    access: Access,
    user: bool,
    cfg: &HardwareWalkConfig,
) -> Result<TranslatedLeaf, HardwareFaultClass> {
    if !canonical(va.raw()) {
        return Err(HardwareFaultClass::NonCanonical);
    }
    if (root.address().raw() & reserved_phyaddr_mask(cfg.max_phy_addr)) != 0 {
        return Err(HardwareFaultClass::Reserved);
    }

    let mut retries = 0usize;
    'walk: loop {
        let mut table = root.address().raw();
        let mut executable = true;
        let mut ancestors_writable = true;
        let mut effective_user = true;
        let mut walked_slots = [(0u64, 0u64); 4];

        for level in 0..4 {
            let slot_pa = table + ((va.raw() >> (39 - level * 9)) & 511) * 8;
            let mut entry = words
                .load(slot_pa)
                .map_err(HardwareFaultClass::DescriptorLoad)?;
            walked_slots[level] = (slot_pa, entry);

            if entry & PRESENT == 0 {
                return Err(HardwareFaultClass::NotPresent);
            }
            if has_hardware_reserved_bits_when_present(entry, level, cfg.max_phy_addr, cfg.nxe) {
                return Err(HardwareFaultClass::Reserved);
            }
            executable &= entry & NX == 0;
            effective_user &= entry & USER != 0;

            if level == 3 || entry & HUGE != 0 {
                let effective_writable = ancestors_writable && (entry & WRITE != 0);
                if user {
                    if !effective_user {
                        return Err(HardwareFaultClass::Protection);
                    }
                    if access == Access::Execute && !executable {
                        return Err(HardwareFaultClass::Nx);
                    }
                    if access == Access::Write && !effective_writable {
                        return Err(HardwareFaultClass::Protection);
                    }
                } else if access == Access::Execute {
                    if cfg.cr4_smep && effective_user {
                        return Err(HardwareFaultClass::Smep);
                    }
                    if !executable {
                        return Err(HardwareFaultClass::Nx);
                    }
                } else {
                    if cfg.cr4_smap && !cfg.rflags_ac && effective_user {
                        return Err(HardwareFaultClass::Smap);
                    }
                    if access == Access::Write && cfg.cr0_wp && !effective_writable {
                        return Err(HardwareFaultClass::Protection);
                    }
                }

                if cfg.update_ad {
                    const MATERIAL_AD_MASK: u64 = PRESENT | WRITE | USER | HUGE | ADDRESS | NX;
                    walked_slots[level] = (slot_pa, entry);
                    for (i, &(pa, mut cur)) in walked_slots[..=level].iter().enumerate() {
                        let needed = ACCESSED
                            | if i == level && access == Access::Write {
                                DIRTY
                            } else {
                                0
                            };
                        while cur & needed != needed {
                            if words
                                .compare_exchange(pa, cur, cur | needed)
                                .map_err(HardwareFaultClass::DescriptorLoad)?
                            {
                                cur |= needed;
                                break;
                            }
                            if retries >= MAX_AD_CAS_RETRIES {
                                return Err(HardwareFaultClass::AdCasRetryExhausted { retries });
                            }
                            retries += 1;
                            let next =
                                words.load(pa).map_err(HardwareFaultClass::DescriptorLoad)?;
                            if (next & MATERIAL_AD_MASK) != (cur & MATERIAL_AD_MASK) {
                                continue 'walk;
                            }
                            cur = next;
                        }
                        if i == level {
                            entry = cur;
                        }
                    }
                }

                return Ok(TranslatedLeaf {
                    output: FrameGpa::new(
                        leaf_output(entry, level) + (va.raw() & (level_bytes(level) - 1)),
                    ),
                    executable,
                    ancestors_writable,
                    effective_user,
                    effective_writable,
                    descriptor: entry,
                    size: level_bytes(level),
                });
            }

            ancestors_writable &= entry & WRITE != 0;
            table = entry & ADDRESS;
        }
        return Err(HardwareFaultClass::Reserved);
    }
}

/// The CPU's own walk through its four levels of tables.
///
/// Loads each walked descriptor word once per attempt, enforces hardware reserved-bit and
/// non-leaf/leaf ignored-bit rules (`MAXPHYADDR`, `EFER.NXE`), evaluates `CR0.WP`, `CR4.SMEP`,
/// and `CR4.SMAP` (with `RFLAGS.AC`), and atomically sets `ACCESSED` on every walked level and
/// `DIRTY` on leaf writes via `compare_exchange` (restarting the walk if a concurrent PTE update
/// causes the CAS to fail).
pub fn translate_leaf_hardware<W: LiveDescriptorWords + ?Sized>(
    words: &W,
    root: RootGpa,
    va: GuestVa,
    access: Access,
    user: bool,
    config: &HardwareWalkConfig,
) -> Result<TranslatedLeaf, HardwareFaultClass> {
    walk_leaf_inner(words, root, va, access, user, config)
}

/// Inputs of one x86 hardware walk: the PML4 root, whether the access is
/// at CPL3, and the paging controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardwareWalkContext {
    pub root: RootGpa,
    pub user: bool,
    pub config: HardwareWalkConfig,
}

/// The x86-64 four-level hardware walk as a [`Stage1Walker`]: exactly
/// [`translate_leaf_hardware`], with a descriptor-memory refusal split out of
/// the guest fault classes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HardwareWalker;

impl Stage1Walker for HardwareWalker {
    type Context = HardwareWalkContext;
    /// Never [`HardwareFaultClass::DescriptorLoad`]: that is a [`WalkError::Refusal`].
    type Fault = HardwareFaultClass;
    type Leaf = TranslatedLeaf;

    #[inline]
    fn walk<D: LiveDescriptorWords + ?Sized>(
        &self,
        words: &D,
        context: &HardwareWalkContext,
        va: GuestVa,
        access: Access,
    ) -> Result<TranslatedLeaf, WalkError<HardwareFaultClass>> {
        translate_leaf_hardware(
            words,
            context.root,
            va,
            access,
            context.user,
            &context.config,
        )
        .map_err(|fault| match fault {
            HardwareFaultClass::DescriptorLoad(refusal) => WalkError::Refusal(refusal),
            fault => WalkError::Fault(fault),
        })
    }
}

impl Stage1Leaf for TranslatedLeaf {
    #[inline]
    fn output(&self) -> FrameGpa {
        self.output
    }

    #[inline]
    fn span(&self) -> LeafSpan {
        LeafSpan::containing(self.output, self.size)
    }
}

fn canonical(va: u64) -> bool {
    !((1 << 47)..0xffff_8000_0000_0000).contains(&va)
}

const fn level_bytes(level: usize) -> u64 {
    1u64 << (39 - level * 9)
}

fn leaf_output(entry: u64, level: usize) -> u64 {
    (entry & ADDRESS) & !(level_bytes(level) - 1)
}

/// Hardware `#PF` error-code bitmask delivered on x86 page faults (Intel SDM Vol. 3A §4.7).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PageFaultErrorCode(u32);

impl PageFaultErrorCode {
    pub const PRESENT: u32 = 1 << 0;
    pub const WRITE: u32 = 1 << 1;
    pub const USER: u32 = 1 << 2;
    pub const RESERVED_WRITE: u32 = 1 << 3;
    pub const INSTRUCTION_FETCH: u32 = 1 << 4;

    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }
    pub const fn for_page_fault(
        class: PageFaultClass,
        access: Access,
        mode: CpuAccessMode,
    ) -> Self {
        let mut bits = match class {
            PageFaultClass::NotPresent => 0,
            PageFaultClass::ReservedBit => Self::PRESENT | Self::RESERVED_WRITE,
            _ => Self::PRESENT,
        };
        if matches!(access, Access::Write) {
            bits |= Self::WRITE;
        }
        if mode.cpl.is_user() {
            bits |= Self::USER;
        }
        if matches!(access, Access::Execute) && (mode.efer_nxe || mode.cr4_smep) {
            bits |= Self::INSTRUCTION_FETCH;
        }
        Self(bits)
    }
    pub const fn bits(self) -> u32 {
        self.0
    }
    pub const fn bits_u64(self) -> u64 {
        self.0 as u64
    }
    pub const fn present(self) -> bool {
        self.0 & Self::PRESENT != 0
    }
    pub const fn write(self) -> bool {
        self.0 & Self::WRITE != 0
    }
    pub const fn user(self) -> bool {
        self.0 & Self::USER != 0
    }
    pub const fn reserved_bit(self) -> bool {
        self.0 & Self::RESERVED_WRITE != 0
    }
    pub const fn instruction_fetch(self) -> bool {
        self.0 & Self::INSTRUCTION_FETCH != 0
    }
}

/// Architectural `#PF` (IDT vector 14) classification (excludes non-canonical `#GP`/`#SS` and MMIO).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageFaultClass {
    NotPresent,
    Protection,
    NxProtection,
    SmapProtection,
    SmepProtection,
    ReservedBit,
}

pub type SoftFaultClass = PageFaultClass;

/// Architectural `#PF` (IDT vector 14) exception record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageFaultInfo {
    pub va: GuestVa,
    pub access: Access,
    pub mode: CpuAccessMode,
    pub class: PageFaultClass,
    pub error_code: PageFaultErrorCode,
    pub leaf: Option<TranslatedLeaf>,
}

impl PageFaultInfo {
    pub(crate) const fn new(
        va: GuestVa,
        access: Access,
        mode: CpuAccessMode,
        class: PageFaultClass,
        leaf: Option<TranslatedLeaf>,
    ) -> Self {
        Self {
            va,
            access,
            mode,
            class,
            error_code: PageFaultErrorCode::for_page_fault(class, access, mode),
            leaf,
        }
    }
}

/// Architectural x86 CPU exception raised by linear memory translation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftCpuException {
    PageFault(PageFaultInfo),
    GeneralProtection0 { va: GuestVa, access: Access },
    StackSegment0 { va: GuestVa, access: Access },
}

/// Typed slow-path error returned when [`SoftWalker`] stops without resolving RAM or MMIO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoftTranslationError {
    CpuException(SoftCpuException),
    DescriptorLoad {
        va: GuestVa,
        refusal: DescriptorRefusal,
    },
    AdCasRetryExhausted {
        va: GuestVa,
        retries: usize,
    },
    UnauthenticatedExtent {
        va: GuestVa,
        stage1_gpa: Stage1Gpa,
        expected_generation: Option<OwnerGeneration>,
        leaf: TranslatedLeaf,
    },
    Placement {
        va: GuestVa,
        frame_gpa: AuthenticatedGpa,
        error: PlacementError,
    },
    /// A write to a code page could not advance the frame's code generation
    /// (exhausted); the write is refused rather than saturating.
    CodeGenerationExhausted {
        va: GuestVa,
        frame_gpa: AuthenticatedGpa,
    },
    /// The soft vCPU was refused admission to the memory's inventory (foreign
    /// domain or terminal inventory).
    Admission {
        va: GuestVa,
        error: SoftAdmitError,
    },
}

impl SoftTranslationError {
    pub const fn as_page_fault(&self) -> Option<&PageFaultInfo> {
        match self {
            Self::CpuException(SoftCpuException::PageFault(pf)) => Some(pf),
            _ => None,
        }
    }
    pub const fn as_cpu_exception(&self) -> Option<&SoftCpuException> {
        match self {
            Self::CpuException(exc) => Some(exc),
            _ => None,
        }
    }
}

/// Successful single-page RAM translation returned by [`SoftWalker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedAccess {
    pub host_addr: usize,
    pub host_page: HostVa,
    pub frame_gpa: AuthenticatedGpa,
    pub leaf: TranslatedLeaf,
    pub is_user_page: bool,
    pub code_generation: u64,
    pub invalidated_code_page: bool,
}

/// Non-fault outcome of resolving a single-page guest memory access via [`SoftWalker::walk_and_fill`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkOutcome {
    Ram(ResolvedAccess),
    Mmio { gpa: u64, leaf: TranslatedLeaf },
}

/// Non-fault outcome of [`SoftWalker::probe_or_walk_outcome`] for a single-page access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessOutcome {
    Ram(usize),
    Mmio { gpa: u64, leaf: TranslatedLeaf },
}

/// Non-fault outcome of [`SoftWalker::resolve_span`] for an operand of length `1..=4096`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedSpan {
    SinglePage {
        host_addr: usize,
        len: usize,
    },
    Straddling {
        first_host_addr: usize,
        first_len: usize,
        second_host_addr: usize,
        second_len: usize,
    },
    Mmio {
        va: GuestVa,
        gpa: u64,
        len: usize,
        leaf: TranslatedLeaf,
    },
}

/// Deterministic structural counters for [`SoftWalker`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SoftWalkerStats {
    pub walks: u64,
    pub code_walks: u64,
    pub tlb_fills: u64,
    pub page_faults: u64,
    pub cpu_exceptions: u64,
    pub descriptor_load_errors: u64,
    pub ad_cas_retries_exhausted: u64,
    pub mmio_exits: u64,
    pub code_page_invalidations: u64,
    pub page_crossing_accesses: u64,
}

/// Stage-1 page-table walker binding that enforces x86 hardware permission rules in a single walk
/// via the [`HardwareWalker`] [`Stage1Walker`] and populates [`SoftTlb`].
#[derive(Clone, Copy, Debug)]
pub struct SoftWalker {
    max_phy_addr: u8,
    nxe: bool,
    stats: SoftWalkerStats,
}

impl Default for SoftWalker {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftWalker {
    pub const fn new() -> Self {
        Self::with_paging_config(DEFAULT_MAX_PHY_ADDR, true)
    }
    pub const fn with_max_phy_addr(max_phy_addr: u8) -> Self {
        Self::with_paging_config(max_phy_addr, true)
    }
    pub const fn with_paging_config(max_phy_addr: u8, nxe: bool) -> Self {
        let clamped = if max_phy_addr < MIN_MAX_PHY_ADDR {
            MIN_MAX_PHY_ADDR
        } else if max_phy_addr > MAX_MAX_PHY_ADDR {
            MAX_MAX_PHY_ADDR
        } else {
            max_phy_addr
        };
        Self {
            max_phy_addr: clamped,
            nxe,
            stats: SoftWalkerStats {
                walks: 0,
                code_walks: 0,
                tlb_fills: 0,
                page_faults: 0,
                cpu_exceptions: 0,
                descriptor_load_errors: 0,
                ad_cas_retries_exhausted: 0,
                mmio_exits: 0,
                code_page_invalidations: 0,
                page_crossing_accesses: 0,
            },
        }
    }
    pub const fn max_phy_addr(&self) -> u8 {
        self.max_phy_addr
    }
    pub fn set_max_phy_addr(&mut self, max_phy_addr: u8) {
        self.max_phy_addr = max_phy_addr.clamp(MIN_MAX_PHY_ADDR, MAX_MAX_PHY_ADDR);
    }
    pub const fn nxe(&self) -> bool {
        self.nxe
    }
    pub fn set_nxe(&mut self, nxe: bool) {
        self.nxe = nxe;
    }
    pub const fn stats(&self) -> SoftWalkerStats {
        self.stats
    }
    pub fn reset_stats(&mut self) {
        self.stats = SoftWalkerStats::default();
    }

    fn non_canonical_exception(
        &mut self,
        va: GuestVa,
        access: Access,
        mode: CpuAccessMode,
    ) -> SoftTranslationError {
        self.stats.cpu_exceptions += 1;
        let exc = if mode.stack_access {
            SoftCpuException::StackSegment0 { va, access }
        } else {
            SoftCpuException::GeneralProtection0 { va, access }
        };
        SoftTranslationError::CpuException(exc)
    }

    /// Perform a single slow-path stage-1 hardware walk via [`HardwareWalker`] and populate `tlb`.
    pub fn walk_and_fill<M: SoftMmuMemory>(
        &mut self,
        memory: &mut M,
        tlb: &mut SoftTlb,
        root: RootGpa,
        va: GuestVa,
        access: Access,
        mode: CpuAccessMode,
    ) -> Result<WalkOutcome, SoftTranslationError> {
        self.walk_and_fill_inner(memory, tlb, root, va, access, mode, false)
    }

    pub fn walk_and_fill_deferred<M: SoftMmuMemory>(
        &mut self,
        memory: &mut M,
        tlb: &mut SoftTlb,
        root: RootGpa,
        va: GuestVa,
        access: Access,
        mode: CpuAccessMode,
    ) -> Result<WalkOutcome, SoftTranslationError> {
        self.walk_and_fill_inner(memory, tlb, root, va, access, mode, true)
    }

    #[expect(clippy::too_many_arguments, reason = "it came so: 1.7c")]
    fn walk_and_fill_inner<M: SoftMmuMemory>(
        &mut self,
        memory: &mut M,
        tlb: &mut SoftTlb,
        root: RootGpa,
        va: GuestVa,
        access: Access,
        mode: CpuAccessMode,
        defer_code_invalidation: bool,
    ) -> Result<WalkOutcome, SoftTranslationError> {
        self.stats.walks += 1;
        if access == Access::Execute {
            self.stats.code_walks += 1;
        }
        let effective_nxe = self.nxe && mode.efer_nxe;
        let effective_mode = mode.with_efer_nxe(effective_nxe);
        let hw_config = HardwareWalkConfig {
            max_phy_addr: self.max_phy_addr,
            nxe: effective_nxe,
            cr0_wp: effective_mode.cr0_wp,
            cr4_smep: effective_mode.cr4_smep,
            cr4_smap: effective_mode.cr4_smap,
            rflags_ac: effective_mode.ac,
            update_ad: true,
        };

        let context = HardwareWalkContext {
            root,
            user: effective_mode.cpl.is_user(),
            config: hw_config,
        };
        let (leaf, frame_gpa, host_page) =
            match resolve_leaf(&HardwareWalker, memory, root, &context, va, access) {
                Ok(ResolvedLeaf::Ram {
                    leaf,
                    frame_gpa,
                    host_page,
                }) => (leaf, frame_gpa, host_page),
                Ok(ResolvedLeaf::Mmio { gpa, leaf }) => {
                    self.stats.mmio_exits += 1;
                    return Ok(WalkOutcome::Mmio { gpa, leaf });
                }
                Err(LeafResolveError::Walk(WalkError::Fault(HardwareFaultClass::NonCanonical))) => {
                    return Err(self.non_canonical_exception(va, access, effective_mode));
                }
                Err(LeafResolveError::Walk(WalkError::Refusal(refusal))) => {
                    self.stats.descriptor_load_errors += 1;
                    return Err(SoftTranslationError::DescriptorLoad { va, refusal });
                }
                Err(LeafResolveError::Walk(WalkError::Fault(
                    HardwareFaultClass::AdCasRetryExhausted { retries },
                ))) => {
                    self.stats.ad_cas_retries_exhausted += 1;
                    return Err(SoftTranslationError::AdCasRetryExhausted { va, retries });
                }
                Err(LeafResolveError::Walk(WalkError::Fault(hw_fault))) => {
                    let pf_class = match hw_fault {
                        HardwareFaultClass::NotPresent => PageFaultClass::NotPresent,
                        HardwareFaultClass::Reserved => PageFaultClass::ReservedBit,
                        HardwareFaultClass::Protection => PageFaultClass::Protection,
                        HardwareFaultClass::Nx => PageFaultClass::NxProtection,
                        HardwareFaultClass::Smep => PageFaultClass::SmepProtection,
                        HardwareFaultClass::Smap => PageFaultClass::SmapProtection,
                        _ => unreachable!(),
                    };
                    self.stats.page_faults += 1;
                    self.stats.cpu_exceptions += 1;
                    let pf = PageFaultInfo::new(va, access, effective_mode, pf_class, None);
                    return Err(SoftTranslationError::CpuException(
                        SoftCpuException::PageFault(pf),
                    ));
                }
                Err(LeafResolveError::UnauthenticatedExtent {
                    stage1_gpa,
                    expected_generation,
                    leaf,
                }) => {
                    return Err(SoftTranslationError::UnauthenticatedExtent {
                        va,
                        stage1_gpa,
                        expected_generation,
                        leaf,
                    });
                }
                Err(LeafResolveError::Placement { frame_gpa, error }) => {
                    return Err(SoftTranslationError::Placement {
                        va,
                        frame_gpa,
                        error,
                    });
                }
            };

        let was_code_page = memory.is_code_page(frame_gpa);
        let mut invalidated_code_page = false;
        // Intel SDM Vol. 3A §4.5 / Table 4-14..19: bit 8 is `G` (Global).
        let is_global = (leaf.descriptor & (1u64 << 8)) != 0;
        let fill = |tlb: &mut SoftTlb, plane: Access| {
            tlb.fill_plane_with_leaf_info(
                plane,
                va,
                effective_mode,
                host_page,
                leaf.size,
                is_global,
            );
        };
        match access {
            Access::Read => {
                fill(tlb, Access::Read);
                self.stats.tlb_fills += 1;
            }
            Access::Write => {
                fill(tlb, Access::Read);
                self.stats.tlb_fills += 1;
                if was_code_page {
                    tlb.flush_write_plane();
                    if !defer_code_invalidation {
                        memory
                            .with_extents_mut(|extents| {
                                extents.on_code_page_write(frame_gpa, &mut [])
                            })
                            .ok_or(SoftTranslationError::CodeGenerationExhausted {
                                va,
                                frame_gpa,
                            })?;
                    }
                    invalidated_code_page = true;
                    self.stats.code_page_invalidations += 1;
                } else {
                    fill(tlb, Access::Write);
                    self.stats.tlb_fills += 1;
                }
            }
            Access::Execute => {
                if was_code_page {
                    let _ = tlb.evict_write_va(va);
                }
                fill(tlb, Access::Execute);
                self.stats.tlb_fills += 1;
            }
        }

        Ok(WalkOutcome::Ram(ResolvedAccess {
            host_addr: host_page.page_base() + va.page_offset(),
            host_page,
            frame_gpa,
            leaf,
            is_user_page: leaf.effective_user,
            code_generation: memory.code_generation(frame_gpa),
            invalidated_code_page,
        }))
    }

    /// Fast-path TLB probe followed by slow-path [`Self::walk_and_fill`] for a single-page access.
    #[expect(clippy::too_many_arguments, reason = "it came so: 1.7c")]
    pub fn probe_or_walk_outcome<M: SoftMmuMemory>(
        &mut self,
        memory: &mut M,
        tlb: &mut SoftTlb,
        root: RootGpa,
        va: GuestVa,
        len: usize,
        access: Access,
        mode: CpuAccessMode,
    ) -> Result<AccessOutcome, SoftTranslationError> {
        let effective_mode = mode.with_efer_nxe(self.nxe && mode.efer_nxe);
        if let Some(host_addr) = tlb.probe(va, len, access, effective_mode) {
            return Ok(AccessOutcome::Ram(host_addr));
        }
        match self.walk_and_fill(memory, tlb, root, va, access, effective_mode)? {
            WalkOutcome::Ram(resolved) => Ok(AccessOutcome::Ram(resolved.host_addr)),
            WalkOutcome::Mmio { gpa, leaf } => Ok(AccessOutcome::Mmio { gpa, leaf }),
        }
    }

    /// Resolve a potentially page-crossing guest memory operand of length `1..=4096` bytes.
    #[expect(clippy::too_many_arguments, reason = "it came so: 1.7c")]
    pub fn resolve_span<M: SoftMmuMemory>(
        &mut self,
        memory: &mut M,
        tlb: &mut SoftTlb,
        root: RootGpa,
        va: GuestVa,
        len: usize,
        access: Access,
        mode: CpuAccessMode,
    ) -> Result<ResolvedSpan, SoftTranslationError> {
        let effective_mode = mode.with_efer_nxe(self.nxe && mode.efer_nxe);
        if !va.crosses_page(len) {
            return match self.probe_or_walk_outcome(
                memory,
                tlb,
                root,
                va,
                len,
                access,
                effective_mode,
            )? {
                AccessOutcome::Ram(host_addr) => Ok(ResolvedSpan::SinglePage { host_addr, len }),
                AccessOutcome::Mmio { gpa, leaf } => Ok(ResolvedSpan::Mmio { va, gpa, len, leaf }),
            };
        }

        let _ = tlb.probe(va, len, access, effective_mode);
        self.stats.page_crossing_accesses += 1;
        if !va.is_canonical_48bit() {
            return Err(self.non_canonical_exception(va, access, effective_mode));
        }

        let first_len = (PAGE_SIZE_4K as usize) - va.page_offset();
        let second_len = len.saturating_sub(first_len);
        let second_va = match va.checked_add(first_len as u64) {
            Some(next) if next.is_canonical_48bit() => next,
            Some(non_canon) => {
                return Err(self.non_canonical_exception(non_canon, access, effective_mode));
            }
            None => return Err(self.non_canonical_exception(va, access, effective_mode)),
        };

        let first_host_addr =
            match self.walk_and_fill(memory, tlb, root, va, access, effective_mode)? {
                WalkOutcome::Ram(r) => r.host_addr,
                WalkOutcome::Mmio { gpa, leaf } => {
                    return Ok(ResolvedSpan::Mmio {
                        va,
                        gpa,
                        len: first_len,
                        leaf,
                    });
                }
            };
        let second_host_addr =
            match self.walk_and_fill(memory, tlb, root, second_va, access, effective_mode)? {
                WalkOutcome::Ram(r) => r.host_addr,
                WalkOutcome::Mmio { gpa, leaf } => {
                    return Ok(ResolvedSpan::Mmio {
                        va: second_va,
                        gpa,
                        len: second_len,
                        leaf,
                    });
                }
            };
        Ok(ResolvedSpan::Straddling {
            first_host_addr,
            first_len,
            second_host_addr,
            second_len,
        })
    }

    /// [`Self::probe_or_walk_outcome`] for a CPU that may be parked. It enters `memory`'s inventory for
    /// the lookup, and serves first what it owes. A foreign or terminal inventory refuses it.
    #[expect(clippy::too_many_arguments, reason = "it came so: 1.7c")]
    pub fn probe_or_walk_seated<M: SoftMmuMemory>(
        &mut self,
        memory: &mut M,
        vcpu: &mut SoftVcpu,
        root: RootGpa,
        va: GuestVa,
        len: usize,
        access: Access,
        mode: CpuAccessMode,
    ) -> Result<AccessOutcome, SoftTranslationError> {
        let refused = |error| SoftTranslationError::Admission { va, error };
        let mut admitted = memory.with_extents(|e| vcpu.admit(e)).map_err(refused)?;
        // SAFETY: the walk fills it in place, and `admit` has checked whose it is.
        let tlb = unsafe { admitted.tlb_mut() }.ok_or(refused(SoftAdmitError::Terminal))?;
        self.probe_or_walk_outcome(memory, tlb, root, va, len, access, mode)
    }
}
