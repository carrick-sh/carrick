//! Guest CPUID view trait and architectural profiles for `carrick-soft-x86`.
//!
//! Host `CPUID` never leaks into translated blocks: `SoftCpu` routes every `0F A2`
//! (`CPUID`) exit and feature-gated instruction check (`MOV CR4`, `WRMSR`, `XSETBV`,
//! `CLAC`/`STAC`) through [`CpuidAuthority`].

pub use carrick_cpu_model::Regs as CpuidRegs;
use carrick_cpu_model::{CpuModel, Leaf};
use std::num::NonZeroU32;

/// The rate of the TSC, if nobody says another.
pub const DEFAULT_TSC_HZ: u64 = 2_000_000_000;

/// What `carrick-cpu-model` shows every guest, as one CPU answers it.
///
/// It shows all that the model has, whatever this host has. The engine does most of it itself, and asks the
/// host for the rest when the view is installed.
#[derive(Clone, Copy, Debug)]
pub struct GuestCpuidView {
    tsc_khz: NonZeroU32,
    physical_bits: u32,
    cpu: u8,
    leaves: [Leaf; 11],
}

impl GuestCpuidView {
    fn new(tsc_khz: NonZeroU32, physical_bits: u32, cpu: u8) -> Self {
        let regs = |eax, ebx| CpuidRegs {
            eax,
            ebx,
            ..CpuidRegs::default()
        };
        let all = CpuidRegs {
            eax: !0,
            ebx: !0,
            ecx: !0,
            edx: !0,
        };
        let host = |function, index| {
            Some(match (function, index) {
                (0xd, 0) => regs(7, 0),
                (0xd, 2) => regs(256, 576),
                (0x8000_0008, _) => regs(physical_bits | 48 << 8, 0),
                _ => all,
            })
        };
        let model = CpuModel::new(host, tsc_khz).expect("this host has everything");
        Self {
            tsc_khz,
            physical_bits,
            cpu,
            leaves: model.leaves(cpu),
        }
    }

    #[must_use]
    pub fn with_apic_id(self, cpu: u8) -> Self {
        Self::new(self.tsc_khz, self.physical_bits, cpu)
    }

    /// # Panics
    /// If it isn't between 36 and 48.
    #[must_use]
    pub fn with_max_phy_addr(self, physical_bits: u32) -> Self {
        assert!((36..=48).contains(&physical_bits), "no such width");
        Self::new(self.tsc_khz, physical_bits, self.cpu)
    }

    /// # Panics
    /// If `CPUID` can't say this rate: it has whole kHz, in 32 bits, and not 0.
    #[must_use]
    pub fn with_tsc_hz(self, hz: u64) -> Self {
        let khz = u32::try_from(hz / 1000).ok().and_then(NonZeroU32::new);
        Self::new(khz.expect("a rate in kHz"), self.physical_bits, self.cpu)
    }
}

impl Default for GuestCpuidView {
    fn default() -> Self {
        Self::new(const { NonZeroU32::new(2_000_000).unwrap() }, 48, 0)
    }
}

/// Authority supplying the guest-visible `CPUID` topology and feature set for a [`crate::SoftCpu`].
pub trait CpuidAuthority: Send + Sync {
    /// Query `(leaf, subleaf)` (`EAX = leaf`, `ECX = subleaf`).
    fn cpuid(&self, leaf: u32, subleaf: u32) -> CpuidRegs;

    /// Whether `CPUID.01H:ECX.OSXSAVE[bit 27]` should dynamically mirror `CR4.OSXSAVE`
    /// when `CPUID.01H:ECX.XSAVE[bit 26]` is set (Intel SDM Vol. 2A `CPUID`).
    ///
    /// Every CPU does so. A test that wants its own numbers back says no.
    fn mirrors_osxsave(&self) -> bool;
}

/// What the engine reads out of the table.
impl dyn CpuidAuthority + '_ {
    /// Guest physical address width (`CPUID.80000008H:EAX[7:0]`), defaulting to 48 bits
    /// when the view leaves `0x8000_0008` unpopulated.
    pub fn max_phy_addr(&self) -> u8 {
        let raw = (self.cpuid(0x8000_0008, 0).eax & 0xff) as u8;
        if raw == 0 { 48 } else { raw.clamp(32, 52) }
    }

    /// `CPUID.(EAX=07H,ECX=0H):EBX.SMEP[bit 7]`.
    pub fn supports_smep(&self) -> bool {
        (self.cpuid(7, 0).ebx & (1 << 7)) != 0
    }

    /// `CPUID.(EAX=07H,ECX=0H):EBX.SMAP[bit 20]`.
    pub fn supports_smap(&self) -> bool {
        (self.cpuid(7, 0).ebx & (1 << 20)) != 0
    }

    /// `CPUID.(EAX=07H,ECX=0H):ECX.UMIP[bit 2]`.
    pub fn supports_umip(&self) -> bool {
        (self.cpuid(7, 0).ecx & (1 << 2)) != 0
    }

    /// `CPUID.(EAX=07H,ECX=0H):EBX.FSGSBASE[bit 0]`.
    pub fn supports_fsgsbase(&self) -> bool {
        (self.cpuid(7, 0).ebx & 1) != 0
    }

    /// `CPUID.01H:ECX.PCID[bit 17]`.
    pub fn supports_pcid(&self) -> bool {
        (self.cpuid(1, 0).ecx & (1 << 17)) != 0
    }

    /// `CPUID.01H:ECX.XSAVE[bit 26]`.
    pub fn supports_xsave(&self) -> bool {
        (self.cpuid(1, 0).ecx & (1 << 26)) != 0
    }

    /// `CPUID.01H:ECX.TSC_Deadline[bit 24]`.
    pub fn supports_tsc_deadline(&self) -> bool {
        (self.cpuid(1, 0).ecx & (1 << 24)) != 0
    }

    /// `CPUID.01H:ECX.x2APIC[bit 21]`.
    pub fn supports_x2apic(&self) -> bool {
        (self.cpuid(1, 0).ecx & (1 << 21)) != 0
    }

    /// `CPUID.01H:EDX.VME[bit 1]`.
    pub fn supports_vme(&self) -> bool {
        (self.cpuid(1, 0).edx & (1 << 1)) != 0
    }

    /// `CPUID.80000001H:EDX.NX[bit 20]`.
    pub fn supports_nxe(&self) -> bool {
        (self.cpuid(0x8000_0001, 0).edx & (1 << 20)) != 0
    }

    /// Nominal guest TSC frequency in Hz derived from `CPUID.15H` (`ECX * EBX / EAX`),
    /// defaulting to `DEFAULT_TSC_HZ` (2 GHz) when leaf `0x15` is unpopulated.
    pub fn tsc_hz(&self) -> u64 {
        if self.cpuid(0, 0).eax >= 0x15 {
            let l15 = self.cpuid(0x15, 0);
            if l15.eax != 0 && l15.ebx != 0 && l15.ecx != 0 {
                let hz = u128::from(l15.ecx).strict_mul(l15.ebx.into());
                let hz = hz.strict_div(l15.eax.into());
                if let Ok(hz64) = u64::try_from(hz)
                    && hz64 != 0
                {
                    return hz64;
                }
            }
        }
        DEFAULT_TSC_HZ
    }

    /// Supported `XCR0` component bitmap from `CPUID.(EAX=0DH,ECX=0H):EDX:EAX`.
    pub fn supported_xcr0_mask(&self) -> u64 {
        let leaf = self.cpuid(0x0d, 0);
        (u64::from(leaf.edx) << 32) | u64::from(leaf.eax)
    }

    /// Initial 8-bit xAPIC ID advertised in `CPUID.01H:EBX[31:24]`.
    pub fn apic_id(&self) -> u8 {
        (self.cpuid(1, 0).ebx >> 24) as u8
    }
}

impl CpuidAuthority for GuestCpuidView {
    fn cpuid(&self, leaf: u32, subleaf: u32) -> CpuidRegs {
        // One without an index answers the same for all of them. Whoever isn't there answers 0.
        let asked = |l: &&Leaf| l.function == leaf && l.index.is_none_or(|index| index == subleaf);
        self.leaves
            .iter()
            .find(asked)
            .map_or_else(CpuidRegs::default, |l| l.regs)
    }
    fn mirrors_osxsave(&self) -> bool {
        true
    }
}
