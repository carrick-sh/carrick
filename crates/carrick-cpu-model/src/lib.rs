//! The CPU that every x86-64 guest sees, on KVM and on the soft CPU alike.
//!
//! Programs and their libraries choose code by what `CPUID` says. One pinned answer makes them
//! choose the same on every host: x86-64-v3, and AES where the host has it. Anything newer stays
//! hidden, such as AVX-512, whose state the kernel doesn't save.
//!
//! The table never leaves out what the ABI promises to every x86-64 program, whatever the soft CPU can't do yet. The
//! loader compares the two, and starts nothing if one bit is missing.
//!
//! Sources: Intel's Software Developer's Manual, volume 2A, `CPUID`. AMD's Architecture
//! Programmer's Manual, volume 3, appendix E. The levels are in the System V ABI for AMD64, 3.1.2.
#![no_std]

#[cfg(carrick_planted)]
pub mod mistakes;

use carrick_wire::{Cursor, wrong};
use core::num::NonZeroU32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}
/// One answer. Without an `index`, it is the same for all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub function: u32,
    pub index: Option<u32>,
    pub regs: Regs,
}
/// The host's CPU has no such thing, and we need it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lacks(pub &'static str);

#[derive(Clone, Copy)]
enum Reg {
    B,
    C,
    D,
}
use Reg::*;
/// What the host must have, and the guest is shown: (function, register, bit, name).
const NEEDED: &[(u32, Reg, u32, &str)] = &[
    (1, C, 0, "SSE3"),
    (1, C, 9, "SSSE3"),
    (1, C, 12, "FMA"),
    (1, C, 13, "CMPXCHG16B"),
    (1, C, 19, "SSE4.1"),
    (1, C, 20, "SSE4.2"),
    (1, C, 22, "MOVBE"),
    (1, C, 23, "POPCNT"),
    (1, C, 26, "XSAVE"),
    (1, C, 28, "AVX"),
    (1, C, 29, "F16C"),
    (1, D, 0, "FPU"),
    (1, D, 2, "DE"),
    (1, D, 3, "PSE"),
    (1, D, 4, "TSC"),
    (1, D, 5, "MSR"),
    (1, D, 6, "PAE"),
    (1, D, 8, "CMPXCHG8B"),
    (1, D, 13, "PGE"),
    (1, D, 15, "CMOV"),
    (1, D, 16, "PAT"),
    (1, D, 19, "CLFLUSH"),
    (1, D, 23, "MMX"),
    (1, D, 24, "FXSR"),
    (1, D, 25, "SSE"),
    (1, D, 26, "SSE2"),
    (7, B, 0, "FSGSBASE"),
    (7, B, 3, "BMI1"),
    (7, B, 5, "AVX2"),
    (7, B, 7, "SMEP"),
    (7, B, 8, "BMI2"),
    (7, B, 20, "SMAP"),
    (0x8000_0001, C, 0, "LAHF"),
    (0x8000_0001, C, 5, "LZCNT"),
    (0x8000_0001, D, 11, "SYSCALL"),
    (0x8000_0001, D, 20, "NX"),
    (0x8000_0001, D, 26, "1 GiB pages"),
    (0x8000_0001, D, 29, "LM"),
];
/// Shown if the host has them: PCLMULQDQ and AES.
const OPTIONAL: u32 = 1 << 1 | 1 << 25;
/// Shown if the host has it, in function 7: UMIP. Programs then can't read where the kernel's tables are, once the
/// kernel has switched it on.
const UMIP: u32 = 1 << 2;
/// Shown always. The local APIC brings x2APIC and the deadline timer, so the backend answers for
/// them. The kernel turns OSXSAVE on before it runs a program.
const ALWAYS_C: u32 = 1 << 21 | 1 << 24 | 1 << 27;
const APIC: u32 = 1 << 9;
/// The rate of the TSC never changes, if the host says so. If it doesn't, a machine runs there all the same, because many virtual
/// machines hide this and work well. `docs/linux.md` says what a program may see then.
const INVARIANT_TSC: u32 = 1 << 8;

fn needed(function: u32, regs: Regs) -> Regs {
    let mut shown = regs;
    for &(_, reg, bit, _) in NEEDED.iter().filter(|row| row.0 == function) {
        *match reg {
            B => &mut shown.ebx,
            C => &mut shown.ecx,
            D => &mut shown.edx,
        } |= 1 << bit;
    }
    shown
}

/// x87, SSE and AVX: all the state that the kernel saves for a program.
const XCR0: u32 = 7;
/// Where AVX's part lies in it, and how long it is.
const AVX: (u32, u32) = (576, 256);
/// The last ordinary function. It answers zero, and so does every one past it, because the CPU
/// answers those like the last.
const LAST: u32 = 0x16;
const LAST_EXTENDED: u32 = 0x8000_0008;
/// Family 6, model 61, stepping 4: a Broadwell, the first with all of the above.
const SIGNATURE: u32 = 0x306d4;

#[derive(Clone, Copy, Debug)]
pub struct CpuModel {
    physical_bits: u32,
    optional: u32,
    umip: u32,
    invariant_tsc: u32,
    tsc_khz: NonZeroU32,
}
impl CpuModel {
    /// `host` says what this host can show a guest, by function and index.
    pub fn new(
        host: impl Fn(u32, u32) -> Option<Regs>,
        tsc_khz: NonZeroU32,
    ) -> Result<CpuModel, Lacks> {
        let get = |function, index| host(function, index).unwrap_or_default();
        for &(function, reg, bit, name) in NEEDED {
            let regs = get(function, 0);
            let have = match reg {
                B => regs.ebx,
                C => regs.ecx,
                D => regs.edx,
            };
            if have & 1 << bit == 0 {
                return Err(Lacks(name));
            }
        }
        let avx = get(0xd, 2);
        if get(0xd, 0).eax & XCR0 != XCR0 || (avx.ebx, avx.eax) != AVX {
            return Err(Lacks("AVX state in its usual place"));
        }
        let widths = get(LAST_EXTENDED, 0).eax;
        if widths >> 8 & 0xff < 48 {
            return Err(Lacks("48-bit virtual addresses"));
        }
        // Four levels of tables reach no further than 48.
        let physical_bits = (widths & 0xff).min(48);
        if physical_bits < 36 {
            return Err(Lacks("36-bit physical addresses"));
        }
        let invariant_tsc = get(0x8000_0007, 0).edx & INVARIANT_TSC;
        if invariant_tsc == 0 && wrong!(AnUnsteadyHostIsRefused) {
            return Err(Lacks("a steady TSC"));
        }
        Ok(CpuModel {
            physical_bits,
            optional: get(1, 0).ecx & OPTIONAL,
            umip: get(7, 0).ecx & UMIP,
            invariant_tsc: if wrong!(EveryCounterIsSteady) {
                INVARIANT_TSC
            } else {
                invariant_tsc
            },
            tsc_khz,
        })
    }
    pub fn physical_bits(&self) -> u32 {
        self.physical_bits
    }
    /// The whole table for one CPU. A function or index that isn't here answers zero.
    pub fn leaves(&self, cpu: u8) -> [Leaf; 11] {
        let regs = |eax, ebx, ecx, edx| Regs { eax, ebx, ecx, edx };
        let leaf = |function, regs| Leaf {
            function,
            index: None,
            regs,
        };
        let indexed = |function, index, regs| Leaf {
            function,
            index: Some(index),
            regs,
        };
        let name = Cursor::new(b"GenuineIntel").take();
        let [ebx, edx, ecx] = name.expect("three numbers");
        const ALL: u32 = AVX.0 + AVX.1;
        let (at, len) = AVX;
        let all = if wrong!(NobodySaysWhatAvxAdds) {
            at
        } else {
            ALL
        };
        let first = regs(
            SIGNATURE,
            // Its APIC's id, and 64-byte cache lines.
            (cpu as u32) << 24 | 8 << 8,
            self.optional | ALWAYS_C,
            APIC,
        );
        [
            leaf(0, regs(LAST, ebx, ecx, edx)),
            leaf(1, needed(1, first)),
            indexed(7, 0, needed(7, regs(0, 0, self.umip, 0))),
            indexed(0xd, 0, regs(XCR0, all, all, 0)),
            indexed(0xd, 2, regs(len, at, 0, 0)),
            // The TSC's rate in Hz: ebx / eax, times ecx.
            indexed(0x15, 0, regs(1, self.tsc_khz.get(), 1000, 0)),
            leaf(LAST, Regs::default()),
            leaf(0x8000_0000, regs(LAST_EXTENDED, 0, 0, 0)),
            leaf(0x8000_0001, needed(0x8000_0001, Regs::default())),
            leaf(0x8000_0007, regs(0, 0, 0, self.invariant_tsc)),
            leaf(LAST_EXTENDED, regs(self.physical_bits | 48 << 8, 0, 0, 0)),
        ]
    }
}
