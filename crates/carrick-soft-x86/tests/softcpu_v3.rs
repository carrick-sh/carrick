//! x86-64-v3 instruction witnesses through the production block entry (#1439).
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![expect(
    clippy::disallowed_methods,
    clippy::little_endian_bytes,
    clippy::wildcard_enum_match_arm,
    reason = "imported from main at 0dca8939e7: 1.7c"
)]
use carrick_soft_x86::{
    ExtentRecord, ExtentTable, FrameGpa, LinearPlacement, MmioHoles, OwnerGeneration, RootGpa,
    SoftCpu, SoftCpuExit, SoftMmuMemory, reg,
};
use iced_x86::{Code, Encoder, Instruction, MemoryOperand, Register};
use std::sync::atomic::{AtomicU64, Ordering};

/// Counts this thread's heap allocations, so a witness can bound what one
/// guest instruction costs the host allocator (#3920).
struct CountingAlloc;
thread_local! {
    static THREAD_ALLOCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
// SAFETY: forwards every call to the system allocator unchanged.
unsafe impl std::alloc::GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        let _ = THREAD_ALLOCS.try_with(|n| n.set(n.get() + 1));
        // SAFETY: the caller's layout contract is the system allocator's.
        unsafe { std::alloc::System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        // SAFETY: `ptr` came from `alloc` above with this layout.
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn thread_allocs() -> u64 {
    THREAD_ALLOCS.with(std::cell::Cell::get)
}

// Four-level identity map for a single executable/data page. As in level0,
// AtomicU64 backing supplies aligned storage for architectural page entries.
struct Memory {
    _backing: Vec<AtomicU64>,
    base: usize,
    placement: LinearPlacement,
    extents: ExtentTable,
}
impl Memory {
    fn new() -> Self {
        let backing: Vec<_> = (0..(0x7000 / 8)).map(|_| AtomicU64::new(0)).collect();
        let base = (backing.as_ptr() as usize + 4095) & !4095;
        // SAFETY: allocation has alignment padding and owns all six mapped pages.
        let placement = unsafe { LinearPlacement::new(base, 0x6000, MmioHoles::empty()) }.unwrap();
        let mut extents = ExtentTable::new();
        assert!(extents.install(ExtentRecord::new(
            FrameGpa::new(0),
            0x6000,
            OwnerGeneration::FIRST
        )));
        extents.set_root_generation(
            RootGpa::page_aligned(FrameGpa::new(0)).unwrap(),
            OwnerGeneration::FIRST,
        );
        let mem = Self {
            _backing: backing,
            base,
            placement,
            extents,
        };
        for (offset, entry) in [
            (0, 0x1007),
            (0x1000, 0x2007),
            (0x2000, 0x3007),
            (0x3020, 0x4007),
        ] {
            // SAFETY: aligned entry lies in the owned page-table allocation.
            unsafe { &*((base + offset) as *const AtomicU64) }.store(entry, Ordering::Relaxed);
        }
        mem
    }
    fn write(&mut self, offset: usize, data: &[u8]) {
        assert!(offset + data.len() <= 4096);
        carrick_soft::write_host_bytes(
            self,
            FrameGpa::new(0x4000 + offset as u64),
            OwnerGeneration::FIRST,
            data,
        )
        .unwrap();
    }
    fn read(&self, offset: usize) -> [u8; 16] {
        assert!(offset + 16 <= 4096);
        let mut out = [0u8; 16];
        // SAFETY: the data page lies inside the owned, live backing allocation;
        // execution is synchronous, so no guest store races this read.
        unsafe {
            std::ptr::copy_nonoverlapping(
                (self.base + 0x4000 + offset) as *const u8,
                out.as_mut_ptr(),
                16,
            );
        }
        out
    }
}
// SAFETY: owned initialized aligned storage remains alive and stationary;
// execution and direct writes are synchronous with no concurrent references.
unsafe impl SoftMmuMemory for Memory {
    fn with_placement<R>(&self, f: impl FnOnce(&LinearPlacement) -> R) -> R {
        f(&self.placement)
    }
    fn with_extents<R>(&self, f: impl FnOnce(&ExtentTable) -> R) -> R {
        f(&self.extents)
    }
    fn with_extents_mut<R>(&mut self, f: impl FnOnce(&mut ExtentTable) -> R) -> R {
        f(&mut self.extents)
    }
    fn is_seat_member(&self, seat: &carrick_soft_x86::SoftVcpuSeat) -> bool {
        self.extents.is_member(seat)
    }
}
fn fixture() -> (SoftCpu, Memory) {
    assert!(
        std::is_x86_feature_detected!("avx2"),
        "v3 witness requires native AVX2"
    );
    assert!(
        std::is_x86_feature_detected!("fma"),
        "v3 witness requires native FMA"
    );
    assert!(
        std::is_x86_feature_detected!("f16c"),
        "v3 witness requires native F16C"
    );
    assert!(
        std::is_x86_feature_detected!("aes"),
        "crypto witness requires native AES"
    );
    assert!(
        std::is_x86_feature_detected!("pclmulqdq"),
        "crypto witness requires native PCLMULQDQ"
    );
    assert!(std::is_x86_feature_detected!("bmi1"));
    assert!(std::is_x86_feature_detected!("bmi2"));
    assert!(std::is_x86_feature_detected!("lzcnt"));
    assert!(std::is_x86_feature_detected!("movbe"));
    let mem = Memory::new();
    let mut cpu = SoftCpu::with_cpuid_view(
        &mem.extents,
        Box::new(carrick_soft_x86::GuestCpuidView::default()),
    )
    .unwrap();
    cpu.context_mut().xcr0 = 7;
    (cpu, mem)
}
fn execute(cpu: &mut SoftCpu, mem: &mut Memory, insn: Instruction) -> SoftCpuExit {
    let mut encoder = Encoder::new(64);
    encoder.encode(&insn, 0x4000).unwrap();
    let mut bytes = encoder.take_buffer();
    bytes.extend_from_slice(&[0xeb, 0]);
    mem.write(0, &bytes);
    cpu.context_mut().rip = 0x4000;
    cpu.step_block(mem).unwrap()
}
fn run(cpu: &mut SoftCpu, mem: &mut Memory, insn: Instruction) {
    assert!(
        matches!(execute(cpu, mem, insn), SoftCpuExit::Continue { .. }),
        "{:?}",
        insn.code()
    );
}
fn mxcsr(cpu: &mut SoftCpu, value: u32) {
    cpu.context_mut().fxsave.0[24..28].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn bmi1_results_and_defined_flags() {
    let (mut cpu, mut mem) = fixture();
    for (code, input, expected, flags) in [
        (Code::VEX_Blsi_r64_rm64, 0u64, 0u64, 0x40u64),
        (Code::VEX_Blsi_r64_rm64, 0x58, 8, 1),
        (Code::VEX_Blsmsk_r64_rm64, 0, u64::MAX, 0x81),
        (Code::VEX_Blsr_r64_rm64, 0, 0, 0x41),
        (Code::VEX_Blsr_r64_rm64, 0x58, 0x50, 0),
        (Code::Tzcnt_r64_rm64, 0, 64, 1),
        (Code::Tzcnt_r64_rm64, 1, 0, 0x40),
        (Code::Lzcnt_r64_rm64, 0, 64, 1),
        (Code::Lzcnt_r64_rm64, 1 << 63, 0, 0x40),
    ] {
        cpu.context_mut().gpr[reg::RCX] = input;
        cpu.context_mut().rflags = 0xad7;
        run(
            &mut cpu,
            &mut mem,
            Instruction::with2(code, Register::RAX, Register::RCX).unwrap(),
        );
        assert_eq!(cpu.context().gpr[reg::RAX], expected, "{code:?}");
        let mask = if matches!(code, Code::Tzcnt_r64_rm64 | Code::Lzcnt_r64_rm64) {
            0x41
        } else {
            0x8c1
        };
        assert_eq!(cpu.context().rflags & mask, flags, "{code:?}");
    }
    for (code, a, b, expected) in [
        (Code::VEX_Andn_r64_r64_rm64, 0xf0, 0xff, 0xf),
        (Code::VEX_Bextr_r64_rm64_r64, 0xabcd, 0x0804, 0xbc),
    ] {
        cpu.context_mut().gpr[reg::RCX] = a;
        cpu.context_mut().gpr[reg::RDX] = b;
        run(
            &mut cpu,
            &mut mem,
            Instruction::with3(code, Register::RAX, Register::RCX, Register::RDX).unwrap(),
        );
        assert_eq!(cpu.context().gpr[reg::RAX], expected, "{code:?}");
        assert_eq!(cpu.context().rflags & 0x841, 0, "{code:?}");
    }
}
#[test]
fn bmi2_results_and_flag_preservation() {
    let (mut cpu, mut mem) = fixture();
    for (code, a, b, expected) in [
        (Code::VEX_Pdep_r64_r64_rm64, 0xb, 0x55, 0x45),
        (Code::VEX_Pext_r64_r64_rm64, 0x45, 0x55, 0xb),
        (Code::VEX_Shlx_r64_rm64_r64, 3, 4, 48),
        (Code::VEX_Shrx_r64_rm64_r64, 0x80, 4, 8),
        (
            Code::VEX_Sarx_r64_rm64_r64,
            0xfffffffffffffff0,
            2,
            0xfffffffffffffffc,
        ),
    ] {
        cpu.context_mut().gpr[reg::RCX] = a;
        cpu.context_mut().gpr[reg::RDX] = b;
        cpu.context_mut().rflags = 0xad7;
        run(
            &mut cpu,
            &mut mem,
            Instruction::with3(code, Register::RAX, Register::RCX, Register::RDX).unwrap(),
        );
        assert_eq!(cpu.context().gpr[reg::RAX], expected, "{code:?}");
        assert_eq!(cpu.context().rflags & 0x8d5, 0x8d5, "{code:?}");
    }
    cpu.context_mut().gpr[reg::RCX] = 0x1234;
    cpu.context_mut().gpr[reg::RDX] = 8;
    run(
        &mut cpu,
        &mut mem,
        Instruction::with3(
            Code::VEX_Bzhi_r64_rm64_r64,
            Register::RAX,
            Register::RCX,
            Register::RDX,
        )
        .unwrap(),
    );
    assert_eq!(cpu.context().gpr[reg::RAX], 0x34);
    assert_eq!(cpu.context().rflags & 0x8c1, 0);
    cpu.context_mut().gpr[reg::RCX] = u64::MAX;
    cpu.context_mut().gpr[reg::RDX] = 2;
    run(
        &mut cpu,
        &mut mem,
        Instruction::with3(
            Code::VEX_Mulx_r64_r64_rm64,
            Register::RAX,
            Register::RBX,
            Register::RCX,
        )
        .unwrap(),
    );
    assert_eq!(cpu.context().gpr[reg::RAX], 1);
    assert_eq!(cpu.context().gpr[reg::RBX], u64::MAX - 1);
    cpu.context_mut().gpr[reg::RCX] = 0x1234;
    run(
        &mut cpu,
        &mut mem,
        Instruction::with3(
            Code::VEX_Rorx_r64_rm64_imm8,
            Register::RAX,
            Register::RCX,
            8u32,
        )
        .unwrap(),
    );
    assert_eq!(cpu.context().gpr[reg::RAX], 0x3400000000000012);
}
#[test]
fn movbe_load_and_store() {
    let (mut cpu, mut mem) = fixture();
    mem.write(0x800, &0x0123456789abcdefu64.to_le_bytes());
    cpu.context_mut().gpr[reg::RDI] = 0x4800;
    run(
        &mut cpu,
        &mut mem,
        Instruction::with2(
            Code::Movbe_r64_m64,
            Register::RAX,
            MemoryOperand::with_base(Register::RDI),
        )
        .unwrap(),
    );
    assert_eq!(cpu.context().gpr[reg::RAX], 0xefcdab8967452301);
    run(
        &mut cpu,
        &mut mem,
        Instruction::with2(
            Code::Movbe_m64_r64,
            MemoryOperand::with_base(Register::RDI),
            Register::RAX,
        )
        .unwrap(),
    );
    run(
        &mut cpu,
        &mut mem,
        Instruction::with2(
            Code::Mov_r64_rm64,
            Register::RBX,
            MemoryOperand::with_base(Register::RDI),
        )
        .unwrap(),
    );
    assert_eq!(cpu.context().gpr[reg::RBX], 0x0123456789abcdef);
}
#[test]
fn fma_fuses_and_respects_guest_rounding() {
    let (mut cpu, mut mem) = fixture();
    // (1+2^-23)*(1-2^-23)-1 = -2^-46, lost by separate multiply/add.
    cpu.context_mut().write_xmm(0, u128::from(0x3f800001u32));
    cpu.context_mut()
        .write_xmm(1, u128::from((-1f32).to_bits()));
    cpu.context_mut().write_xmm(2, u128::from(0x3f7ffffeu32));
    run(
        &mut cpu,
        &mut mem,
        Instruction::with3(
            Code::VEX_Vfmadd132ss_xmm_xmm_xmmm32,
            Register::XMM0,
            Register::XMM1,
            Register::XMM2,
        )
        .unwrap(),
    );
    assert_eq!(
        cpu.context().read_xmm(0) as u32,
        (-2f32.powi(-46)).to_bits()
    );
    for (mode, expected) in [
        (0, 0x3f800000),
        (1, 0x3f800000),
        (2, 0x3f800001),
        (3, 0x3f800000),
    ] {
        mxcsr(&mut cpu, 0x1f80 | (mode << 13));
        cpu.context_mut().write_xmm(0, u128::from(1f32.to_bits()));
        cpu.context_mut()
            .write_xmm(1, u128::from(2f32.powi(-24).to_bits()));
        cpu.context_mut().write_xmm(2, u128::from(1f32.to_bits()));
        run(
            &mut cpu,
            &mut mem,
            Instruction::with3(
                Code::VEX_Vfmadd132ss_xmm_xmm_xmmm32,
                Register::XMM0,
                Register::XMM1,
                Register::XMM2,
            )
            .unwrap(),
        );
        assert_eq!(
            cpu.context().read_xmm(0) as u32,
            expected,
            "rounding {mode}"
        );
    }
}
#[test]
fn f16c_immediate_and_mxcsr_rounding() {
    let (mut cpu, mut mem) = fixture();
    for (mode, expected) in [(0, 0x3c00), (1, 0x3c00), (2, 0x3c01), (3, 0x3c00)] {
        for immediate in [mode, 4] {
            // Deliberately disagree: imm8[2]=0 must ignore MXCSR.RC.
            let csr_mode = if immediate == 4 { mode } else { (mode + 2) % 4 };
            mxcsr(&mut cpu, 0x1f80 | (csr_mode << 13));
            cpu.context_mut()
                .write_xmm(1, u128::from((1f32 + 2f32.powi(-11)).to_bits()));
            run(
                &mut cpu,
                &mut mem,
                Instruction::with3(
                    Code::VEX_Vcvtps2ph_xmmm64_xmm_imm8,
                    Register::XMM0,
                    Register::XMM1,
                    immediate,
                )
                .unwrap(),
            );
            assert_eq!(cpu.context().read_xmm(0) as u16, expected);
        }
    }
    cpu.context_mut().write_xmm(1, 0x3c00);
    run(
        &mut cpu,
        &mut mem,
        Instruction::with2(
            Code::VEX_Vcvtph2ps_xmm_xmmm64,
            Register::XMM0,
            Register::XMM1,
        )
        .unwrap(),
    );
    assert_eq!(cpu.context().read_xmm(0) as u32, 1f32.to_bits());
}

fn hex(s: &str) -> u128 {
    let bytes: Vec<_> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    u128::from_le_bytes(bytes.try_into().unwrap())
}
#[test]
fn aes_fips197_encrypt_decrypt_legacy_and_vex() {
    // FIPS 197 Appendix B/C AES-128 key schedule and known-answer block.
    let keys = [
        "000102030405060708090a0b0c0d0e0f",
        "d6aa74fdd2af72fadaa678f1d6ab76fe",
        "b692cf0b643dbdf1be9bc5006830b3fe",
        "b6ff744ed2c2c9bf6c590cbf0469bf41",
        "47f7f7bc95353e03f96c32bcfd058dfd",
        "3caaa3e8a99f9deb50f3af57adf622aa",
        "5e390f7df7a69296a7553dc10aa31f6b",
        "14f9701ae35fe28c440adf4d4ea9c026",
        "47438735a41c65b9e016baf4aebf7ad2",
        "549932d1f08557681093ed9cbe2c974e",
        "13111d7fe3944a17f307a78b4d2b30c5",
    ]
    .map(hex);
    let plaintext = hex("00112233445566778899aabbccddeeff");
    let ciphertext = hex("69c4e0d86a7b0430d8cdb78070b4c55a");
    for vex in [false, true] {
        let (mut cpu, mut mem) = fixture();
        cpu.context_mut().write_xmm(0, plaintext ^ keys[0]);
        cpu.context_mut().ymm_hi128.fill(0x71);
        for (round, key) in keys.iter().enumerate().skip(1) {
            cpu.context_mut().write_xmm(1, *key);
            let insn = if vex {
                Instruction::with3(
                    if round == 10 {
                        Code::VEX_Vaesenclast_xmm_xmm_xmmm128
                    } else {
                        Code::VEX_Vaesenc_xmm_xmm_xmmm128
                    },
                    Register::XMM0,
                    Register::XMM0,
                    Register::XMM1,
                )
            } else {
                Instruction::with2(
                    if round == 10 {
                        Code::Aesenclast_xmm_xmmm128
                    } else {
                        Code::Aesenc_xmm_xmmm128
                    },
                    Register::XMM0,
                    Register::XMM1,
                )
            }
            .unwrap();
            run(&mut cpu, &mut mem, insn);
        }
        assert_eq!(cpu.context().read_xmm(0), ciphertext, "vex={vex}");
        assert_eq!(
            &cpu.context().ymm_hi128[..16],
            &[if vex { 0 } else { 0x71 }; 16]
        );
        cpu.context_mut().write_xmm(0, ciphertext ^ keys[10]);
        for round in (0..10).rev() {
            cpu.context_mut().write_xmm(1, keys[round]);
            if round != 0 {
                run(
                    &mut cpu,
                    &mut mem,
                    Instruction::with2(
                        if vex {
                            Code::VEX_Vaesimc_xmm_xmmm128
                        } else {
                            Code::Aesimc_xmm_xmmm128
                        },
                        Register::XMM1,
                        Register::XMM1,
                    )
                    .unwrap(),
                );
            }
            let insn = if vex {
                Instruction::with3(
                    if round == 0 {
                        Code::VEX_Vaesdeclast_xmm_xmm_xmmm128
                    } else {
                        Code::VEX_Vaesdec_xmm_xmm_xmmm128
                    },
                    Register::XMM0,
                    Register::XMM0,
                    Register::XMM1,
                )
            } else {
                Instruction::with2(
                    if round == 0 {
                        Code::Aesdeclast_xmm_xmmm128
                    } else {
                        Code::Aesdec_xmm_xmmm128
                    },
                    Register::XMM0,
                    Register::XMM1,
                )
            }
            .unwrap();
            run(&mut cpu, &mut mem, insn);
        }
        assert_eq!(cpu.context().read_xmm(0), plaintext);
        cpu.context_mut().write_xmm(1, 0);
        run(
            &mut cpu,
            &mut mem,
            Instruction::with3(
                if vex {
                    Code::VEX_Vaeskeygenassist_xmm_xmmm128_imm8
                } else {
                    Code::Aeskeygenassist_xmm_xmmm128_imm8
                },
                Register::XMM0,
                Register::XMM1,
                1u32,
            )
            .unwrap(),
        );
        assert_eq!(
            cpu.context().read_xmm(0),
            hex("63636363626363636363636362636363")
        );
    }
}
#[test]
fn pclmul_known_polynomial_all_lane_selectors() {
    let (mut cpu, mut mem) = fixture();
    for vex in [false, true] {
        for selector in [0u32, 1, 16, 17] {
            let a = [0x8000000000000001u64, 0x123456789abcdef0];
            let b = [3u64, 0xfedcba9876543210];
            let lhs = a[(selector & 1) as usize];
            let rhs = b[((selector >> 4) & 1) as usize];
            let expected = (0..64)
                .filter(|bit| (rhs >> bit) & 1 != 0)
                .fold(0u128, |value, bit| value ^ (u128::from(lhs) << bit));
            cpu.context_mut()
                .write_xmm(0, u128::from(a[0]) | (u128::from(a[1]) << 64));
            cpu.context_mut()
                .write_xmm(1, u128::from(b[0]) | (u128::from(b[1]) << 64));
            let insn = if vex {
                Instruction::with4(
                    Code::VEX_Vpclmulqdq_xmm_xmm_xmmm128_imm8,
                    Register::XMM0,
                    Register::XMM0,
                    Register::XMM1,
                    selector,
                )
            } else {
                Instruction::with3(
                    Code::Pclmulqdq_xmm_xmmm128_imm8,
                    Register::XMM0,
                    Register::XMM1,
                    selector,
                )
            }
            .unwrap();
            run(&mut cpu, &mut mem, insn);
            assert_eq!(
                cpu.context().read_xmm(0),
                expected,
                "vex={vex} selector={selector}"
            );
        }
    }
}

#[test]
fn scalar_extensions_ignore_vector_controls_and_preserve_partial_registers() {
    let (mut cpu, mut mem) = fixture();
    cpu.context_mut().cr0 |= 12;
    cpu.context_mut().cr4 &= !((1 << 18) | (1 << 9));
    cpu.context_mut().xcr0 = 3;
    cpu.context_mut().gpr[reg::RCX] = 0x58;
    run(
        &mut cpu,
        &mut mem,
        Instruction::with2(Code::VEX_Blsi_r64_rm64, Register::RAX, Register::RCX).unwrap(),
    );
    assert_eq!(cpu.context().gpr[reg::RAX], 8);
    cpu.context_mut().gpr[reg::RAX] = 0x123456789abcdef0;
    cpu.context_mut().gpr[reg::RCX] = 1;
    run(
        &mut cpu,
        &mut mem,
        Instruction::with2(Code::Lzcnt_r16_rm16, Register::AX, Register::CX).unwrap(),
    );
    assert_eq!(cpu.context().gpr[reg::RAX], 0x123456789abc000f);
    mem.write(0x800, &[0x12, 0x34]);
    cpu.context_mut().gpr[reg::RDI] = 0x4800;
    run(
        &mut cpu,
        &mut mem,
        Instruction::with2(
            Code::Movbe_r16_m16,
            Register::AX,
            MemoryOperand::with_base(Register::RDI),
        )
        .unwrap(),
    );
    assert_eq!(cpu.context().gpr[reg::RAX], 0x123456789abc1234);
    cpu.context_mut().gpr[reg::RCX] = u64::MAX;
    cpu.context_mut().gpr[reg::RDX] = 2;
    run(
        &mut cpu,
        &mut mem,
        Instruction::with3(
            Code::VEX_Mulx_r64_r64_rm64,
            Register::RAX,
            Register::RAX,
            Register::RCX,
        )
        .unwrap(),
    );
    assert_eq!(
        cpu.context().gpr[reg::RAX],
        1,
        "aliased MULX keeps high product"
    );
}
#[test]
fn f16c_suppresses_alignment_check_for_unaligned_m64() {
    let (mut cpu, mut mem) = fixture();
    cpu.context_mut().cr0 |= 1 << 18;
    cpu.context_mut().rflags |= 1 << 18;
    mem.write(0x801, &0x3c00u64.to_le_bytes());
    cpu.context_mut().gpr[reg::RDI] = 0x4801;
    run(
        &mut cpu,
        &mut mem,
        Instruction::with2(
            Code::VEX_Vcvtph2ps_xmm_xmmm64,
            Register::XMM0,
            MemoryOperand::with_base(Register::RDI),
        )
        .unwrap(),
    );
    assert_eq!(cpu.context().read_xmm(0) as u32, 1f32.to_bits());
    run(
        &mut cpu,
        &mut mem,
        Instruction::with3(
            Code::VEX_Vcvtps2ph_xmmm64_xmm_imm8,
            MemoryOperand::with_base(Register::RDI),
            Register::XMM0,
            0u32,
        )
        .unwrap(),
    );
}
#[test]
fn legacy_crypto_control_and_alignment_faults_are_atomic() {
    use carrick_soft_x86::X86Exception;
    for code in [
        Code::Aesenc_xmm_xmmm128,
        Code::Aesdec_xmm_xmmm128,
        Code::Aesimc_xmm_xmmm128,
    ] {
        for mode in 0..4 {
            let (mut cpu, mut mem) = fixture();
            cpu.context_mut().write_xmm(0, 0x1234);
            cpu.context_mut().gpr[reg::RDI] = 0x4800;
            let expected = match mode {
                0 => {
                    cpu.context_mut().cr0 |= 4;
                    X86Exception::invalid_opcode(0x4000)
                }
                1 => {
                    cpu.context_mut().cr4 &= !(1 << 9);
                    X86Exception::invalid_opcode(0x4000)
                }
                2 => {
                    cpu.context_mut().cr0 |= 8;
                    X86Exception::device_not_available(0x4000)
                }
                _ => {
                    cpu.context_mut().gpr[reg::RDI] += 1;
                    X86Exception::general_protection(0x4000, 0)
                }
            };
            assert_eq!(
                execute(
                    &mut cpu,
                    &mut mem,
                    Instruction::with2(
                        code,
                        Register::XMM0,
                        MemoryOperand::with_base(Register::RDI)
                    )
                    .unwrap()
                ),
                SoftCpuExit::Exception(expected),
                "{code:?} mode {mode}"
            );
            assert_eq!(cpu.context().read_xmm(0), 0x1234);
        }
    }
}

#[test]
fn fma_all_vex_orders_precisions_and_lane_widths() {
    let (mut cpu, mut mem) = fixture();
    let mut failures = Vec::new();
    let mut population = 0;
    for code in Code::values() {
        let name = format!("{code:?}");
        if !name.starts_with("VEX_Vfm") && !name.starts_with("VEX_Vfnm") {
            continue;
        }
        if !["132", "213", "231"]
            .iter()
            .any(|order| name.contains(order))
        {
            continue;
        }
        let scalar = name.contains("ss_") || name.contains("sd_");
        let double = name.contains("pd_") || name.contains("sd_");
        let wide = name.contains("_ymm_");
        let registers = if wide {
            [Register::YMM0, Register::YMM1, Register::YMM2]
        } else {
            [Register::XMM0, Register::XMM1, Register::XMM2]
        };
        let insn = Instruction::with3(code, registers[0], registers[1], registers[2]).unwrap();
        for (index, value) in [2f64, 3f64, 5f64].into_iter().enumerate() {
            let lane = if double {
                value.to_le_bytes().to_vec()
            } else {
                (value as f32).to_le_bytes().to_vec()
            };
            let bytes: Vec<_> = lane.iter().copied().cycle().take(32).collect();
            cpu.context_mut()
                .write_xmm(index, u128::from_le_bytes(bytes[..16].try_into().unwrap()));
            cpu.context_mut().ymm_hi128[index * 16..index * 16 + 16].copy_from_slice(&bytes[16..]);
        }
        let exit = execute(&mut cpu, &mut mem, insn);
        population += 1;
        if !matches!(exit, SoftCpuExit::Continue { .. }) {
            failures.push(format!("{name}: {exit:?}"));
            continue;
        }
        let (product, addend) = if name.contains("132") {
            (10f64, 3f64)
        } else if name.contains("213") {
            (6f64, 5f64)
        } else {
            (15f64, 2f64)
        };
        let count = if scalar {
            1
        } else {
            (if wide { 32 } else { 16 }) / if double { 8 } else { 4 }
        };
        let mut result = cpu.context().read_xmm(0).to_le_bytes().to_vec();
        result.extend_from_slice(&cpu.context().ymm_hi128[..16]);
        for lane in 0..count {
            let subtract = if name.contains("addsub") {
                lane % 2 == 0
            } else if name.contains("subadd") {
                lane % 2 != 0
            } else {
                name.contains("sub")
            };
            let expected = if name.contains("Vfnm") {
                -product
            } else {
                product
            } + if subtract { -addend } else { addend };
            let actual = if double {
                f64::from_le_bytes(result[lane * 8..lane * 8 + 8].try_into().unwrap())
            } else {
                f64::from(f32::from_le_bytes(
                    result[lane * 4..lane * 4 + 4].try_into().unwrap(),
                ))
            };
            if actual != expected {
                failures.push(format!("{name} lane {lane}: {actual} != {expected}"));
            }
        }
    }
    assert_eq!(population, 96, "all 96 VEX FMA instruction forms");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn bmi32_register_and_memory_forms_zero_extend_and_publish_flags() {
    let (mut cpu, mut mem) = fixture();
    let mut failures = Vec::new();
    // (code, source, control/mask, expected result, defined flag mask/value).
    let rows = [
        (Code::VEX_Blsi_r32_rm32, 0x58u32, 0, 8u32, 0x8c1u64, 1u64),
        (Code::VEX_Blsmsk_r32_rm32, 0x58, 0, 15, 0x8c1, 0),
        (Code::VEX_Blsr_r32_rm32, 0x58, 0, 0x50, 0x8c1, 0),
        (Code::Tzcnt_r32_rm32, 0x58, 0, 3, 0x41, 0),
        (Code::Lzcnt_r32_rm32, 0x58, 0, 25, 0x41, 0),
        (Code::VEX_Bextr_r32_rm32_r32, 0xabcd, 0x0804, 0xbc, 0x841, 0),
        (Code::VEX_Bzhi_r32_rm32_r32, 0x1234, 8, 0x34, 0x8c1, 0),
        (Code::VEX_Shlx_r32_rm32_r32, 3, 4, 48, 0x8d5, 0x8d5),
        (Code::VEX_Shrx_r32_rm32_r32, 0x80, 4, 8, 0x8d5, 0x8d5),
        (
            Code::VEX_Sarx_r32_rm32_r32,
            0xfffffff0,
            2,
            0xfffffffc,
            0x8d5,
            0x8d5,
        ),
        (Code::VEX_Andn_r32_r32_rm32, 0xf0, 0xff, 0xf, 0x8c1, 0),
        (Code::VEX_Pdep_r32_r32_rm32, 0xb, 0x55, 0x45, 0x8d5, 0x8d5),
        (Code::VEX_Pext_r32_r32_rm32, 0x45, 0x55, 0xb, 0x8d5, 0x8d5),
    ];
    for (code, a, b, expected, mask, flags) in rows {
        for memory in [false, true] {
            let name = format!("{code:?}");
            let source_last = name.contains("_r32_r32_rm32");
            let three = source_last || name.contains("_rm32_r32");
            cpu.context_mut().gpr[reg::RAX] = u64::MAX;
            cpu.context_mut().gpr[reg::RCX] = u64::from(a);
            cpu.context_mut().gpr[reg::RDX] = u64::from(b);
            cpu.context_mut().gpr[reg::RDI] = 0x4800;
            cpu.context_mut().rflags = 0xad7;
            mem.write(0x800, &if source_last { b } else { a }.to_le_bytes());
            let operand = MemoryOperand::with_base(Register::RDI);
            let insn = match (three, source_last, memory) {
                (false, _, false) => Instruction::with2(code, Register::EAX, Register::ECX),
                (false, _, true) => Instruction::with2(code, Register::EAX, operand),
                (true, _, false) => {
                    Instruction::with3(code, Register::EAX, Register::ECX, Register::EDX)
                }
                (true, true, true) => {
                    Instruction::with3(code, Register::EAX, Register::ECX, operand)
                }
                (true, false, true) => {
                    Instruction::with3(code, Register::EAX, operand, Register::EDX)
                }
            }
            .unwrap();
            let exit = execute(&mut cpu, &mut mem, insn);
            if !matches!(exit, SoftCpuExit::Continue { .. }) {
                failures.push(format!("{name} memory={memory}: {exit:?}"));
                continue;
            }
            if cpu.context().gpr[reg::RAX] != u64::from(expected)
                || cpu.context().rflags & mask != flags
            {
                failures.push(format!("{name} memory={memory}: result={:x} flags={:x}; expected {expected:x}/{flags:x}",cpu.context().gpr[reg::RAX],cpu.context().rflags&mask));
            }
        }
    }
    for memory in [false, true] {
        cpu.context_mut().gpr[reg::RCX] = u64::from(u32::MAX);
        cpu.context_mut().gpr[reg::RDX] = 2;
        cpu.context_mut().gpr[reg::RDI] = 0x4800;
        mem.write(0x800, &u32::MAX.to_le_bytes());
        let mul = if memory {
            Instruction::with3(
                Code::VEX_Mulx_r32_r32_rm32,
                Register::EAX,
                Register::EBX,
                MemoryOperand::with_base(Register::RDI),
            )
        } else {
            Instruction::with3(
                Code::VEX_Mulx_r32_r32_rm32,
                Register::EAX,
                Register::EBX,
                Register::ECX,
            )
        }
        .unwrap();
        let exit = execute(&mut cpu, &mut mem, mul);
        if !matches!(exit, SoftCpuExit::Continue { .. }) {
            failures.push(format!("MULX32 memory={memory}: {exit:?}"));
        } else {
            assert_eq!(cpu.context().gpr[reg::RAX], 1);
            assert_eq!(cpu.context().gpr[reg::RBX], 0xfffffffe);
        }
        let ror = if memory {
            Instruction::with3(
                Code::VEX_Rorx_r32_rm32_imm8,
                Register::EAX,
                MemoryOperand::with_base(Register::RDI),
                7u32,
            )
        } else {
            Instruction::with3(
                Code::VEX_Rorx_r32_rm32_imm8,
                Register::EAX,
                Register::ECX,
                7u32,
            )
        }
        .unwrap();
        let exit = execute(&mut cpu, &mut mem, ror);
        if !matches!(exit, SoftCpuExit::Continue { .. }) {
            failures.push(format!("RORX32 memory={memory}: {exit:?}"));
        } else {
            assert_eq!(cpu.context().gpr[reg::RAX], u64::from(u32::MAX));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn unadvertised_extensions_raise_ud_with_enabled_avx_state() {
    use carrick_soft_x86::X86ExceptionVector;
    let (mut cpu, mut mem) = fixture();
    assert_eq!(cpu.context().xcr0, 7);
    let mut failures = Vec::new();
    for (name, bytes) in [
        ("VAES-256", &[0xc4, 0xe2, 0x75, 0xdc, 0xc2][..]),
        ("VPCLMULQDQ-256", &[0xc4, 0xe3, 0x75, 0x44, 0xc2, 0][..]),
        ("AVX-VNNI", &[0xc4, 0xe2, 0x75, 0x50, 0xc2][..]),
        ("SHA", &[0x0f, 0x38, 0xcb, 0xc1][..]),
        ("ADX", &[0x66, 0x48, 0x0f, 0x38, 0xf6, 0xc1][..]),
    ] {
        mem.write(0, bytes);
        cpu.context_mut().rip = 0x4000;
        let before = cpu.context().gpr;
        let exit = cpu.step_block(&mut mem);
        if !matches!(exit, Ok(SoftCpuExit::Exception(e))
            if e.vector == X86ExceptionVector::InvalidOpcode)
        {
            failures.push(format!("{name}: {exit:?}"));
        }
        assert_eq!(cpu.context().gpr, before, "{name}");
        assert_eq!(cpu.context().rip, 0x4000, "{name}");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn installed_view_gates_each_extension_before_memory_or_state_mutation() {
    use carrick_soft_x86::{CpuidAuthority, CpuidRegs, GuestCpuidView, X86ExceptionVector};
    struct Without {
        leaf: u32,
        bit: u32,
    }
    impl CpuidAuthority for Without {
        fn mirrors_osxsave(&self) -> bool {
            false
        }
        fn cpuid(&self, leaf: u32, subleaf: u32) -> CpuidRegs {
            let mut out = GuestCpuidView::default().cpuid(leaf, subleaf);
            if leaf == self.leaf && subleaf == 0 {
                if leaf == 7 {
                    out.ebx &= !self.bit;
                } else {
                    out.ecx &= !self.bit;
                }
            }
            out
        }
    }
    for (leaf, bit, bytes) in [
        (1, 1 << 28, &[0xc5, 0xf0, 0x58, 0xc2][..]),
        (7, 1 << 5, &[0xc5, 0xf5, 0xfe, 0xc2][..]),
        (1, 1 << 28, &[0xc4, 0xe2, 0x71, 0x98, 0xc2][..]),
        (1, 1 << 28, &[0xc4, 0xe2, 0x79, 0x13, 0xc1][..]),
        (1, 1 << 28, &[0xc4, 0xe2, 0x71, 0xdc, 0xc2][..]),
        (1, 1 << 28, &[0xc4, 0xe3, 0x71, 0x44, 0xc2, 0][..]),
        (7, 1 << 3, &[0xc4, 0xe2, 0x70, 0xf2, 0xc2][..]),
        (7, 1 << 8, &[0xc4, 0xe2, 0x73, 0xf5, 0xc2][..]),
        (1, 1 << 12, &[0xc4, 0xe2, 0x71, 0x98, 0xc2][..]),
        (1, 1 << 29, &[0xc4, 0xe2, 0x79, 0x13, 0xc1][..]),
        (1, 1 << 22, &[0x0f, 0x38, 0xf0, 0x07][..]),
        (1, 1 << 25, &[0x66, 0x0f, 0x38, 0xdc, 0xc1][..]),
        (1, 1 << 25, &[0xc4, 0xe2, 0x71, 0xdc, 0xc2][..]),
        (1, 1 << 1, &[0x66, 0x0f, 0x3a, 0x44, 0xc1, 0][..]),
        (1, 1 << 1, &[0xc4, 0xe3, 0x71, 0x44, 0xc2, 0][..]),
    ] {
        let (mut cpu, mut mem) = fixture();
        // Build once under the full view, then replace it: cached leaves must
        // still obey the live authority on the next production entry.
        mem.write(0, &[bytes, &[0xeb, 0]].concat());
        cpu.context_mut().gpr[reg::RDI] = 0x4800;
        cpu.context_mut().rip = 0x4000;
        assert!(matches!(
            cpu.step_block(&mut mem).unwrap(),
            SoftCpuExit::Continue { .. }
        ));
        cpu.set_cpuid_view(Box::new(Without { leaf, bit })).unwrap();
        cpu.context_mut().rip = 0x4000;
        cpu.context_mut().gpr[reg::RDI] = 0x8000; // unmapped
        cpu.context_mut().cr0 |= 8; // #UD must also precede #NM
        let gpr = cpu.context().gpr;
        let fp = cpu.context().fxsave.0;
        let ymm = cpu.context().ymm_hi128;
        assert!(
            matches!(cpu.step_block(&mut mem).unwrap(), SoftCpuExit::Exception(e)
            if e.vector == X86ExceptionVector::InvalidOpcode),
            "{leaf:x}/{bit:x}: {bytes:x?}"
        );
        assert_eq!(cpu.context().gpr, gpr);
        assert_eq!(cpu.context().fxsave.0, fp);
        assert_eq!(cpu.context().ymm_hi128, ymm);
    }
}

// #3818: x86-64 baseline SSE/SSE2 XMM instructions, differential against the
// same instruction executed natively on this host. Each case goes through the
// production block entry (`step_block`); the oracle is a private native stub.
#[repr(C, align(64))]
#[derive(Clone, Copy, Default)]
struct NativeFrame {
    xmm0: [u8; 16],
    xmm1: [u8; 16],
    mxcsr: u32,
    _pad: u32,
    rax: u64,
    mem: [u8; 16],
    flags: u64,
    host_mxcsr: u32,
}

#[derive(Clone, Copy, Debug)]
enum Shape {
    /// xmm0 op= xmm1 / m.
    XmmRm,
    /// xmm0 op= imm8.
    XmmImm,
    /// xmm0 = op(xmm1 / m, imm8).
    XmmRmImm,
    /// gpr = op(xmm1 / m).
    GprRm,
    /// gpr = op(xmm1) (no memory form).
    GprXmm,
    /// m = xmm1.
    MemXmm,
}

struct NativeStub {
    ptr: *mut libc::c_void,
    len: usize,
}
impl NativeStub {
    fn new(insn: &Instruction) -> Self {
        let slot = |off: i64| MemoryOperand::with_base_displ(Register::RDI, off);
        let mut seq = vec![
            Instruction::with1(Code::Stmxcsr_m32, slot(72)).unwrap(),
            Instruction::with1(Code::Ldmxcsr_m32, slot(32)).unwrap(),
            Instruction::with2(Code::Movdqu_xmm_xmmm128, Register::XMM0, slot(0)).unwrap(),
            Instruction::with2(Code::Movdqu_xmm_xmmm128, Register::XMM1, slot(16)).unwrap(),
            Instruction::with2(Code::Mov_r64_rm64, Register::RAX, slot(40)).unwrap(),
            *insn,
            Instruction::with1(Code::Stmxcsr_m32, slot(32)).unwrap(),
            Instruction::with1(Code::Ldmxcsr_m32, slot(72)).unwrap(),
            Instruction::with2(Code::Movdqu_xmmm128_xmm, slot(0), Register::XMM0).unwrap(),
            Instruction::with2(Code::Movdqu_xmmm128_xmm, slot(16), Register::XMM1).unwrap(),
            Instruction::with2(Code::Mov_rm64_r64, slot(40), Register::RAX).unwrap(),
            Instruction::with(Code::Pushfq),
            Instruction::with1(Code::Pop_r64, Register::RCX).unwrap(),
            Instruction::with2(Code::Mov_rm64_r64, slot(64), Register::RCX).unwrap(),
        ];
        seq.push(Instruction::with(Code::Retnq));
        let mut encoder = Encoder::new(64);
        for i in &seq {
            encoder.encode(i, 0).unwrap();
        }
        let bytes = encoder.take_buffer();
        let len = 4096;
        assert!(bytes.len() <= len);
        // SAFETY: fresh private anonymous mapping, owned by the stub.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED);
        // SAFETY: the mapping is writable and at least `bytes.len()` long.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), bytes.len());
            assert_eq!(
                libc::mprotect(ptr, len, libc::PROT_READ | libc::PROT_EXEC),
                0
            );
        }
        Self { ptr, len }
    }
    fn run(&self, frame: &mut NativeFrame) {
        // SAFETY: the stub follows the SysV ABI, touches only the frame,
        // caller-saved RAX/RCX/XMM0/XMM1, and restores the host MXCSR.
        unsafe {
            let f: unsafe extern "sysv64" fn(*mut NativeFrame) = std::mem::transmute(self.ptr);
            f(frame);
        }
    }
}
impl Drop for NativeStub {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly the mapping created in `new`.
        unsafe { libc::munmap(self.ptr, self.len) };
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[(self.next() % xs.len() as u64) as usize]
    }
    /// Random lanes mixed with FP/integer edge values (NaN, infinities,
    /// denormals, out-of-range conversions, saturation edges).
    fn vector(&mut self) -> [u8; 16] {
        let mut v = [0u8; 16];
        match self.next() % 4 {
            0 => {
                for lane in v.chunks_mut(4) {
                    let x: u32 = if self.next() & 1 == 0 {
                        self.next() as u32
                    } else {
                        self.pick(&[
                            0,
                            0x8000_0000,
                            0x7f80_0000,
                            0xff80_0000,
                            0x7fc0_0000,
                            0x7f80_0001,
                            0x0000_0001,
                            0x807f_ffff,
                            0x4f00_0000,
                            0xcf00_0001,
                            0x3f80_0000,
                            0x7fff_ffff,
                            0x0000_7fff,
                            0xffff_8000,
                            0x0080_7f80,
                        ])
                    };
                    lane.copy_from_slice(&x.to_le_bytes());
                }
            }
            1 => {
                for lane in v.chunks_mut(8) {
                    let x: u64 = if self.next() & 1 == 0 {
                        self.next()
                    } else {
                        self.pick(&[
                            0,
                            1u64 << 63,
                            0x7ff0_0000_0000_0000,
                            0xfff8_0000_0000_0000,
                            0x7ff0_0000_0000_0001,
                            0x0000_0000_0000_0001,
                            0x43e0_0000_0000_0000,
                            0xc3e0_0000_0000_0001,
                            0x41e0_0000_0000_0000,
                            0x3ff8_0000_0000_0000,
                            0x0010_0000_0000_0000,
                        ])
                    };
                    lane.copy_from_slice(&x.to_le_bytes());
                }
            }
            _ => {
                v[..8].copy_from_slice(&self.next().to_le_bytes());
                v[8..].copy_from_slice(&self.next().to_le_bytes());
            }
        }
        v
    }
    /// A shift-count vector: in range, at and past every element width.
    fn count(&mut self) -> [u8; 16] {
        let mut v = self.vector();
        let low: u64 = match self.next() % 3 {
            0 => self.next() % 70,
            1 => self.pick(&[
                0,
                1,
                7,
                8,
                15,
                16,
                17,
                31,
                32,
                33,
                63,
                64,
                65,
                128,
                0x1_0000_0001,
                u64::MAX,
            ]),
            _ => self.next(),
        };
        v[..8].copy_from_slice(&low.to_le_bytes());
        v
    }
}

fn is_shift_count(code: Code) -> bool {
    matches!(
        code,
        Code::Psllw_xmm_xmmm128
            | Code::Pslld_xmm_xmmm128
            | Code::Psllq_xmm_xmmm128
            | Code::Psrlw_xmm_xmmm128
            | Code::Psrld_xmm_xmmm128
            | Code::Psrlq_xmm_xmmm128
            | Code::Psraw_xmm_xmmm128
            | Code::Psrad_xmm_xmmm128
    )
}

const GUEST_DATA: u64 = 0x4800;

/// Returns the guest exception when the soft CPU refuses the instruction, so
/// one run names every refused form; any accepted result must match native.
fn differential(
    cpu: &mut SoftCpu,
    mem: &mut Memory,
    rng: &mut Rng,
    code: Code,
    shape: Shape,
) -> Result<(), String> {
    let guest_mem = MemoryOperand::with_base_displ(Register::RBX, 0);
    let native_mem = MemoryOperand::with_base_displ(Register::RDI, 48);
    let wide_gpr = format!("{code:?}").contains("_r64_");
    let gpr = if wide_gpr {
        Register::RAX
    } else {
        Register::EAX
    };
    for round in 0..96u32 {
        let use_mem = !matches!(shape, Shape::XmmImm | Shape::GprXmm) && round % 3 == 2
            || matches!(shape, Shape::MemXmm);
        let imm = rng
            .pick(&[
                0u32, 1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 200, 255,
            ])
            .max(if round % 4 == 0 {
                rng.next() as u32 & 0xff
            } else {
                0
            });
        let build = |m: MemoryOperand| -> Instruction {
            match shape {
                Shape::XmmRm if use_mem => Instruction::with2(code, Register::XMM0, m),
                Shape::XmmRm => Instruction::with2(code, Register::XMM0, Register::XMM1),
                Shape::XmmImm => Instruction::with2(code, Register::XMM0, imm),
                Shape::XmmRmImm if use_mem => Instruction::with3(code, Register::XMM0, m, imm),
                Shape::XmmRmImm => Instruction::with3(code, Register::XMM0, Register::XMM1, imm),
                Shape::GprRm if use_mem => Instruction::with2(code, gpr, m),
                Shape::GprRm | Shape::GprXmm => Instruction::with2(code, gpr, Register::XMM1),
                Shape::MemXmm => Instruction::with2(code, m, Register::XMM1),
            }
            .unwrap()
        };
        let guest_insn = build(guest_mem);
        let native_insn = build(native_mem);
        let mut frame = NativeFrame {
            xmm0: rng.vector(),
            xmm1: if is_shift_count(code) {
                rng.count()
            } else {
                rng.vector()
            },
            mxcsr: rng.pick(&[0x1f80, 0x3f80, 0x5f80, 0x7f80, 0x9f80, 0x1fc0, 0xdfc0]),
            rax: rng.next(),
            mem: if is_shift_count(code) {
                rng.count()
            } else {
                rng.vector()
            },
            ..NativeFrame::default()
        };
        let input = frame;
        NativeStub::new(&native_insn).run(&mut frame);

        let ctx = cpu.context_mut();
        ctx.write_xmm(0, u128::from_le_bytes(input.xmm0));
        ctx.write_xmm(1, u128::from_le_bytes(input.xmm1));
        ctx.fxsave.0[24..28].copy_from_slice(&input.mxcsr.to_le_bytes());
        ctx.gpr[reg::RAX] = input.rax;
        ctx.gpr[reg::RBX] = GUEST_DATA;
        ctx.rflags = 0x202;
        mem.write(GUEST_DATA as usize - 0x4000, &input.mem);
        let exit = execute(cpu, mem, guest_insn);
        if !matches!(exit, SoftCpuExit::Continue { .. }) {
            return Err(format!("{code:?} round {round}: {exit:?}"));
        }
        let ctx = cpu.context();
        let what = format!(
            "{code:?} round {round} input xmm0={:02x?} xmm1={:02x?} mem={:02x?} mxcsr={:#x}",
            input.xmm0, input.xmm1, input.mem, input.mxcsr
        );
        assert_eq!(ctx.read_xmm(0).to_le_bytes(), frame.xmm0, "xmm0: {what}");
        assert_eq!(ctx.read_xmm(1).to_le_bytes(), frame.xmm1, "xmm1: {what}");
        assert_eq!(ctx.gpr[reg::RAX], frame.rax, "rax: {what}");
        assert_eq!(
            u32::from_le_bytes(ctx.fxsave.0[24..28].try_into().unwrap()),
            frame.mxcsr,
            "mxcsr: {what}"
        );
        assert_eq!(
            mem.read(GUEST_DATA as usize - 0x4000),
            frame.mem,
            "memory: {what}"
        );
        let arith = 0x8d5;
        if guest_insn.rflags_modified() != 0 {
            assert_eq!(ctx.rflags & arith, frame.flags & arith, "rflags: {what}");
        } else {
            assert_eq!(ctx.rflags & arith, 0x202 & arith, "rflags: {what}");
        }
    }
    Ok(())
}

/// The SSE/SSE2 shift, pack, unpack, shuffle, multiply, average, min/max,
/// saturating and conversion forms admitted for #3818, plus the integer forms
/// admitted before it, each against native execution.
#[test]
fn sse2_baseline_instructions_match_native_execution() {
    let (mut cpu, mut mem) = fixture();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    use Shape::*;
    let cases: &[(Code, Shape)] = &[
        // Shifts by immediate and by XMM/m128 count (#3818 added PSLLDQ,
        // PSLLQ, PSRAW and PSRAD).
        (Code::Pslldq_xmm_imm8, XmmImm),
        (Code::Psrldq_xmm_imm8, XmmImm),
        (Code::Psllw_xmm_imm8, XmmImm),
        (Code::Pslld_xmm_imm8, XmmImm),
        (Code::Psllq_xmm_imm8, XmmImm),
        (Code::Psrlw_xmm_imm8, XmmImm),
        (Code::Psrld_xmm_imm8, XmmImm),
        (Code::Psrlq_xmm_imm8, XmmImm),
        (Code::Psraw_xmm_imm8, XmmImm),
        (Code::Psrad_xmm_imm8, XmmImm),
        (Code::Psllw_xmm_xmmm128, XmmRm),
        (Code::Pslld_xmm_xmmm128, XmmRm),
        (Code::Psllq_xmm_xmmm128, XmmRm),
        (Code::Psrlw_xmm_xmmm128, XmmRm),
        (Code::Psrld_xmm_xmmm128, XmmRm),
        (Code::Psrlq_xmm_xmmm128, XmmRm),
        (Code::Psraw_xmm_xmmm128, XmmRm),
        (Code::Psrad_xmm_xmmm128, XmmRm),
        // Pack and unpack.
        (Code::Packsswb_xmm_xmmm128, XmmRm),
        (Code::Packssdw_xmm_xmmm128, XmmRm),
        (Code::Packuswb_xmm_xmmm128, XmmRm),
        (Code::Punpcklbw_xmm_xmmm128, XmmRm),
        (Code::Punpcklwd_xmm_xmmm128, XmmRm),
        (Code::Punpckldq_xmm_xmmm128, XmmRm),
        (Code::Punpcklqdq_xmm_xmmm128, XmmRm),
        (Code::Punpckhbw_xmm_xmmm128, XmmRm),
        (Code::Punpckhwd_xmm_xmmm128, XmmRm),
        (Code::Punpckhdq_xmm_xmmm128, XmmRm),
        (Code::Punpckhqdq_xmm_xmmm128, XmmRm),
        (Code::Unpckhps_xmm_xmmm128, XmmRm),
        (Code::Unpcklpd_xmm_xmmm128, XmmRm),
        // Shuffles.
        (Code::Pshufd_xmm_xmmm128_imm8, XmmRmImm),
        (Code::Pshufhw_xmm_xmmm128_imm8, XmmRmImm),
        (Code::Pshuflw_xmm_xmmm128_imm8, XmmRmImm),
        // Saturating arithmetic, compares, multiplies, averages, min/max.
        (Code::Paddsb_xmm_xmmm128, XmmRm),
        (Code::Paddsw_xmm_xmmm128, XmmRm),
        (Code::Paddusb_xmm_xmmm128, XmmRm),
        (Code::Paddusw_xmm_xmmm128, XmmRm),
        (Code::Psubsb_xmm_xmmm128, XmmRm),
        (Code::Psubsw_xmm_xmmm128, XmmRm),
        (Code::Psubusb_xmm_xmmm128, XmmRm),
        (Code::Psubusw_xmm_xmmm128, XmmRm),
        (Code::Pcmpgtb_xmm_xmmm128, XmmRm),
        (Code::Pcmpgtw_xmm_xmmm128, XmmRm),
        (Code::Pcmpgtd_xmm_xmmm128, XmmRm),
        (Code::Pmullw_xmm_xmmm128, XmmRm),
        (Code::Pmulhw_xmm_xmmm128, XmmRm),
        (Code::Pmulhuw_xmm_xmmm128, XmmRm),
        (Code::Pmuludq_xmm_xmmm128, XmmRm),
        (Code::Pmaddwd_xmm_xmmm128, XmmRm),
        (Code::Psadbw_xmm_xmmm128, XmmRm),
        (Code::Pavgb_xmm_xmmm128, XmmRm),
        (Code::Pavgw_xmm_xmmm128, XmmRm),
        (Code::Pminub_xmm_xmmm128, XmmRm),
        (Code::Pmaxub_xmm_xmmm128, XmmRm),
        (Code::Pminsw_xmm_xmmm128, XmmRm),
        (Code::Pmaxsw_xmm_xmmm128, XmmRm),
        // Conversions, compares and estimates (masked MXCSR; status bits compared).
        (Code::Comiss_xmm_xmmm32, XmmRm),
        (Code::Cvtdq2pd_xmm_xmmm64, XmmRm),
        (Code::Cvtpd2dq_xmm_xmmm128, XmmRm),
        (Code::Cvttpd2dq_xmm_xmmm128, XmmRm),
        (Code::Cvtpd2ps_xmm_xmmm128, XmmRm),
        (Code::Cvtps2dq_xmm_xmmm128, XmmRm),
        (Code::Cvttps2dq_xmm_xmmm128, XmmRm),
        (Code::Cvtps2pd_xmm_xmmm64, XmmRm),
        (Code::Cvtsd2ss_xmm_xmmm64, XmmRm),
        (Code::Rcpss_xmm_xmmm32, XmmRm),
        (Code::Rsqrtps_xmm_xmmm128, XmmRm),
        (Code::Rsqrtss_xmm_xmmm32, XmmRm),
        (Code::Cvtsd2si_r32_xmmm64, GprRm),
        (Code::Cvtsd2si_r64_xmmm64, GprRm),
        (Code::Cvtss2si_r32_xmmm32, GprRm),
        (Code::Cvtss2si_r64_xmmm32, GprRm),
        (Code::Cvttss2si_r32_xmmm32, GprRm),
        (Code::Cvttss2si_r64_xmmm32, GprRm),
        (Code::Movmskpd_r32_xmm, GprXmm),
        (Code::Movmskpd_r64_xmm, GprXmm),
        // Non-temporal stores.
        (Code::Movntps_m128_xmm, MemXmm),
        (Code::Movntpd_m128_xmm, MemXmm),
    ];
    let refused: Vec<String> = cases
        .iter()
        .filter_map(|&(code, shape)| differential(&mut cpu, &mut mem, &mut rng, code, shape).err())
        .collect();
    assert!(
        refused.is_empty(),
        "soft CPU refused {} baseline x86-64 forms:\n{}",
        refused.len(),
        refused.join("\n")
    );
}

/// The forms admitted for #3818 keep the legacy SSE fault rules: a misaligned
/// m128 operand raises #GP(0), and a guest with CR4.OSFXSR clear gets #UD;
/// neither publishes the destination.
#[test]
fn sse2_baseline_forms_fault_without_publishing() {
    let (mut cpu, mut mem) = fixture();
    let m = MemoryOperand::with_base_displ(Register::RBX, 0);
    for code in [
        Code::Packsswb_xmm_xmmm128,
        Code::Psraw_xmm_xmmm128,
        Code::Pmulhw_xmm_xmmm128,
        Code::Cvtps2dq_xmm_xmmm128,
    ] {
        cpu.context_mut()
            .write_xmm(0, 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210);
        cpu.context_mut().gpr[reg::RBX] = GUEST_DATA + 8;
        let exit = execute(
            &mut cpu,
            &mut mem,
            Instruction::with2(code, Register::XMM0, m).unwrap(),
        );
        assert!(
            matches!(&exit, SoftCpuExit::Exception(e) if format!("{e:?}").contains("GeneralProtection")),
            "{code:?}: {exit:?}"
        );
        assert_eq!(
            cpu.context().read_xmm(0),
            0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
            "{code:?}"
        );
    }
    let cr4 = cpu.context().cr4;
    cpu.context_mut().cr4 = cr4 & !(1 << 9);
    cpu.context_mut().write_xmm(1, 0x10);
    let exit = execute(
        &mut cpu,
        &mut mem,
        Instruction::with2(Code::Pslldq_xmm_imm8, Register::XMM1, 4u32).unwrap(),
    );
    assert!(
        matches!(&exit, SoftCpuExit::Exception(e) if format!("{e:?}").contains("InvalidOpcode")),
        "{exit:?}"
    );
    assert_eq!(cpu.context().read_xmm(1), 0x10);
    cpu.context_mut().cr4 = cr4;
}

#[expect(
    deprecated,
    reason = "`_mm_getcsr` is STMXCSR; its replacement is inline assembly"
)]
fn host_mxcsr() -> u32 {
    // SAFETY: SSE is baseline on x86_64; STMXCSR has no other effect.
    unsafe { std::arch::x86_64::_mm_getcsr() }
}

/// A VEX instruction runs on the guest's MXCSR and publishes its status
/// back to the guest, and the host's MXCSR comes back unchanged (#3920:
/// the VEX leaf swaps MXCSR alone instead of the whole FXSAVE image).
/// Guest rounding is upward, so `1 + 2^-30` rounds to the next float and
/// raises the precision flag; the host thread keeps round-to-nearest.
#[test]
fn a_vex_step_runs_on_the_guest_mxcsr_and_returns_the_host_one() {
    let (mut cpu, mut mem) = fixture();
    let guest_up = 0x1f80 | (2 << 13);
    mxcsr(&mut cpu, guest_up);
    cpu.context_mut()
        .write_xmm(1, u128::from(1f32.to_bits()) | (0xdead_beef << 64));
    cpu.context_mut()
        .write_xmm(2, u128::from(2f32.powi(-30).to_bits()));
    let host_before = host_mxcsr();
    run(
        &mut cpu,
        &mut mem,
        Instruction::with3(
            Code::VEX_Vaddss_xmm_xmm_xmmm32,
            Register::XMM0,
            Register::XMM1,
            Register::XMM2,
        )
        .unwrap(),
    );
    let host_after = host_mxcsr();
    let xmm0 = cpu.context().read_xmm(0);
    assert_eq!(xmm0 as u32, 0x3f80_0001, "guest rounding was not loaded");
    assert_eq!(
        xmm0 >> 64,
        0xdead_beef,
        "VADDSS keeps bits 127:32 of the first source"
    );
    let guest_after = u32::from_le_bytes(cpu.context().fxsave.0[24..28].try_into().unwrap());
    assert_eq!(
        guest_after,
        guest_up | 0x20,
        "the precision flag never reached the guest"
    );
    assert_eq!(
        host_after & !0x3f,
        host_before & !0x3f,
        "the guest's MXCSR leaked into the host: {host_before:#x} -> {host_after:#x}"
    );
}

/// A translated block's AVX step is served without the host allocator
/// (#3920). Every Go `memmove`, `memclr`, `IndexByte` and `Compare` loop
/// runs AVX2 instructions through the step, and a heap round trip a step
/// was a measured share of go-bytes on soft x86. Once the block is
/// translated, stepping it must allocate no more than an integer block.
#[test]
fn a_cached_vex_block_steps_without_the_host_allocator() {
    const STEPS: u64 = 64;
    let steady_allocs = |insn: Instruction| {
        let (mut cpu, mut mem) = fixture();
        cpu.context_mut()
            .write_xmm(1, 0x8000_0000_0000_0001_7fff_ffff_ffff_fffe);
        cpu.context_mut()
            .write_xmm(2, 0x0000_0000_0000_0001_0000_0000_0000_0001);
        // Translate the block and warm any per-thread state once.
        run(&mut cpu, &mut mem, insn);
        let before = thread_allocs();
        for _ in 0..STEPS {
            cpu.context_mut().rip = 0x4000;
            assert!(matches!(
                cpu.step_block(&mut mem).unwrap(),
                SoftCpuExit::Continue { .. }
            ));
        }
        let allocs = thread_allocs() - before;
        (allocs, cpu.context().read_xmm(0))
    };
    let (integer, _) = steady_allocs(
        Instruction::with2(Code::Add_r64_rm64, Register::RAX, Register::RBX).unwrap(),
    );
    let (vex, xmm0) = steady_allocs(
        Instruction::with3(
            Code::VEX_Vpaddq_xmm_xmm_xmmm128,
            Register::XMM0,
            Register::XMM1,
            Register::XMM2,
        )
        .unwrap(),
    );
    assert_eq!(xmm0, 0x8000_0000_0000_0002_7fff_ffff_ffff_ffff);
    assert!(
        vex <= integer,
        "{STEPS} cached VEX steps allocated {vex} times, an integer block {integer}"
    );
}

/// A VEX step publishes every vector register the instruction writes and
/// no other (#3920: the step writes back only the registers its block
/// preparation classified as written). Each case seeds all sixteen YMM
/// registers with distinct high-bit values, then checks the destination's
/// full 256 bits (a VEX.128 write zeroes 255:128), an implicit destination
/// (`VPCMPESTRM` writes XMM0), and that every other register kept its value.
#[test]
fn a_vex_step_publishes_exactly_the_registers_it_writes() {
    fn seed(i: usize) -> (u128, [u8; 16]) {
        let lo = 0x8000_0000_0000_0000_0000_0000_0000_0000u128 | ((i as u128 + 1) * 0x0101_0101);
        let mut hi = [0u8; 16];
        hi.iter_mut().for_each(|b| *b = 0xa0 | i as u8);
        (lo, hi)
    }
    let cases: [(Instruction, &[usize]); 4] = [
        (
            Instruction::with3(
                Code::VEX_Vpaddd_ymm_ymm_ymmm256,
                Register::YMM9,
                Register::YMM1,
                Register::YMM2,
            )
            .unwrap(),
            &[9],
        ),
        (
            Instruction::with3(
                Code::VEX_Vpxor_xmm_xmm_xmmm128,
                Register::XMM14,
                Register::XMM3,
                Register::XMM4,
            )
            .unwrap(),
            &[14],
        ),
        (
            Instruction::with3(
                Code::VEX_Vpcmpestrm_xmm_xmmm128_imm8,
                Register::XMM5,
                Register::XMM6,
                0x08,
            )
            .unwrap(),
            &[0],
        ),
        (
            Instruction::with(Code::VEX_Vzeroupper),
            &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        ),
    ];
    for (insn, written) in cases {
        let (mut cpu, mut mem) = fixture();
        cpu.context_mut().gpr[reg::RAX] = 16;
        cpu.context_mut().gpr[reg::RDX] = 16;
        for i in 0..16 {
            let (lo, hi) = seed(i);
            cpu.context_mut().write_xmm(i, lo);
            cpu.context_mut().ymm_hi128[i * 16..i * 16 + 16].copy_from_slice(&hi);
        }
        run(&mut cpu, &mut mem, insn);
        let ctx = cpu.context();
        for i in 0..16 {
            let (lo, hi) = seed(i);
            let now = (ctx.read_xmm(i), &ctx.ymm_hi128[i * 16..i * 16 + 16]);
            if written.contains(&i) {
                assert_ne!(
                    now,
                    (lo, &hi[..]),
                    "{:?}: register {i} was never published",
                    insn.code()
                );
            } else {
                assert_eq!(
                    now,
                    (lo, &hi[..]),
                    "{:?}: register {i} changed",
                    insn.code()
                );
            }
        }
        match insn.code() {
            Code::VEX_Vpaddd_ymm_ymm_ymmm256 => {
                // Lane-wise dword adds of the seeds, upper half included.
                let (l1, h1) = seed(1);
                let (l2, h2) = seed(2);
                let mut expect = [0u8; 32];
                let mut a = [0u8; 32];
                let mut b = [0u8; 32];
                a[..16].copy_from_slice(&l1.to_le_bytes());
                a[16..].copy_from_slice(&h1);
                b[..16].copy_from_slice(&l2.to_le_bytes());
                b[16..].copy_from_slice(&h2);
                for lane in 0..8 {
                    let x = u32::from_le_bytes(a[lane * 4..lane * 4 + 4].try_into().unwrap());
                    let y = u32::from_le_bytes(b[lane * 4..lane * 4 + 4].try_into().unwrap());
                    expect[lane * 4..lane * 4 + 4]
                        .copy_from_slice(&x.wrapping_add(y).to_le_bytes());
                }
                assert_eq!(ctx.read_xmm(9).to_le_bytes(), expect[..16]);
                assert_eq!(ctx.ymm_hi128[9 * 16..10 * 16], expect[16..]);
            }
            Code::VEX_Vpxor_xmm_xmm_xmmm128 => {
                assert_eq!(ctx.read_xmm(14), seed(3).0 ^ seed(4).0);
                assert_eq!(
                    ctx.ymm_hi128[14 * 16..15 * 16],
                    [0; 16],
                    "VEX.128 zeroes 255:128"
                );
            }
            Code::VEX_Vpcmpestrm_xmm_xmmm128_imm8 => {
                assert_eq!(
                    ctx.ymm_hi128[..16],
                    [0; 16],
                    "VEX.128 VPCMPESTRM zeroes XMM0's 255:128"
                );
            }
            Code::VEX_Vzeroupper => {
                for i in 0..16 {
                    assert_eq!(ctx.read_xmm(i), seed(i).0);
                    assert_eq!(ctx.ymm_hi128[i * 16..i * 16 + 16], [0; 16]);
                }
            }
            _ => {}
        }
    }
}

/// How much of the host's memory this process has, in MiB.
fn resident() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmRSS")).unwrap();
    let kib: usize = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    kib / 1024
}

/// Each form of an AVX instruction (which registers, which constant) needs code of its own on the host. A program can make
/// a million forms out of `VSHUFPS` alone. What it no longer runs must not keep any memory.
///
/// Runs in a child process of its own so concurrent tests in this binary cannot disturb `VmRSS`.
#[test]
fn many_forms_of_an_instruction_keep_no_memory() {
    const CHILD: &str = "CARRICK_V3_RSS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let end = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "many_forms_of_an_instruction_keep_no_memory",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&end.stdout).replace('\n', "\n    ");
        let err = String::from_utf8_lossy(&end.stderr).replace('\n', "\n    ");
        assert!(
            end.status.success() && said.contains("1 passed"),
            "isolated AVX memory check failed: {}\n{said}\n{err}",
            end.status
        );
        return;
    }

    let (mut cpu, mut mem) = fixture();
    let before = resident();
    let mut forms = 0..20_000_u32;
    while !forms.is_empty() {
        let mut code: Vec<u8> = Vec::new();
        for form in forms.by_ref().take(16) {
            let [constant, second, first, _] = (form | form << 3 & 0x7_0000).to_le_bytes();
            // VEX.128.0F.WIG C6 /r ib, with XMM0 to XMM7.
            code.extend([
                0xc5,
                0xf8 ^ (first & 7) << 3,
                0xc6,
                0xc0 | (second & 63),
                constant,
            ]);
        }
        code.extend([0xeb, 0]);
        mem.write(0, &code);
        cpu.context_mut().rip = 0x4000;
        let end = cpu.step_block(&mut mem).unwrap();
        assert!(matches!(end, SoftCpuExit::Continue { .. }), "{end:?}");
    }
    assert_eq!(cpu.code_residency().blocks, 1);
    let more = resident() - before.min(resident());
    assert!(more < 32, "one block, and {more} MiB more than before");
}
