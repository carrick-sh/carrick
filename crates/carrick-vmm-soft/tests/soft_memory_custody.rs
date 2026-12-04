//! The soft CPU's memory view keeps the slot backings it translates
//! through alive (#671 M1-3 review P0-1). Safe code that swaps two stopped
//! carriers' custodies and drops one must not leave a soft CPU reading
//! freed host memory.

#![cfg(all(target_arch = "x86_64", target_os = "linux"))]
#![allow(clippy::expect_used, clippy::panic)]

use carrick_guest_arch::FrameGpa;
use carrick_softcpu_x86::SoftMachineExit;
use carrick_vmm_soft::{SoftBootImage, SoftCarrier, SoftCpuView};
use carrick_x86::X86Vcpu;
use carrick_x86_cpl0_host::cpl0_boot::{Cpl0BootCarrier, KernelEntry, USER_CODE};

mod common;
use common::inventory;

const FIXTURE: &[u8] = include_bytes!(env!("CARRICK_X86_CPL0_FIXTURE_IMAGE"));
const MAX_BLOCKS: u64 = 1_000;
/// `mov edi, 7; mov eax, 231 (exit_group); syscall; ud2`.
const EXIT_SEVEN: &[u8] = &[
    0xbf, 7, 0, 0, 0, 0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b,
];

fn boot() -> SoftCarrier {
    boot_with_program(EXIT_SEVEN)
}

fn boot_with_program(program: &[u8]) -> SoftCarrier {
    SoftCarrier::boot(
        inventory(),
        SoftBootImage {
            elf: FIXTURE,
            programs: [program, EXIT_SEVEN],
            initial_extent_bytes: None,
            fixture_image: true,
            ipc: None,
        },
        MAX_BLOCKS,
    )
    .expect("soft fixture boot")
}

#[test]
fn stopped_host_write_replaces_a_cached_instruction() {
    // mov eax, 7; out 0x80, eax; jmp back to mov. Two visits to the same
    // translated block with no intervening ring work to evict it.
    let mut carrier = boot_with_program(&[0xb8, 7, 0, 0, 0, 0xe7, 0x80, 0xeb, 0xf7]);
    carrier
        .enter_kernel(
            0,
            KernelEntry {
                rip: USER_CODE,
                rdi: 0,
                rsp: 0,
                gs_base: 0,
            },
        )
        .expect("enter fixture code at CPL0 for port I/O");
    let assert_exit = |exit, expected| {
        assert!(
            matches!(exit, Some(SoftMachineExit::IoOut { port: 0x80, value, .. }) if value == expected),
            "expected {expected}, got {exit:?}"
        );
    };
    assert_exit(carrier.run(), 7);
    carrier
        .custody_mut()
        .memory_mut()
        .write(FrameGpa::new(USER_CODE + 1), &[9])
        .expect("stopped physical write");
    assert_exit(carrier.run(), 9);
}

/// The slot-0 fixture program, read through the soft CPU's translation.
fn program_bytes(carrier: &mut SoftCarrier) -> [u8; EXIT_SEVEN.len()] {
    let mut bytes = [0; EXIT_SEVEN.len()];
    carrier
        .read_guest_bytes(USER_CODE, &mut bytes)
        .expect("program bytes translate");
    bytes
}

#[test]
fn soft_cpu_memory_outlives_a_swapped_and_dropped_custody() {
    let mut first = boot();
    let mut second = boot();
    assert_eq!(program_bytes(&mut first), EXIT_SEVEN);
    // Safe code may exchange two carriers' custodies through the shared
    // boot seam; `second` now owns the registrations `first`'s CPU uses.
    std::mem::swap(first.custody_mut(), second.custody_mut());
    drop(second);
    assert_eq!(program_bytes(&mut first), EXIT_SEVEN);
}

/// After a SIMD block updates XMM0 and MXCSR and a subsequent integer-only loop
/// runs through `SoftCarrier::run`, the carrier's stopped-CPU views
/// (`SoftCpuView::get_fp`, `SoftCpuView::get_xsave` / `read_xsave`, and
/// `carrick_x86::snapshot`) observe the exact guest FP/SIMD image untouched by
/// the integer blocks.
#[test]
fn soft_carrier_view_preserves_simd_and_xsave_image_across_integer_blocks() {
    let xmm0_lo: u64 = 0x8123_4567_89ab_cd01;
    let xmm0_hi: u64 = 0xf0e1_d2c3_b4a5_960f;
    let xmm1_lo: u64 = 0x9234_5678_9abc_de02;
    let xmm1_hi: u64 = 0xe1d2_c3b4_a596_871e;
    let guest_mxcsr: u32 = 0x7f80; // all masked, round toward zero

    let mut program = [0x90u8; 0x100];
    // Phase 1: SIMD block loading XMM0/XMM1, adding them, and setting MXCSR.
    //   f3 0f 6f 07        movdqu xmm0, [rdi]
    //   f3 0f 6f 4f 10     movdqu xmm1, [rdi+0x10]
    //   66 0f d4 c1        paddq xmm0, xmm1
    //   0f ae 57 20        ldmxcsr [rdi+0x20]
    //   b8 01 00 00 00     mov eax, 1
    //   e7 80              out 0x80, eax
    // Phase 2: 64 integer-only loop iterations, then out 0x80, 2.
    //   b9 40 00 00 00     mov ecx, 64
    //   48 ff c9           dec rcx
    //   75 fb              jnz -5
    //   b8 02 00 00 00     mov eax, 2
    //   e7 80              out 0x80, eax
    let code: &[u8] = &[
        0xf3, 0x0f, 0x6f, 0x07, 0xf3, 0x0f, 0x6f, 0x4f, 0x10, 0x66, 0x0f, 0xd4, 0xc1, 0x0f, 0xae,
        0x57, 0x20, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xe7, 0x80, 0xb9, 0x40, 0x00, 0x00, 0x00, 0x48,
        0xff, 0xc9, 0x75, 0xfb, 0xb8, 0x02, 0x00, 0x00, 0x00, 0xe7, 0x80,
    ];
    program[..code.len()].copy_from_slice(code);
    program[0x80..0x88].copy_from_slice(&xmm0_lo.to_le_bytes());
    program[0x88..0x90].copy_from_slice(&xmm0_hi.to_le_bytes());
    program[0x90..0x98].copy_from_slice(&xmm1_lo.to_le_bytes());
    program[0x98..0xa0].copy_from_slice(&xmm1_hi.to_le_bytes());
    program[0xa0..0xa4].copy_from_slice(&guest_mxcsr.to_le_bytes());

    let mut carrier = boot_with_program(&program);
    carrier
        .enter_kernel(
            0,
            KernelEntry {
                rip: USER_CODE,
                rdi: USER_CODE + 0x80,
                rsp: 0,
                gs_base: 0,
            },
        )
        .expect("enter fixture code at CPL0");

    let want_lo = xmm0_lo.wrapping_add(xmm1_lo);
    let want_hi = xmm0_hi.wrapping_add(xmm1_hi);
    for expected_port_val in [1u32, 2u32] {
        let exit = carrier.run();
        assert!(
            matches!(exit, Some(SoftMachineExit::IoOut { port: 0x80, value, .. }) if value == expected_port_val),
            "expected IoOut(0x80, {expected_port_val}), got {exit:?}"
        );
        let view = SoftCpuView(carrier.machine().context());
        let fp = view.get_fp().expect("get_fp").expect("soft has fp");
        let xsave = view
            .get_xsave()
            .expect("get_xsave")
            .expect("soft has xsave");
        let snap = carrick_x86::snapshot(&view).expect("snapshot");
        let snap_xsave = snap.xsave.expect("snapshot has xsave");

        for (label, image) in [
            ("get_fp", &fp[..]),
            ("get_xsave", &xsave[..512]),
            ("snapshot.xsave", &snap_xsave[..512]),
        ] {
            let got_lo = u64::from_le_bytes(image[160..168].try_into().expect("xmm0 lo"));
            let got_hi = u64::from_le_bytes(image[168..176].try_into().expect("xmm0 hi"));
            let got_x1_lo = u64::from_le_bytes(image[176..184].try_into().expect("xmm1 lo"));
            let got_x1_hi = u64::from_le_bytes(image[184..192].try_into().expect("xmm1 hi"));
            let got_mxcsr = u32::from_le_bytes(image[24..28].try_into().expect("mxcsr"));
            assert_eq!(
                (got_lo, got_hi),
                (want_lo, want_hi),
                "{label} phase {expected_port_val}: XMM0 mismatch"
            );
            assert_eq!(
                (got_x1_lo, got_x1_hi),
                (xmm1_lo, xmm1_hi),
                "{label} phase {expected_port_val}: XMM1 mismatch"
            );
            assert_eq!(
                got_mxcsr & 0xffc0,
                guest_mxcsr,
                "{label} phase {expected_port_val}: MXCSR mismatch"
            );
        }
        assert_eq!(xsave[512], 0x07, "XSTATE_BV must advertise x87|SSE|AVX");
    }
}
