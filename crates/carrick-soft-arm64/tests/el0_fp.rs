//! Arm ARM DDI0487 C4.1, Data Processing — SIMD and Floating Point.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use carrick_soft_arm64::{
    state::ProgramCounter,
    translate::{CopyKind, ExitReason, GuestInstruction, InstructionClass},
};

#[test]
fn scalar_fp_is_copied_only_for_allocated_single_and_double_encodings() {
    for (name, word) in [
        ("fadd d0, d0, d0", 0x1e60_2800),
        ("fcvt s0, d0", 0x1e62_4000),
        ("fcmp d0, #0.0", 0x1e60_2008),
        ("fmadd d0, d0, d0, d0", 0x1f40_0000),
        ("fcvtzs x0, d0", 0x9e78_0000),
    ] {
        assert_eq!(
            GuestInstruction::decode(ProgramCounter(0), word).class(),
            InstructionClass::Copy(CopyKind::Verbatim),
            "{name}"
        );
    }
    for word in [0x1ee0_2800, 0x1ea0_2800, 0x1e60_2018 | 1, 0x1e60_9800] {
        assert_eq!(
            GuestInstruction::decode(ProgramCounter(0), word).class(),
            InstructionClass::Exit(ExitReason::Undefined),
            "{word:08x}"
        );
    }
}

#[test]
fn vector_integer_fp_permute_and_table_admit_only_allocated_forms() {
    for (name, word) in [
        ("add v0.16b, v0.16b, v1.16b", 0x4e21_8400),
        ("fadd v0.2d, v0.2d, v1.2d", 0x4e61_d400),
        ("zip1 v0.16b, v0.16b, v1.16b", 0x4e01_3800),
        ("tbl v0.16b, {v0.16b}, v1.16b", 0x4e01_0000),
    ] {
        assert_eq!(
            GuestInstruction::decode(ProgramCounter(0), word).class(),
            InstructionClass::Copy(CopyKind::Verbatim),
            "{name}"
        );
    }
    for word in [0x0e61_d400, 0x0ec1_3800, 0x4e41_0000] {
        assert_eq!(
            GuestInstruction::decode(ProgramCounter(0), word).class(),
            InstructionClass::Exit(ExitReason::Undefined),
            "{word:08x}"
        );
    }
}

/// The host's CPU does these as they are. Each word is what GNU's assembler makes of the text.
#[test]
fn a_step_of_a_cipher_is_copied() {
    for (name, word) in [
        ("aese v1.16b, v2.16b", 0x4e28_4841),
        ("aesd v1.16b, v2.16b", 0x4e28_5841),
        ("aesmc v1.16b, v2.16b", 0x4e28_6841),
        ("aesimc v1.16b, v2.16b", 0x4e28_7841),
        ("sha1c q1, s2, v3.4s", 0x5e03_0041),
        ("sha1p q1, s2, v3.4s", 0x5e03_1041),
        ("sha1m q1, s2, v3.4s", 0x5e03_2041),
        ("sha1su0 v1.4s, v2.4s, v3.4s", 0x5e03_3041),
        ("sha256h q1, q2, v3.4s", 0x5e03_4041),
        ("sha256h2 q1, q2, v3.4s", 0x5e03_5041),
        ("sha256su1 v1.4s, v2.4s, v3.4s", 0x5e03_6041),
        ("sha1h s1, s2", 0x5e28_0841),
        ("sha1su1 v1.4s, v2.4s", 0x5e28_1841),
        ("sha256su0 v1.4s, v2.4s", 0x5e28_2841),
        ("pmull v1.1q, v2.1d, v3.1d", 0x0ee3_e041),
        ("pmull2 v1.1q, v2.2d, v3.2d", 0x4ee3_e041),
    ] {
        assert_eq!(
            GuestInstruction::decode_el0(ProgramCounter(0), word).class(),
            InstructionClass::Copy(CopyKind::Verbatim),
            "{name}"
        );
    }
    for (name, word) in [
        ("the place before aese", 0x4e28_3841),
        ("the place after aesimc", 0x4e28_8841),
        ("aese with another size", 0x4e68_4841),
        ("aese on half a register", 0x0e28_4841),
        ("the place after sha256su1", 0x5e03_7041),
        ("sha1c with another size", 0x5e43_0041),
        ("the place after sha256su0", 0x5e28_3841),
        ("sha512h q1, q2, v3.2d", 0xce63_8041),
        ("eor3 v1.16b, v2.16b, v3.16b, v4.16b", 0xce03_1041),
        ("sm4e v1.4s, v2.4s", 0xcec0_8441),
        ("pmull of 32 bits", 0x0ea3_e041),
    ] {
        assert_eq!(
            GuestInstruction::decode_el0(ProgramCounter(0), word).class(),
            InstructionClass::Exit(ExitReason::Undefined),
            "{name}"
        );
    }
}

#[test]
fn el0_static_census_admits_baseline_families_and_rejects_extensions() {
    use InstructionClass::{Copy, Exit};
    for (name, word, expected) in [
        ("chkfeat x16", 0xd503_251f, Copy(CopyKind::NoOperation)),
        ("fadd d0, d0, d1", 0x1e61_2800, Copy(CopyKind::Verbatim)),
        (
            "add v0.16b, v0.16b, v1.16b",
            0x4e21_8400,
            Copy(CopyKind::Verbatim),
        ),
        ("ld1 {v0.16b}, [x0]", 0x4c40_7000, Exit(ExitReason::Memory)),
        ("ldr q0, [x0]", 0x3dc0_0000, Exit(ExitReason::Memory)),
        (
            "prfm pldl1keep, [x0]",
            0xf980_0000,
            Exit(ExitReason::Memory),
        ),
        ("ldxr x0, [x1]", 0xc85f_7c20, Exit(ExitReason::Memory)),
        ("stlxr w2, x0, [x1]", 0xc802_fc20, Exit(ExitReason::Memory)),
        (
            "crc32x w2, w0, x1",
            0x9ac1_4c02,
            Exit(ExitReason::RegisterCompute),
        ),
        ("extr x0, x0, x1, #1", 0x93c1_0400, Copy(CopyKind::Verbatim)),
        ("clz x0, x0", 0xdac0_1000, Copy(CopyKind::Verbatim)),
        (
            "isb",
            0xd503_3fdf,
            Exit(ExitReason::InstructionSynchronization),
        ),
        (
            "mrs x0, nzcv",
            0xd53b_4200,
            Exit(ExitReason::SystemRegister),
        ),
        ("ptrue p0.b", 0x2518_e3e0, Exit(ExitReason::Undefined)),
        (
            "ldadd x0, x0, [x1]",
            0xf820_0020,
            Exit(ExitReason::Undefined),
        ),
        (
            "casa x0, x1, [x2]",
            0xc8e0_7c41,
            Exit(ExitReason::Undefined),
        ),
        (
            "cpyfp [x3]!, [x1]!, x2!",
            0x1901_0443,
            Exit(ExitReason::Undefined),
        ),
    ] {
        assert_eq!(
            GuestInstruction::decode_el0(ProgramCounter(0x1000), word).class(),
            expected,
            "{name} ({word:08x})",
        );
    }
}
