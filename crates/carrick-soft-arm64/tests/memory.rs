#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use carrick_soft_arm64::{Instruction, decode_instruction};

#[test]
fn scalar_memory_forms_are_typed() {
    for word in [
        0xf9400820, // ldr x0, [x1, #16]
        0xf8408420, // ldr x0, [x1], #8
        0xf8008c20, // str x0, [x1, #8]!
        0x38dff020, // ldursb w0, [x1, #-1]
        0xf8627820, // ldr x0, [x1, x2, lsl #3]
        0x58000040, // ldr x0, pc+8
        0x3dc00420, // ldr q0, [x1, #16]
    ] {
        assert_ne!(
            decode_instruction(word),
            Instruction::Unallocated,
            "{word:08x}"
        );
    }
}

#[test]
fn scalar_reserved_neighbours_fail_shut() {
    for word in [0xf9c00000, 0xb9c00000, 0x7dc00000, 0xdc000000, 0xf8620820] {
        assert_eq!(
            decode_instruction(word),
            Instruction::Unallocated,
            "{word:08x}"
        );
    }
}

#[test]
fn scalar_literal_offset_does_not_include_rt() {
    use carrick_soft_arm64::{
        MemoryAddress, MemoryIndex, MemoryOperation, MemoryRegister, MemorySize, Width,
    };
    for rt in 0..32 {
        let Instruction::ScalarMemory(m) = decode_instruction(0x58ffffe0 | rt) else {
            panic!("literal missing")
        };
        let MemoryAddress::Literal(offset) = m.address else {
            panic!("wrong addressing")
        };
        assert_eq!(offset.bytes(), -4);
    }
    let Instruction::ScalarMemory(m) = decode_instruction(0x38dff020) else {
        panic!("signed load missing")
    };
    assert_eq!(m.operation, MemoryOperation::LoadSigned);
    assert_eq!(m.size, MemorySize::Byte);
    assert!(matches!(
        m.register,
        MemoryRegister::Integer {
            width: Width::W32,
            ..
        }
    ));
    let MemoryAddress::Immediate {
        offset,
        index,
        unscaled,
        ..
    } = m.address
    else {
        panic!("wrong addressing")
    };
    assert_eq!(offset.bytes(), -1);
    assert_eq!(index, MemoryIndex::Offset);
    assert!(unscaled);
}

#[test]
fn pair_memory_forms_are_typed() {
    for word in [
        0xa9bf7bfd, 0xa8c17bfd, 0xa9400440, 0x69400440, 0x28400440, 0xad400440,
    ] {
        assert_ne!(
            decode_instruction(word),
            Instruction::Unallocated,
            "{word:08x}"
        );
    }
}

#[test]
fn reserved_pair_encodings_fail_shut() {
    for word in [0xe9400440, 0xec400440, 0x68400440] {
        assert_eq!(
            decode_instruction(word),
            Instruction::Unallocated,
            "{word:08x}"
        );
    }
}

#[test]
fn acquire_release_and_exclusive_forms_are_typed() {
    for word in [
        0xc8dffc20, 0xc89ffc20, 0xc85f7c20, 0xc8027c20, 0xc85ffc20, 0xc802fc20, 0xc87f0840,
        0xc8230840, 0x085ffc20,
    ] {
        assert_ne!(
            decode_instruction(word),
            Instruction::Unallocated,
            "{word:08x}"
        );
    }
}

#[test]
fn atomic_transfer_reserved_fields_fail_shut() {
    // Reserved/unsupported encodings:
    // - 0xc85f0020: non-pair LDXR with rt2 != 31
    // - 0xc8407c20: LDXR with rs != 31
    // - 0xc89f7c20: STLLR (LORegions, unsupported)
    // - 0xc8bff820: CAS encoding with rt2 == 30 != 31
    // - 0x087f0020: byte-pair LDXP (size < 2)
    // - 0x48217c20: CASP whose first pair begins with an odd register
    for word in [
        0xc85f0020, 0xc8407c20, 0xc89f7c20, 0xc8bff820, 0x087f0020, 0x48217c20,
    ] {
        assert_eq!(
            decode_instruction(word),
            Instruction::Unallocated,
            "{word:08x}"
        );
    }
    // 0xc8bffc20 is valid ARMv8.1 LSE `casl xzr, x0, [x1]`.
    let Instruction::AtomicCas(cas) = decode_instruction(0xc8bffc20) else {
        panic!("expected AtomicCas for 0xc8bffc20 (casl xzr, x0, [x1])");
    };
    assert_eq!(cas.size.bytes(), 8);
    assert!(!cas.acquire);
    assert!(cas.release);
}

/// Arm ARM DDI0487G.a C7.2.332: shift = S ? scale : 0.
/// LLVM 22.1.2's no-aliases printer reports LSL #4 for both Q words;
/// its default printer distinguishes them. Both encodings stay supported.
#[test]
fn q_register_offset_preserves_the_architectural_scale_bit() {
    use carrick_soft_arm64::{Extend, MemoryAddress, MemorySize};
    for (word, expected_scaled) in [(0x3ca06800, false), (0x3ca07800, true)] {
        let Instruction::ScalarMemory(m) = decode_instruction(word) else {
            panic!("Q register-offset transfer missing");
        };
        assert_eq!(m.size, MemorySize::Quad);
        let MemoryAddress::Register { extend, scaled, .. } = m.address else {
            panic!("wrong addressing form");
        };
        assert_eq!(extend, Extend::Uxtx);
        assert_eq!(scaled, expected_scaled);
        let shift = if scaled {
            m.size.bytes().trailing_zeros()
        } else {
            0
        };
        assert_eq!(shift, if expected_scaled { 4 } else { 0 });
    }
}
