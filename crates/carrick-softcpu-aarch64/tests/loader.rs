use carrick_softcpu_aarch64::*;

#[test]
fn eret_loader_red_witness() {
    assert_eq!(decode_instruction(0xd69f03e0), Instruction::Eret);
}

#[test]
fn ldadd_loader_red_witness() {
    assert_ne!(decode_instruction(0xf8f1021f), Instruction::Unallocated);
}

#[test]
fn tlbi_loader_red_witness() {
    assert_ne!(decode_instruction(0xd508831f), Instruction::Unallocated);
}

#[test]
fn el0_entry_trampoline_span_is_typed_and_has_no_undefined_word() {
    let bytes = carrick_mem::memory::el0_trampoline_bytes();
    assert_loader_vector_spans_typed(&bytes);
    let words: Vec<u32> = bytes
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .collect();
    let blocks = translate::split_span(
        state::ProgramCounter(carrick_mem::memory::LINUX_EL0_TRAMPOLINE_BASE),
        &words,
        translate::BlockLimits::default(),
    );
    assert!(!blocks.is_empty());
    for block in &blocks {
        for instruction in block.instructions() {
            assert_ne!(
                instruction.class(),
                translate::InstructionClass::Exit(translate::ExitReason::Undefined),
                "PC={:#x} word={:#010x}",
                instruction.pc().0,
                instruction.word()
            );
        }
        translate::emit_block(block).expect("trampoline block translates");
    }
}

use std::process::Command;
fn object(words: &[u32]) -> Vec<u8> {
    let text_end = 64 + 4 * words.len();
    let shoff = (text_end + 7) & !7;
    let mut b = vec![0; shoff + 128];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    b[16..18].copy_from_slice(&1u16.to_le_bytes());
    b[18..20].copy_from_slice(&183u16.to_le_bytes());
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    b[52..54].copy_from_slice(&64u16.to_le_bytes());
    b[58..60].copy_from_slice(&64u16.to_le_bytes());
    b[60..62].copy_from_slice(&2u16.to_le_bytes());
    let section = shoff + 64;
    b[section + 4..section + 8].copy_from_slice(&1u32.to_le_bytes());
    b[section + 8..section + 16].copy_from_slice(&6u64.to_le_bytes());
    b[section + 24..section + 32].copy_from_slice(&64u64.to_le_bytes());
    b[section + 32..section + 40].copy_from_slice(&(4 * words.len() as u64).to_le_bytes());
    b[section + 48..section + 56].copy_from_slice(&4u64.to_le_bytes());
    for (i, w) in words.iter().enumerate() {
        b[64 + 4 * i..68 + 4 * i].copy_from_slice(&w.to_le_bytes());
    }
    b
}

fn oracle_lines(words: &[u32], group: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join(format!("carrick-a64-{group}-{}.o", std::process::id()));
    std::fs::write(&path, object(words))?;
    let output =
        Command::new(std::env::var_os("CARRICK_LLVM_OBJDUMP").ok_or("set CARRICK_LLVM_OBJDUMP")?)
            .args([
                "-D",
                "-M",
                "no-aliases",
                "--no-print-imm-hex",
                "--no-show-raw-insn",
                "--no-leading-addr",
            ])
            .arg(&path)
            .output()?;
    std::fs::remove_file(path)?;
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout)?;
    let lines: Vec<_> = text
        .lines()
        .filter(|s| s.starts_with(' ') && !s.trim().is_empty())
        .map(|line| {
            line.split("//")
                .next()
                .unwrap_or_default()
                .split(" <")
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .map(|line: String| {
            line.split_whitespace()
                .map(|part| {
                    if let Some(hex) = part.strip_prefix("#0x") {
                        u32::from_str_radix(hex, 16)
                            .map_or_else(|_| part.to_owned(), |value| format!("#{value}"))
                    } else {
                        part.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    assert_eq!(lines.len(), words.len());
    Ok(lines)
}

fn reg_text(r: OperandRegister, wide: bool) -> String {
    match r {
        OperandRegister::Sp => "sp".into(),
        OperandRegister::Zr => if wide { "xzr" } else { "wzr" }.into(),
        OperandRegister::Gpr(n) => format!("{}{}", if wide { 'x' } else { 'w' }, n.number()),
    }
}

#[test]
fn ldadd_all_operands_and_reserved_neighbours() {
    let mut words = Vec::new();
    let mut expected = Vec::new();
    let full = std::env::var_os("CARRICK_LLVM_OBJDUMP").is_some();
    for size in 0..4 {
        for ordering in 0..4 {
            for rs in 0..32 {
                for rn in 0..32 {
                    for rt in 0..32 {
                        if !full && (rs != rn || (rt != 0 && rt != 31)) {
                            continue;
                        }
                        let w = 0x38200000 | size << 30 | ordering << 22 | rs << 16 | rn << 5 | rt;
                        let Instruction::AtomicRmw(a) = decode_instruction(w) else {
                            panic!("{w:08x}")
                        };
                        assert_eq!(a.op, carrick_softcpu_aarch64::AtomicRmwOp::Add);
                        assert_eq!(a.size.bytes(), 1 << size);
                        assert_eq!(a.acquire, ordering & 2 != 0);
                        assert_eq!(a.release, ordering & 1 != 0);
                        assert_eq!(a.acquires(), ordering & 2 != 0 && rt != 31);
                        let wide = size == 3;
                        assert_eq!(
                            reg_text(a.source, wide),
                            if rs == 31 {
                                if wide { "xzr".into() } else { "wzr".into() }
                            } else {
                                format!("{}{rs}", if wide { 'x' } else { 'w' })
                            }
                        );
                        assert_eq!(
                            reg_text(a.destination, wide),
                            if rt == 31 {
                                if wide { "xzr".into() } else { "wzr".into() }
                            } else {
                                format!("{}{rt}", if wide { 'x' } else { 'w' })
                            }
                        );
                        assert_eq!(
                            reg_text(a.base, true),
                            if rn == 31 {
                                "sp".into()
                            } else {
                                format!("x{rn}")
                            }
                        );
                        // C6.2.99–101 fixed V, bit 24, and bits 11:10.
                        for bit in [26, 24, 11, 10] {
                            assert!(
                                !matches!(
                                    decode_instruction(w ^ (1 << bit)),
                                    Instruction::AtomicRmw(_)
                                ),
                                "{w:08x} bit {bit}"
                            );
                        }
                        // All 9 ARMv8.1 LSE RMW opcodes (0..=8) decode to typed AtomicRmwOp;
                        // opc 9..=15 remain Unallocated.
                        let expected_ops = [
                            carrick_softcpu_aarch64::AtomicRmwOp::Add,
                            carrick_softcpu_aarch64::AtomicRmwOp::Clear,
                            carrick_softcpu_aarch64::AtomicRmwOp::Xor,
                            carrick_softcpu_aarch64::AtomicRmwOp::Set,
                            carrick_softcpu_aarch64::AtomicRmwOp::Smax,
                            carrick_softcpu_aarch64::AtomicRmwOp::Smin,
                            carrick_softcpu_aarch64::AtomicRmwOp::Umax,
                            carrick_softcpu_aarch64::AtomicRmwOp::Umin,
                            carrick_softcpu_aarch64::AtomicRmwOp::Swap,
                        ];
                        for (opc, &expected_op) in expected_ops.iter().enumerate().skip(1) {
                            let Instruction::AtomicRmw(rmw) =
                                decode_instruction(w | (opc as u32) << 12)
                            else {
                                panic!("expected AtomicRmw for opc={opc}");
                            };
                            assert_eq!(rmw.op, expected_op);
                        }
                        for opc in 9..16 {
                            assert_eq!(decode_instruction(w | opc << 12), Instruction::Unallocated);
                        }
                        expected.push(format!(
                            "ldadd{}{} {}, {}, [{}]",
                            ["", "l", "a", "al"][ordering as usize],
                            ["b", "h", "", ""][size as usize],
                            reg_text(a.source, wide),
                            reg_text(a.destination, wide),
                            reg_text(a.base, true)
                        ));
                        words.push(w);
                    }
                }
            }
        }
    }
    if full {
        assert_eq!(words.len(), 524_288);
        assert_eq!(oracle_lines(&words, "ldadd").unwrap(), expected);
    }
    println!(
        "LDADD: {} words; zero operand/class mismatches",
        words.len()
    );
}

#[test]
fn cas_exact_encoding_and_neighbours() {
    for size in 0..4u32 {
        for acquire in [false, true] {
            for release in [false, true] {
                for rs in [0u32, 1, 15, 30, 31] {
                    for rn in [0u32, 3, 30, 31] {
                        for rt in [0u32, 2, 17, 31] {
                            let w = 0x08a0_7c00
                                | (size << 30)
                                | (u32::from(acquire) << 22)
                                | (rs << 16)
                                | (u32::from(release) << 15)
                                | (rn << 5)
                                | rt;
                            let Instruction::AtomicCas(cas) = decode_instruction(w) else {
                                panic!("expected AtomicCas for {w:08x}");
                            };
                            assert_eq!(classify(w), A64Class::LseAtomic, "{w:08x}");
                            assert_eq!(cas.size.bytes(), 1 << size);
                            assert_eq!(cas.acquire, acquire);
                            assert_eq!(cas.release, release);
                            let wide = size == 3;
                            assert_eq!(
                                reg_text(cas.compare, wide),
                                if rs == 31 {
                                    if wide { "xzr".into() } else { "wzr".into() }
                                } else {
                                    format!("{}{rs}", if wide { 'x' } else { 'w' })
                                }
                            );
                            assert_eq!(
                                reg_text(cas.value, wide),
                                if rt == 31 {
                                    if wide { "xzr".into() } else { "wzr".into() }
                                } else {
                                    format!("{}{rt}", if wide { 'x' } else { 'w' })
                                }
                            );
                            assert_eq!(
                                reg_text(cas.base, true),
                                if rn == 31 {
                                    "sp".into()
                                } else {
                                    format!("x{rn}")
                                }
                            );
                            // Flipping any fixed bit in [29:23], 21, or [14:10] must leave AtomicCas
                            // and must leave classify()'s A64Class::LseAtomic.
                            for bit in [29, 28, 27, 26, 25, 24, 23, 21, 14, 13, 12, 11, 10] {
                                let neighbour = w ^ (1 << bit);
                                assert!(
                                    !matches!(
                                        decode_instruction(neighbour),
                                        Instruction::AtomicCas(_)
                                    ),
                                    "{w:08x} bit {bit}"
                                );
                                assert_ne!(
                                    classify(neighbour),
                                    A64Class::LseAtomic,
                                    "{w:08x} bit {bit}"
                                );
                                if (10..=14).contains(&bit) {
                                    assert_eq!(
                                        classify(neighbour),
                                        A64Class::Unknown,
                                        "reserved rt2 neighbour {neighbour:08x} bit {bit}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn eret_exact_encoding_and_neighbours() {
    let words: Vec<_> = (0xd69f0000..=0xd69fffff).collect();
    for &w in &words {
        assert_eq!(
            decode_instruction(w),
            if w == 0xd69f03e0 {
                Instruction::Eret
            } else {
                Instruction::Unallocated
            },
            "{w:08x}"
        );
    }
    if std::env::var_os("CARRICK_LLVM_OBJDUMP").is_some() {
        let lines = oracle_lines(&words, "eret").unwrap();
        assert_eq!(lines.iter().filter(|s| *s == "eret").count(), 1);
        assert_eq!(lines[0x3e0], "eret");
    }
}

#[test]
fn sys_space_tlbi_fields_and_names() {
    // Arm ARM DDI0487G.a C6.2.328 SYS, C6.2.329 SYSL, and C6.2.332 TLBI.
    // Operation names come from the TLBI leaf.
    let names = [
        (
            0,
            3,
            "vmalle1is vae1is aside1is vaae1is - vale1is - vaale1is",
        ),
        (0, 7, "vmalle1 vae1 aside1 vaae1 - vale1 - vaale1"),
        (4, 0, "- ipas2e1is ripas2e1is - - ipas2le1is ripas2le1is -"),
        (4, 3, "alle2is vae2is - - alle1is vale2is vmalls12e1is -"),
        (
            4,
            4,
            "ipas2e1os ipas2e1 ripas2e1 ripas2e1os ipas2le1os ipas2le1 ripas2le1 ripas2le1os",
        ),
        (4, 7, "alle2 vae2 - - alle1 vale2 vmalls12e1 -"),
        (6, 3, "alle3is vae3is - - - vale3is - -"),
        (6, 7, "alle3 vae3 - - - vale3 - -"),
        (
            0,
            1,
            "vmalle1os vae1os aside1os vaae1os - vale1os - vaale1os",
        ),
        (4, 1, "alle2os vae2os - - alle1os vale2os vmalls12e1os -"),
        (6, 1, "alle3os vae3os - - - vale3os - -"),
        (0, 2, "- rvae1is - rvaae1is - rvale1is - rvaale1is"),
        (0, 5, "- rvae1os - rvaae1os - rvale1os - rvaale1os"),
        (0, 6, "- rvae1 - rvaae1 - rvale1 - rvaale1"),
        (4, 2, "- rvae2is - - - rvale2is - -"),
        (4, 5, "- rvae2os - - - rvale2os - -"),
        (4, 6, "- rvae2 - - - rvale2 - -"),
        (6, 2, "- rvae3is - - - rvale3is - -"),
        (6, 5, "- rvae3os - - - rvale3os - -"),
        (6, 6, "- rvae3 - - - rvale3 - -"),
    ];
    let mut reserved_tlbi = Vec::new();
    for w in (0xd5008000..=0xd507ffff).chain(0xd5288000..=0xd52fffff) {
        // Only CRn=8 is the TLBI neighbourhood; the surrounding space
        // contains allocated hints, barriers, PSTATE and system registers.
        if (w >> 12) & 15 == 8 {
            assert_eq!(decode_instruction(w), Instruction::Unallocated, "{w:08x}");
            reserved_tlbi.push(w);
        }
    }
    if std::env::var_os("CARRICK_LLVM_OBJDUMP").is_some() {
        for line in oracle_lines(&reserved_tlbi, "reserved-tlbi").unwrap() {
            assert!(!line.starts_with("tlbi "), "reserved neighbour: {line}");
        }
    }
    let words: Vec<_> = (0xd5088000..=0xd50fffff).collect();
    let llvm =
        std::env::var_os("CARRICK_LLVM_OBJDUMP").map(|_| oracle_lines(&words, "sys").unwrap());
    let mut typed = 0;
    for (i, &w) in words.iter().enumerate() {
        let (op1, crn, crm, op2, rt) = (
            (w >> 16) & 7,
            (w >> 12) & 15,
            (w >> 8) & 15,
            (w >> 5) & 7,
            w & 31,
        );
        let name = names
            .iter()
            .find(|r| r.0 == op1 && r.1 == crm && crn == 8)
            .map(|r| r.2.split_whitespace().nth(op2 as usize).unwrap())
            .unwrap_or("-");
        let d = decode_instruction(w);
        if name == "-" {
            match w & !31 {
                0xd50b_7420 => assert!(matches!(d, Instruction::DataCacheZero(_))),
                0xd50b_7520 => assert!(matches!(
                    d,
                    Instruction::InstructionCache(carrick_softcpu_aarch64::IcOperation::Ivau(_))
                )),
                // DC CVAC, DC CVAU and DC CIVAC.
                0xd50b_7a20 | 0xd50b_7b20 | 0xd50b_7e20 => {
                    assert!(matches!(d, Instruction::DataCacheClean(_)), "{w:08x}");
                }
                _ if matches!(d, Instruction::CensusGap(Decoded::AddressTranslate { .. })) => {}
                _ => assert_eq!(d, Instruction::Unallocated, "{w:08x}"),
            }
            continue;
        }
        let Instruction::SystemOperation(s) = d else {
            panic!("{w:08x}")
        };
        assert_eq!(
            (
                u32::from(s.op1),
                u32::from(s.crn),
                u32::from(s.crm),
                u32::from(s.op2)
            ),
            (op1, crn, crm, op2)
        );
        assert_eq!(format!("{:?}", s.operation).to_lowercase(), name);
        assert_eq!(
            reg_text(s.rt, true),
            if rt == 31 {
                "xzr".into()
            } else {
                format!("x{rt}")
            }
        );
        if let Some(lines) = &llvm {
            // LLVM uses either the TLBI alias or SYS for operandless operations
            // with a non-ZR Rt. Both must preserve the exact operation and operand.
            let alias = format!(
                "tlbi {name}{}",
                if rt == 31 && (name.starts_with("vmall") || name.starts_with("alle")) {
                    String::new()
                } else {
                    format!(", {}", reg_text(s.rt, true))
                }
            );
            let sys = format!(
                "sys #{op1}, c{crn}, c{crm}, #{op2}{}",
                if rt == 31 {
                    String::new()
                } else {
                    format!(", x{rt}")
                }
            );
            assert!(
                lines[i] == alias || lines[i] == sys,
                "{w:08x}: {} != {alias} or {sys}",
                lines[i]
            );
        }
        typed += 1;
    }
    assert_eq!(typed, 78 * 32);
    println!(
        "SYS: {} words, {typed} TLBI; zero field/name mismatches",
        words.len()
    );
}

#[test]
fn tlbi_neighbours_with_msr_op0_are_system_register_writes() {
    // DDI0487G.a C6.2.196 MSR (register), with op0=3 and CRn=8.
    for word in (0xd5188000..=0xd51fffff).filter(|word| (word >> 12) & 15 == 8) {
        assert!(
            matches!(
                decode_instruction(word),
                Instruction::SystemAccess(SystemAccess {
                    direction: SystemDirection::Write,
                    ..
                })
            ),
            "{word:08x}"
        );
    }
}

#[test]
fn tlbi_rejects_fixed_opcode_bit_neighbours() {
    // DDI0487G.a C6.2.332 fixes bits 31:22 for every TLBI.
    for bit in 22..32 {
        let word = 0xd508831f ^ (1 << bit);
        assert!(
            !matches!(decode_instruction(word), Instruction::SystemOperation(_)),
            "{word:08x} bit {bit}"
        );
    }
}

#[test]
fn ic_iallu_and_ialluis_require_xzr_and_reject_fixed_bit_neighbours() {
    // DDI0487G.a C6.2.95: IC IALLUIS (0xd508711f) and IC IALLU (0xd508751f)
    // require Rt == 31; Rt != 31 and SYSL/fixed-bit neighbours are not IC.
    assert_eq!(
        decode_instruction(0xd508_711f),
        Instruction::InstructionCache(IcOperation::Ialluis)
    );
    assert_eq!(
        decode_instruction(0xd508_751f),
        Instruction::InstructionCache(IcOperation::Iallu)
    );
    for base in [0xd508_7100u32, 0xd508_7500] {
        for rt in 0..31 {
            assert_eq!(
                decode_instruction(base | rt),
                Instruction::Unallocated,
                "{:08x}",
                base | rt
            );
        }
        let exact = base | 31;
        for bit in 19..32 {
            let neighbour = exact ^ (1 << bit);
            assert!(
                !matches!(
                    decode_instruction(neighbour),
                    Instruction::InstructionCache(_)
                ),
                "{neighbour:08x} bit {bit}"
            );
        }
    }
}

/// Decode concatenated production pages generated by the census's memory builders.
/// Set CARRICK_A64_LOADER_SPANS to the temporary raw span file; no words are stored here.
#[test]
#[ignore = "requires CARRICK_A64_LOADER_SPANS generated from production loader/vector builders"]
fn generated_loader_vector_spans_are_typed() -> std::io::Result<()> {
    let path = std::env::var_os("CARRICK_A64_LOADER_SPANS").expect("set CARRICK_A64_LOADER_SPANS");
    let bytes = std::fs::read(path)?;
    assert_loader_vector_spans_typed(&bytes);
    Ok(())
}

fn assert_loader_vector_spans_typed(bytes: &[u8]) {
    assert!(!bytes.is_empty(), "no generated code measured");
    assert_eq!(bytes.len() % 4, 0, "partial instruction in generated spans");
    let mut words = 0;
    for (offset, b) in bytes.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        assert_ne!(
            decode_instruction(word),
            Instruction::Unallocated,
            "offset={:x} word={word:08x}",
            offset * 4
        );
        words += 1;
    }
    println!("typed {words} generated production loader/vector words");
}

#[test]
fn generated_loader_vector_spans_reject_eretaa() -> std::io::Result<()> {
    let path =
        std::env::temp_dir().join(format!("carrick-a64-negative-{}.bin", std::process::id()));
    // DDI0487G.a C6.2.88 ERETAA and ERETAB, then the bit-11 neighbour of
    // ERET (C6.2.87) with its original op4=00000.
    for word in [0xd69f0bffu32, 0xd69f0fff, 0xd69f0be0] {
        std::fs::write(&path, word.to_le_bytes())?;
        let bytes = std::fs::read(&path)?;
        std::fs::remove_file(&path)?;

        let Err(panic) = std::panic::catch_unwind(|| assert_loader_vector_spans_typed(&bytes))
        else {
            panic!("{word:08x} must fail the production span witness");
        };
        let diagnostic = format!("offset=0 word={word:08x}");
        assert!(
            panic
                .downcast_ref::<String>()
                .and_then(|message| message.lines().next())
                .is_some_and(|line| line.ends_with(&diagnostic)),
            "{word:08x} failed without the typed-decode diagnostic: {panic:?}"
        );
    }
    Ok(())
}
