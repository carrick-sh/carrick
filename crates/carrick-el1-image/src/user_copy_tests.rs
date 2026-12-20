//! Real-binary witnesses for `carrick-el1`'s compiled ARM64
//! `copy_to_user_guarded` and `copy_from_user_guarded` symbols (#4189, #4171).
//!
//! Reads the actual compiled `carrick-el1` ELF from `OUT_DIR` and decodes both
//! symbols with `carrick-softcpu-aarch64`'s own decoder so a bulk page-run
//! copy cannot silently regress back to an 8-byte `STTR`/`LDTR` loop.

use std::path::PathBuf;

use carrick_softcpu_aarch64::{
    Decoded, Instruction, NamedSystemRegister, PstateField, SystemDirection, Translation,
    decode_instruction,
};

fn el1_elf_path() -> PathBuf {
    PathBuf::from(env!("OUT_DIR"))
        .join("el1-target")
        .join("aarch64-unknown-none-softfloat")
        .join("el1-image")
        .join("carrick-el1")
}

fn read_u16(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

fn read_u32(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn read_u64(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().expect("u64 slice"))
}

struct ElfSymbol {
    addr: u64,
    size: u64,
}

fn extract_symbol_words(elf: &[u8], needle: &str) -> Vec<u32> {
    assert_eq!(&elf[0..4], b"\x7fELF", "not an ELF binary");
    assert_eq!(elf[4], 2, "expected ELF64");
    assert_eq!(elf[5], 1, "expected little-endian ELF64");

    let e_shoff = read_u64(elf, 40) as usize;
    let e_shentsize = read_u16(elf, 58) as usize;
    let e_shnum = read_u16(elf, 60) as usize;
    let mut sym: Option<ElfSymbol> = None;

    for i in 0..e_shnum {
        let sh = e_shoff + i * e_shentsize;
        let sh_type = read_u32(elf, sh + 4);
        if sh_type != 2 {
            // SHT_SYMTAB
            continue;
        }
        let sh_offset = read_u64(elf, sh + 24) as usize;
        let sh_size = read_u64(elf, sh + 32) as usize;
        let sh_link = read_u32(elf, sh + 40) as usize;
        let sh_entsize = read_u64(elf, sh + 56) as usize;
        let str_sh = e_shoff + sh_link * e_shentsize;
        let str_off = read_u64(elf, str_sh + 24) as usize;
        let str_size = read_u64(elf, str_sh + 32) as usize;
        let strtab = &elf[str_off..str_off + str_size];

        let count = sh_size / sh_entsize;
        for j in 0..count {
            let st = sh_offset + j * sh_entsize;
            let st_name = read_u32(elf, st) as usize;
            let st_value = read_u64(elf, st + 8);
            let st_size = read_u64(elf, st + 16);
            if st_value == 0 || st_size == 0 || st_name >= strtab.len() {
                continue;
            }
            let end = strtab[st_name..]
                .iter()
                .position(|&b| b == 0)
                .map_or(strtab.len(), |p| st_name + p);
            let name = std::str::from_utf8(&strtab[st_name..end]).unwrap_or("");
            if name.contains(needle) {
                sym = Some(ElfSymbol {
                    addr: st_value,
                    size: st_size,
                });
                break;
            }
        }
    }

    let sym = sym.unwrap_or_else(|| panic!("symbol containing {needle:?} not found in EL1 ELF"));
    let e_phoff = read_u64(elf, 32) as usize;
    let e_phentsize = read_u16(elf, 54) as usize;
    let e_phnum = read_u16(elf, 56) as usize;

    for i in 0..e_phnum {
        let ph = e_phoff + i * e_phentsize;
        let p_type = read_u32(elf, ph);
        if p_type != 1 {
            // PT_LOAD
            continue;
        }
        let p_offset = read_u64(elf, ph + 8);
        let p_vaddr = read_u64(elf, ph + 16);
        let p_filesz = read_u64(elf, ph + 32);
        if sym.addr >= p_vaddr && sym.addr + sym.size <= p_vaddr + p_filesz {
            let start = (p_offset + (sym.addr - p_vaddr)) as usize;
            let len = sym.size as usize;
            assert_eq!(len % 4, 0, "AArch64 symbol size must be word-aligned");
            return (0..len)
                .step_by(4)
                .map(|off| read_u32(elf, start + off))
                .collect();
        }
    }
    panic!(
        "PT_LOAD segment covering {needle:?} at {:#x} not found",
        sym.addr
    );
}

fn assert_bulk_page_run_copy(symbol: &str, expected_at: Translation) {
    let path = el1_elf_path();
    let elf = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("read compiled EL1 ELF {}: {e}", path.display()));
    let words = extract_symbol_words(&elf, symbol);
    let mut at_count = 0usize;
    let mut pan_lower = 0usize;
    let mut pan_restore = 0usize;
    let mut pair_mem = 0usize;
    let mut unprivileged_mem = 0usize;

    for (idx, word) in words.iter().copied().enumerate() {
        let insn = decode_instruction(word);
        match insn {
            Instruction::CensusGap(Decoded::AddressTranslate { op, .. }) if op == expected_at => {
                at_count += 1;
            }
            Instruction::PstateImmediate(p) if p.field == PstateField::Pan && p.immediate == 0 => {
                pan_lower += 1;
            }
            Instruction::SystemAccess(a)
                if a.direction == SystemDirection::Write
                    && NamedSystemRegister::from_encoding(a.encoding)
                        == NamedSystemRegister::Pan =>
            {
                pan_restore += 1;
            }
            Instruction::PairMemory(_) => {
                // Ignore prologue/epilogue x29/x30 frame save/restore.
                if idx > 0 && idx + 2 < words.len() {
                    pair_mem += 1;
                }
            }
            Instruction::UnprivilegedMemory(_) => {
                unprivileged_mem += 1;
            }
            _ => {}
        }
    }

    assert!(
        at_count >= 1,
        "{symbol} must validate each page with {expected_at:?} (found {at_count})"
    );
    assert!(
        pan_lower >= 1 && pan_restore >= 2,
        "{symbol} must lower PAN once and restore it on both normal and fixup paths \
         (lower={pan_lower}, restore={pan_restore})"
    );
    assert!(
        pair_mem >= 2,
        "{symbol} must copy bulk page runs with LDP/STP pairs (found {pair_mem} non-prologue pairs; \
         unprivileged={unprivileged_mem})"
    );
}

#[test]
fn compiled_el1_copy_to_user_guarded_uses_bulk_page_run_copy() {
    assert_bulk_page_run_copy("copy_to_user_guarded", Translation::S1E0W);
}

#[test]
fn compiled_el1_copy_from_user_guarded_uses_bulk_page_run_copy() {
    assert_bulk_page_run_copy("copy_from_user_guarded", Translation::S1E0R);
}
