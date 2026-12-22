use carrick_arch::{Rights, UserVa};
use carrick_linux_abi::{BadProgram, parse, x86_64};

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

fn build_elf(entry: u64, phdrs: &[PhdrSpec], body: &[u8]) -> Vec<u8> {
    let phoff = 64u64;
    let total = 64 + phdrs.len() * 56 + body.len();
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&(x86_64::ELF_MACHINE as u16).to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    out[24..32].copy_from_slice(&entry.to_le_bytes());
    out[32..40].copy_from_slice(&phoff.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    out[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
    for (i, p) in phdrs.iter().enumerate() {
        let base = 64 + i * 56;
        out[base..base + 4].copy_from_slice(&p.kind.to_le_bytes());
        out[base + 4..base + 8].copy_from_slice(&p.flags.to_le_bytes());
        out[base + 8..base + 16].copy_from_slice(&p.offset.to_le_bytes());
        out[base + 16..base + 24].copy_from_slice(&p.vaddr.to_le_bytes());
        out[base + 32..base + 40].copy_from_slice(&p.filesz.to_le_bytes());
        out[base + 40..base + 48].copy_from_slice(&p.memsz.to_le_bytes());
        out[base + 48..base + 56].copy_from_slice(&p.align.to_le_bytes());
    }
    let body_start = 64 + phdrs.len() * 56;
    out[body_start..].copy_from_slice(body);
    out
}

#[derive(Clone, Copy)]
struct PhdrSpec {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

fn load_seg(flags: u32, offset: u64, vaddr: u64, filesz: u64, memsz: u64, align: u64) -> PhdrSpec {
    PhdrSpec {
        kind: PT_LOAD,
        flags,
        offset,
        vaddr,
        filesz,
        memsz,
        align,
    }
}

fn valid_elf() -> Vec<u8> {
    // Mirrors rustc static output: two PT_LOAD segments, second starts mid-page with matching offset.
    let phdrs = [
        load_seg(PF_R, 0, 0x40_0000, 0x120, 0x120, 0x1000),
        load_seg(PF_R | PF_X, 0x120, 0x40_1120, 0x20, 0x60, 0x1000),
        PhdrSpec {
            kind: PT_NOTE,
            flags: PF_R,
            offset: 0,
            vaddr: 0,
            filesz: 0,
            memsz: 0,
            align: 4,
        },
    ];
    let mut body = vec![0xaa; 0x140 - (64 + phdrs.len() * 56)];
    body[0] = 0xc3;
    build_elf(0x40_1120, &phdrs, &body)
}

#[test]
fn a_damaged_program_is_refused_and_never_panics() {
    let good = valid_elf();
    let parsed = parse(&good, x86_64::ELF_MACHINE).expect("valid static ELF");
    assert_eq!(parsed.entry(), UserVa::new(0x40_1120).unwrap());
    assert_eq!(parsed.segment_count(), 2);
    let segs: Vec<_> = parsed.segments().collect();
    assert_eq!(segs.len(), 2);
    assert_eq!(segs[0].vaddr.get(), 0x40_0000);
    assert_eq!(segs[0].memsz, 0x120);
    assert_eq!(segs[0].data.len(), 0x120);
    assert_eq!(
        segs[0].rights,
        Rights {
            write: false,
            execute: false
        }
    );
    assert_eq!(segs[1].vaddr.get(), 0x40_1120);
    assert_eq!(segs[1].memsz, 0x60);
    assert_eq!(segs[1].data.len(), 0x20);
    assert_eq!(
        segs[1].rights,
        Rights {
            write: false,
            execute: true
        }
    );

    // Every truncation point must fail cleanly.
    for len in 0..good.len() {
        assert!(
            parse(&good[..len], x86_64::ELF_MACHINE).is_err(),
            "len={len}"
        );
    }

    // Wrong machine.
    assert_eq!(
        parse(&good, 183).unwrap_err(),
        BadProgram::WrongMachine {
            expected: 183,
            found: 62
        }
    );

    // Bad magic / class / endianness / version / type.
    for (idx, val, want) in [
        (0usize, b'X', BadProgram::BadMagic),
        (4, 1, BadProgram::NotElf64),
        (5, 2, BadProgram::NotLittleEndian),
        (6, 2, BadProgram::BadVersion),
        (16, 3, BadProgram::NotExecutable),
        (20, 2, BadProgram::BadVersion),
    ] {
        let mut bad = good.clone();
        bad[idx] = val;
        assert_eq!(parse(&bad, x86_64::ELF_MACHINE).unwrap_err(), want);
    }

    // Header sizes and phnum == PN_XNUM.
    let mut bad = good.clone();
    bad[52..54].copy_from_slice(&63u16.to_le_bytes());
    assert_eq!(
        parse(&bad, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::BadHeaderSize
    );
    let mut bad = good.clone();
    bad[54..56].copy_from_slice(&55u16.to_le_bytes());
    assert_eq!(
        parse(&bad, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::BadHeaderSize
    );
    let mut bad = good.clone();
    bad[56..58].copy_from_slice(&0u16.to_le_bytes());
    assert_eq!(
        parse(&bad, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::BadHeaderSize
    );
    let mut bad = good.clone();
    bad[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
    assert_eq!(
        parse(&bad, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::BadHeaderSize
    );

    // Program header offset wrap.
    let mut bad = good.clone();
    bad[32..40].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
    assert_eq!(
        parse(&bad, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::BadProgramHeaders
    );

    // Reject dynamic executables (PT_DYNAMIC, PT_INTERP).
    for kind in [PT_DYNAMIC, PT_INTERP] {
        let dyn_elf = build_elf(
            0x40_1000,
            &[
                load_seg(PF_R | PF_X, 0, 0x40_1000, 0x80, 0x80, 0x1000),
                PhdrSpec {
                    kind,
                    flags: PF_R,
                    offset: 0,
                    vaddr: 0,
                    filesz: 0,
                    memsz: 0,
                    align: 8,
                },
            ],
            &[0; 0x80],
        );
        assert_eq!(
            parse(&dyn_elf, x86_64::ELF_MACHINE).unwrap_err(),
            BadProgram::Dynamic
        );
    }

    // No PT_LOAD segments.
    let no_load = build_elf(
        0x40_1000,
        &[PhdrSpec {
            kind: PT_NOTE,
            flags: PF_R,
            offset: 0,
            vaddr: 0,
            filesz: 0,
            memsz: 0,
            align: 4,
        }],
        &[],
    );
    assert_eq!(
        parse(&no_load, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::NoLoadSegments
    );

    // Too many PT_LOAD segments (> 64).
    let too_many: Vec<_> = (0..65)
        .map(|i| load_seg(PF_R | PF_X, 0, 0x40_0000 + i * 0x1000, 0, 0x10, 0x1000))
        .collect();
    assert_eq!(
        parse(&build_elf(0x40_0000, &too_many, &[]), x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::TooManySegments
    );

    // Empty PT_LOAD segment.
    let empty = build_elf(
        0x40_1000,
        &[load_seg(PF_R | PF_X, 0, 0x40_1000, 0, 0, 0x1000)],
        &[],
    );
    assert_eq!(
        parse(&empty, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::EmptySegment
    );

    // filesz > memsz.
    let mismatch = build_elf(
        0x40_1000,
        &[load_seg(PF_R | PF_X, 0, 0x40_1000, 0x20, 0x10, 0x1000)],
        &[0; 0x20],
    );
    assert_eq!(
        parse(&mismatch, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::SegmentSizeMismatch
    );

    // Wrapped p_offset + p_filesz.
    let wrap_file = build_elf(
        0x40_1000,
        &[load_seg(PF_R | PF_X, u64::MAX - 4, 0x40_1000, 16, 16, 0)],
        &[0; 16],
    );
    assert_eq!(
        parse(&wrap_file, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::SegmentOutOfBounds
    );

    // Wrapped p_vaddr + p_memsz and address above UserVa::END.
    let wrap_va = build_elf(
        0x40_1000,
        &[load_seg(PF_R | PF_X, 0, u64::MAX - 8, 0, 16, 0)],
        &[],
    );
    assert_eq!(
        parse(&wrap_va, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::SegmentAddressOutOfRange
    );
    let high_va = build_elf(
        UserVa::END - 4,
        &[load_seg(PF_R | PF_X, 0, UserVa::END - 4, 0, 8, 0)],
        &[],
    );
    assert_eq!(
        parse(&high_va, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::SegmentAddressOutOfRange
    );

    // Bad alignment (non-power-of-two and congruent mismatch).
    let bad_align1 = build_elf(
        0x40_1000,
        &[load_seg(PF_R | PF_X, 0, 0x40_1000, 0, 16, 3)],
        &[],
    );
    assert_eq!(
        parse(&bad_align1, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::BadAlignment
    );
    let bad_align2 = build_elf(
        0x40_1001,
        &[load_seg(PF_R | PF_X, 0, 0x40_1001, 0, 16, 0x1000)],
        &[],
    );
    assert_eq!(
        parse(&bad_align2, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::BadAlignment
    );

    // Overlapping virtual ranges.
    let overlap_va = build_elf(
        0x40_1000,
        &[
            load_seg(PF_R | PF_X, 0, 0x40_1000, 0x10, 0x20, 0x1000),
            load_seg(PF_R | PF_W, 0x10, 0x40_1010, 0x10, 0x20, 0x1000),
        ],
        &[0; 0x20],
    );
    assert_eq!(
        parse(&overlap_va, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::OverlappingSegments
    );

    // Overlapping file ranges.
    let overlap_file = build_elf(
        0x40_1000,
        &[
            load_seg(PF_R | PF_X, 0, 0x40_1000, 0x40, 0x40, 0x1000),
            load_seg(PF_R | PF_W, 0x20, 0x40_2020, 0x40, 0x40, 0x1000),
        ],
        &[0; 0x40],
    );
    assert_eq!(
        parse(&overlap_file, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::OverlappingSegments
    );

    // Adjacent segments sharing one 4 KiB page (disjoint bytes and disjoint file offsets) are valid.
    let shared_page = build_elf(
        0x40_1100,
        &[
            load_seg(PF_R, 0, 0x40_1000, 0x100, 0x100, 0x1000),
            load_seg(PF_R | PF_X, 0x100, 0x40_1100, 0x20, 0x20, 0x1000),
        ],
        &[0; 0x120],
    );
    assert_eq!(
        parse(&shared_page, x86_64::ELF_MACHINE)
            .expect("adjacent segments sharing a page")
            .segment_count(),
        2
    );

    // Entry outside executable segment, or in non-executable segment, or >= UserVa::END.
    let bad_entry = build_elf(
        0x40_2000,
        &[load_seg(PF_R | PF_X, 0, 0x40_1000, 0, 0x10, 0x1000)],
        &[],
    );
    assert_eq!(
        parse(&bad_entry, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::BadEntry
    );
    let nonexec_entry = build_elf(
        0x40_1000,
        &[load_seg(PF_R, 0, 0x40_1000, 0, 0x10, 0x1000)],
        &[],
    );
    assert_eq!(
        parse(&nonexec_entry, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::BadEntry
    );
    let high_entry = build_elf(
        UserVa::END,
        &[load_seg(PF_R | PF_X, 0, 0x40_1000, 0, 0x10, 0x1000)],
        &[],
    );
    assert_eq!(
        parse(&high_entry, x86_64::ELF_MACHINE).unwrap_err(),
        BadProgram::BadEntry
    );
}
