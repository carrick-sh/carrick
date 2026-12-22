use carrick_elf::{
    Address, BadElf, Elf, FileHeader, FileKind, FileOffset, Ident, Machine, Segment, SegmentFlags,
    SegmentKind,
};
use carrick_wire::Writer;

fn header(machine: Machine, segments: u64, count: u16) -> FileHeader {
    FileHeader {
        ident: Ident::ELF64,
        kind: FileKind::FIXED,
        machine,
        version: 1,
        entry: Address(0x40_1000),
        segments: FileOffset(segments),
        sections: FileOffset(0),
        flags: 0,
        own_len: size_of::<FileHeader>() as u16,
        segment_len: size_of::<Segment>() as u16,
        segment_count: count,
        section_len: 0,
        section_count: 0,
        section_names: 0,
    }
}

fn build_note(owner: &[u8], kind: u32, contents: &[u8], pad_last: bool) -> Vec<u8> {
    let mut out = vec![0u8; 12 + owner.len() + 4 + contents.len() + 4];
    let mut w = Writer::new(&mut out);
    w.put(&(owner.len() as u32)).unwrap();
    w.put(&(contents.len() as u32)).unwrap();
    w.put(&kind).unwrap();
    w.bytes(owner).unwrap();
    let pad_owner = (4 - (owner.len() % 4)) % 4;
    w.bytes(&vec![0u8; pad_owner]).unwrap();
    w.bytes(contents).unwrap();
    if pad_last {
        let pad_contents = (4 - (contents.len() % 4)) % 4;
        w.bytes(&vec![0u8; pad_contents]).unwrap();
    }
    let len = w.len();
    out.truncate(len);
    out
}

#[cfg(target_os = "linux")]
#[test]
fn elf_constants_and_layouts_match_libc() {
    use core::mem::offset_of;
    assert_eq!(size_of::<FileHeader>(), size_of::<libc::Elf64_Ehdr>());
    assert_eq!(
        offset_of!(FileHeader, ident),
        offset_of!(libc::Elf64_Ehdr, e_ident)
    );
    assert_eq!(
        offset_of!(FileHeader, kind),
        offset_of!(libc::Elf64_Ehdr, e_type)
    );
    assert_eq!(
        offset_of!(FileHeader, machine),
        offset_of!(libc::Elf64_Ehdr, e_machine)
    );
    assert_eq!(
        offset_of!(FileHeader, version),
        offset_of!(libc::Elf64_Ehdr, e_version)
    );
    assert_eq!(
        offset_of!(FileHeader, entry),
        offset_of!(libc::Elf64_Ehdr, e_entry)
    );
    assert_eq!(
        offset_of!(FileHeader, segments),
        offset_of!(libc::Elf64_Ehdr, e_phoff)
    );
    assert_eq!(
        offset_of!(FileHeader, sections),
        offset_of!(libc::Elf64_Ehdr, e_shoff)
    );
    assert_eq!(
        offset_of!(FileHeader, flags),
        offset_of!(libc::Elf64_Ehdr, e_flags)
    );
    assert_eq!(
        offset_of!(FileHeader, own_len),
        offset_of!(libc::Elf64_Ehdr, e_ehsize)
    );
    assert_eq!(
        offset_of!(FileHeader, segment_len),
        offset_of!(libc::Elf64_Ehdr, e_phentsize)
    );
    assert_eq!(
        offset_of!(FileHeader, segment_count),
        offset_of!(libc::Elf64_Ehdr, e_phnum)
    );
    assert_eq!(
        offset_of!(FileHeader, section_len),
        offset_of!(libc::Elf64_Ehdr, e_shentsize)
    );
    assert_eq!(
        offset_of!(FileHeader, section_count),
        offset_of!(libc::Elf64_Ehdr, e_shnum)
    );
    assert_eq!(
        offset_of!(FileHeader, section_names),
        offset_of!(libc::Elf64_Ehdr, e_shstrndx)
    );

    assert_eq!(size_of::<Segment>(), size_of::<libc::Elf64_Phdr>());
    assert_eq!(
        offset_of!(Segment, kind),
        offset_of!(libc::Elf64_Phdr, p_type)
    );
    assert_eq!(
        offset_of!(Segment, flags),
        offset_of!(libc::Elf64_Phdr, p_flags)
    );
    assert_eq!(
        offset_of!(Segment, offset),
        offset_of!(libc::Elf64_Phdr, p_offset)
    );
    assert_eq!(
        offset_of!(Segment, address),
        offset_of!(libc::Elf64_Phdr, p_vaddr)
    );
    assert_eq!(
        offset_of!(Segment, physical),
        offset_of!(libc::Elf64_Phdr, p_paddr)
    );
    assert_eq!(
        offset_of!(Segment, file_len),
        offset_of!(libc::Elf64_Phdr, p_filesz)
    );
    assert_eq!(
        offset_of!(Segment, memory_len),
        offset_of!(libc::Elf64_Phdr, p_memsz)
    );
    assert_eq!(
        offset_of!(Segment, align),
        offset_of!(libc::Elf64_Phdr, p_align)
    );

    assert_eq!(Machine::X86_64.0, libc::EM_X86_64);
    assert_eq!(Machine::AARCH64.0, libc::EM_AARCH64);
    assert_eq!(FileKind::FIXED.0, libc::ET_EXEC);
    assert_eq!(FileKind::MOVABLE.0, libc::ET_DYN);
    assert_eq!(SegmentKind::LOAD.0, libc::PT_LOAD);
    assert_eq!(SegmentKind::DYNAMIC.0, libc::PT_DYNAMIC);
    assert_eq!(SegmentKind::INTERPRETER.0, libc::PT_INTERP);
    assert_eq!(SegmentKind::NOTE.0, libc::PT_NOTE);
    assert_eq!(SegmentFlags::EXECUTE.0, libc::PF_X);
    assert_eq!(SegmentFlags::WRITE.0, libc::PF_W);
    assert_eq!(SegmentFlags::READ.0, libc::PF_R);
    assert_eq!(Ident::ELF64.class, libc::ELFCLASS64);
    assert_eq!(Ident::ELF64.order, libc::ELFDATA2LSB);
    assert_eq!(u32::from(Ident::ELF64.version), libc::EV_CURRENT);
}

#[cfg(not(target_os = "linux"))]
#[test]
fn elf_constants_and_layouts_match_libc() {
    eprintln!(
        "skipped on {}: libc does not expose Linux Elf64_Ehdr/Elf64_Phdr outside Linux",
        std::env::consts::OS
    );
}

#[test]
fn segment_flags_check_every_bit() {
    for raw in 0..8u32 {
        let flags = SegmentFlags(raw);
        assert_eq!(flags.has(SegmentFlags::EXECUTE), (raw & 1) != 0);
        assert_eq!(flags.has(SegmentFlags::WRITE), (raw & 2) != 0);
        assert_eq!(flags.has(SegmentFlags::READ), (raw & 4) != 0);
        let rw = SegmentFlags(SegmentFlags::READ.0 | SegmentFlags::WRITE.0);
        assert_eq!(flags.has(rw), (raw & 6) == 6);
    }
}

#[test]
fn notes_are_padded_to_four() {
    let mut note_bytes = Vec::new();
    let cases: &[(&[u8], u32, &[u8], bool)] = &[
        (b"a", 1, b"x", true),
        (b"ab", 2, b"xy", true),
        (b"abc", 3, b"xyz", true),
        (b"abcd", 4, b"xyzw", true),
        (b"carrick\0", 7, b"12345", true),
        (b"", 9, b"", true),
        (b"last\0", 11, b"end", false), // final note without trailing padding
    ];
    for &(owner, kind, contents, pad_last) in cases {
        note_bytes.extend(build_note(owner, kind, contents, pad_last));
    }

    let ph_off = 64u64;
    let body_off = ph_off + 56;
    let mut file = vec![0u8; body_off as usize + note_bytes.len()];
    let mut w = Writer::new(&mut file);
    w.put(&header(Machine::X86_64, ph_off, 1)).unwrap();
    let seg = Segment {
        kind: SegmentKind::NOTE,
        flags: SegmentFlags::READ,
        offset: FileOffset(body_off),
        address: Address(0),
        physical: Address(0),
        file_len: note_bytes.len() as u64,
        memory_len: note_bytes.len() as u64,
        align: 4,
    };
    w.put(&seg).unwrap();
    w.bytes(&note_bytes).unwrap();

    let elf = Elf::parse(&file, Machine::X86_64).unwrap();
    let parsed: Vec<_> = elf.notes(&seg).unwrap().collect();
    assert_eq!(parsed.len(), cases.len());
    for (got, &(owner, kind, contents, _)) in parsed.iter().zip(cases) {
        assert_eq!(got.owner, owner);
        assert_eq!(got.kind, kind);
        assert_eq!(got.contents, contents);
    }

    // Truncating any note inside the segment stops cleanly without panicking.
    for cut in 0..note_bytes.len() {
        let mut short = file.clone();
        let mut sw = Writer::new(&mut short[ph_off as usize..]);
        sw.put(&Segment {
            file_len: cut as u64,
            memory_len: cut as u64,
            ..seg
        })
        .unwrap();
        let elf = Elf::parse(&short, Machine::X86_64).unwrap();
        let s = elf.segments().next().unwrap();
        let count = elf.notes(&s).unwrap().count();
        assert!(count <= cases.len());
    }

    // Overflowing owner_len returns None.
    let mut huge = vec![0u8; 16];
    let mut hw = Writer::new(&mut huge);
    hw.put(&u32::MAX).unwrap();
    hw.put(&1u32).unwrap();
    hw.put(&1u32).unwrap();
    let seg_huge = Segment {
        kind: SegmentKind::NOTE,
        flags: SegmentFlags::READ,
        offset: FileOffset(body_off),
        address: Address(0),
        physical: Address(0),
        file_len: huge.len() as u64,
        memory_len: huge.len() as u64,
        align: 4,
    };
    let mut hf = vec![0u8; body_off as usize + huge.len()];
    let mut hfw = Writer::new(&mut hf);
    hfw.put(&header(Machine::X86_64, ph_off, 1)).unwrap();
    hfw.put(&seg_huge).unwrap();
    hfw.bytes(&huge).unwrap();
    let elf = Elf::parse(&hf, Machine::X86_64).unwrap();
    assert!(elf.notes(&seg_huge).unwrap().next().is_none());
}

#[test]
fn a_file_damaged_anywhere_never_panics() {
    let mut samples = Vec::new();
    for machine in [Machine::X86_64, Machine::AARCH64] {
        let note_data = build_note(b"carrick\0", 1, b"payload", false);
        let ph_off = 64u64;
        let body_off = ph_off + 2 * 56;
        let mut f = vec![0u8; body_off as usize + note_data.len() + 16];
        let mut w = Writer::new(&mut f);
        w.put(&header(machine, ph_off, 2)).unwrap();
        w.put(&Segment {
            kind: SegmentKind::NOTE,
            flags: SegmentFlags::READ,
            offset: FileOffset(body_off),
            address: Address(0),
            physical: Address(0),
            file_len: note_data.len() as u64,
            memory_len: note_data.len() as u64,
            align: 4,
        })
        .unwrap();
        w.put(&Segment {
            kind: SegmentKind::LOAD,
            flags: SegmentFlags(SegmentFlags::READ.0 | SegmentFlags::EXECUTE.0),
            offset: FileOffset(body_off + note_data.len() as u64),
            address: Address(0x40_1000),
            physical: Address(0x40_1000),
            file_len: 16,
            memory_len: 32,
            align: 0x1000,
        })
        .unwrap();
        w.bytes(&note_data).unwrap();
        w.bytes(&[0x90; 16]).unwrap();
        samples.push((machine, f));
    }

    // Also include the real host test executable on Linux.
    #[cfg(target_os = "linux")]
    {
        let machine = if cfg!(target_arch = "aarch64") {
            Machine::AARCH64
        } else {
            Machine::X86_64
        };
        let exe = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let elf = Elf::parse(&exe, machine).unwrap();
        assert!(elf.segments().count() > 0);
        // Exercise header damage across the real binary's header and program headers.
        let hdr_end = (elf.header().segments.0 as usize
            + usize::from(elf.header().segment_count) * size_of::<Segment>())
        .min(exe.len());
        for cut in 0..hdr_end {
            let _ = Elf::parse(&exe[..cut], machine);
        }
        for at in 0..hdr_end {
            for val in [0u8, 1, 0xff] {
                let mut bad = exe[..hdr_end.min(exe.len())].to_vec();
                bad[at] = val;
                if let Ok(parsed) = Elf::parse(&bad, machine) {
                    for seg in parsed.segments() {
                        let _ = parsed.contents(&seg);
                        if seg.kind == SegmentKind::NOTE
                            && let Some(notes) = parsed.notes(&seg)
                        {
                            let _ = notes.count();
                        }
                    }
                }
            }
        }
    }

    for (machine, good) in samples {
        let other = if machine == Machine::X86_64 {
            Machine::AARCH64
        } else {
            Machine::X86_64
        };
        assert_eq!(
            Elf::parse(&good, other).unwrap_err(),
            BadElf::AnotherMachine(machine)
        );
        for bad_len in [0u16, 55, 57] {
            let mut bad = good.clone();
            let mut hdr = *Elf::parse(&good, machine).unwrap().header();
            hdr.segment_len = bad_len;
            Writer::new(&mut bad).put(&hdr).unwrap();
            assert_eq!(
                Elf::parse(&bad, machine).unwrap_err(),
                BadElf::BadSegments,
                "segment_len={bad_len}"
            );
        }
        for cut in 0..good.len() {
            let res = Elf::parse(&good[..cut], machine);
            if cut < size_of::<FileHeader>() {
                assert_eq!(res.unwrap_err(), BadElf::TooShort);
            }
        }
        for at in 0..good.len() {
            for (val, len) in [(0u8, 1), (1, 1), (0x7f, 1), (0xff, 1), (0xff, 8)] {
                let mut bad = good.clone();
                for b in bad.iter_mut().skip(at).take(len) {
                    *b = val;
                }
                if let Ok(parsed) = Elf::parse(&bad, machine) {
                    for seg in parsed.segments() {
                        let _ = parsed.contents(&seg);
                        if seg.kind == SegmentKind::NOTE
                            && let Some(notes) = parsed.notes(&seg)
                        {
                            let _ = notes.count();
                        }
                    }
                }
            }
        }
    }
}
