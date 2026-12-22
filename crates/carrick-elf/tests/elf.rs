//! What is in a file. The files are made here, from typed headers, and one is this very program.
use carrick_elf::*;
use carrick_wire::{Writer, bytes_of};

const HEADER: usize = size_of::<FileHeader>();
const SEGMENT: usize = size_of::<Segment>();
const BOTH: [Machine; 2] = [Machine::X86_64, Machine::AARCH64];

/// Its segments' headers come right after it.
fn header(machine: Machine, segment_count: usize) -> FileHeader {
    FileHeader {
        ident: Ident::ELF64,
        kind: FileKind::FIXED,
        machine,
        version: 1,
        entry: Address(0x40_1000),
        segments: FileOffset(HEADER as u64),
        sections: FileOffset(0),
        flags: 0,
        own_len: HEADER as u16,
        segment_len: SEGMENT as u16,
        segment_count: segment_count as u16,
        section_len: 0,
        section_count: 0,
        section_names: 0,
    }
}
fn segment(kind: SegmentKind, offset: usize, len: usize) -> Segment {
    Segment {
        kind,
        flags: SegmentFlags::READ,
        offset: FileOffset(offset as u64),
        address: Address(0x40_0000 + offset as u64),
        physical: Address(0x8_0000 + offset as u64),
        file_len: len as u64,
        memory_len: len as u64,
        align: 4096,
    }
}
fn file(header: &FileHeader, segments: &[Segment], rest: &[u8]) -> Vec<u8> {
    let mut file = vec![0; HEADER + segments.len() * SEGMENT + rest.len()];
    let mut to = Writer::new(&mut file);
    to.put(header).unwrap();
    segments.iter().for_each(|s| to.put(s).unwrap());
    to.bytes(rest).unwrap();
    file
}
/// Without the padding after it.
fn note(owner: &[u8], kind: u32, contents: &[u8]) -> Vec<u8> {
    let header = NoteHeader {
        owner_len: owner.len() as u32,
        len: contents.len() as u32,
        kind,
    };
    let gap = &[0xaa; 3][..owner.len().next_multiple_of(4) - owner.len()];
    [bytes_of(&header), owner, gap, contents].concat()
}
/// Code, data with zeros after it, and two notes.
fn program(machine: Machine) -> Vec<u8> {
    let first = HEADER + 3 * SEGMENT;
    let (code, data) = ([0xc3; 12], [7; 8]);
    let mut notes = note(b"other\0", 5, &[1, 2, 3]);
    notes.resize(notes.len().next_multiple_of(4), 0xaa);
    notes.extend(note(b"carrick\0", 1, b"all of it"));
    let segments = [
        Segment {
            flags: SegmentFlags(5),
            ..segment(SegmentKind::LOAD, first, code.len())
        },
        Segment {
            flags: SegmentFlags(6),
            memory_len: 0x5000,
            ..segment(SegmentKind::LOAD, first + code.len(), data.len())
        },
        segment(
            SegmentKind::NOTE,
            first + code.len() + data.len(),
            notes.len(),
        ),
    ];
    let rest = [&code[..], &data, &notes].concat();
    file(&header(machine, segments.len()), &segments, &rest)
}

/// Asks for everything there is, and checks it against the file. Every number may be wrong.
fn look_at_all(file: &[u8], ours: Machine) {
    let Ok(elf) = Elf::parse(file, ours) else {
        return;
    };
    assert_eq!(elf.header().machine, ours);
    let count = usize::from(elf.header().segment_count);
    assert_eq!(elf.segments().count(), count);
    for s in elf.segments() {
        let end = u128::from(s.offset.0) + u128::from(s.file_len);
        let there = s.file_len == 0 || end <= file.len() as u128;
        let contents = elf.contents(&s);
        assert_eq!(contents.is_some(), there, "{s:?}");
        assert!(contents.is_none_or(|c| c.len() as u64 == s.file_len));
        // The damage makes one of any other segment too.
        if s.kind != SegmentKind::NOTE {
            continue;
        }
        let notes = elf.notes(&s);
        assert_eq!(notes.is_some(), there, "{s:?}");
        let Some(mut notes) = notes else { continue };
        let used: usize = notes
            .by_ref()
            .map(|n| 12 + n.owner.len() + n.contents.len())
            .sum();
        assert!(used as u64 <= s.file_len && notes.next().is_none(), "{s:?}");
    }
}

#[test]
fn what_is_in_a_file_comes_out() {
    for machine in BOTH {
        let file = program(machine);
        let elf = Elf::parse(&file, machine).unwrap();
        assert_eq!(*elf.header(), header(machine, 3));
        let [code, data, notes] = elf.segments().collect::<Vec<_>>().try_into().unwrap();
        let kinds = [code, data, notes].map(|s| s.kind);
        assert_eq!(
            kinds,
            [SegmentKind::LOAD, SegmentKind::LOAD, SegmentKind::NOTE]
        );
        assert_eq!((data.file_len, data.memory_len), (8, 0x5000));
        assert_eq!(elf.contents(&code), Some(&[0xc3; 12][..]));
        assert_eq!(elf.contents(&data), Some(&[7; 8][..]));
        let found = elf.notes(&notes).unwrap().map(|n| (n.owner, n.kind));
        assert_eq!(
            found.collect::<Vec<_>>(),
            [(&b"other\0"[..], 5), (b"carrick\0", 1)]
        );
    }
}

/// Real Linux runs some of these files, and refuses others. That's for others to say.
#[test]
fn a_strange_file_is_read_like_any_other() {
    let load = segment(SegmentKind::LOAD, 0, 300);
    let far = Segment {
        address: Address(u64::MAX - 1),
        ..load
    };
    let more_than_memory = Segment {
        memory_len: 1,
        align: 3,
        ..load
    };
    let segments = [load, load, far, more_than_memory];
    let usual = header(Machine::X86_64, segments.len());
    let ident = Ident {
        version: 9,
        abi: 9,
        abi_version: 9,
        _unused: [9; 7],
        ..Ident::ELF64
    };
    for header in [
        usual,
        FileHeader { ident, ..usual },
        FileHeader {
            version: 9,
            ..usual
        },
        FileHeader {
            own_len: 9,
            ..usual
        },
        FileHeader { flags: 9, ..usual },
        FileHeader {
            kind: FileKind(9),
            ..usual
        },
        FileHeader {
            entry: Address(u64::MAX),
            ..usual
        },
        FileHeader {
            sections: FileOffset(u64::MAX),
            section_count: 9,
            ..usual
        },
    ] {
        let file = file(&header, &segments, &[0; 100]);
        let elf = Elf::parse(&file, Machine::X86_64).ok().unwrap();
        assert_eq!(*elf.header(), header);
        assert_eq!(elf.segments().collect::<Vec<_>>(), segments);
        assert_eq!(elf.contents(&more_than_memory), Some(&file[..300]));
    }

    // Up to as many as the header can count, and they may lie anywhere.
    for count in [1, 1170, 1171, 0xfffe] {
        let first = 3;
        let header = FileHeader {
            segments: FileOffset((HEADER + first) as u64),
            ..header(Machine::X86_64, count)
        };
        let rest = [&vec![9; first][..], &bytes_of(&load).repeat(count)].concat();
        let file = file(&header, &[], &rest);
        let elf = Elf::parse(&file, Machine::X86_64).ok().unwrap();
        assert_eq!(elf.segments().filter(|s| *s == load).count(), count);
    }

    // An object file has none, and says 0 for everything about them.
    for (segment_len, offset) in [(0, 0), (56, 64), (9, u64::MAX)] {
        let header = FileHeader {
            segment_len,
            segments: FileOffset(offset),
            ..header(Machine::X86_64, 0)
        };
        let file = file(&header, &[], &[]);
        let elf = Elf::parse(&file, Machine::X86_64).ok().unwrap();
        assert_eq!(elf.segments().count(), 0);
    }
}

#[test]
fn what_cant_be_read_is_refused() {
    let refused = |file: &[u8]| Elf::parse(file, Machine::X86_64).err();
    let good = program(Machine::X86_64);
    for len in 0..=good.len() {
        let want = match len {
            0..64 => Some(BadElf::TooShort),
            64..232 => Some(BadElf::BadSegments),
            _ => None,
        };
        assert_eq!(refused(&good[..len]), want, "cut to {len}");
    }

    let with = |header: FileHeader| {
        let mut file = good.clone();
        Writer::new(&mut file).put(&header).unwrap();
        refused(&file)
    };
    let usual = header(Machine::X86_64, 3);
    let ident = |ident: Ident| with(FileHeader { ident, ..usual });
    let fine = Ident::ELF64;
    assert_eq!(ident(fine), None);
    for bad in [
        Ident {
            magic: *b"\x7fELf",
            ..fine
        },
        Ident {
            magic: *b"\0ELF",
            ..fine
        },
        Ident { class: 1, ..fine },
        Ident { order: 2, ..fine },
    ] {
        assert_eq!(ident(bad), Some(BadElf::NotElf64), "{bad:?}");
    }
    for machine in [Machine::AARCH64, Machine(0), Machine(62 << 8)] {
        let header = FileHeader { machine, ..usual };
        assert_eq!(with(header), Some(BadElf::AnotherMachine(machine)));
    }
    let len = good.len() as u64;
    for (segment_len, segment_count, offset) in [
        (55, 3, 64),
        (57, 3, 64),
        (0, 3, 64),
        (112, 1, 64),
        (56, 4, len - 3 * 56),
        (56, 1, len - 55),
        (56, 1, len),
        (56, 1, len + 1),
        (56, 1, u64::MAX),
        (56, 1, u64::MAX - 55),
        (56, 2, u64::MAX - 56),
        (56, 0xfffe, 64),
    ] {
        let header = FileHeader {
            segment_len,
            segment_count,
            segments: FileOffset(offset),
            ..usual
        };
        assert_eq!(with(header), Some(BadElf::BadSegments), "{header:?}");
    }
    // The header can't say how many there are, even if there are as many as it says.
    let many = header(Machine::X86_64, 0xffff);
    let file = file(&many, &[], &vec![0; 0xffff * SEGMENT]);
    assert_eq!(refused(&file), Some(BadElf::BadSegments));
}

#[test]
fn contents_are_all_in_the_file_or_none() {
    let file = program(Machine::X86_64);
    let elf = Elf::parse(&file, Machine::X86_64).ok().unwrap();
    let end = file.len() as u64;
    let far = [1 << 32, 1 << 63, u64::MAX - end, u64::MAX - 1, u64::MAX];
    let numbers = || [0, 1, 55, end - 1, end, end + 1].into_iter().chain(far);
    for offset in numbers() {
        for file_len in numbers() {
            let segment = Segment {
                offset: FileOffset(offset),
                file_len,
                ..segment(SegmentKind::LOAD, 0, 0)
            };
            let inside = u128::from(offset) + u128::from(file_len) <= u128::from(end);
            let want = match file_len {
                0 => Some(&[][..]),
                _ if inside => Some(&file[offset as usize..][..file_len as usize]),
                _ => None,
            };
            assert_eq!(elf.contents(&segment), want, "{file_len} at {offset}");
            assert_eq!(elf.notes(&segment).is_some(), want.is_some());
        }
    }
}

/// Whatever the notes are in, at an odd place in the file.
fn notes_in(bytes: &[u8], check: impl FnOnce(Notes<'_>)) {
    let segment = segment(SegmentKind::NOTE, HEADER + SEGMENT + 1, bytes.len());
    let rest = [&[9], bytes].concat();
    let file = file(&header(Machine::AARCH64, 1), &[segment], &rest);
    let elf = Elf::parse(&file, Machine::AARCH64).ok().unwrap();
    check(elf.notes(&segment).unwrap());
}

#[test]
fn notes_are_padded_to_four() {
    let text = b"0123456789";
    for owner in 0..=9 {
        for len in 0..=9 {
            let (owner, contents) = (&text[..owner], &text[1..][..len]);
            let mut notes = Vec::new();
            for kind in 1..=3 {
                // The padding of the last one is missing.
                notes.resize(notes.len().next_multiple_of(4), 0xaa);
                notes.extend(note(owner, kind, contents));
            }
            notes_in(&notes, |found| {
                let want = [1, 2, 3].map(|kind| Note {
                    owner,
                    kind,
                    contents,
                });
                assert_eq!(found.collect::<Vec<_>>(), want);
            });
        }
    }
}

#[test]
fn a_damaged_note_ends_them() {
    let first = note(b"good", 1, b"note");
    // What is inside the damaged one looks like a note itself.
    let inside = note(b"fake", 3, b"note");
    let second = [&note(b"", 2, &[]), &inside[..]].concat();
    let count = |second: &[u8]| {
        let mut count = 0;
        notes_in(&[&first, second].concat(), |mut notes| {
            count = notes.by_ref().count();
            assert!((0..9).all(|_| notes.next().is_none()), "it went on");
        });
        count
    };
    assert_eq!(count(&second), 3);
    for (owner_len, len) in [
        (u32::MAX, 0),
        (0, u32::MAX),
        (u32::MAX, u32::MAX),
        (21, 0),
        (0, 21),
    ] {
        let mut second = second.clone();
        let bad = NoteHeader {
            owner_len,
            len,
            kind: 2,
        };
        Writer::new(&mut second).put(&bad).unwrap();
        assert_eq!(count(&second), 1, "{bad:?}");
    }
    let whole = note(b"owner", 2, b"contents");
    for len in 0..=whole.len() {
        assert_eq!(count(&whole[..len]), 1 + usize::from(len == whole.len()));
    }
}

#[test]
fn a_flag_is_there_or_not() {
    let all = [
        SegmentFlags::EXECUTE,
        SegmentFlags::WRITE,
        SegmentFlags::READ,
    ];
    for bits in 0..8 {
        let flags = SegmentFlags(bits | 0xf0);
        for (i, flag) in all.into_iter().enumerate() {
            assert_eq!(flags.has(flag), bits & 1 << i != 0, "{bits} {flag:?}");
        }
        assert_eq!(flags.has(SegmentFlags(6)), bits & 6 == 6, "{bits}");
    }
}

/// Puts other bytes into the first `len` of a file, looks at it each time, and puts them back.
fn damage(file: &mut [u8], len: usize, ours: Machine, values: &[u8]) {
    look_at_all(file, ours);
    for at in 0..len {
        // One wrong byte, or a whole number as large as it can be, or nearly.
        for (value, n) in values.iter().map(|v| (*v, 1)).chain([(0xff, 8), (0xff, 4)]) {
            let end = (at + n).min(file.len());
            let mut before = [0; 8];
            before[..end - at].copy_from_slice(&file[at..end]);
            file[at..end].fill(value);
            look_at_all(file, ours);
            file[at..end].copy_from_slice(&before[..end - at]);
        }
    }
}

#[test]
fn a_file_damaged_anywhere_never_panics() {
    let every: Vec<u8> = (0..=255).collect();
    let some = [0, 1, 0x40, 0x80, 0xff];
    for machine in BOTH {
        let mut file = program(machine);
        let len = file.len();
        damage(
            &mut file,
            len,
            machine,
            if cfg!(miri) { &some } else { &every },
        );
        for len in 0..len {
            look_at_all(&file[..len], machine);
        }
    }
}

/// Beside what `libc` and a real Linux say.
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use carrick_wire::{Cursor, Record};

    #[derive(Clone, Copy)]
    #[repr(transparent)]
    struct Theirs<T>(T);
    // SAFETY: only numbers, in `repr(C)`, and their sizes add up to 64.
    unsafe impl Record for Theirs<libc::Elf64_Ehdr> {}
    // SAFETY: the same, and 56.
    unsafe impl Record for Theirs<libc::Elf64_Phdr> {}

    /// The types say that each field is as wide as theirs.
    fn same_header(ours: &FileHeader, theirs: &libc::Elf64_Ehdr) {
        assert_eq!(bytes_of(&ours.ident), theirs.e_ident);
        assert_eq!(ours.kind.0, theirs.e_type);
        assert_eq!(ours.machine.0, theirs.e_machine);
        assert_eq!(ours.version, theirs.e_version);
        assert_eq!(ours.entry.0, theirs.e_entry);
        assert_eq!(ours.segments.0, theirs.e_phoff);
        assert_eq!(ours.sections.0, theirs.e_shoff);
        assert_eq!(ours.flags, theirs.e_flags);
        assert_eq!(ours.own_len, theirs.e_ehsize);
        assert_eq!(ours.segment_len, theirs.e_phentsize);
        assert_eq!(ours.segment_count, theirs.e_phnum);
        assert_eq!(ours.section_len, theirs.e_shentsize);
        assert_eq!(ours.section_count, theirs.e_shnum);
        assert_eq!(ours.section_names, theirs.e_shstrndx);
    }
    fn same_segment(ours: &Segment, theirs: &libc::Elf64_Phdr) {
        assert_eq!(ours.kind.0, theirs.p_type);
        assert_eq!(ours.flags.0, theirs.p_flags);
        assert_eq!(ours.offset.0, theirs.p_offset);
        assert_eq!(ours.address.0, theirs.p_vaddr);
        assert_eq!(ours.physical.0, theirs.p_paddr);
        assert_eq!(ours.file_len, theirs.p_filesz);
        assert_eq!(ours.memory_len, theirs.p_memsz);
        assert_eq!(ours.align, theirs.p_align);
    }

    #[test]
    fn every_place_and_number_is_libcs() {
        // No two of these bytes are the same, so a field with the same value is in the same place.
        let bytes: [u8; HEADER] = std::array::from_fn(|i| i as u8 + 1);
        fn both<A: Record, B: Record>(bytes: &[u8]) -> (A, B) {
            assert_eq!(size_of::<A>(), size_of::<B>());
            let mut at = Cursor::new(bytes);
            let mut again = at;
            (at.take().unwrap(), again.take().unwrap())
        }
        let (ours, Theirs(theirs)) = both(&bytes);
        same_header(&ours, &theirs);
        let (ours, Theirs(theirs)) = both(&bytes);
        same_segment(&ours, &theirs);
        let (ident, places) = (Ident::ELF64, bytes_of(&Ident::ELF64));
        let magic = [libc::ELFMAG0, libc::ELFMAG1, libc::ELFMAG2, libc::ELFMAG3];
        assert_eq!(ident.magic, magic);
        assert_eq!(places[libc::EI_CLASS], libc::ELFCLASS64);
        assert_eq!(places[libc::EI_DATA], libc::ELFDATA2LSB);
        assert_eq!(u32::from(places[libc::EI_VERSION]), libc::EV_CURRENT);
        assert_eq!(places[libc::EI_OSABI], libc::ELFOSABI_NONE);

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
    }

    /// This very program, which Linux has read before us.
    fn real() -> (Vec<u8>, Machine) {
        let machine = if cfg!(target_arch = "aarch64") {
            Machine::AARCH64
        } else {
            Machine::X86_64
        };
        (std::fs::read("/proc/self/exe").unwrap(), machine)
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri runs no file, so there is none to read")]
    fn a_real_program_has_what_linux_found_in_it() {
        let (file, machine) = real();
        let elf = Elf::parse(&file, machine).ok().unwrap();
        // SAFETY: it only reads what Linux told us when we started.
        let told = |what| unsafe { libc::getauxval(what) };
        assert_eq!(elf.segments().count() as u64, told(libc::AT_PHNUM));
        assert_eq!(SEGMENT as u64, told(libc::AT_PHENT));
        let theirs = told(libc::AT_PHDR) as *const libc::Elf64_Phdr;
        for (i, ours) in elf.segments().enumerate() {
            // SAFETY: Linux says that so many are there, and nobody changes them.
            same_segment(&ours, unsafe { &*theirs.add(i) });
        }
        // It has a note of GNU's, because every linker writes one.
        let notes = elf.segments().filter(|s| s.kind == SegmentKind::NOTE);
        let mut notes = notes.flat_map(|s| elf.notes(&s).unwrap());
        assert!(notes.any(|n| n.owner == b"GNU\0" && !n.contents.is_empty()));
    }

    #[test]
    #[cfg_attr(miri, ignore = "Miri runs no file, so there is none to read")]
    fn a_real_program_damaged_anywhere_never_panics() {
        let (mut file, machine) = real();
        let header = *Elf::parse(&file, machine).ok().unwrap().header();
        let end = header.segments.0 as usize + usize::from(header.segment_count) * SEGMENT;
        assert!(
            end < 4096,
            "every linker puts them at the front: {header:?}"
        );
        let every: Vec<u8> = (0..=255).collect();
        damage(&mut file, end, machine, &every);
        for len in 0..=end {
            look_at_all(&file[..len], machine);
        }
    }
}
