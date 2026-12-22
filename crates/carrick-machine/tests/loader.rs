//! Reading a kernel file and putting it into RAM. The files are made here, from typed headers.
use carrick_elf::*;
use carrick_machine::{BadKernel, GuestRam, KernelFile};
use carrick_wire::{
    BootRecord, Cursor, Gpa, KernelNote, PROTOCOL, PersonalityName, RegisterValue, Writer, bytes_of,
};

const RAM: u64 = 4 << 30;
const BLOCK: u64 = 2 << 20;
const MACHINE: Machine = if cfg!(target_arch = "x86_64") {
    Machine::X86_64
} else {
    Machine::AARCH64
};

fn note() -> KernelNote {
    let register = |register, value| RegisterValue {
        register,
        _pad: 0,
        value,
    };
    let mut registers = [register(0, 0); 12];
    registers[0] = register(7, 0x70);
    registers[2] = register(9, 0x90);
    KernelNote {
        protocol: PROTOCOL,
        machine: MACHINE.0.into(),
        personalities: [PersonalityName::new("toy"); 4],
        registers,
    }
}
fn one_note(owner: &[u8], contents: &[u8]) -> Vec<u8> {
    let header = NoteHeader {
        owner_len: owner.len() as u32,
        len: contents.len() as u32,
        kind: 1,
    };
    let mut out = bytes_of(&header).to_vec();
    for part in [owner, contents] {
        out.extend(part);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}
/// The kind, the physical address, the bytes in the file, and how many in memory.
type Part = (SegmentKind, u64, Vec<u8>, u64);
fn elf(machine: Machine, parts: &[Part]) -> Vec<u8> {
    let first = size_of::<FileHeader>() + parts.len() * size_of::<Segment>();
    let header = FileHeader {
        ident: Ident::ELF64,
        kind: FileKind::FIXED,
        machine,
        version: 1,
        entry: Address(0xffff_8000_0000_1000),
        segments: FileOffset(size_of::<FileHeader>() as u64),
        sections: FileOffset(0),
        flags: 0,
        own_len: size_of::<FileHeader>() as u16,
        segment_len: size_of::<Segment>() as u16,
        segment_count: parts.len() as u16,
        section_len: 0,
        section_count: 0,
        section_names: 0,
    };
    let mut out = bytes_of(&header).to_vec();
    let mut offset = first as u64;
    for (kind, at, contents, len) in parts {
        let file_len = contents.len() as u64;
        out.extend(bytes_of(&Segment {
            kind: *kind,
            flags: SegmentFlags(5),
            offset: FileOffset(offset),
            address: Address(!at),
            physical: Address(*at),
            file_len,
            memory_len: *len,
            align: 4,
        }));
        offset += file_len;
    }
    parts.iter().for_each(|part| out.extend(&part.2));
    out
}
fn note_segment(notes: Vec<u8>) -> Part {
    let len = notes.len() as u64;
    (SegmentKind::NOTE, 0, notes, len)
}
fn notes(contents: &[u8]) -> Part {
    let mut all = one_note(b"other\0", &[1, 2, 3]);
    all.extend(one_note(b"carrick\0", contents));
    note_segment(all)
}
fn kernel(load: &[(u64, Vec<u8>, u64)]) -> Vec<u8> {
    let load = load.iter();
    let load = load.map(|(at, b, len)| (SegmentKind::LOAD, *at, b.clone(), *len));
    elf(
        MACHINE,
        &[vec![notes(bytes_of(&note()))], load.collect()].concat(),
    )
}
fn record() -> BootRecord {
    let zero = [0; size_of::<BootRecord>()];
    let mut record: BootRecord = Cursor::new(&zero).take().unwrap();
    (record.cpus, record.counter_hz, record.seed) = (3, 1_000_000, [5; 32]);
    record
}
fn read(ram: &GuestRam, at: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0xee; len];
    ram.bytes(Gpa(at), len as u64).unwrap().copy_to(&mut out);
    out
}
fn parse_error(file: &[u8]) -> Option<BadKernel> {
    KernelFile::parse(file, MACHINE).err()
}

#[test]
fn a_kernel_lands_where_it_says() {
    let ram = GuestRam::new(Gpa(RAM), BLOCK).unwrap();
    let (text, data) = (vec![0xc3; 5000], vec![7; 10]);
    let file = kernel(&[
        (RAM + 0x3000, data.clone(), 0x1001),
        (RAM, text.clone(), text.len() as u64),
    ]);
    let file = KernelFile::parse(&file, MACHINE).unwrap();
    assert_eq!(file.note().personalities[0], PersonalityName::new("toy"));
    let entry = file.load(&ram, record()).unwrap();

    assert_eq!(read(&ram, RAM, text.len()), text);
    assert_eq!(read(&ram, RAM + 0x3000, data.len()), data);
    assert_eq!(read(&ram, RAM + 0x300a, 0xff7), vec![0; 0xff7], "the rest");
    // The highest byte is at 0x4000, so the record starts at 0x5000.
    assert_eq!(entry.record, RAM + 0x5000);
    let want = BootRecord {
        protocol: PROTOCOL,
        bytes: 152,
        ram_base: RAM,
        ram_len: BLOCK,
        free_base: RAM + 0x6000,
        ..record()
    };
    assert_eq!(read(&ram, entry.record, 152), bytes_of(&want));
    assert_eq!(entry.pc, 0xffff_8000_0000_1000);
    let registers = entry.registers.iter().map(|r| (r.register, r.value));
    assert_eq!(registers.collect::<Vec<_>>(), [(7, 0x70), (9, 0x90)]);
}

/// A linker makes a segment of notes for each alignment, so ours needn't be in the first.
#[test]
fn our_note_is_found_in_any_segment_of_notes() {
    let ours = || note_segment(one_note(b"carrick\0", bytes_of(&note())));
    let other = || note_segment(one_note(b"other\0", &[1, 2, 3]));
    for parts in [
        vec![ours(), other()],
        vec![other(), ours()],
        vec![other(), other(), ours()],
    ] {
        let file = KernelFile::parse(&elf(MACHINE, &parts), MACHINE).unwrap();
        assert_eq!(file.note(), &note());
    }
    let without = elf(MACHINE, &[other(), other()]);
    assert_eq!(parse_error(&without), Some(BadKernel::NoNote));
}

#[test]
fn another_protocol_is_refused_with_both_numbers() {
    let (ours, theirs) = (PROTOCOL, PROTOCOL + 1);
    let mut contents = bytes_of(&KernelNote {
        protocol: theirs,
        ..note()
    })
    .to_vec();
    let want = Some(BadKernel::Protocol { ours, theirs });
    assert_eq!(parse_error(&elf(MACHINE, &[notes(&contents)])), want);
    // Another protocol's note may well have another size.
    contents.truncate(8);
    assert_eq!(parse_error(&elf(MACHINE, &[notes(&contents)])), want);
}

#[test]
fn another_machine_is_refused_with_both_numbers() {
    let theirs = Machine(243);
    let want = Some(BadKernel::Machine {
        ours: MACHINE.0.into(),
        theirs: theirs.0.into(),
    });
    let other = KernelNote {
        machine: theirs.0.into(),
        ..note()
    };
    assert_eq!(parse_error(&elf(MACHINE, &[notes(bytes_of(&other))])), want);
    assert_eq!(parse_error(&elf(theirs, &[notes(bytes_of(&note()))])), want);
}

#[test]
fn a_kernel_that_does_not_fit_is_refused() {
    let ram = GuestRam::new(Gpa(RAM), BLOCK).unwrap();
    let load = |at, len| {
        let file = KernelFile::parse(&kernel(&[(at, vec![1], len)]), MACHINE).unwrap();
        file.load(&ram, record()).map(|entry| entry.record)
    };
    // The record needs the page after it.
    assert_eq!(load(RAM, BLOCK - 4096), Ok(RAM + BLOCK - 4096));
    for (at, len) in [
        (RAM, BLOCK - 4095),
        (RAM, BLOCK + 1),
        (RAM - 1, 1),
        (RAM + BLOCK, 1),
        (RAM, u64::MAX),
        (u64::MAX, 1),
    ] {
        assert_eq!(load(at, len), Err(BadKernel::TooBig), "{at:#x}+{len:#x}");
    }
}

#[test]
fn a_damaged_file_is_refused_and_never_panics() {
    let ram = GuestRam::new(Gpa(RAM), BLOCK).unwrap();
    let good = kernel(&[(RAM, vec![1; 40], 50)]);
    assert!(KernelFile::parse(&good, MACHINE).is_ok());
    for len in 0..good.len() {
        assert!(
            KernelFile::parse(&good[..len], MACHINE).is_err(),
            "cut at {len}"
        );
    }
    assert_eq!(parse_error(&elf(MACHINE, &[])), Some(BadKernel::NoNote));
    assert_eq!(
        parse_error(&kernel(&[(RAM, vec![1; 40], 39)])),
        Some(BadKernel::BadSegment),
        "more in the file than in memory"
    );
    for at in 0..good.len() {
        // One wrong byte, or a whole number as large as it can be.
        for (value, len) in [(0, 1), (1, 1), (0x7f, 1), (0xff, 1), (0xff, 8)] {
            let mut bad = good.clone();
            bad[at..].iter_mut().take(len).for_each(|b| *b = value);
            if let Ok(file) = KernelFile::parse(&bad, MACHINE) {
                let _ = file.load(&ram, record());
            }
        }
    }
}

#[test]
fn overlapping_segments_past_file_length_are_refused() {
    let payload = vec![1u8; 4096];
    let file = kernel(&[(RAM, payload.clone(), payload.len() as u64)]);
    // Every copy of the LOAD header points at the same 4096 bytes.
    let count = file.len() / 4096 + 2;
    let mut old = Cursor::new(&file);
    let mut header: FileHeader = old.take().unwrap();
    let [mut note, mut load]: [Segment; 2] = old.take().unwrap();
    header.segment_count = 1 + count as u16;
    let shift = ((count - 1) * size_of::<Segment>()) as u64;
    note.offset.0 += shift;
    load.offset.0 += shift;
    let big = [
        bytes_of(&header),
        bytes_of(&note),
        &bytes_of(&load).repeat(count),
        old.rest(),
    ]
    .concat();
    assert_eq!(parse_error(&big), Some(BadKernel::BadSegment));
    assert!(KernelFile::parse(&file, MACHINE).is_ok());
}

#[test]
fn wrong_note_size_and_elf32_are_refused() {
    let mut short = bytes_of(&note()).to_vec();
    short.pop();
    assert_eq!(
        parse_error(&elf(MACHINE, &[notes(&short)])),
        Some(BadKernel::NoNote)
    );
    let mut long = bytes_of(&note()).to_vec();
    long.push(0);
    assert_eq!(
        parse_error(&elf(MACHINE, &[notes(&long)])),
        Some(BadKernel::NoNote)
    );

    let mut elf32 = kernel(&[(RAM, vec![1; 16], 16)]);
    let mut header: FileHeader = Cursor::new(&elf32).take().unwrap();
    header.ident.class = 1;
    Writer::new(&mut elf32).put(&header).unwrap();
    let want = Some(BadKernel::Elf(BadElf::NotElf64));
    assert_eq!(parse_error(&elf32), want);

    let other_arch = if MACHINE == Machine::X86_64 {
        Machine::AARCH64
    } else {
        Machine::X86_64
    };
    let cross = elf(
        other_arch,
        &[notes(bytes_of(&KernelNote {
            machine: other_arch.0.into(),
            ..note()
        }))],
    );
    assert!(KernelFile::parse(&cross, other_arch).is_ok());
}
