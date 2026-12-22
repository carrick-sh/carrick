//! Reading a kernel file and putting it into RAM. The files are built with `carrick-elf` and
//! `carrick_wire::Writer` (no hand-coded header byte offsets).
use carrick_elf::{
    Address, FileHeader, FileKind, FileOffset, Ident, Machine, Segment, SegmentFlags, SegmentKind,
};
use carrick_machine::{BadKernel, GuestRam, KernelFile};
use carrick_wire::{
    BootRecord, Cursor, Gpa, KernelNote, PROTOCOL, PersonalityName, RegisterValue, Writer, bytes_of,
};

const RAM: u64 = 4 << 30;
const BLOCK: u64 = 2 << 20;
const MACHINE: u32 = if cfg!(target_arch = "x86_64") {
    62
} else {
    183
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
        machine: MACHINE,
        personalities: [PersonalityName::new("toy"); 4],
        registers,
    }
}

fn one_note(owner: &[u8], contents: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 12 + owner.len() + 4 + contents.len() + 4];
    let mut w = Writer::new(&mut out);
    for n in [owner.len() as u32, contents.len() as u32, 1u32] {
        w.put(&n).unwrap();
    }
    for part in [owner, contents] {
        w.bytes(part).unwrap();
        let pad = (4 - (part.len() % 4)) % 4;
        w.bytes(&vec![0u8; pad]).unwrap();
    }
    let len = w.len();
    out.truncate(len);
    out
}

type Part = (SegmentKind, u64, Vec<u8>, u64);

fn elf(machine: u32, parts: &[Part]) -> Vec<u8> {
    let phoff = size_of::<FileHeader>() as u64;
    let body_off = phoff + (parts.len() * size_of::<Segment>()) as u64;
    let total = body_off as usize + parts.iter().map(|p| p.2.len()).sum::<usize>();
    let mut out = vec![0u8; total];
    let mut w = Writer::new(&mut out);
    w.put(&FileHeader {
        ident: Ident::ELF64,
        kind: FileKind::FIXED,
        machine: Machine(machine as u16),
        version: 1,
        entry: Address(0xffff_8000_0000_1000),
        segments: FileOffset(phoff),
        sections: FileOffset(0),
        flags: 0,
        own_len: size_of::<FileHeader>() as u16,
        segment_len: size_of::<Segment>() as u16,
        segment_count: parts.len() as u16,
        section_len: 0,
        section_count: 0,
        section_names: 0,
    })
    .unwrap();
    let mut offset = body_off;
    for (kind, at, contents, len) in parts {
        let file_len = contents.len() as u64;
        w.put(&Segment {
            kind: *kind,
            flags: SegmentFlags(SegmentFlags::READ.0 | SegmentFlags::EXECUTE.0),
            offset: FileOffset(offset),
            address: Address(!*at),
            physical: Address(*at),
            file_len,
            memory_len: *len,
            align: 4,
        })
        .unwrap();
        offset += file_len;
    }
    for part in parts {
        w.bytes(&part.2).unwrap();
    }
    out
}

fn notes(contents: &[u8]) -> Part {
    let mut all = one_note(b"other\0", &[1, 2, 3]);
    all.extend(one_note(b"carrick\0", contents));
    let len = all.len() as u64;
    (SegmentKind::NOTE, 0, all, len)
}

fn kernel(load: &[(u64, Vec<u8>, u64)]) -> Vec<u8> {
    let mut parts = vec![notes(bytes_of(&note()))];
    for (at, b, len) in load {
        parts.push((SegmentKind::LOAD, *at, b.clone(), *len));
    }
    elf(MACHINE, &parts)
}

fn record() -> BootRecord {
    let zero = [0u8; size_of::<BootRecord>()];
    let mut record: BootRecord = Cursor::new(&zero).take().unwrap();
    (record.cpus, record.counter_hz, record.seed) = (3, 1_000_000, [5; 32]);
    record
}

fn read(ram: &GuestRam, at: u64, len: u64) -> Vec<u8> {
    let mut out = vec![0; len as usize];
    ram.bytes(Gpa(at), len).unwrap().copy_to(&mut out);
    out
}

fn parse_error(file: &[u8]) -> Option<BadKernel> {
    KernelFile::parse(file, MACHINE).err()
}

#[test]
fn segments_are_copied_to_their_physical_addresses_and_zeroed_past_the_file() {
    let ram = GuestRam::new(Gpa(RAM), BLOCK).unwrap();
    let (a, b) = (RAM + 0x1000, RAM + 0x4000);
    let file = kernel(&[(a, vec![3; 100], 5000), (b, vec![9; 10], 10)]);
    let entry = KernelFile::parse(&file, MACHINE)
        .unwrap()
        .load(&ram, record())
        .unwrap();

    assert_eq!(read(&ram, a, 100), vec![3; 100]);
    assert_eq!(read(&ram, a + 100, 4900), vec![0; 4900]);
    assert_eq!(read(&ram, b, 10), vec![9; 10]);

    assert_eq!(entry.record, RAM + 0x5000);
    let want = BootRecord {
        protocol: PROTOCOL,
        bytes: size_of::<BootRecord>() as u32,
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
    let (ours, theirs) = (MACHINE, 243);
    let want = Some(BadKernel::Machine { ours, theirs });
    let other = KernelNote {
        machine: theirs,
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
        Some(BadKernel::NotElf),
        "more in the file than in memory"
    );
    for at in 0..good.len() {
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
    let parsed = carrick_elf::Elf::parse(&file, Machine(MACHINE as u16)).unwrap();
    let segs: Vec<Segment> = parsed.segments().collect();
    let count = file.len() / 4096 + 2;
    let total_ph = 1 + count;
    let phoff = size_of::<FileHeader>() as u64;
    let shift = ((count - 1) * size_of::<Segment>()) as u64;
    let mut big = vec![0u8; file.len() + shift as usize];
    let mut w = Writer::new(&mut big);
    w.put(&FileHeader {
        segment_count: total_ph as u16,
        ..*parsed.header()
    })
    .unwrap();
    w.put(&Segment {
        offset: FileOffset(segs[0].offset.0 + shift),
        ..segs[0]
    })
    .unwrap();
    for _ in 0..count {
        w.put(&Segment {
            offset: FileOffset(segs[1].offset.0 + shift),
            ..segs[1]
        })
        .unwrap();
    }
    w.bytes(&file[phoff as usize + 2 * size_of::<Segment>()..])
        .unwrap();
    assert_eq!(parse_error(&big), Some(BadKernel::NotElf));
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
    let mut hdr: FileHeader = Cursor::new(&elf32).take().unwrap();
    hdr.ident.class = 1; // ELFCLASS32
    Writer::new(&mut elf32).put(&hdr).unwrap();
    assert_eq!(parse_error(&elf32), Some(BadKernel::NotElf));

    let other_arch = if MACHINE == 62 { 183 } else { 62 };
    let cross = elf(
        other_arch,
        &[notes(bytes_of(&KernelNote {
            machine: other_arch,
            ..note()
        }))],
    );
    assert!(KernelFile::parse(&cross, other_arch).is_ok());
}
