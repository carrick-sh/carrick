//! Reading a kernel file and putting it into RAM. The files are made here, byte by byte.
use carrick_machine::{BadKernel, GuestRam, KernelFile};
use carrick_wire::{BootRecord, Gpa, KernelNote, PROTOCOL, PersonalityName, RegisterValue};

const RAM: u64 = 4 << 30;
const BLOCK: u64 = 2 << 20;
const MACHINE: u32 = if cfg!(target_arch = "x86_64") {
    62
} else {
    183
};

/// Any plain struct's bytes.
fn bytes<T: Copy>(value: &T) -> Vec<u8> {
    // SAFETY: only used for structs of plain numbers without padding.
    unsafe { std::slice::from_raw_parts((&raw const *value).cast(), size_of::<T>()) }.to_vec()
}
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
    let mut out = Vec::new();
    for n in [owner.len() as u32, contents.len() as u32, 1] {
        out.extend(n.to_le_bytes());
    }
    for part in [owner, contents] {
        out.extend(part);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}
/// (kind, physical address, bytes in the file, bytes in memory)
type Part = (u32, u64, Vec<u8>, u64);
fn elf(machine: u32, parts: &[Part]) -> Vec<u8> {
    let mut out = b"\x7fELF\x02\x01\x01".to_vec();
    out.resize(16, 0);
    out.extend(2u16.to_le_bytes());
    out.extend((machine as u16).to_le_bytes());
    out.extend(1u32.to_le_bytes());
    for n in [0xffff_8000_0000_1000u64, 64, 0] {
        out.extend(n.to_le_bytes()); // entry, program headers, no sections
    }
    out.extend(0u32.to_le_bytes());
    for n in [64u16, 56, parts.len() as u16, 0, 0, 0] {
        out.extend(n.to_le_bytes());
    }
    let mut offset = 64 + 56 * parts.len() as u64;
    for (kind, at, contents, len) in parts {
        let file_len = contents.len() as u64;
        out.extend(kind.to_le_bytes());
        out.extend(5u32.to_le_bytes());
        for n in [offset, !at, *at, file_len, *len, 4] {
            out.extend(n.to_le_bytes());
        }
        offset += file_len;
    }
    parts.iter().for_each(|part| out.extend(&part.2));
    out
}
fn notes(contents: &[u8]) -> Part {
    let mut all = one_note(b"other\0", &[1, 2, 3]);
    all.extend(one_note(b"carrick\0", contents));
    let len = all.len() as u64;
    (4, 0, all, len)
}
fn kernel(load: &[(u64, Vec<u8>, u64)]) -> Vec<u8> {
    let load = load.iter().map(|(at, b, len)| (1, *at, b.clone(), *len));
    elf(
        MACHINE,
        &[vec![notes(&bytes(&note()))], load.collect()].concat(),
    )
}
fn record() -> BootRecord {
    let zero = [0u8; size_of::<BootRecord>()];
    // SAFETY: plain numbers.
    let mut record: BootRecord = unsafe { zero.as_ptr().cast::<BootRecord>().read_unaligned() };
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
    assert_eq!(read(&ram, entry.record, 152), bytes(&want));
    assert_eq!(entry.pc, 0xffff_8000_0000_1000);
    let registers = entry.registers.iter().map(|r| (r.register, r.value));
    assert_eq!(registers.collect::<Vec<_>>(), [(7, 0x70), (9, 0x90)]);
}

#[test]
fn another_protocol_is_refused_with_both_numbers() {
    let (ours, theirs) = (PROTOCOL, PROTOCOL + 1);
    let mut contents = bytes(&KernelNote {
        protocol: theirs,
        ..note()
    });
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
    assert_eq!(parse_error(&elf(MACHINE, &[notes(&bytes(&other))])), want);
    assert_eq!(parse_error(&elf(theirs, &[notes(&bytes(&note()))])), want);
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
    // Duplicate the LOAD header so all copies point at the same 4096 bytes.
    let phoff = u64::from_le_bytes(file[32..40].try_into().unwrap()) as usize;
    let load_ph = &file[phoff + 56..phoff + 112];
    let count = file.len() / 4096 + 2;
    let mut big = file[..phoff + 56].to_vec();
    for _ in 0..count {
        big.extend_from_slice(load_ph);
    }
    big.extend_from_slice(&file[phoff + 112..]);
    let total_ph = 1 + count as u16;
    big[56..58].copy_from_slice(&total_ph.to_le_bytes());
    let shift = (count - 1) as u64 * 56;
    for i in 0..total_ph as usize {
        let off = phoff + i * 56 + 8;
        let old = u64::from_le_bytes(big[off..off + 8].try_into().unwrap());
        big[off..off + 8].copy_from_slice(&(old + shift).to_le_bytes());
    }
    assert_eq!(parse_error(&big), Some(BadKernel::NotElf));
    assert!(KernelFile::parse(&file, MACHINE).is_ok());
}

#[test]
fn wrong_note_size_and_elf32_are_refused() {
    let mut short = bytes(&note());
    short.pop();
    assert_eq!(
        parse_error(&elf(MACHINE, &[notes(&short)])),
        Some(BadKernel::NoNote)
    );
    let mut long = bytes(&note());
    long.push(0);
    assert_eq!(
        parse_error(&elf(MACHINE, &[notes(&long)])),
        Some(BadKernel::NoNote)
    );

    let mut elf32 = kernel(&[(RAM, vec![1; 16], 16)]);
    elf32[4] = 1; // ELFCLASS32
    assert_eq!(parse_error(&elf32), Some(BadKernel::NotElf));

    let other_arch = if MACHINE == 62 { 183 } else { 62 };
    let cross = elf(
        other_arch,
        &[notes(&bytes(&KernelNote {
            machine: other_arch,
            ..note()
        }))],
    );
    assert!(KernelFile::parse(&cross, other_arch).is_ok());
}
