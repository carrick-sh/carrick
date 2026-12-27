//! Reading a kernel file and putting it into RAM. The files are made here, from typed headers.
use carrick_elf::*;
use carrick_machine::{
    BadKernel, CpuCount, GuestRam, HostFacts, KernelFile, LOOKS, LoadError, Loaded, Start, Ticks,
    WallTime, most_ram, wall_at_zero, wall_at_zero_if_prompt, wall_clock,
};
use carrick_wire::{
    BootRecord, CrashRecord, Cursor, Gpa, KERNEL_NEEDS, KernelNote, PROTOCOL, PersonalityName,
    REACH, RegisterValue, Seed, Setting, SlotTable, Stumbling, TraceRing, WallClock, Writer,
    bytes_of,
};
use std::{
    cell::Cell,
    num::NonZeroU64,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

const RAM: u64 = 4 << 30;
/// Enough for the tables.
const LEN: u64 = 32 << 20;
const PAGE: u64 = 4096;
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
        personalities: [PersonalityName::of(b"toy"); 4],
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
const FACTS: HostFacts = HostFacts {
    counter_hz: NonZeroU64::new(1_000_000).unwrap(),
    max_ram: 1 << 40,
    images_base: Gpa(0x77_0000),
    images_len: 0x88_0000,
    platform: [1, 2, 3, 4],
};
fn start(cpus: u32, own: u64) -> Start<'static> {
    Start {
        cpus: CpuCount::new(cpus).unwrap(),
        facts: &FACTS,
        seed: [5; 32],
        wall: WallTime(-5),
        pockets: true,
        own,
    }
}
fn ram() -> GuestRam {
    GuestRam::new(Gpa(RAM), LEN).unwrap()
}
/// A kernel that ends `len` bytes after the start of RAM.
fn kernel_of(len: u64) -> KernelFile {
    KernelFile::parse(&kernel(&[(RAM, vec![1], len)]), MACHINE).unwrap()
}
/// What the loader keeps room for, in order: where each starts, and how long it is.
fn places(loaded: &Loaded, own: u64) -> Vec<(u64, u64)> {
    fn len<T>(n: u32) -> u64 {
        u64::from(n) * size_of::<T>() as u64
    }
    let record = &loaded.record;
    // Only a build with planted mistakes has it. In any other, the record says so.
    let stumbling = (record.stumbling, len::<Stumbling>(1));
    assert_eq!(stumbling.0 != 0, cfg!(carrick_planted), "{record:#x?}");
    let last = [(loaded.own.0, own), (record.free_base, 0)];
    let all = [
        (loaded.entry.record, len::<BootRecord>(1)),
        (record.crash, len::<CrashRecord>(record.cpus)),
        (record.slots, len::<SlotTable>(1)),
        (record.trace, len::<TraceRing>(record.cpus)),
        (record.seed, len::<Seed>(1)),
        (record.wall, len::<WallClock>(1)),
    ];
    let all = all.into_iter();
    all.chain(cfg!(carrick_planted).then_some(stumbling))
        .chain(last)
        .collect()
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
    let ram = ram();
    let (text, data) = (vec![0xc3; 5000], vec![7; 10]);
    let file = kernel(&[
        (RAM + 0x3000, data.clone(), 0x1001),
        (RAM, text.clone(), text.len() as u64),
    ]);
    let file = KernelFile::parse(&file, MACHINE).unwrap();
    assert_eq!(file.note().personalities[0], PersonalityName::of(b"toy"));
    let Loaded { entry, record, own } = file.load(&ram, &start(3, 0)).unwrap();

    assert_eq!(read(&ram, RAM, text.len()), text);
    assert_eq!(read(&ram, RAM + 0x3000, data.len()), data);
    assert_eq!(read(&ram, RAM + 0x300a, 0xff7), vec![0; 0xff7], "the rest");
    // The highest byte is at 0x4000, so the record starts at 0x5000.
    assert_eq!(entry.record, RAM + 0x5000);
    let want = BootRecord {
        protocol: PROTOCOL,
        bytes: 152,
        cpus: 3,
        ram_base: RAM,
        ram_len: LEN,
        images_base: 0x77_0000,
        images_len: 0x88_0000,
        counter_hz: 1_000_000,
        platform: [1, 2, 3, 4],
        no_pockets: 0,
        _pad: 0,
        ..record
    };
    assert_eq!(record, want);
    assert_eq!(read(&ram, entry.record, 152), bytes_of(&want));
    assert!(record.pockets_enabled());
    assert_eq!(read(&ram, record.seed, 32), [5; 32]);
    let wall = wall_clock(&ram, &record).get();
    assert_eq!(wall, Setting::always(WallTime(-5)));
    assert_eq!(own.0, record.free_base, "nobody wanted a place");
    assert_eq!(entry.pc, 0xffff_8000_0000_1000);
    let registers = entry.registers.iter().map(|r| (r.register, r.value));
    assert_eq!(registers.collect::<Vec<_>>(), [(7, 0x70), (9, 0x90)]);
}

#[test]
fn a_disabled_pocket_switch_is_recorded() {
    let ram = ram();
    let file = kernel(&[(RAM, vec![0xc3; 16], 16)]);
    let file = KernelFile::parse(&file, MACHINE).unwrap();
    let mut cfg = start(2, 0);
    cfg.pockets = false;
    let Loaded { entry, record, .. } = file.load(&ram, &cfg).unwrap();
    assert_eq!(record.no_pockets, 1);
    assert!(!record.pockets_enabled());
    assert_eq!(read(&ram, entry.record, 152), bytes_of(&record));
}

/// A guest has no other clock than its counter, and adds this to it.
#[test]
fn the_wall_clock_when_the_counter_was_0() {
    const NANOS: i128 = 1_000_000_000;
    let hz = |hz| NonZeroU64::new(hz).unwrap();
    let years = |n: u64| Duration::from_secs(n * 365 * 24 * 60 * 60);
    let is_1970 = SystemTime::UNIX_EPOCH;
    for (now, ticks, hz) in [
        (is_1970 + years(56), 0, hz(24_000_000)),
        (is_1970 + years(56), 24_000_000 * 86_400, hz(24_000_000)),
        // The counter has run for longer than the clock, or somebody has set the clock wrong.
        (is_1970, 3_000_000_000 * 100, hz(3_000_000_000)),
        (is_1970 - years(1), 1 << 40, hz(1_000_000_000)),
    ] {
        let then = wall_at_zero(hz, || Ticks(ticks), || now);
        let runs = i128::from(ticks) * NANOS / i128::from(hz.get());
        let says = i128::from(then.0) + runs;
        let is = match now.duration_since(is_1970) {
            Ok(after) => after.as_nanos() as i128,
            Err(before) => -(before.duration().as_nanos() as i128),
        };
        assert_eq!(says, is, "a guest that adds its counter is wrong");
    }
    // A counter that makes no sense is no reason to stop.
    let long_ago = wall_at_zero(hz(1), || Ticks(u64::MAX), || is_1970);
    assert_eq!(long_ago, WallTime(i64::MIN));
}

/// The host lets something else run between two reads, so most looks are bad. Whichever is the closest one counts, and there are always
/// as many, also if none is good.
#[test]
fn the_closest_look_counts() {
    // The counter is as fast as the wall clock here, and it's this late.
    const LATE: u64 = 1_700_000_000_123_456_789;
    const FAR: u64 = 1_000_000;
    let hz = NonZeroU64::new(1_000_000_000).unwrap();
    // How far the counter goes on during each look. The wall clock is read just after the first of the two, or in the middle of them
    // if they are close together.
    let looks_like = |far: [u64; LOOKS]| {
        let (counted, told) = (Cell::new(0), Cell::new(0));
        let start = |look: usize| 10 * FAR * (look as u64 + 1);
        let counter = || {
            let n = counted.replace(counted.get() + 1);
            let look = n / 2;
            Ticks(start(look).wrapping_add(if n % 2 == 0 { 0 } else { far[look] }))
        };
        let wall = || {
            let look = told.replace(told.get() + 1);
            assert_eq!(counted.get(), 2 * look + 1, "one look between two");
            let into = if far[look] < FAR { far[look] / 2 } else { 0 };
            SystemTime::UNIX_EPOCH + Duration::from_nanos(LATE + start(look) + into)
        };
        let WallTime(says) = wall_at_zero(hz, counter, wall);
        assert_eq!(
            (counted.get(), told.get()),
            (2 * LOOKS, LOOKS),
            "it looks as often as ever"
        );
        says - LATE as i64
    };
    for closest in 0..LOOKS {
        let mut far = [FAR; LOOKS];
        far[closest] = 10;
        assert_eq!(looks_like(far), 0, "another look was closer than {closest}");
    }
    // None is close. It's off by half of the shortest, and no more.
    let mut far = [4 * FAR; LOOKS];
    far[5] = 2 * FAR;
    assert_eq!(looks_like(far), -(FAR as i64), "another look was closer");
    // A counter that has gone back says nothing.
    let mut far = [FAR.wrapping_neg(); LOOKS];
    far[2] = 10;
    assert_eq!(looks_like(far), 0, "another look was closer");
}
/// Once a second, a look where every sample was delayed past `max_span` is skipped instead of
/// feeding a bogus jump to the wall clock.
///
/// No mistake: unit test of `wall_at_zero_if_prompt` span filtering.
#[test]
fn a_slow_look_is_skipped() {
    let hz = NonZeroU64::new(1_000_000_000).unwrap();
    let max_span = Duration::from_millis(200);
    let step = Cell::new(0u64);
    let slow = wall_at_zero_if_prompt(
        hz,
        max_span,
        || {
            let n = step.replace(step.get() + 1);
            Some(Ticks(n * 300_000_000))
        },
        || SystemTime::UNIX_EPOCH + Duration::from_secs(100),
    );
    assert_eq!(slow, None, "every look took 300 ms (> 200 ms)");
    let fast = wall_at_zero_if_prompt(
        hz,
        max_span,
        || Some(Ticks(1_000_000)),
        || SystemTime::UNIX_EPOCH + Duration::from_secs(100),
    );
    assert!(fast.is_some(), "a prompt look succeeds");
}

/// A soft CPU has to hear of each byte, and once it is there. Otherwise it could go on with what was there before.
#[test]
fn the_loader_tells_of_all_that_it_writes() {
    let ram = Arc::new(ram());
    let heard = Arc::new(Mutex::new(Vec::new()));
    let (told, there) = (heard.clone(), Arc::downgrade(&ram));
    ram.listen(move |at, len| {
        let bytes = read(&there.upgrade().unwrap(), at.0, len as usize);
        told.lock().unwrap().push((at.0, bytes));
    });
    let (text, data) = (vec![0xc3; 3 * PAGE as usize + 5], vec![7; 10]);
    let file = kernel(&[
        (RAM, text.clone(), text.len() as u64),
        (RAM + 0x5000, data.clone(), 0x1001),
    ]);
    let file = KernelFile::parse(&file, MACHINE).unwrap();
    let Loaded { entry, record, .. } = file.load(&ram, &start(3, 64)).unwrap();
    let heard = std::mem::take(&mut *heard.lock().unwrap());
    let clock = read(&ram, record.wall, size_of::<WallClock>());
    let wanted = [
        (RAM, text),
        (RAM + 0x5000, data),
        (entry.record, bytes_of(&record).to_vec()),
        (record.seed, vec![5; 32]),
        (record.wall, clock),
    ];
    let places = |all: &[(u64, Vec<u8>)]| -> Vec<_> {
        all.iter().map(|(at, bytes)| (*at, bytes.len())).collect()
    };
    let (got, all) = (places(&heard), places(&wanted));
    assert_eq!(got, all, "the loader doesn't tell what it writes");
    assert!(heard == wanted, "it tells before the bytes are there");
    // RAM was empty before. So whatever else is there now, it hasn't told.
    let mut rest = read(&ram, RAM, LEN as usize);
    for (at, bytes) in heard {
        rest[(at - RAM) as usize..][..bytes.len()].fill(0);
    }
    assert!(
        rest == vec![0; rest.len()],
        "it has written more than it tells"
    );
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

/// It is the file's fault only if no machine could have that place. And nothing is written before it's known.
#[test]
fn a_kernel_that_does_not_fit_is_refused() {
    let load = |at, len, ram: &GuestRam| {
        let file = KernelFile::parse(&kernel(&[(at, vec![1], len)]), MACHINE).unwrap();
        file.load(ram, &start(1, 0))
    };
    let all = ram();
    // With this one, the largest machine is full.
    let small = load(RAM, PAGE, &all).unwrap().record;
    let largest = most_ram(REACH) - (small.free_base - RAM - PAGE + KERNEL_NEEDS);
    let least = most_ram(REACH);
    let why = Some(LoadError::TooLittleMemory { least });
    assert_eq!(load(RAM, largest, &all).err(), why);
    let all = ram();
    for (at, len) in [
        (RAM - 1, 1),
        (RAM, u64::MAX),
        (u64::MAX, 1),
        (RAM, u64::MAX - RAM - BLOCK),
        (RAM, largest + 1),
    ] {
        let loaded = load(at, len, &all);
        let why = Some(LoadError::BadKernel(BadKernel::TooBig));
        assert_eq!(loaded.err(), why, "{at:#x}+{len:#x}");
    }
    for (at, len) in [
        (RAM, LEN),
        (RAM, LEN + 1),
        (RAM + LEN - 1, 1),
        (RAM + LEN, 1),
    ] {
        let Some(LoadError::TooLittleMemory { least }) = load(at, len, &all).err() else {
            panic!("{at:#x}+{len:#x}")
        };
        for (ram, fits) in [(least, true), (least - BLOCK, false)] {
            let ram = GuestRam::new(Gpa(RAM), ram).unwrap();
            assert_eq!(load(at, len, &ram).is_ok(), fits, "{at:#x}+{len:#x}");
        }
    }
    // Each of them has its only byte at one of these.
    let bytes = [RAM, RAM + LEN - 1].map(|at| read(&all, at, 1));
    assert_eq!(bytes, [[0], [0]]);
}

/// Each on a page of its own, one after the other, and all of them in front of the free part.
#[test]
fn the_loader_keeps_its_places_apart() {
    for cpus in [1, 2, 3, 63, 64] {
        for own in [0, 1, PAGE, PAGE + 1] {
            for kernel in [1, 5000, 3 * PAGE] {
                let what = format!("{cpus} CPUs, {own} bytes of our own, a kernel of {kernel}");
                let loaded = kernel_of(kernel).load(&ram(), &start(cpus, own)).unwrap();
                assert_eq!(loaded.record.cpus, cpus);
                let mut end = RAM + kernel;
                for (nth, (at, len)) in places(&loaded, own).into_iter().enumerate() {
                    let next_page = end.next_multiple_of(PAGE);
                    assert_eq!(at, next_page, "place {nth} for {what}: {loaded:#x?}");
                    end = at + len;
                }
                assert!(end <= RAM + LEN);
            }
        }
    }
}

#[test]
fn ram_too_small_for_the_tables_is_refused() {
    let ram = ram();
    let (cpus, own) = (2, PAGE);
    let small = kernel_of(PAGE).load(&ram, &start(cpus, own)).unwrap();
    // What is left if the kernel has only a page. With a kernel so much larger, all of RAM is in use.
    let left = RAM + LEN - small.record.free_base - KERNEL_NEEDS;
    let load = |len, own| kernel_of(len).load(&ram, &start(cpus, own));
    let full = load(PAGE + left, own).unwrap();
    assert_eq!(full.record.free_base + KERNEL_NEEDS, RAM + LEN);
    let too_little = |more: u64| {
        let least = LEN + more.next_multiple_of(BLOCK);
        Some(LoadError::TooLittleMemory { least })
    };
    let short = load(PAGE + left + 1, own).err();
    assert_eq!(
        short,
        too_little(1),
        "a kernel without room for its own needs"
    );

    // Now each of them is the one that doesn't fit, from the last to the first.
    for (at, len) in places(&small, own).into_iter().rev() {
        let short = RAM + LEN - at - len;
        for more in [1, len.max(1)] {
            let loaded = load(PAGE + short + more, own);
            let over = (short + more).next_multiple_of(PAGE) - left;
            assert_eq!(loaded.err(), too_little(over), "{at:#x}+{len:#x}");
        }
    }
    assert_eq!(load(PAGE, left + own).err(), None);
    assert_eq!(load(PAGE, left + own + 1).err(), too_little(1));
    for own in [u64::MAX - PAGE, u64::MAX] {
        let why = Some(LoadError::BadKernel(BadKernel::TooBig));
        assert_eq!(load(PAGE, own).err(), why, "{own:#x} of our own");
    }
}

#[test]
fn a_damaged_file_is_refused_and_never_panics() {
    let ram = ram();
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
                let _ = file.load(&ram, &start(3, 0));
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
