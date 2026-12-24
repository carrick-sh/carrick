//! A program behaves the same whether a container starts with it or somebody's child runs it. Here is its file for the second
//! one. Real Linux runs that very file too, so it says what is right.
use crate::programs::TargetArch;
use carrick_elf::{
    Address, Elf, FileHeader, FileOffset, Machine, Segment, SegmentFlags, SegmentKind,
};
use carrick_wire::{Cursor, bytes_of, record};

record! {
    /// How `programs/in_a_child.rs` begins.
    struct Front {
        jump: [u8; 8],
        /// How far it is from here to where the program begins. It may be backwards, and then it wraps.
        to_the_program: u64,
    }
}
/// The segment that says where the table of segments is.
const TABLE: SegmentKind = SegmentKind(6);
/// As much as any Linux on arm64 may have for a page.
const PAGE: u64 = 64 << 10;
/// Enough for the table, and for the instructions behind it.
const ALIGN: u64 = 16;

/// The same program, with this `front` before it. All that it had stays where it was: the front, and a table of segments that
/// has one more, come behind everything else, in the file and in memory.
///
/// # Panics
///
/// If one of the two is broken. They are ours.
pub fn in_a_child(program: &[u8], front: &[u8], arch: TargetArch) -> Vec<u8> {
    let ours = match arch {
        TargetArch::X86_64 => Machine::X86_64,
        TargetArch::Aarch64 => Machine::AARCH64,
    };
    let elf = Elf::parse(program, ours).expect("a program for this CPU");
    let mut segments: Vec<Segment> = elf.segments().collect();
    let last = segments
        .iter()
        .rposition(|one| one.kind == SegmentKind::LOAD);
    let last = last.expect("something to load");
    let end = segments[last].address.0 + segments[last].memory_len;

    let table = (program.len() as u64).next_multiple_of(ALIGN);
    // A page of memory is a page of the file, so both have to begin at the same place in one.
    let address = end.next_multiple_of(PAGE) + table % PAGE;
    let table_len = ((segments.len() + 1) * size_of::<Segment>()) as u64;
    let before_front = table_len.next_multiple_of(ALIGN);
    let len = before_front + front.len() as u64;
    let part = |kind, len| Segment {
        kind,
        flags: SegmentFlags::READ,
        offset: FileOffset(table),
        address: Address(address),
        physical: Address(address),
        file_len: len,
        memory_len: len,
        align: ALIGN,
    };
    let old = segments.iter_mut().filter(|one| one.kind == TABLE);
    old.for_each(|one| *one = part(TABLE, table_len));
    let more = Segment {
        flags: SegmentFlags(SegmentFlags::READ.0 | SegmentFlags::EXECUTE.0),
        align: PAGE,
        ..part(SegmentKind::LOAD, len)
    };
    segments.insert(last + 1, more);

    let header = *elf.header();
    let entry = Address(address + before_front);
    let mut rest = Cursor::new(front);
    let begins: Front = rest.take().expect("it is longer than its beginning");
    let begins = Front {
        to_the_program: header.entry.0.wrapping_sub(entry.0),
        ..begins
    };
    let header = FileHeader {
        entry,
        segments: FileOffset(table),
        segment_count: header.segment_count + 1,
        ..header
    };

    let own = Cursor::starting(program, size_of::<FileHeader>()).expect("it has a header");
    let mut file = bytes_of(&header).to_vec();
    file.extend_from_slice(own.rest());
    file.resize(table as usize, 0);
    segments
        .iter()
        .for_each(|one| file.extend_from_slice(bytes_of(one)));
    file.resize((table + before_front) as usize, 0);
    file.extend_from_slice(bytes_of(&begins));
    file.extend_from_slice(rest.rest());
    file
}
