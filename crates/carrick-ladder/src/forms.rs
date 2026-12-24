//! A program behaves the same whether a container starts with it or somebody's child runs it. Here is its file for the second
//! one. Real Linux runs that very file too, so it says what is right.
use crate::programs::TargetArch;
use carrick_elf::{
    Address, Elf, FileHeader, FileOffset, Machine, Segment, SegmentFlags, SegmentKind,
};
use carrick_wire::{Cursor, bytes_of, record};
use std::mem::offset_of;

record! {
    /// How `programs/in_a_child.rs` begins on x86-64.
    struct FrontX86 {
        jump: [u8; 8],
        /// So that the offset lies where a number of its size has to.
        nothing: [u8; 3],
        /// A `jmp` to the program.
        opcode: u8,
        /// How far that is from the instruction behind this one. If it's backwards, it wraps.
        offset: u32,
    }
    /// The same on arm64.
    struct FrontArm64 {
        jump: [u8; 8],
        /// A `b` to the program. Its last 26 bits say how many instructions that is from here.
        branch: u32,
        rest: u32,
    }
}
/// The same `front`, and its branch goes to the `program`.
fn aimed(front: &[u8], at: Address, program: Address, arch: TargetArch) -> Vec<u8> {
    let far = |from: usize| program.0.wrapping_sub(at.0 + from as u64) as i64;
    let mut rest = Cursor::new(front);
    let mut all = match arch {
        TargetArch::X86_64 => {
            let begins: FrontX86 = rest.take().expect("it is longer than its beginning");
            let offset = far(size_of::<FrontX86>());
            let offset = i32::try_from(offset).expect("they are in one file");
            let offset = offset.cast_unsigned();
            bytes_of(&FrontX86 { offset, ..begins }).to_vec()
        }
        TargetArch::Aarch64 => {
            const BITS: u32 = 26;
            let begins: FrontArm64 = rest.take().expect("it is longer than its beginning");
            let offset = far(offset_of!(FrontArm64, branch)) / 4;
            let reach = 1 << (BITS - 1);
            assert!((-reach..reach).contains(&offset), "no branch gets that far");
            let branch = begins.branch | offset as u32 & ((1 << BITS) - 1);
            bytes_of(&FrontArm64 { branch, ..begins }).to_vec()
        }
    };
    all.extend_from_slice(rest.rest());
    all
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
    let front = aimed(front, entry, header.entry, arch);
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
    file.extend_from_slice(&front);
    file
}
