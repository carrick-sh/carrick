//! Two notes in a segment that is aligned to 8, the first with 4 bytes of contents. Writes the file for `readelf -n`.
use carrick_elf::*;
use carrick_wire::bytes_of;
fn main() {
    let note = |kind, contents: &[u8]| [bytes_of(&NoteHeader { owner_len: 4, len: contents.len() as u32, kind }), b"ABC\0", contents].concat();
    let notes = [note(1, &[1; 4]), vec![0; 4], note(2, &[2; 8])].concat();
    let header = FileHeader { ident: Ident::ELF64, kind: FileKind::FIXED, machine: Machine::X86_64, version: 1, entry: Address(0), segments: FileOffset(64),
        sections: FileOffset(0), flags: 0, own_len: 64, segment_len: 56, segment_count: 1, section_len: 0, section_count: 0, section_names: 0 };
    let segment = Segment { kind: SegmentKind::NOTE, flags: SegmentFlags::READ, offset: FileOffset(120), address: Address(120), physical: Address(120),
        file_len: notes.len() as u64, memory_len: notes.len() as u64, align: 8 };
    let file = [bytes_of(&header), bytes_of(&segment), &notes].concat();
    std::fs::write("/tmp/align8.elf", &file).unwrap();
    let elf = Elf::parse(&file, Machine::X86_64).unwrap();
    for n in elf.notes(&elf.segments().next().unwrap()).unwrap() { println!("ours: {:?} kind {} {:?}", n.owner, n.kind, n.contents); }
}
