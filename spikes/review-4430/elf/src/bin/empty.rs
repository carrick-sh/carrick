//! Does Linux run a program with a segment that has nothing in the file, at an offset past its end?
use carrick_elf::*;
use carrick_wire::bytes_of;
use std::os::unix::fs::PermissionsExt;
fn main() {
    // Without and with memory. The code writes into the memory, reads it back and exits with 7 if it was zero.
    for (memory, code) in [(0, &b"\xbf\x07\x00\x00\x00\xb8\xe7\x00\x00\x00\x0f\x05"[..]),
        (4096, b"\x8b\x3c\x25\x00\x00\x50\x00\xc6\x04\x25\x00\x00\x50\x00\x07\x03\x3c\x25\x00\x00\x50\x00\xb8\xe7\x00\x00\x00\x0f\x05")] {
        let header = FileHeader { ident: Ident::ELF64, kind: FileKind::FIXED, machine: Machine::X86_64, version: 1, entry: Address(0x40_0000), segments: FileOffset(64),
            sections: FileOffset(0), flags: 0, own_len: 64, segment_len: 56, segment_count: 2, section_len: 0, section_count: 0, section_names: 0 };
        let n = code.len() as u64;
        let load = Segment { kind: SegmentKind::LOAD, flags: SegmentFlags(5), offset: FileOffset(4096), address: Address(0x40_0000), physical: Address(0), file_len: n, memory_len: n, align: 4096 };
        let far = Segment { flags: SegmentFlags(6), offset: FileOffset(1 << 20), address: Address(0x50_0000), file_len: 0, memory_len: memory, ..load };
        let mut f = [bytes_of(&header), bytes_of(&load), bytes_of(&far)].concat();
        f.resize(4096, 0); f.extend(code);
        let p = std::env::temp_dir().join(format!("empty-{}", std::process::id()));
        std::fs::write(&p, &f).unwrap(); std::fs::set_permissions(&p, PermissionsExt::from_mode(0o755)).unwrap();
        println!("{memory} bytes of memory: Linux says {:?}, we say {:?}", std::process::Command::new(&p).status(), Elf::parse(&f, Machine::X86_64).unwrap().contents(&far));
        std::fs::remove_file(p).unwrap();
    }
}
