//! The most program headers with which this Linux still runs a file.
use carrick_elf::*;
use carrick_wire::bytes_of;
use std::os::unix::fs::PermissionsExt;
fn runs(count: usize) -> bool {
    let code = b"\xbf\x07\x00\x00\x00\xb8\xe7\x00\x00\x00\x0f\x05";
    let at = (64 + 56 * count).next_multiple_of(4096);
    let header = FileHeader { ident: Ident::ELF64, kind: FileKind::FIXED, machine: Machine::X86_64, version: 1, entry: Address(0x40_0000), segments: FileOffset(64),
        sections: FileOffset(0), flags: 0, own_len: 64, segment_len: 56, segment_count: count as u16, section_len: 0, section_count: 0, section_names: 0 };
    let none = Segment { kind: SegmentKind(0), flags: SegmentFlags::READ, offset: FileOffset(0), address: Address(0), physical: Address(0), file_len: 0, memory_len: 0, align: 4 };
    let load = Segment { kind: SegmentKind::LOAD, flags: SegmentFlags(5), offset: FileOffset(at as u64), address: Address(0x40_0000), file_len: 12, memory_len: 12, align: 4096, ..none };
    let mut f = [bytes_of(&header), &bytes_of(&none).repeat(count - 1), bytes_of(&load)].concat();
    f.resize(at, 0); f.extend(code);
    let p = std::env::temp_dir().join(format!("headers-{}", std::process::id()));
    std::fs::write(&p, f).unwrap(); std::fs::set_permissions(&p, PermissionsExt::from_mode(0o755)).unwrap();
    let ok = std::process::Command::new(&p).status().is_ok_and(|s| s.code() == Some(7));
    std::fs::remove_file(p).unwrap(); ok
}
fn main() { println!("{:?}", [1, 72, 73, 74, 75, 1170, 1171].map(|n| (n, runs(n)))); }
