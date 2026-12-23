//! Files that are programs, made from their headers.
use carrick_arch::PAGE;
use carrick_elf::*;
use carrick_wire::Writer;

pub const P: u64 = PAGE as u64;
pub const HEADER: usize = size_of::<FileHeader>();
pub const SEGMENT: usize = size_of::<Segment>();
pub const RX: SegmentFlags = SegmentFlags(5);
pub const OURS: Machine = if cfg!(target_arch = "aarch64") {
    Machine::AARCH64
} else {
    Machine::X86_64
};
/// Where most programs are.
pub const AT: u64 = 0x40_0000;

pub fn header(entry: u64, segments: usize) -> FileHeader {
    FileHeader {
        ident: Ident::ELF64,
        kind: FileKind::FIXED,
        machine: OURS,
        version: 1,
        entry: Address(entry),
        segments: FileOffset(HEADER as u64),
        sections: FileOffset(0),
        flags: 0,
        own_len: HEADER as u16,
        segment_len: SEGMENT as u16,
        segment_count: segments as u16,
        section_len: 0,
        section_count: 0,
        section_names: 0,
    }
}
pub fn load(flags: SegmentFlags, offset: u64, at: u64, file_len: u64, memory_len: u64) -> Segment {
    Segment {
        kind: SegmentKind::LOAD,
        flags,
        offset: FileOffset(offset),
        address: Address(at),
        physical: Address(at),
        file_len,
        memory_len,
        align: P,
    }
}
/// The headers with zeros behind them, up to a whole page, and then the code.
pub fn file(header: &FileHeader, segments: &[Segment], code: &[u8]) -> Vec<u8> {
    let front = (HEADER + segments.len() * SEGMENT).next_multiple_of(PAGE);
    let mut file = vec![0; front];
    let mut to = Writer::new(&mut file);
    to.put(header).unwrap();
    segments.iter().for_each(|s| to.put(s).unwrap());
    file.extend(code);
    file
}

/// A file that has no name. It may be run while it is open for writing. One with a name may not, and then a
/// process that another test starts at that moment would be in the way.
#[cfg(target_os = "linux")]
pub fn nameless(bytes: &[u8]) -> std::fs::File {
    use std::{io::Write, os::fd::FromRawFd};
    // SAFETY: the name ends with a zero, and nobody else has the new descriptor.
    let mut file = unsafe {
        let fd = libc::memfd_create(c"program".as_ptr(), libc::MFD_CLOEXEC);
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        std::fs::File::from_raw_fd(fd)
    };
    file.write_all(bytes).unwrap();
    file
}
