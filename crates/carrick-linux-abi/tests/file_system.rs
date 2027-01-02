//! What a program reads of a file system: statfs(2).
use carrick_linux_abi::{Device, FileSystem, FileSystemKind, Programs, Statfs};
use carrick_wire::{Cursor, bytes_of};

/// Each number has the place that the page gives it on a CPU with 64 bits. Two numbers of 32 bits each make up the eighth.
#[test]
fn a_file_system_says_what_it_is() {
    let says_of = |kind, programs, bytes, free| {
        let its = FileSystem {
            kind,
            programs,
            device: Device(0x5_0000_0007),
            bytes,
            free,
            files: 11,
        };
        let words: Option<[u64; 15]> = Cursor::new(bytes_of(&Statfs::from(its))).take();
        words.expect("120 bytes")
    };
    let says = |kind, bytes| says_of(kind, Programs::MayRun, bytes, 0);
    let id = 0x5_0000_0007;
    let (image, pipes, devices) = (0x6361_7272, 0x5049_5045, 0x0102_1994);
    const READ_ONLY: u64 = 0x421;
    for (kind, bytes, number, blocks, flags) in [
        (FileSystemKind::Image, 0, image, 0, READ_ONLY),
        (FileSystemKind::Image, 1, image, 1, READ_ONLY),
        (FileSystemKind::Image, 4096, image, 1, READ_ONLY),
        (FileSystemKind::Image, 4097, image, 2, READ_ONLY),
        (FileSystemKind::Layer, 4097, image, 2, 0x420),
        (FileSystemKind::Pipes, 0, pipes, 0, 0x20),
        (FileSystemKind::Devices, 0, devices, 0, 0x1022),
    ] {
        let all = [
            number, 4096, blocks, 0, 0, 11, 0, id, 255, 4096, flags, 0, 0, 0, 0,
        ];
        assert_eq!(says(kind, bytes), all, "{kind:?} with {bytes} bytes");
    }
    // As Docker's `--tmpfs`, and as it with `exec` *(Docker 26, Linux 6.12)*. Half a page is no room.
    for (programs, flags) in [(Programs::NeverRun, 0x102e), (Programs::MayRun, 0x1026)] {
        let all = [
            devices, 4096, 10, 7, 7, 11, 0, id, 255, 4096, flags, 0, 0, 0, 0,
        ];
        let got = says_of(FileSystemKind::Memory, programs, 3 * 4096, 7 * 4096 + 2048);
        assert_eq!(got, all, "a tree in memory: {programs:?}");
    }
}
