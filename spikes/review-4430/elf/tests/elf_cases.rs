//! What `parse` accepts and refuses, beside what real Linux does with the same file. Every file is
//! a whole program that exits with 7, so on Linux the test runs it too.
use elf_review::program::*;

const MACHINE: u32 = if cfg!(target_arch = "aarch64") { AARCH64 } else { X86_64 };
const P: u64 = 0x1000;
const AT: u64 = 0x40_0000;
const X: u32 = 1;
const W: u32 = 2;
const R: u32 = 4;

/// Exits with 7. The rest of its page does nothing.
fn code() -> Vec<u8> {
    let exit: &[u8] = if cfg!(target_arch = "aarch64") {
        b"\xe0\x00\x80\xd2\xc8\x0b\x80\xd2\x01\x00\x00\xd4" // mov x0, 7; mov x8, 94; svc 0
    } else {
        b"\xbf\x07\x00\x00\x00\xb8\xe7\x00\x00\x00\x0f\x05" // mov edi, 7; mov eax, 231; syscall
    };
    let mut page = exit.to_vec();
    page.resize(P as usize, 0);
    page
}

/// (type, flags, offset, address, bytes in the file, bytes in memory, alignment)
type Header = (u32, u32, u64, u64, u64, u64, u64);
fn load(flags: u32, offset: u64, at: u64, file: u64, memory: u64, align: u64) -> Header {
    (1, flags, offset, at, file, memory, align)
}

/// The headers, zeros up to `P` (or as many pages as they need), then `pages` pages of code.
fn elf(entry: u64, headers: &[Header], pages: u64) -> Vec<u8> {
    let mut f = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec();
    for half in [2, MACHINE as u16] { f.extend(half.to_le_bytes()); }
    f.extend(1u32.to_le_bytes());
    for word in [entry, 64, 0] { f.extend(word.to_le_bytes()); }
    f.extend(0u32.to_le_bytes());
    for half in [64, 56, headers.len() as u16, 0, 0, 0] { f.extend(half.to_le_bytes()); }
    for &(kind, flags, offset, at, file, memory, align) in headers {
        for half in [kind, flags] { f.extend(half.to_le_bytes()); }
        for word in [offset, at, at, file, memory, align] { f.extend(word.to_le_bytes()); }
    }
    f.resize(f.len().next_multiple_of(P as usize), 0);
    for _ in 0..pages { f.extend(code()); }
    f
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Linux { Runs, Fails }
use Linux::{Fails, Runs};

#[test]
fn a_file_is_accepted_or_refused_as_the_table_says() {
    let good = load(R | X, P, AT, P, P, P);
    let note = (4, R, 0, 0, 0, 0, 4);
    let one = |h: Header, entry: u64| elf(entry, &[h], 1);
    let with = |h: Header| elf(AT, &[good, h], 2);
    let many = |n: usize| -> Vec<Header> { (0..n as u64).map(|i| load(R | X, P + i * P, AT + i * P, P, P, P)).collect() };
    let crowd = |n: usize| { let mut h = vec![note; n - 1]; h.push(load(R | X, 17 * P, AT, P, P, P)); h };

    // (name, what Linux does, how many segments `parse` gives or `None` if it refuses, the file)
    let table: Vec<(&str, Linux, Option<usize>, Vec<u8>)> = vec![
        ("one segment", Runs, Some(1), one(good, AT)),
        ("writable and executable", Runs, Some(1), one(load(R | W | X, P, AT, P, P, P), AT)),
        ("starts inside a page", Runs, Some(1), one(load(R | X, P, AT, 12, 12, P), AT)),
        ("a higher segment first", Runs, Some(2), elf(AT, &[load(R | W, 2 * P, AT + 2 * P, P, P, P), good], 2)),
        // What UPX writes, for both CPUs: the same bytes twice, and more of them than the file has.
        ("the same file bytes twice", Runs, Some(2),
            elf(AT + 6 * P, &[load(R | W, 0, AT, P, 5 * P, P), load(R | X, 0, AT + 5 * P, 2 * P, 2 * P, P)], 1)),
        // What GNU ld writes for a segment of a linker script that got no sections.
        ("an empty segment", Runs, Some(1), with(load(R | W, 0xb0, 0, 0, 0, P))),
        ("alignment 0", Runs, Some(1), one(load(R | X, P, AT, P, P, 0), AT)),
        ("alignment 1", Runs, Some(1), one(load(R | X, P, AT, P, P, 1), AT)),
        ("alignment 3", Runs, Some(1), one(load(R | X, P, AT, P, P, 3), AT)),
        ("alignment 2 MiB, true only for a page", Runs, Some(1), one(load(R | X, P, AT, P, P, 0x20_0000), AT)),
        ("two segments in one page", Runs, Some(2),
            elf(AT, &[load(R, P + 0x800, AT + 0x800, 0x800, 0x800, P), load(R | X, P, AT, 0x800, 0x800, P)], 1)),
        ("64 segments", Runs, Some(64), elf(AT, &many(64), 64)),
        ("1170 headers", Runs, Some(1), elf(AT, &crowd(1170), 1)),
        ("1171 headers", Fails, None, elf(AT, &crowd(1171), 1)),
        ("alignment 0, and not at its place in a page", Fails, None, one(load(R | X, P, AT + 0x10, 0x100, 0x100, 0), AT + 0x10)),
        ("alignment 16, and not at its place in a page", Fails, None, one(load(R | X, P, AT + 0x110, 0x100, 0x100, 16), AT + 0x110)),
        ("alignment 4096, and not at its place in a page", Fails, None, one(load(R | X, P, AT + 0x10, 0x100, 0x100, P), AT + 0x10)),
        ("more bytes in the file than in memory", Fails, None, one(load(R | X, P, AT, P, P / 2, P), AT)),
        ("the entry is the first byte after", Fails, None, one(good, AT + P)),
        ("the entry isn't executable", Fails, None, one(load(R, P, AT, P, P, P), AT)),
        ("the first page", Fails, None, one(load(R | X, P, 0, P, P, P), 0)),
        ("the address wraps", Fails, None, with(load(R | W, 0, u64::MAX - P + 1, 0, 2 * P, P))),
        ("the offset wraps", Fails, None, with(load(R | W, u64::MAX - P + 1, AT + 4 * P, 2 * P, 2 * P, P))),
        // Linux runs these. Refusing them is a choice.
        ("overlapping addresses", Runs, None, with(load(R | X, P, AT, P, P, P))),
        ("overlapping addresses, the higher first", Runs, None, elf(AT, &[load(R | X, P + 0x800, AT + 0x800, 0x800, 0x800, P), good], 1)),
        ("65 segments", Runs, None, elf(AT, &many(65), 65)),
        ("past the end of the file", Runs, None, one(load(R | X, P, AT, 2 * P, 2 * P, P), AT)),
        ("PT_DYNAMIC and no interpreter", Runs, None, with((2, R | W, P, AT, 0x10, 0x10, 8))),
        ("the entry is in a segment's page, not in the segment", Runs, None, one(load(R | X, P + 0x100, AT + 0x100, 0x100, 0x100, P), AT)),
    ];

    let mut wrong = vec![];
    for (name, linux, want, file) in &table {
        let got = parse(file, MACHINE);
        let count = got.as_ref().ok().map(|p| p.segments().count());
        if count != *want { wrong.push(format!("{name}: want {want:?}, got {:?}", got.map(|p| p.segments().count()))); }
        if cfg!(target_os = "linux") && runs(file) != *linux { wrong.push(format!("{name}: Linux doesn't say {linux:?}")); }
    }
    assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), table.len(), wrong.join("\n"));
}

#[test]
fn a_segment_has_the_rights_of_its_header() {
    for (flags, write, execute) in [(R, false, false), (R | X, false, true), (R | W, true, false), (R | W | X, true, true)] {
        let file = elf(AT, &[load(R | X, P, AT, P, P, P), load(flags, 2 * P, AT + 2 * P, P, P, P)], 2);
        let rights = parse(&file, MACHINE).unwrap().segments().last().unwrap().rights;
        assert_eq!((rights.write, rights.execute), (write, execute), "{flags}");
    }
}

fn runs(file: &[u8]) -> Linux {
    use std::os::unix::fs::PermissionsExt;
    let at = std::env::temp_dir().join(format!("elf-case-{}", std::process::id()));
    std::fs::write(&at, file).unwrap();
    std::fs::set_permissions(&at, PermissionsExt::from_mode(0o755)).unwrap();
    let ended = std::process::Command::new(&at).status();
    std::fs::remove_file(&at).unwrap();
    if ended.is_ok_and(|s| s.code() == Some(7)) { Runs } else { Fails }
}
