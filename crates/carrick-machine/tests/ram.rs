//! Guest RAM and image files, on the host alone.
use carrick_machine::{CreateError, GuestRam, ImageFile, MapError, OutsideRam};
use carrick_wire::Gpa;
use std::{fs::File, io, io::Write, ptr::NonNull};

const BASE: u64 = 4 << 30;
const BLOCK: u64 = 2 << 20;

#[test]
fn ram_refuses_a_range_past_its_end() {
    let ram = GuestRam::new(Gpa(BASE), 2 * BLOCK).unwrap();
    let end = BASE + 2 * BLOCK;
    for (at, len) in [(BASE, 2 * BLOCK), (end - 1, 1), (end, 0), (BASE, 0)] {
        let bytes = ram.bytes(Gpa(at), len);
        assert_eq!(bytes.map(|b| b.len() as u64), Ok(len), "{at:#x}+{len:#x}");
    }
    for (at, len) in [
        (BASE, 2 * BLOCK + 1),
        (end - 1, 2),
        (end, 1),
        (end + 1, 0),
        (BASE - 1, 1),
        (BASE - 1, 0),
        (0, 1),
        // A sum that wraps round must not come out small.
        (BASE + 1, u64::MAX),
        (u64::MAX, 2),
    ] {
        let bytes = ram.bytes(Gpa(at), len).map(|b| b.len());
        assert_eq!(bytes, Err(OutsideRam), "{at:#x}+{len:#x}");
    }
}

#[test]
fn ram_is_whole_aligned_blocks() {
    let ram = GuestRam::new(Gpa(BASE), 3 * BLOCK).unwrap();
    let (host, len) = ram.mapping();
    assert_eq!((host.as_ptr() as u64 % BLOCK, len), (0, 3 * BLOCK));
    for (base, len) in [
        (BASE, 0),
        (BASE, BLOCK + 4096),
        (BASE + 4096, BLOCK),
        (u64::MAX - BLOCK + 1, BLOCK),
    ] {
        let refused = GuestRam::new(Gpa(base), len);
        assert!(
            matches!(refused, Err(CreateError::Host(why)) if why.kind() == io::ErrorKind::InvalidInput),
            "{base:#x}+{len:#x}"
        );
    }
}

/// Is this page mapped in the calling process? A forked child may call it.
fn mapped(at: NonNull<u8>) -> bool {
    // SAFETY: without MS_INVALIDATE it changes nothing. It fails if the page isn't mapped.
    unsafe { libc::msync(at.as_ptr().cast(), 1, libc::MS_ASYNC) == 0 }
}

#[test]
fn a_forked_child_has_no_guest_ram() {
    let ram = GuestRam::new(Gpa(BASE), BLOCK).unwrap();
    let (host, _) = ram.mapping();
    // SAFETY: the page is ours, and no reference to it exists.
    unsafe { host.as_ptr().write_volatile(1) };
    assert!(mapped(host));
    // SAFETY: the child makes one system call and leaves, which is allowed after a fork from a
    // process with several threads.
    let child = unsafe {
        match libc::fork() {
            0 => libc::_exit(mapped(host) as i32),
            child => child,
        }
    };
    assert!(child > 0, "{}", io::Error::last_os_error());
    let mut status = 0;
    // SAFETY: waits for the child just made.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(libc::WIFEXITED(status), "the child died: {status:#x}");
    assert_eq!(libc::WEXITSTATUS(status), 0, "the child has guest RAM");
    assert!(mapped(host), "the parent lost it");
}

/// A file with no name, holding `len` bytes.
fn file(len: usize) -> File {
    let path = std::env::temp_dir().join(format!("carrick-image-{}-{len}", std::process::id()));
    let mut file = File::create_new(&path).unwrap();
    file.write_all(&vec![7; len]).unwrap();
    let file = File::open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    file
}

#[test]
fn an_image_is_mapped_whole() {
    let image = ImageFile::open(file(BLOCK as usize)).unwrap();
    let (host, len) = image.mapping();
    assert_eq!(len, BLOCK);
    // SAFETY: inside the mapping, which nothing writes.
    let last = unsafe { host.as_ptr().add(len as usize - 1).read_volatile() };
    assert_eq!(last, 7);
    for len in [0, 4096] {
        assert!(matches!(ImageFile::open(file(len)), Err(MapError::Host(_))));
    }
}
