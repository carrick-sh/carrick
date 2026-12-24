//! Guest RAM and image files, on the host alone.
use carrick_machine::{CreateError, GuestRam, ImageFile, Images, MapError, OutsideRam, most_ram};
use carrick_wire::{Gpa, REACH};
use std::{
    fs::File,
    io,
    io::Write,
    os::fd::AsRawFd,
    ptr::NonNull,
    sync::atomic::{AtomicU32, Ordering::SeqCst},
};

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

#[cfg(debug_assertions)]
#[test]
fn wrote_refuses_a_range_outside_ram() {
    let ram = GuestRam::new(Gpa(BASE), 2 * BLOCK).unwrap();
    let end = BASE + 2 * BLOCK;
    for (at, len) in [(BASE, 2 * BLOCK), (end - 1, 1), (end, 0), (BASE, 0)] {
        ram.wrote(Gpa(at), len);
    }
    for (at, len) in [
        (BASE, 2 * BLOCK + 1),
        (end - 1, 2),
        (end, 1),
        (end + 1, 0),
        (BASE - 1, 1),
        (BASE + 1, u64::MAX),
    ] {
        let hit =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ram.wrote(Gpa(at), len)));
        assert!(hit.is_err(), "wrote({at:#x}, {len:#x}) did not panic");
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
    file_of(7, len)
}
fn file_of(byte: u8, len: usize) -> File {
    static MADE: AtomicU32 = AtomicU32::new(0);
    let name = [std::process::id(), MADE.fetch_add(1, SeqCst)].map(|n| n.to_string());
    let path = std::env::temp_dir().join(format!("carrick-image-{}", name.join("-")));
    let mut open = File::options();
    let open = open.read(true).write(true).create_new(true);
    let mut file = open.open(&path).unwrap();
    file.write_all(&vec![byte; len]).unwrap();
    std::fs::remove_file(&path).unwrap();
    file
}

/// What lies `at` bytes into an image.
#[expect(
    clippy::disallowed_methods,
    reason = "`Racy` is only for memory that can be written"
)]
fn byte(host: NonNull<u8>, at: usize) -> u8 {
    // SAFETY: inside the mapping, which nothing writes.
    unsafe { host.add(at).read_volatile() }
}

#[test]
fn an_image_is_mapped_whole() {
    let image = ImageFile::open(&file(BLOCK as usize)).unwrap();
    let (host, len) = image.mapping();
    assert_eq!(len, BLOCK);
    assert_eq!(byte(host, len as usize - 1), 7);
    for len in [0, 4096] {
        assert!(matches!(
            ImageFile::open(&file(len)),
            Err(MapError::NotWhole)
        ));
    }
}

/// HVF takes only memory that could be made writable, although nobody ever does.
#[test]
fn an_image_is_memory_that_hvf_accepts() {
    let image = ImageFile::open(&file(BLOCK as usize)).unwrap();
    let (host, len) = image.mapping();
    let protect = |how| {
        // SAFETY: the mapping is ours, and nothing writes it meanwhile.
        unsafe { libc::mprotect(host.as_ptr().cast(), len as usize, how) }
    };
    let why = || io::Error::last_os_error();
    assert_eq!(protect(libc::PROT_READ | libc::PROT_WRITE), 0, "{}", why());
    assert_eq!(protect(libc::PROT_READ), 0, "{}", why());
}

/// All programs of an image have the same pages. So nobody may write there, and this process can't by mistake either.
#[test]
fn an_image_takes_no_write() {
    let image = ImageFile::open(&file(BLOCK as usize)).unwrap();
    let (host, _) = image.mapping();
    let zeros = File::open("/dev/zero").unwrap();
    // SAFETY: the system writes there or refuses, and it's all ours.
    let wrote = unsafe { libc::read(zeros.as_raw_fd(), host.as_ptr().cast(), 1) };
    let why = io::Error::last_os_error();
    assert_eq!((wrote, byte(host, 0)), (-1, 7), "somebody wrote into it");
    assert_eq!(why.raw_os_error(), Some(libc::EFAULT));
}

/// Reads one byte of an image in a child. So if the system ends whoever reads there, that's only the child.
fn read_in_a_child(host: NonNull<u8>, at: usize) -> libc::c_int {
    // SAFETY: the child reads one byte and leaves, which is allowed after a fork from a process with several threads.
    let child = unsafe {
        match libc::fork() {
            0 => libc::_exit(byte(host, at).into()),
            child => child,
        }
    };
    assert!(child > 0, "{}", io::Error::last_os_error());
    let mut status = 0;
    // SAFETY: waits for the child just made.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    status
}

/// It's why nobody may shorten the file while it's mapped: the next one who reads what has gone is ended, whoever that is.
/// Deleting it does nothing.
#[cfg(target_os = "linux")]
#[test]
fn whoever_reads_an_image_that_was_cut_short_is_ended() {
    let all = file(BLOCK as usize);
    let image = ImageFile::open(&all).unwrap();
    let (host, _) = image.mapping();
    let status = read_in_a_child(host, 0);
    assert!(libc::WIFEXITED(status), "the file has lost only its name");
    assert_eq!(libc::WEXITSTATUS(status), 7);
    all.set_len(0).unwrap();
    let status = read_in_a_child(host, 0);
    assert!(
        libc::WIFSIGNALED(status),
        "the image was a copy of the file"
    );
    assert_eq!(libc::WTERMSIG(status), libc::SIGBUS);
}

/// A Mac needn't end the reader. macOS 27.0.1 goes on giving out the old bytes, also of a page that wasn't in its memory when
/// the file was cut. Nobody promises that, so SIGBUS is right here too, and an embedder can't rely on either. But nobody ever
/// reads a byte that wasn't in the file.
#[cfg(target_os = "macos")]
#[test]
fn an_image_that_was_cut_short_has_its_old_bytes_or_ends_the_reader() {
    let size = BLOCK as usize;
    for (what, all, read_before) in [
        ("in memory, and read before", file(size), true),
        ("in memory", file(size), false),
        ("on the disk", file_on_the_disk(size), false),
    ] {
        let image = ImageFile::open(&all).unwrap();
        let (host, _) = image.mapping();
        if read_before {
            let status = read_in_a_child(host, 0);
            assert!(libc::WIFEXITED(status), "the file has lost only its name");
            assert_eq!(libc::WEXITSTATUS(status), 7);
        }
        all.set_len(0).unwrap();
        for at in [0, size - 1] {
            let status = read_in_a_child(host, at);
            let old = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 7;
            let ended = libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGBUS;
            assert!(old || ended, "{what}, byte {at}: status {status:#x}");
        }
    }
}
/// The same as `file`, but the system is asked to keep nothing of it in memory: `F_NOCACHE` in fcntl(2). Each write is one whole
/// page, from the beginning of a page here, so that the system needs no copy of its own.
#[cfg(target_os = "macos")]
fn file_on_the_disk(len: usize) -> File {
    const PAGE: usize = 16 << 10;
    #[repr(align(16384))]
    struct Page([u8; PAGE]);
    let mut all = file(0);
    // SAFETY: changes only how this file is written.
    let asked = unsafe { libc::fcntl(all.as_raw_fd(), libc::F_NOCACHE, 1) };
    assert_eq!(asked, 0, "{}", io::Error::last_os_error());
    let page = Page([7; PAGE]);
    for _ in 0..len / PAGE {
        all.write_all(&page.0).unwrap();
    }
    all
}

/// However many machines map an image, the host holds it once.
#[cfg(target_os = "linux")]
#[test]
fn reading_an_image_copies_nothing() {
    let image = ImageFile::open(&file(BLOCK as usize)).unwrap();
    let (host, len) = image.mapping();
    for at in (0..len as usize).step_by(4096) {
        assert_eq!(byte(host, at), 7);
    }
    let maps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let start = format!("{:x}-", host.as_ptr() as usize);
    let mut lines = maps.lines().skip_while(|line| !line.starts_with(&start));
    let mut kib = |name| {
        lines
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    assert_eq!(kib("Rss:"), Some("2048 kB"), "all of it was read");
    assert_eq!(kib("Anonymous:"), Some("0 kB"), "a private copy was made");
}

#[test]
fn images_follow_ram_without_gaps() {
    let images = Images::after(3 * BLOCK, 1 << 48).unwrap();
    let end = BASE + 3 * BLOCK;
    assert_eq!((images.base(), images.room()), (Gpa(end), 16 << 30));
    let open = |blocks: u64| ImageFile::open(&file((blocks * BLOCK) as usize)).unwrap();
    let add = |blocks, want| {
        images.add(open(blocks), |at, image, before| {
            assert_eq!((at, before), want);
            assert_eq!(image.mapping().1, blocks * BLOCK);
            Ok(())
        })
    };
    assert_eq!(add(2, (Gpa(end), 0)).unwrap(), Gpa(end));
    // One that the hypervisor refuses takes no room.
    let refused = images.add(open(1), |_, _, _| Err(io::ErrorKind::Unsupported.into()));
    assert!(matches!(refused, Err(MapError::Host(_))));
    let next = Gpa(end + 2 * BLOCK);
    assert_eq!(add(1, (next, 1)).unwrap(), next);
}

/// It has no hypervisor that does it. What isn't whole in one image isn't there.
#[test]
fn a_soft_cpu_looks_into_the_images() {
    let images = Images::after(2 * BLOCK, 1 << 48).unwrap();
    let start = BASE + 2 * BLOCK;
    let look = |at, len| images.bytes(Gpa(at), len);
    let add = |byte, blocks: u64| {
        let image = ImageFile::open(&file_of(byte, (blocks * BLOCK) as usize)).unwrap();
        images.add(image, |_, _, _| Ok(())).unwrap()
    };
    assert_eq!(look(start, 1), None, "nothing is mapped yet");
    assert_eq!(add(1, 1), Gpa(start));
    let all = look(start, BLOCK).expect("the first image");
    let next = start + BLOCK;
    assert_eq!(look(next, 1), None, "behind the last image");
    assert_eq!(add(2, 2), Gpa(next));
    let end = next + 2 * BLOCK;
    for (at, len) in [(start, 1), (next - 5, 5), (start + 4096, 4096)] {
        assert_eq!(look(at, len), Some(&vec![1; len as usize][..]), "{at:#x}");
    }
    for (at, len) in [(next, 1), (next + BLOCK - 1, 2), (end - 9, 9)] {
        let wanted = vec![2; len as usize];
        assert_eq!(
            look(at, len),
            Some(&wanted[..]),
            "in the second image: {at:#x}"
        );
    }
    for (at, len) in [
        (start - 1, 1),
        (start - 1, 2),
        (next - 1, 2), // the end of one image and the beginning of the next
        (start, BLOCK + 1),
        (end - 1, 2),
        (end, 1),
        (start, u64::MAX),
        (u64::MAX, 1),
        (0, 1),
    ] {
        assert_eq!(look(at, len), None, "{at:#x}+{len:#x}");
    }
    // What somebody got stays, whatever is mapped after it.
    assert!(all.iter().all(|&byte| byte == 1), "another image");
}

#[test]
fn ram_and_images_stay_within_reach() {
    let end = BASE + 2 * BLOCK;
    let room = |reach| Images::after(2 * BLOCK, reach).map(|images| images.room());
    for reach in [0, BASE, end, end + BLOCK - 1] {
        let Err(CreateError::TooMuch { most }) = room(reach) else {
            panic!("there is no room up to {reach:#x}")
        };
        assert!(most < 2 * BLOCK, "{most:#x} up to {reach:#x}");
        assert_eq!(most, most_ram(reach));
    }
    assert_eq!(room(end + BLOCK).unwrap(), BLOCK);
    assert_eq!(room(end + 3 * BLOCK - 1).unwrap(), 2 * BLOCK);
    assert!(Images::after(u64::MAX, 1 << 48).is_err());
    // The most RAM leaves room for exactly one block of images, whatever the hardware could do beyond.
    for (reach, last) in [
        (end + BLOCK, end + BLOCK),
        (end + 2 * BLOCK - 1, end + BLOCK),
        (REACH, REACH),
        (1 << 48, REACH),
        (u64::MAX, REACH),
    ] {
        let most = most_ram(reach);
        assert_eq!(BASE + most + BLOCK, last, "up to {reach:#x}");
        let room = Images::after(most, reach).unwrap().room();
        assert_eq!(room, BLOCK, "room up to {reach:#x}");
        let Err(CreateError::TooMuch { most: says }) = Images::after(most + BLOCK, reach) else {
            panic!("one more was accepted up to {reach:#x}")
        };
        assert_eq!(says, most);
    }

    let images = Images::after(2 * BLOCK, end + 3 * BLOCK).unwrap();
    let add = |blocks: u64| {
        let image = ImageFile::open(&file((blocks * BLOCK) as usize)).unwrap();
        images.add(image, |_, _, _| Ok(()))
    };
    assert!(matches!(add(4), Err(MapError::NoRoom { .. })));
    assert_eq!(add(2).unwrap(), Gpa(end));
    assert!(matches!(add(2), Err(MapError::NoRoom { .. })));
    assert_eq!(add(1).unwrap(), Gpa(end + 2 * BLOCK));
    assert!(matches!(add(1), Err(MapError::NoRoom { .. })));
}

#[cfg(unix)]
#[test]
fn ram_and_image_are_unmapped_on_drop() {
    let image_file = file(BLOCK as usize);
    // Run in a single-threaded child so no concurrent test can reuse the freed address before the
    // check runs.
    // SAFETY: the child only calls mmap, fstat, madvise, msync, munmap, and _exit.
    let child = unsafe {
        match libc::fork() {
            0 => {
                let Ok(ram) = GuestRam::new(Gpa(BASE), BLOCK) else {
                    libc::_exit(4);
                };
                let (ram_host, _) = ram.mapping();
                let Ok(image) = ImageFile::open(&image_file) else {
                    libc::_exit(5);
                };
                let (img_host, _) = image.mapping();
                if !mapped(ram_host) || !mapped(img_host) {
                    libc::_exit(1);
                }
                drop(ram);
                if mapped(ram_host) {
                    libc::_exit(2);
                }
                drop(image);
                if mapped(img_host) {
                    libc::_exit(3);
                }
                libc::_exit(0);
            }
            child => child,
        }
    };
    assert!(child > 0, "{}", io::Error::last_os_error());
    let mut status = 0;
    // SAFETY: waits for the child just made.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(libc::WIFEXITED(status), "the child died: {status:#x}");
    assert_eq!(libc::WEXITSTATUS(status), 0, "mapping survived drop");
}

#[cfg(target_os = "linux")]
#[test]
fn ram_asks_for_large_pages() {
    let Ok(thp) = std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled") else {
        println!("skipping: kernel has no transparent huge pages");
        return;
    };
    if thp.contains("[never]") {
        println!(
            "skipping: transparent huge pages are disabled ({})",
            thp.trim()
        );
        return;
    }
    let ram = GuestRam::new(Gpa(BASE), BLOCK).unwrap();
    let (host, _) = ram.mapping();
    let maps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let start = format!("{:x}-", host.as_ptr() as usize);
    let mut lines = maps.lines().skip_while(|line| !line.starts_with(&start));
    let flags = lines
        .find_map(|line| line.strip_prefix("VmFlags:"))
        .expect("VmFlags line for guest RAM");
    assert!(
        flags.split_whitespace().any(|flag| flag == "hg"),
        "expected MADV_HUGEPAGE (hg) in VmFlags: {flags}"
    );
}
