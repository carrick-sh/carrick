//! Keeps pages compared against the host CPU resident in RAM.
//!
//! `mlock(2)` prevents Linux from swapping pages out and fails loudly (never silently like
//! `MAP_LOCKED` in `mmap(2)`) if `RLIMIT_MEMLOCK` is too small. `madvise(2)` further opts the
//! mapping out of `fork(2)` inheritance (`MADV_DONTFORK`), transparent huge pages
//! (`MADV_NOHUGEPAGE`), and KSM (`MADV_UNMERGEABLE`).

/// Prevents `fork(2)` inheritance, THP collapse, and KSM merging on `[addr, addr + len)`.
///
/// # Safety
/// `addr` must be page-aligned and `[addr, addr + len)` must be an exclusively owned mapped
/// range of the current process.
pub unsafe fn advise_private(addr: *mut libc::c_void, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: caller guarantees `[addr, addr + len)` is a page-aligned mapped range.
    if unsafe { libc::madvise(addr, len, libc::MADV_DONTFORK) } != 0 {
        panic!(
            "madvise({addr:?}, {len} bytes, MADV_DONTFORK) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    // Optional kernel features (`CONFIG_TRANSPARENT_HUGEPAGE`, `CONFIG_KSM`) return `EINVAL`
    // when compiled out (`madvise(2)`). Any other error is unexpected.
    for (advice, name) in [
        (libc::MADV_NOHUGEPAGE, "MADV_NOHUGEPAGE"),
        (libc::MADV_UNMERGEABLE, "MADV_UNMERGEABLE"),
    ] {
        // SAFETY: as above.
        if unsafe { libc::madvise(addr, len, advice) } != 0 {
            let err = std::io::Error::last_os_error();
            assert_eq!(
                err.raw_os_error(),
                Some(libc::EINVAL),
                "madvise({addr:?}, {len} bytes, {name}) failed: {err}"
            );
        }
    }
}

/// Locks `[addr, addr + len)` into RAM with `mlock(2)` so the host cannot swap those pages out.
/// Panics naming `RLIMIT_MEMLOCK` if the kernel refuses.
///
/// # Safety
/// `[addr, addr + len)` must be mapped and readable in the current process.
pub unsafe fn lock_pages(addr: *const libc::c_void, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: caller guarantees `[addr, addr + len)` is mapped and readable.
    if unsafe { libc::mlock(addr, len) } == 0 {
        return;
    }
    let err = std::io::Error::last_os_error();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid out-pointer for `getrlimit(RLIMIT_MEMLOCK)`.
    let limit_info = if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut limit) } == 0 {
        format!(
            " (RLIMIT_MEMLOCK soft={}, hard={})",
            limit.rlim_cur, limit.rlim_max
        )
    } else {
        String::from(" (could not read RLIMIT_MEMLOCK)")
    };
    panic!(
        "mlock({addr:?}, {len} bytes) failed: {err}{limit_info}; \
         raise RLIMIT_MEMLOCK so the host cannot page out pages compared with the real CPU"
    );
}
