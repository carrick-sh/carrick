//! A host whose KVM gives the answers that a test wants. `carrick-ladder`'s tests use this file too.

/// `KVM_PRE_FAULT_MEMORY`.
pub const PRE_FAULT_MEMORY: u32 = 0xc040_aed5;

/// From now on Linux gives this thread that error for each `ioctl` with this request. A filter is for the thread
/// that asks for it, and for good: seccomp(2).
pub fn is_refused(request: u32, with: i32) {
    filters(request, libc::SECCOMP_RET_ERRNO | with as u32, 0);
}
/// A filter of this thread for each `ioctl` with this request: seccomp(2).
pub fn filters(request: u32, answer: u32, flags: libc::c_ulong) -> i32 {
    // `struct seccomp_data` has the call's number at 0, and its second argument at 24. A jump goes over so many.
    const CALL: u32 = 0;
    const REQUEST: u32 = 24;
    let step = |code: u32, over: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: over,
        k,
    };
    let load = |from| step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, from);
    let or_over = |over, is| step(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, over, is);
    let ends = |answer| step(libc::BPF_RET | libc::BPF_K, 0, answer);
    let mut steps = [
        load(CALL),
        or_over(3, libc::SYS_ioctl as u32),
        load(REQUEST),
        or_over(1, request),
        ends(answer),
        ends(libc::SECCOMP_RET_ALLOW),
    ];
    let filter = libc::sock_fprog {
        len: steps.len() as u16,
        filter: steps.as_mut_ptr(),
    };
    // SAFETY: Linux copies the filter during the second call. Neither changes any memory.
    let done = unsafe {
        let no_more = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        assert_eq!(no_more, 0, "{}", std::io::Error::last_os_error());
        let sets = libc::SECCOMP_SET_MODE_FILTER;
        libc::syscall(libc::SYS_seccomp, sets, flags, &raw const filter)
    };
    assert!(done >= 0, "{}", std::io::Error::last_os_error());
    done as i32
}
