//! Often one thread or process waits for what another one does. If that one's call isn't there, nobody hears of it, and the
//! first waits for ever. So `main` makes the call first, in a way that changes nothing, and the program ends if it fails.

use super::must;

pub fn kill() {
    unsafe { must(libc::kill(libc::getpid(), 0)) };
}
pub fn tgkill() {
    unsafe {
        let me = libc::syscall(libc::SYS_gettid);
        must(libc::syscall(libc::SYS_tgkill, libc::getpid(), me, 0));
    }
}
pub fn sigqueue() {
    let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
    info.si_code = libc::SI_QUEUE;
    unsafe {
        must(libc::syscall(
            libc::SYS_rt_sigqueueinfo,
            libc::getpid(),
            0,
            &info,
        ));
    }
}
pub fn read() {
    let mut none = [0u8; 0];
    unsafe { must(libc::read(0, none.as_mut_ptr().cast(), 0)) };
}
pub fn write() {
    unsafe { must(libc::write(1, [0u8; 0].as_ptr().cast(), 0)) };
}
pub fn futex() {
    let word = 0u32;
    unsafe { must(libc::syscall(libc::SYS_futex, &word, libc::FUTEX_WAKE, 1)) };
}
