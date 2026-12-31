//! `waitid(2)` ABI probe: `P_PID` with `WEXITED` (exit and SIGKILL),
//! `WNOWAIT` peek followed by reap, and `P_ALL | WNOHANG` with no children.

#[path = "../slice5/mod.rs"]
mod slice5;

use conformance_probes::{errno, must, pipe2, report};

const P_ALL: libc::idtype_t = 0;
const P_PID: libc::idtype_t = 1;
const WNOHANG: libc::c_int = 1;
const WEXITED: libc::c_int = 4;
const WNOWAIT: libc::c_int = 0x0100_0000;

const CLD_EXITED: libc::c_int = 1;
const CLD_KILLED: libc::c_int = 2;

unsafe fn spawn_exit(code: i32) -> i32 {
    let pid = must(libc::fork());
    if pid == 0 {
        libc::_exit(code);
    }
    pid
}

fn main() {
    unsafe {
        // Case 1: clean exit(7).
        let c1 = spawn_exit(7);
        let mut si: libc::siginfo_t = core::mem::zeroed();
        let rc = libc::waitid(P_PID, c1 as libc::id_t, &mut si, WEXITED);
        report!(
            waitid_exit7_rc_zero = rc == 0,
            waitid_exit7_si_signo_is_sigchld = si.si_signo == libc::SIGCHLD,
            waitid_exit7_si_code_is_cld_exited = si.si_code == CLD_EXITED,
            waitid_exit7_si_status_is_7 = si.si_status() == 7,
        );

        // Case 2: SIGKILL a sleeping child.
        let (ready_r, ready_w) = pipe2();
        let (hold_r, hold_w) = pipe2();
        let c2 = must(libc::fork());
        if c2 == 0 {
            must(libc::close(ready_r));
            must(libc::close(hold_w));
            let one = [1u8; 1];
            assert_eq!(must(libc::write(ready_w, one.as_ptr().cast(), 1)), 1);
            must(libc::close(ready_w));
            let mut b = [0u8; 1];
            let _ = libc::read(hold_r, b.as_mut_ptr().cast(), 1);
            libc::_exit(0);
        }
        must(libc::close(ready_w));
        must(libc::close(hold_r));
        let mut b = [0u8; 1];
        assert_eq!(must(libc::read(ready_r, b.as_mut_ptr().cast(), 1)), 1);
        must(libc::close(ready_r));
        slice5::until_it_sleeps(c2, c2);
        must(libc::kill(c2, libc::SIGKILL));
        let mut si: libc::siginfo_t = core::mem::zeroed();
        let rc = libc::waitid(P_PID, c2 as libc::id_t, &mut si, WEXITED);
        must(libc::close(hold_w));
        report!(
            waitid_kill_rc_zero = rc == 0,
            waitid_kill_si_code_is_cld_killed = si.si_code == CLD_KILLED,
            waitid_kill_si_status_is_sigkill = si.si_status() == libc::SIGKILL,
        );

        // Case 3: WNOWAIT then a follow-up reaping waitid.
        let c3 = spawn_exit(11);
        let mut si: libc::siginfo_t = core::mem::zeroed();
        let rc_peek = libc::waitid(P_PID, c3 as libc::id_t, &mut si, WEXITED | WNOWAIT);
        let peek_status = si.si_status();
        let mut si: libc::siginfo_t = core::mem::zeroed();
        let rc_reap = libc::waitid(P_PID, c3 as libc::id_t, &mut si, WEXITED);
        let reap_status = si.si_status();
        report!(
            waitid_wnowait_peek_ok = rc_peek == 0,
            waitid_wnowait_peek_status_is_11 = peek_status == 11,
            waitid_wnowait_reap_ok = rc_reap == 0,
            waitid_wnowait_reap_status_is_11 = reap_status == 11,
        );

        // Case 4: P_ALL + WNOHANG with no children -> ECHILD.
        let mut si: libc::siginfo_t = core::mem::zeroed();
        let rc = libc::waitid(P_ALL, 0, &mut si, WEXITED | WNOHANG);
        let er = if rc == -1 { errno() } else { 0 };
        report!(
            waitid_no_children_rc_is_neg_one = rc == -1,
            waitid_no_children_errno_is_echild = er == libc::ECHILD,
        );
    }
}
