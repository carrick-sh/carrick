//! How many files a program may have open if nobody has changed that: getrlimit(2). Docker sets it, and carrick has to
//! begin with the same.

use conformance_probes::report;

fn main() {
    unsafe {
        let mut rl: libc::rlimit = std::mem::zeroed();
        let rc = libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl);
        if rc != 0 {
            report!(getrlimit_ok = false);
            return;
        }
        report!(
            getrlimit_ok = true,
            nofile_soft = rl.rlim_cur,
            nofile_hard = rl.rlim_max,
        );
    }
}
