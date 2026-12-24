//! How many threads can live at once? Each of N bumps a counter when it starts, and sleeps in short pieces until all N
//! have. `peak` is the most that were there at once.
//!
//! The old carrick gave each thread a CPU of the virtual machine for all its life, and one of its hosts has only 8. There
//! the last threads never start, the first ones never leave, and this never ends. `threadbarrier` asks the same of
//! threads that block until another one wakes them. These wake by themselves.
//!   prints "spawn peak=NN of NN" and exits with 0 if peak==N, else with 70.

use conformance_probes::must;
use std::os::raw::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};

const N: usize = 14;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

extern "C" fn worker(_: *mut c_void) -> *mut c_void {
    let now = LIVE.fetch_add(1, Ordering::SeqCst) + 1;
    PEAK.fetch_max(now, Ordering::SeqCst);
    // Nobody leaves before everybody was here, however late the last one comes.
    unsafe {
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 5_000_000,
        };
        while PEAK.load(Ordering::SeqCst) < N {
            libc::nanosleep(&ts, std::ptr::null_mut());
        }
    }
    LIVE.fetch_sub(1, Ordering::SeqCst);
    std::ptr::null_mut()
}

fn main() {
    unsafe {
        let mut tids: [libc::pthread_t; N] = std::mem::zeroed();
        for t in tids.iter_mut() {
            let why = libc::pthread_create(t, std::ptr::null(), worker, std::ptr::null_mut());
            if why != 0 {
                // Those that are there would wait for it for ever.
                eprintln!("no thread: errno {why}");
                libc::_exit(101);
            }
        }
        for &t in tids.iter() {
            libc::pthread_join(t, std::ptr::null_mut());
        }
        let peak = PEAK.load(Ordering::SeqCst);
        let mut buf = *b"spawn peak=NN of NN\n";
        buf[11] = b'0' + (peak / 10) as u8;
        buf[12] = b'0' + (peak % 10) as u8;
        buf[17] = b'0' + (N / 10) as u8;
        buf[18] = b'0' + (N % 10) as u8;
        must(libc::write(1, buf.as_ptr() as *const c_void, buf.len()));
        libc::_exit(if peak >= N { 0 } else { 70 });
    }
}
