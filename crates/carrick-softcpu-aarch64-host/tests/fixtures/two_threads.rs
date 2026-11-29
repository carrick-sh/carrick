//! #3352 fixture: the root starts one thread (musl `pthread_create`, so
//! `clone(CLONE_THREAD)`) that stores a byte, then joins it. On Linux it
//! prints `joined value=0x5a`. Where the thread cannot be created it prints
//! the errno and exits 11.
use std::sync::atomic::{AtomicU8, Ordering};

static BYTE: AtomicU8 = AtomicU8::new(0);

fn main() {
    match std::thread::Builder::new().spawn(|| BYTE.store(0x5a, Ordering::SeqCst)) {
        Ok(thread) => {
            thread.join().expect("join the thread");
            println!("joined value={:#x}", BYTE.load(Ordering::SeqCst));
        }
        Err(error) => {
            println!(
                "spawn refused errno={}",
                error.raw_os_error().unwrap_or(-1)
            );
            std::process::exit(11);
        }
    }
}
