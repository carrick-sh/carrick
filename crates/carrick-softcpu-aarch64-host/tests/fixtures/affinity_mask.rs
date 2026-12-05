//! Root fixture for the #3592 carrier-topology witness: ask the kernel for
//! this task's CPU affinity with `sched_getaffinity(0, ...)` and print what
//! came back, then print the count Rust std derives from the same call.

/// Words in the mask buffer: 1024 CPUs, the size glibc's `cpu_set_t` holds.
const MASK_WORDS: usize = 16;

unsafe extern "C" {
    /// The statically linked musl wrapper: one `sched_getaffinity` system
    /// call, 0 on success and -1 with `errno` set on failure.
    fn sched_getaffinity(pid: i32, size: usize, mask: *mut u64) -> i32;
}

fn main() {
    // Poison every word so a call that writes nothing cannot read as a mask.
    let mut mask = [0xdead_beef_dead_beef_u64; MASK_WORDS];
    // SAFETY: the callee writes at most `size_of_val(&mask)` bytes into `mask`.
    let ret = unsafe { sched_getaffinity(0, core::mem::size_of_val(&mask), mask.as_mut_ptr()) };
    let mut set = Vec::new();
    if ret == 0 {
        for bit in 0..MASK_WORDS * 64 {
            if mask[bit / 64] >> (bit % 64) & 1 == 1 {
                set.push(bit);
            }
        }
    }
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    let errno = if ret == 0 { 0 } else { errno };
    let std_count = std::thread::available_parallelism().map_or(0, usize::from);
    println!(
        "sched_getaffinity ret={ret} errno={errno} cpus={set:?} available_parallelism={std_count}"
    );
}
