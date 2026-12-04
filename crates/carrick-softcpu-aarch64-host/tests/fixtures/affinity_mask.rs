//! Root fixture for the #3592 carrier-topology witness: ask the kernel for
//! this task's CPU affinity with a raw `sched_getaffinity(0, ...)` and print
//! what came back, then print the count Rust std derives from the same call.

use std::arch::asm;

/// AArch64 Linux `sched_getaffinity`.
const SYS_SCHED_GETAFFINITY: u64 = 123;

/// Words in the mask buffer: 1024 CPUs, the size glibc's `cpu_set_t` holds.
const MASK_WORDS: usize = 16;

fn main() {
    // Poison every word so a call that writes nothing cannot read as a mask.
    let mut mask = [0xdead_beef_dead_beef_u64; MASK_WORDS];
    let ret: i64;
    // SAFETY: the kernel writes at most `size_of_val(&mask)` bytes into `mask`.
    unsafe {
        asm!(
            "svc 0",
            in("x8") SYS_SCHED_GETAFFINITY,
            inlateout("x0") 0_i64 => ret,
            in("x1") core::mem::size_of_val(&mask),
            in("x2") mask.as_mut_ptr(),
            options(nostack),
        );
    }
    // The raw call returns how many bytes of mask the kernel wrote.
    let written = usize::try_from(ret).unwrap_or(0).min(core::mem::size_of_val(&mask));
    let mut set = Vec::new();
    for bit in 0..written * 8 {
        if mask[bit / 64] >> (bit % 64) & 1 == 1 {
            set.push(bit);
        }
    }
    let std_count = std::thread::available_parallelism().map_or(0, usize::from);
    println!("sched_getaffinity ret={ret} cpus={set:?} available_parallelism={std_count}");
}
