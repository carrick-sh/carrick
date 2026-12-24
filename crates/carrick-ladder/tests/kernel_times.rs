//! How long something takes on this machine's real CPUs: `kernel/row_tests/times.rs` says what each row measures.
//!
//! Nothing passes or fails here but by itself, so only a person runs it, with nothing else on the machine. The kernel's own
//! checks would be measured too, so they are off:
//!
//! ```sh
//! CARGO_PROFILE_CHECKED_DEBUG_ASSERTIONS=false CARGO_TARGET_DIR=target/times \
//!     cargo test -p carrick-ladder --test kernel_times -- --ignored --nocapture
//! ```
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
#[expect(dead_code, reason = "none of these stops")]
mod machine;

use carrick_bare::TestKernel;
use carrick_ladder::kernels::ROWS;
use std::sync::LazyLock;

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| machine::kernel("rows", ROWS));

/// The CPU's own copy, and the one that holds each page: SLICE2.md, section 4, item 3.
#[test]
#[ignore = "it only measures"]
fn copies_in_time() {
    println!("CPUs   bytes   the CPU's own   held");
    for cpus in [1, 4, 8] {
        let end = machine::passes_with(&KERNEL, "copies_in_time", cpus, 50);
        let [.., own_1, own_64k, held_1, held_64k] = end.out;
        for (bytes, own, held) in [(1, own_1, held_1), (65_536, own_64k, held_64k)] {
            let [own, held] = [own, held].map(|picoseconds| picoseconds as f64 / 1_000.0);
            println!(
                "{cpus:4} {bytes:7} {own:12.1} ns {held:9.1} ns, {:.2} times",
                held / own
            )
        }
    }
}
