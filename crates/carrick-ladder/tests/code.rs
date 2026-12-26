//! New code on this machine's real CPUs: `kernel/code_tests.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
#[expect(dead_code, reason = "none of these stops")]
mod machine;

use carrick_arch::PAGE;
use carrick_bare::{End, TestKernel};
use carrick_ladder::kernels::{
    MEMORY,
    code::{IMAGE, LONG, PAGES_OF_LONG, PAGES_OF_TEXT, TEXT, begins, says},
};
use carrick_linux::{About, Contents, Gid, Image, Mode, Packer, TreePath, Uid, WallTime};
use carrick_wire::bytes_of;
use std::{fs::File, sync::LazyLock};

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| TestKernel {
    image: Some(image()),
    ..machine::kernel("memory", MEMORY)
});
/// Only `different_code_at_one_address` and `a_files_pages_stay_out_of_a_move` look at it.
fn image() -> File {
    let mut text = vec![0; usize::from(PAGES_OF_TEXT) * PAGE];
    for (page, n) in text.chunks_exact_mut(PAGE).zip(0..) {
        let (code, _) = page.split_at_mut(size_of::<u64>());
        code.copy_from_slice(bytes_of(&says(n)))
    }
    let mut long = vec![0; PAGES_OF_LONG * PAGE];
    for (page, bytes) in long.chunks_exact_mut(PAGE).enumerate() {
        bytes[0] = begins(page)
    }
    let about = About {
        user: Uid(0),
        group: Gid(0),
        mode: Mode(0o755),
        modified: WallTime(0),
    };
    let mut packer = Packer::new();
    for (name, bytes) in [(TEXT, text), (LONG, long)] {
        let at = TreePath::new(format!("/{name}")).expect("a path");
        let file = packer.file(&at, about, Contents::Here(bytes));
        file.expect("nobody has that name");
    }
    let image = Image::of(packer).expect("room for two small files");
    let file = image.file().try_clone().expect("another handle");
    let len = file.metadata().expect("its length").len();
    assert_eq!(len, IMAGE, "the guest takes it to be so long");
    file
}
fn passes(test: &str, rounds: u32) -> End {
    machine::passes(&KERNEL, test, rounds)
}

#[test]
fn code_runs_whichever_way_it_comes() {
    let end = passes("code_runs_whichever_way_it_comes", 5_000);
    let [had, some, first, lines, which, all, ..] = end.out;
    println!(
        "of 10000 rounds: in {had} this CPU had run code in the page's frame before; in {some} some line was old, in {first} the first line, in {all} all 64; {lines} old lines in all; lines that were ever old: {which:#018x}"
    );
}
#[test]
fn code_runs_once_it_may() {
    passes("code_runs_once_it_may", 5_000);
}
#[test]
fn moved_code_runs() {
    passes("moved_code_runs", 500);
}
/// A fork holds the list of mappings for as long as it says for each page, and every touch waits for that. The kernel's own
/// checks would be measured too, so whoever wants the times turns them off:
///
/// ```sh
/// CARGO_PROFILE_CHECKED_DEBUG_ASSERTIONS=false CARGO_TARGET_DIR=target/times \
///     cargo test -p carrick-ladder --test code a_big_space -- --nocapture
/// ```
#[test]
fn a_big_space_is_written_again() {
    let end = passes("a_big_space_is_written_again", 20);
    let [own, fork, shared, last, ..] = end.out;
    println!(
        "nanoseconds for each page, the best of 20: its own {own}, a fork {fork}, shared {shared}, \
         and shared with nobody any more {last}"
    );
}
/// How often a program hears of a page that was mapped just now. Only a real Arm CPU can refuse it that page, and seldom
/// does, so a Mac tries far more often. Our own arm64 CPU looks at the tables no sooner than it comes to the read, and an
/// x86-64 one shouldn't refuse it either. What each round has on every CPU is a page that comes after a refusal, and
/// before the kernel looks.
const PAGES_JUST_MAPPED: u32 = if cfg!(target_os = "macos") {
    1_000_000
} else {
    5_000
};
#[test]
fn a_page_mapped_just_now() {
    let rounds = PAGES_JUST_MAPPED;
    let end = passes("a_page_mapped_just_now", rounds);
    let [refused, waited, ..] = end.out;
    println!(
        "a CPU refused a page that was there already, in {refused} of {rounds} rounds. In {waited} the program was \
         waiting for it"
    );
}
/// In each round, a CPU goes from one program to the other six times. That's more than 100,000 times in all.
#[test]
fn different_code_at_one_address() {
    passes("different_code_at_one_address", 20_000);
}
/// Each kind of touch five times.
#[test]
fn a_files_pages_stay_out_of_a_move() {
    passes("a_files_pages_stay_out_of_a_move", 240);
}
