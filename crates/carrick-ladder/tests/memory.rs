//! `carrick-mem` on this machine's real CPUs: `kernel/memory_tests.rs` says what each test does.
#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod machine;

use carrick_bare::{End, TestKernel};
use carrick_ladder::kernels::MEMORY;
use std::sync::LazyLock;

static KERNEL: LazyLock<TestKernel> = LazyLock::new(|| machine::kernel("memory", MEMORY));
fn passes(test: &str, rounds: u32) -> End {
    machine::passes(&KERNEL, test, rounds)
}

#[test]
fn freed_frames_are_never_read() {
    passes("freed_frames_are_never_read", 20_000);
}
/// The allocator itself stops the machine, and says why.
fn stops(test: &str, why: &str) {
    let crash = machine::stops(&KERNEL, test, 1);
    assert!(crash.why.contains(why), "{crash:?}");
}
const WRITTEN: &str = "wrote to memory after it was given back";
#[test]
fn control_written_after_it_was_freed() {
    stops("control_written_after_it_was_freed", WRITTEN);
}
#[test]
fn control_link_written_after_it_was_freed() {
    stops("control_link_written_after_it_was_freed", WRITTEN);
}
#[test]
fn control_piece_written_after_it_was_freed() {
    stops("control_piece_written_after_it_was_freed", WRITTEN);
}
#[test]
fn control_frame_given_back_twice() {
    stops(
        "control_frame_given_back_twice",
        "came back that wasn't out",
    );
}
#[test]
fn a_frame_that_claims_to_be_free() {
    passes("a_frame_that_claims_to_be_free", 200);
}
#[test]
fn stacks_are_reused() {
    passes("stacks_are_reused", 5_000);
}
#[test]
fn neighbouring_frames_or_no_memory() {
    let end = passes("neighbouring_frames_or_no_memory", 1_000);
    let [_, _, refused, long, single, ..] = end.out;
    println!("{refused} refused; then {long} of 2 MiB, or {single} single frames");
}
#[test]
fn the_last_ref_ends_at_a_drain_point() {
    passes("the_last_ref_ends_at_a_drain_point", 5_000);
}
#[test]
fn a_pool_knows_who_is_live() {
    let end = passes("a_pool_knows_who_is_live", 20_000);
    println!("they saw {} of each other's", end.out[0]);
}
#[test]
fn control_a_walk_after_a_stranger() {
    stops(
        "control_a_walk_after_a_stranger",
        "a walk goes on after an object of another pool",
    );
}
#[test]
fn collections_keep_what_they_hold() {
    passes("collections_keep_what_they_hold", 20);
}
#[test]
fn an_empty_space_gives_back_its_root() {
    passes("an_empty_space_gives_back_its_root", 20_000);
}
#[test]
fn stock_frames_are_zeros() {
    passes("stock_frames_are_zeros", 1);
}
#[test]
fn stock_coalesces_and_splits() {
    passes("stock_coalesces_and_splits", 1);
}
#[test]
fn control_dropped_untouched_stock_batch() {
    stops(
        "control_dropped_untouched_stock_batch",
        "untouched stock batch was dropped without committing",
    );
}
#[test]
fn control_dropped_touched_stock_batch() {
    stops(
        "control_dropped_touched_stock_batch",
        "touched stock batch was dropped without committing",
    );
}
#[test]
fn control_written_after_it_was_stocked() {
    stops(
        "control_written_after_it_was_stocked",
        "a stocked frame wasn't zero",
    );
}
/// On KVM, x86-64's 2 MiB stock step writes once to page 0. Inspecting `mincore` on the guest
/// doorbell right between `UntouchedBatch::touch` and `commit_stock` proves `touch` itself mapped
/// page 0 (catching `StockTouchSkipped` before `commit_stock` writes its free-list link) and
/// reports whether the host supplied a 2 MiB transparent huge page (512/512) or smaller pages.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn kvm_stock_step_maps_host_pages() {
    use carrick_arch::PAGE;
    use carrick_wire::Gpa;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::Acquire, Ordering::Release},
    };

    let saw_bell = Arc::new(AtomicBool::new(false));
    let first_resident = Arc::new(AtomicBool::new(false));
    let resident_pages = Arc::new(AtomicUsize::new(0));
    let batch_pages = Arc::new(AtomicUsize::new(0));
    let (bell, first_res, res, bpages) = (
        saw_bell.clone(),
        first_resident.clone(),
        resident_pages.clone(),
        batch_pages.clone(),
    );
    machine::passes_on_bell(
        &KERNEL,
        "stock_one_batch_for_host_check",
        1,
        1,
        move |ram, shared| {
            let pages = usize::try_from(shared.out[1].load(Acquire)).expect("pages fit in usize");
            let gpa = Gpa(shared.out[0].load(Acquire));
            assert_eq!(pages, 512, "x86-64 stock step is 2 MiB (512 pages)");
            let len = pages * PAGE;
            let offset = usize::try_from(gpa.0 - ram.base().0).expect("batch inside guest RAM");
            let (host, ram_len) = ram.mapping();
            assert!(offset + len <= ram_len as usize, "batch within RAM mapping");
            let mut vec = vec![0u8; pages];
            // SAFETY: `host + offset..+len` is page-aligned within `ram`'s live mapping.
            let rc = unsafe {
                libc::mincore(
                    host.as_ptr().add(offset).cast(),
                    len,
                    vec.as_mut_ptr().cast(),
                )
            };
            assert_eq!(rc, 0, "mincore failed: {}", std::io::Error::last_os_error());
            first_res.store(vec[0] & 1 != 0, Release);
            res.store(vec.iter().filter(|&&b| b & 1 != 0).count(), Release);
            bpages.store(pages, Release);
            bell.store(true, Release);
        },
    );
    assert!(
        saw_bell.load(Acquire),
        "guest never rang the doorbell after touch"
    );
    let pages = batch_pages.load(Acquire);
    let resident = resident_pages.load(Acquire);
    let kind = if resident == pages {
        "2 MiB huge page"
    } else {
        "smaller host page(s)"
    };
    println!("KVM 2 MiB stock step mapped {resident}/{pages} host pages ({kind})");
    assert!(
        first_resident.load(Acquire),
        "first page of touched stock batch must be resident before commit_stock"
    );
    assert!(
        (1..=pages).contains(&resident),
        "expected between 1 and {pages} resident host pages, got {resident}"
    );
}
