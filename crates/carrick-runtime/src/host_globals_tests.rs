//! The published EL1 region is one process-wide word. A test that writes it
//! directly can replace or free another test's region while that test reads
//! it, which crashed this binary whenever its tests ran in parallel (#3674).
//! Tests publish through `carrick_test_support::HostGlobalsLease` instead;
//! this audit keeps the raw mutators out of the crate's sources, so the lease
//! stays the only way in.
//!
//! Production readers of that word also run under a test-bound zone: the
//! handback and placement routes consult the published region's zone. A
//! test that binds its own zone therefore takes the lease too, through
//! [`with_test_zone`], so another test's region never stands in for it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Bind `zone` as this thread's scheduler zone for `run`, holding the host
/// globals so no other test's published region is visible meanwhile.
pub(crate) fn with_test_zone<T>(
    zone: &'static carrick_el1_abi::ZoneTables,
    run: impl FnOnce() -> T,
) -> T {
    let _host_globals = carrick_test_support::HostGlobalsLease::acquire();
    carrick_kernel::el1_zone::with_test_zone(zone, run)
}

/// The kernel's first-entry observer slot is process-wide and admits one
/// subscriber; a witness subscribes under the host globals lease.
pub(crate) struct LeasedFirstEntrySubscription {
    // Field order is drop order: withdraw the observer, then release.
    _subscription: carrick_kernel::el1_zone::first_entry_test_control::Subscription,
    _host_globals: carrick_test_support::HostGlobalsLease,
}

pub(crate) fn subscribe_first_entry(
    observer: Arc<dyn Fn(carrick_kernel::el1_zone::first_entry_test_control::Event) + Send + Sync>,
) -> LeasedFirstEntrySubscription {
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    LeasedFirstEntrySubscription {
        _subscription: carrick_kernel::el1_zone::first_entry_test_control::subscribe(observer),
        _host_globals: host_globals,
    }
}

/// Raw writers of the published EL1 region word. Built with `concat!` so this
/// file does not match itself.
const RAW_MUTATORS: [&str; 3] = [
    concat!("record_el1_region", "_host_ptr("),
    concat!("clear_el1_region", "_host_ptr_if("),
    concat!("clear_el1_region", "_host_ptr("),
];

/// The kernel's unleased zone binding and first-entry observer slot.
const RAW_ZONE_BINDING: &str = concat!("el1_zone::with", "_test_zone(");
const RAW_FIRST_ENTRY_SUBSCRIBE: &str = concat!("control::sub", "scribe(");

fn visit_rs_files(root: &Path, current: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(current).expect("read runtime source directory") {
        let path = entry.expect("runtime source entry").path();
        if path.is_dir() {
            visit_rs_files(root, &path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(
                path.strip_prefix(root)
                    .expect("relative source path")
                    .to_owned(),
            );
        }
    }
}

fn per_file_counts(needles: &[&str]) -> BTreeMap<String, usize> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    visit_rs_files(&root, &root, &mut files);
    let mut counts = BTreeMap::new();
    for file in files {
        let source = std::fs::read_to_string(root.join(&file)).expect("read runtime source");
        let calls: usize = needles
            .iter()
            .map(|needle| source.matches(needle).count())
            .sum();
        if calls != 0 {
            counts.insert(file.to_string_lossy().replace('\\', "/"), calls);
        }
    }
    counts
}

#[test]
fn test_zone_bindings_and_first_entry_observers_hold_the_host_globals_lease() {
    let expected = BTreeMap::from([("host_globals_tests.rs".to_owned(), 2)]);
    assert_eq!(
        per_file_counts(&[RAW_ZONE_BINDING, RAW_FIRST_ENTRY_SUBSCRIBE]),
        expected,
        "bind a test zone or a first-entry observer through crate::host_globals_tests"
    );
}

#[test]
fn published_el1_region_is_written_only_by_the_hvf_carrier_lifecycle() {
    // The macOS HVF carrier publishes its mapped region at launch
    // (`runtime.rs`) and around the persistent pool (`wait_wake.rs`).
    // Every other writer in this crate is a test and must take the lease.
    let expected = BTreeMap::from([
        ("runtime.rs".to_owned(), 1),
        ("vcpu_loop/wait_wake.rs".to_owned(), 2),
    ]);
    let actual = per_file_counts(&RAW_MUTATORS);
    assert_eq!(
        actual, expected,
        "publish a test EL1 region through carrick_test_support::HostGlobalsLease, \
         never through the raw process-global writers"
    );
}

/// The lease's own refusal: a second region cannot replace a leased one, and
/// the refused attempt leaves the leased region published.
#[test]
fn host_globals_lease_refuses_a_region_published_without_it() {
    let lease = carrick_test_support::HostGlobalsLease::acquire();
    let region = carrick_test_support::TestEl1Region::zeroed();
    let published = lease.publish_el1_region(region.as_ptr());
    assert_eq!(
        carrick_el1_abi::get_el1_region_host_ptr(),
        published.address()
    );
    let second = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _second = lease.publish_el1_region(region.as_ptr());
    }));
    assert!(second.is_err(), "a second publication must be refused");
    assert_eq!(
        carrick_el1_abi::get_el1_region_host_ptr(),
        published.address(),
        "the refused publication leaves the leased region in place"
    );
    drop(published);
    assert_eq!(carrick_el1_abi::get_el1_region_host_ptr(), 0);
}
