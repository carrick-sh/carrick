//! The published EL1 region is one process-wide word. A test that writes it
//! directly can replace or free another test's region while that test reads
//! it, which crashed this binary whenever its tests ran in parallel (#3674).
//! Tests publish through `carrick_test_support::HostGlobalsLease` instead.
//! `just lint-host-globals` (part of `just clippy`) denies the raw mutators
//! with `lint/host-globals/clippy.toml`; clippy resolves each call's path, so
//! an import or an alias cannot hide one. The lease and the helpers here are
//! the only code that names them.
//!
//! Production readers of that word also run under a test-bound zone: the
//! handback and placement routes consult the published region's zone. A
//! test that binds its own zone therefore takes the lease too, through
//! [`with_test_zone`], so another test's region never stands in for it.

use std::sync::Arc;

/// Bind `zone` as this thread's scheduler zone for `run`, holding the host
/// globals so no other test's published region is visible meanwhile.
pub(crate) fn with_test_zone<T>(
    zone: &'static carrick_el1_abi::ZoneTables,
    run: impl FnOnce() -> T,
) -> T {
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    with_shared_test_zone(host_globals.share(), zone, run)
}

/// Bind `zone` on a thread that runs inside another thread's lease: a worker
/// of a pool the test drives concurrently. The share proves the custody, so
/// the workers bind at once instead of queueing on the lock.
#[allow(
    clippy::disallowed_methods,
    reason = "the share proves this thread runs inside a lease"
)]
pub(crate) fn with_shared_test_zone<T>(
    _custody: carrick_test_support::SharedHostGlobals<'_>,
    zone: &'static carrick_el1_abi::ZoneTables,
    run: impl FnOnce() -> T,
) -> T {
    carrick_kernel::el1_zone::with_test_zone(zone, run)
}

/// The kernel's first-entry observer slot is process-wide and admits one
/// subscriber; a witness subscribes under the host globals lease.
pub(crate) struct LeasedFirstEntrySubscription {
    // Field order is drop order: withdraw the observer, then release.
    _subscription: carrick_kernel::el1_zone::first_entry_test_control::Subscription,
    _host_globals: carrick_test_support::HostGlobalsLease,
}

#[allow(
    clippy::disallowed_methods,
    reason = "the subscription holds the lease it is made under"
)]
pub(crate) fn subscribe_first_entry(
    observer: Arc<dyn Fn(carrick_kernel::el1_zone::first_entry_test_control::Event) + Send + Sync>,
) -> LeasedFirstEntrySubscription {
    let host_globals = carrick_test_support::HostGlobalsLease::acquire();
    LeasedFirstEntrySubscription {
        _subscription: carrick_kernel::el1_zone::first_entry_test_control::subscribe(observer),
        _host_globals: host_globals,
    }
}

/// The host globals `just lint-host-globals` keeps behind the lease.
/// Dropping one from its configuration would let raw calls back in
/// unnoticed, so the list is pinned here.
const LEASED_PATHS: [&str; 16] = [
    "carrick_el1_abi::record_el1_region_host_ptr",
    "carrick_el1_abi::clear_el1_region_host_ptr_if",
    "carrick_el1_abi::install_el1_region_host_sampler",
    "carrick_kernel::el1_delegation::clear_el1_region_host_ptr",
    "carrick_kernel::el1_zone::with_test_zone",
    "carrick_kernel::el1_zone::first_entry_test_control::subscribe",
    "carrick_signal_linux::publish_process_signal",
    "carrick_signal_linux::publish_process_timer_signal",
    "carrick_signal_linux::publish_pending_for",
    "carrick_signal_linux::publish_pending_timer_for",
    "carrick_signal_linux::proc_pending_fetch_or",
    "carrick_signal_linux::clear_proc_pending",
    "carrick_signal_linux::clear_thread_pending",
    "carrick_signal_linux::take_pending_event_for",
    "carrick_signal_linux::take_pending_for",
    "carrick_signal_linux::claim_unblocked_pending_for",
];

const HOST_GLOBALS_LINT: &str = include_str!("../../lint/host-globals/clippy.toml");

/// `just lint-host-globals` denies exactly [`LEASED_PATHS`] in this crate's
/// lib and unit tests. Every entry is a host-globals entry, and none is
/// dropped or added without this list changing with it.
#[test]
fn host_globals_lint_disallows_every_leased_path() {
    let paths: Vec<&str> = HOST_GLOBALS_LINT
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("{ path = "))
        .map(|entry| {
            assert!(
                entry.contains("reason = \"HOST-GLOBALS: "),
                "only host-globals entries belong in this lint: {entry}"
            );
            entry.split('"').nth(1).expect("an entry names its path")
        })
        .collect();
    assert_eq!(paths, LEASED_PATHS);
}

/// The lease's own refusal: a second region cannot replace a leased one, and
/// the refused attempt leaves the leased region published.
#[test]
fn host_globals_lease_refuses_a_second_publication() {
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
