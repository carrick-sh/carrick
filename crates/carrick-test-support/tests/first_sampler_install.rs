//! The first lease of a process races a reader that is already sampling
//! (#4064 review P0-1). This target holds one test, so it runs in its own
//! process, where no lease has installed the sampler before it starts.

use carrick_test_support::{HostGlobalsLease, TestEl1Region};
use std::sync::mpsc;

/// A reader reads the publication word, then the first lease installs its
/// sampler and publishes a region, then the reader looks for the sampler.
/// The reader must come away with the publication's mapping or with nothing,
/// never the leased address without the mapping that keeps it alive.
#[test]
fn a_reader_racing_the_first_lease_never_samples_its_region_unshared() {
    assert_eq!(
        carrick_el1_abi::get_el1_region_host_ptr(),
        0,
        "this process published nothing yet"
    );
    let region = TestEl1Region::zeroed();
    let base = region.as_ptr() as usize;
    std::thread::scope(|scope| {
        // Both channels live inside the scope: a failed assertion below drops
        // the release sender as it unwinds, so the publisher ends instead of
        // holding the scope's join forever.
        let (published_tx, published_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let mut publisher = None;
        let sample = carrick_el1_abi::sample_el1_region_host_around(|| {
            // The process's first lease: it installs the sampler, then
            // publishes, both between the reader's two reads.
            publisher = Some(scope.spawn(move || {
                let lease = HostGlobalsLease::acquire();
                let publication = lease.publish_el1_region(base as *const u8);
                published_tx
                    .send(())
                    .expect("reader waits for the publication");
                release_rx.recv().expect("reader releases the publication");
                drop(publication);
            }));
            published_rx
                .recv()
                .expect("the first lease publishes the region");
        });
        assert_eq!(
            sample.ptr, base,
            "the installed sampler reads the publication"
        );
        assert!(
            sample.mapping.is_some(),
            "a reader that sees the first lease's region must share its mapping"
        );
        release_tx.send(()).expect("publisher waits for release");
        publisher
            .expect("the publisher was spawned")
            .join()
            .expect("the publisher withdraws cleanly");
        drop(sample);
    });
    assert_eq!(carrick_el1_abi::get_el1_region_host_ptr(), 0);
}
