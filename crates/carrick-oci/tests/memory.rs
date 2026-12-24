//! How much memory a pull takes. Every allocation of this process is counted, so nothing else is tested here.
#[expect(dead_code, reason = "the other tests use the rest of it")]
mod registry;

use carrick_oci::{Limits, Platform, Store};
use registry::{Folder, GZIP, Registry, Reply, SETTINGS, blob, manifest, many, settings};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    io,
    ops::ControlFlow,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
};

/// How many bytes are in use, and the most there ever were.
static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

struct Counts;

// SAFETY: it hands everything on to the system's allocator, and only counts.
unsafe impl GlobalAlloc for Counts {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = NOW.fetch_add(layout.size(), SeqCst) + layout.size();
        MOST.fetch_max(now, SeqCst);
        // SAFETY: as the caller promises.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        NOW.fetch_sub(layout.size(), SeqCst);
        // SAFETY: as the caller promises.
        unsafe { System.dealloc(at, layout) }
    }
}
#[global_allocator]
static COUNTS: Counts = Counts;

#[test]
fn a_layer_is_never_in_memory() {
    const LAYER: u64 = 16 << 20;
    let (registry, folder) = (Registry::new(), Folder::new());
    let mut hash = Sha256::new();
    io::copy(&mut many(LAYER), &mut hash).unwrap();
    let digest = format!("sha256:{:x}", hash.finalize());
    registry.reply(&format!("/v2/a/blobs/{digest}"), Reply::Many(LAYER));
    let settings = settings(Platform::Amd64, 1);
    let at = format!("/v2/a/blobs/{}", carrick_oci::Digest::of(&settings));
    registry.reply(&at, Reply::Bytes(settings.clone()));
    let layer = json!({"mediaType": GZIP, "digest": digest, "size": LAYER});
    registry.add_manifest("a", "1", &manifest(&blob(SETTINGS, &settings), &[layer]));

    let store = Store::open(folder.path()).unwrap();
    let name = registry.name("a:1").parse().unwrap();
    let before = NOW.load(SeqCst);
    MOST.store(before, SeqCst);
    let mut on = |_: carrick_oci::Step<'_>| ControlFlow::Continue(());
    let image = store
        .pull(&name, Platform::Amd64, &Limits::default(), &mut on)
        .unwrap();
    let most = (MOST.load(SeqCst) - before) as u64;
    assert_eq!(image.layers()[0].size(), LAYER);
    // The registry's side is in here too.
    assert!(
        most < LAYER / 8,
        "it took {most} bytes to pull a layer of {LAYER}"
    );
    assert!(most > 0, "nobody counted");
}
