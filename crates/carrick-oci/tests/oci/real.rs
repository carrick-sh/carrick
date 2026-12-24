//! One pull from a registry that isn't ours. It's off unless somebody asks for it, because no check may depend on
//! somebody else's server: `cargo test -p carrick-oci --test oci -- --ignored`
use super::{registry::Folder, *};
use carrick_oci::{Digest, Packed, What};
use std::process::Command;

/// Docker's own registry wants a token, has a list for all CPUs, and sends us elsewhere for the layers.
#[test]
#[ignore = "it asks a registry on the internet"]
fn an_image_comes_from_the_internet() {
    let folder = Folder::new();
    let store = Store::open(folder.path()).unwrap();
    let name: Reference = "alpine:3.22".parse().unwrap();
    for platform in [Platform::Amd64, Platform::Arm64] {
        let image = store
            .pull(&name, platform, &Limits::default(), &mut on)
            .unwrap();
        println!("{name} for {platform} is {}", image.id());
        assert_eq!(image.settings().command, ["/bin/sh"]);
        for layer in image.layers() {
            // What the settings say of a layer is about the tar in it.
            assert_eq!(layer.packed(), Packed::Gzip);
            let tar = Command::new("gzip")
                .arg("-dc")
                .stdin(layer.open().unwrap())
                .output();
            assert_eq!(Digest::of(&tar.unwrap().stdout), *layer.unpacked());
        }
        // By its digest too, and then only the manifest is asked for again.
        let digest = format!("alpine@{}", image.id()).parse().unwrap();
        let again = store.pull(&digest, platform, &Limits::default(), &mut |step| {
            assert!(!matches!(step, Step::Begins { what: What::Blob(it), .. } if it != image.id()));
            ControlFlow::Continue(())
        });
        assert_eq!(again.unwrap().id(), image.id());
    }
    folder.check_blobs();
    assert_eq!(store.list().unwrap().images.len(), 4);
}
