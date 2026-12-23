//! What a pull gets, from a registry that does as it should.
use super::{registry::*, *};
use carrick_oci::{Digest, Packed};

#[test]
fn a_pull_brings_the_whole_image() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let made = image(CPU, &["one", "two", "three"]);
    registry.add("a/b", "1", &made);
    let store = Store::open(folder.path()).unwrap();
    assert!(there(&store, &registry, "a/b:1").is_none());

    let pulled = pull(&store, &registry, "a/b:1").unwrap();
    assert_eq!(*pulled.id(), made.id());
    assert_eq!(pulled.settings().command, ["/bin/sh"]);
    assert_eq!(pulled.settings().env, ["PATH=/bin"]);
    // In the manifest's order, whatever the store's is.
    assert_eq!(contents(&pulled), ["one", "two", "three"]);
    for (n, layer) in pulled.layers().iter().enumerate() {
        let text = ["one", "two", "three"][n];
        assert_eq!(*layer.digest(), Digest::of(text.as_bytes()));
        assert_eq!(
            (layer.size(), layer.packed()),
            (text.len() as u64, Packed::Gzip)
        );
        let unpacked = format!("layer {n}, unpacked");
        assert_eq!(*layer.unpacked(), Digest::of(unpacked.as_bytes()));
    }
    folder.check_blobs();
    // The manifest is there as it came, so its digest still fits.
    let mut all: Vec<_> = made.blobs.iter().map(|it| Digest::of(it)).collect();
    all.push(made.id());
    let mut all: Vec<_> = all.iter().map(|it| it.hex().to_owned()).collect();
    all.sort();
    assert_eq!(folder.files("blobs/sha256"), all);

    // Another one who opens the store finds it too, and the registry isn't asked.
    registry.asked();
    let again = Store::open(folder.path()).unwrap();
    assert_eq!(
        there(&again, &registry, "a/b:1").unwrap(),
        ["one", "two", "three"]
    );
    assert_eq!(registry.asked(), []);
}

#[test]
fn each_cpu_has_its_own_image() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let other = Platform::Amd64;
    let (arm, x86) = (image(CPU, &["both", "arm"]), image(other, &["both", "x86"]));
    registry.add("a", "arm", &arm);
    registry.add("a", "x86", &x86);
    let list = index(&[(other, &x86), (CPU, &arm)]);
    registry.add_manifest("a", "1", &list);
    let store = Store::open(folder.path()).unwrap();
    let by_digest = format!("a@{}", Digest::of(&list));
    for rest in ["a:1", &by_digest] {
        let name = name(&registry, rest);
        for (platform, wanted) in [(CPU, "arm"), (other, "x86")] {
            let pulled = store
                .pull(&name, platform, &Limits::default(), &mut on)
                .unwrap();
            assert_eq!(contents(&pulled), ["both", wanted]);
            let there = store.image(&name, platform).unwrap().unwrap();
            assert_eq!(contents(&there), ["both", wanted]);
        }
    }
    // The layer that both have came once.
    let both = Digest::of(b"both").to_string();
    assert_eq!(Registry::count(&registry.asked(), &both), 1);
}

#[test]
fn an_image_for_another_cpu_is_an_error() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let other = image(Platform::Amd64, &["x86"]);
    registry.add("a", "alone", &other);
    registry.add_manifest("a", "list", &index(&[(Platform::Amd64, &other)]));
    let store = Store::open(folder.path()).unwrap();
    for rest in ["a:alone", "a:list"] {
        let why = pull(&store, &registry, rest).unwrap_err();
        assert!(
            matches!(why, Error::NotForThisCpu { wanted: CPU, .. }),
            "{why}"
        );
        assert!(why.to_string().contains("only for linux/amd64"), "{why}");
        assert!(there(&store, &registry, rest).is_none());
    }
    // Nobody needed its layer.
    let layer = Digest::of(b"x86").to_string();
    assert_eq!(Registry::count(&registry.asked(), &layer), 0);
}

#[test]
fn a_layer_may_be_there_twice() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let made = image(CPU, &["empty", "one", "empty"]);
    registry.add("a", "1", &made);
    let store = Store::open(folder.path()).unwrap();
    let pulled = pull(&store, &registry, "a:1").unwrap();
    assert_eq!(contents(&pulled), ["empty", "one", "empty"]);
    let empty = Digest::of(b"empty").to_string();
    assert_eq!(Registry::count(&registry.asked(), &empty), 1);
    let size = made.blobs[0].len() + "empty".len() + "one".len();
    assert_eq!(store.list().unwrap().images[0].size, size as u64);
}

#[test]
fn a_name_follows_its_tag() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let store = Store::open(folder.path()).unwrap();
    registry.add("a", "1", &image(CPU, &["below", "old"]));
    pull(&store, &registry, "a:1").unwrap();
    registry.add("a", "1", &image(CPU, &["below", "new"]));
    // Until somebody pulls again.
    assert_eq!(there(&store, &registry, "a:1").unwrap(), ["below", "old"]);
    registry.asked();
    pull(&store, &registry, "a:1").unwrap();
    assert_eq!(there(&store, &registry, "a:1").unwrap(), ["below", "new"]);
    let below = Digest::of(b"below").to_string();
    assert_eq!(
        Registry::count(&registry.asked(), &below),
        0,
        "it was here already"
    );
}
