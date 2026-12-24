//! What a pull gets, from a registry that does as it should.
use super::{registry::*, *};
use carrick_oci::{Digest, Layer, Packed};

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
    assert_eq!(folder.files("blobs"), all);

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
        let why = pull(&store, &registry, rest).expect_err("it should have been refused");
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

/// The store keeps a layer as it came. Whoever unpacks it has to know how.
#[test]
fn a_layer_comes_in_one_of_three_ways() {
    let kinds = [
        ("application/vnd.oci.image.layer.v1.tar", Packed::Plain),
        (
            "application/vnd.docker.image.rootfs.diff.tar",
            Packed::Plain,
        ),
        ("application/vnd.oci.image.layer.v1.tar+gzip", Packed::Gzip),
        (
            "application/vnd.docker.image.rootfs.diff.tar.gzip",
            Packed::Gzip,
        ),
        ("application/vnd.oci.image.layer.v1.tar+zstd", Packed::Zstd),
        (
            "application/vnd.docker.image.rootfs.diff.tar.zstd",
            Packed::Zstd,
        ),
    ];
    let (registry, folder) = (Registry::new(), Folder::new());
    let mut made = image(CPU, &kinds.map(|(kind, _)| kind));
    let layers = kinds.map(|(kind, _)| blob(kind, kind.as_bytes()));
    made.manifest = manifest(&blob(SETTINGS, &made.blobs[0]), &layers);
    registry.add("a", "1", &made);
    let store = Store::open(folder.path()).unwrap();
    let pulled = pull(&store, &registry, "a:1").expect("all of these are layers");
    assert_eq!(contents(&pulled), kinds.map(|(kind, _)| kind));
    let packed: Vec<_> = pulled.layers().iter().map(Layer::packed).collect();
    assert_eq!(packed, kinds.map(|(_, packed)| packed));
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
    // Nor does anybody read it twice, now that it's here.
    let mut known = Vec::new();
    let again = store.pull(
        &name(&registry, "a:1"),
        CPU,
        &Limits::default(),
        &mut |step| {
            if let Step::Known(blob) = step {
                known.push(blob.clone());
            }
            ControlFlow::Continue(())
        },
    );
    drop(again.unwrap());
    let wanted = [&made.blobs[0][..], b"empty", b"one"].map(Digest::of);
    assert_eq!(known, wanted, "it was read again for each time");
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

#[test]
fn whoever_watches_can_stop_it() {
    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &image(CPU, &["one"]));
    let store = Store::open(folder.path()).unwrap();
    let name = name(&registry, "a:1");
    let mut steps = 0;
    let mut stops_at = 0;
    loop {
        let mut left = stops_at;
        let done = store.pull(&name, CPU, &Limits::default(), &mut |_| {
            steps += 1;
            left -= 1;
            if left < 0 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        match done {
            Err(Error::Stopped) => stops_at += 1,
            Err(why) => panic!("{why}"),
            Ok(_) => break,
        }
        folder.check_blobs();
    }
    assert!(steps > 6, "{steps}");
}

/// Two pulls of one image at once, and the second one comes and goes at each step of the first.
#[test]
fn a_pull_in_the_middle_of_another() {
    let registry = Registry::new();
    registry.add("a", "1", &image(CPU, &["one", "two"]));
    let name = name(&registry, "a:1");
    let (mut at, mut steps) = (0, 1);
    while at < steps {
        let folder = Folder::new();
        let store = Store::open(folder.path()).unwrap();
        let mut so_far = 0;
        let first = store.pull(&name, CPU, &Limits::default(), &mut |_| {
            if so_far == at {
                pull(&store, &registry, "a:1").expect("both of them end well");
            }
            so_far += 1;
            ControlFlow::Continue(())
        });
        let first = first.expect("both of them end well");
        assert_eq!(contents(&first), ["one", "two"]);
        folder.check_blobs();
        assert_eq!(folder.files("partial"), [""; 0]);
        (at, steps) = (at + 1, so_far);
    }
    assert!(at > 10, "{at}");
}
