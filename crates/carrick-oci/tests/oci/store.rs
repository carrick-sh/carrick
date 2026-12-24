//! What the store does with the images that it has.
use super::{registry::*, *};
use carrick_oci::{Digest, Freed, Name};
use std::{fs, path::PathBuf, str::FromStr};

/// Puts one image there for each name.
fn filled(registry: &Registry, folder: &Folder, all: &[(&str, &[&str])]) -> Store {
    let store = Store::open(folder.path()).unwrap();
    for (name, layers) in all {
        let (repository, tag) = name.split_once(':').unwrap();
        registry.add(repository, tag, &image(CPU, layers));
        pull(&store, registry, name).unwrap();
    }
    store
}
/// The names of all images here, without the registry.
fn names(store: &Store) -> Vec<String> {
    let all = store.list().unwrap();
    assert!(all.damaged.is_empty(), "{:?}", all.damaged);
    all.images.iter().map(|it| short(&it.name)).collect()
}
fn short(name: &Name) -> String {
    let whole = name.name.to_string();
    whole.split_once('/').unwrap().1.to_owned()
}

#[test]
fn a_list_says_what_is_there() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let store = filled(
        &registry,
        &folder,
        &[("b:2", &["one"]), ("a:1", &["one", "two"])],
    );
    let all = store.list().unwrap();
    assert!(all.damaged.is_empty());
    let [a, b] = &all.images[..] else {
        panic!("{all:?}")
    };
    let made = image(CPU, &["one", "two"]);
    assert_eq!(
        (&a.id, a.size),
        (
            &made.id(),
            made.blobs.iter().map(|it| it.len() as u64).sum()
        )
    );
    assert_eq!(a.name.name, name(&registry, "a:1"));
    assert_eq!(
        b.name.to_string(),
        format!("{} for linux/arm64", registry.name("b:2"))
    );
}

#[test]
fn a_clean_up_deletes_what_nobody_needs() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let two: [(&str, &[&str]); 2] = [("a:1", &["both", "only a"]), ("b:1", &["both", "only b"])];
    let mut store = filled(&registry, &folder, &two);
    assert_eq!(store.clean_up(&mut on).unwrap().files, 0);
    // Somebody else's, and not ours to delete.
    let theirs = ["blobs", "names", "partial"].map(|dir| {
        let dir = folder.path().join(dir);
        fs::write(dir.join(".DS_Store"), "").unwrap();
        fs::create_dir(dir.join("a folder")).unwrap();
        fs::write(dir.join(format!("{}.old", Digest::of(b"").hex())), "").unwrap();
        folder.files(dir.to_str().unwrap())
    });
    let half = format!("partial/{}.17", Digest::of(b"").hex());
    fs::write(folder.path().join(&half), "half").unwrap();
    assert_eq!(
        store.clean_up(&mut on).unwrap(),
        Freed { files: 1, bytes: 4 }
    );
    assert!(!folder.path().join(&half).exists());
    assert_eq!(store.remove(&registry.name("a:1")).unwrap().len(), 1);
    let gone = image(CPU, two[0].1);
    let freed = store.clean_up(&mut on).unwrap();
    // Its manifest, its settings and its own layer. The settings of the two are the same.
    let size = gone.manifest.len() + "only a".len();
    assert_eq!((freed.files, freed.bytes), (2, size as u64));
    assert_eq!(there(&store, &registry, "b:1").unwrap(), ["both", "only b"]);
    for (dir, theirs) in ["blobs", "names", "partial"].iter().zip(theirs) {
        let left = folder.files(dir);
        let theirs = theirs
            .iter()
            .filter(|it| Digest::from_str(&format!("sha256:{it}")).is_err());
        for file in theirs {
            assert!(left.contains(file), "{file} in {dir} wasn't ours");
        }
    }
}

#[test]
fn a_name_or_an_id_is_removed() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let store = filled(&registry, &folder, &[("a:1", &["a"]), ("b:latest", &["b"])]);
    for what in [
        "nobody",
        "nobody:1",
        "",
        "sha256:",
        "0/0",
        &registry.name("a:2"),
        &registry.name("a"),
    ] {
        let why = store.remove(what).unwrap_err();
        assert!(matches!(why, Error::NotThere(_)), "{what}: {why}");
    }
    let id = image(CPU, &["a"]).id();
    let gone = store.remove(&id.to_string()).unwrap();
    assert_eq!(gone.iter().map(short).collect::<Vec<_>>(), ["a:1"]);
    let gone = store.remove(&registry.name("b")).unwrap();
    assert_eq!(gone.iter().map(short).collect::<Vec<_>>(), ["b:latest"]);
    assert_eq!(names(&store), [""; 0]);
}

/// A name is one image for each kind of CPU, and goes for all of them.
#[test]
fn a_name_goes_for_every_cpu() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let all = [Platform::Amd64, CPU].map(|it| (it, image(it, &["a"])));
    for (_, made) in &all {
        registry.add("a", "1", made);
    }
    registry.add_manifest(
        "a",
        "1",
        &index(&[(all[0].0, &all[0].1), (all[1].0, &all[1].1)]),
    );
    let store = Store::open(folder.path()).unwrap();
    let name = name(&registry, "a:1");
    for (platform, _) in &all {
        store
            .pull(&name, *platform, &Limits::default(), &mut on)
            .unwrap();
    }
    assert_eq!(names(&store), ["a:1", "a:1"]);
    assert_eq!(store.remove(&name.to_string()).unwrap().len(), 2);
    assert_eq!(names(&store), [""; 0]);
}

/// The file that the only name here is in.
fn name_file(folder: &Folder) -> PathBuf {
    let all = folder.files("names");
    let [one] = &all[..] else { panic!("{all:?}") };
    folder.path().join("names").join(one)
}
fn blob_file(folder: &Folder, digest: &Digest) -> PathBuf {
    folder.path().join("blobs").join(digest.hex())
}

/// Whatever can't be read may need any blob. So a clean-up keeps even those that nobody seems to need.
#[test]
fn a_damaged_image_stops_the_clean_up() {
    type Damage = fn(&Folder, &Digest);
    let cases: [(&str, Damage); 6] = [
        ("half a name", |folder, _| {
            let file = name_file(folder);
            let text = fs::read_to_string(&file).unwrap();
            fs::write(&file, &text[..text.len() / 2]).unwrap();
        }),
        ("a name of nothing", |folder, _| {
            let file = name_file(folder);
            let text = fs::read_to_string(&file).unwrap();
            fs::write(&file, text.replace("sha256:", "sha256:../")).unwrap();
        }),
        ("another one's name", |folder, _| {
            let file = name_file(folder);
            let text = fs::read_to_string(&file).unwrap();
            fs::write(&file, text.replace("a:1", "a:2")).unwrap();
        }),
        ("no manifest", |folder, id| {
            fs::remove_file(blob_file(folder, id)).unwrap();
        }),
        ("half a manifest", |folder, id| {
            let file = blob_file(folder, id);
            let text = fs::read_to_string(&file).unwrap();
            fs::write(&file, &text[..text.len() / 2]).unwrap();
        }),
        ("another manifest", |folder, id| {
            let other = image(CPU, &["b"]).manifest;
            fs::write(blob_file(folder, id), other).unwrap();
        }),
    ];
    for (what, damage) in cases {
        let (registry, folder) = (Registry::new(), Folder::new());
        let mut store = filled(&registry, &folder, &[("a:1", &["a"])]);
        let unused = blob_file(&folder, &Digest::of(b"unused"));
        fs::write(&unused, "unused").unwrap();
        damage(&folder, &image(CPU, &["a"]).id());
        let before = folder.files("blobs");

        let why = store.clean_up(&mut on).expect_err(what);
        assert!(
            matches!(&why, Error::Unreadable(all) if all.len() == 1),
            "{what}: {why}"
        );
        assert_eq!(folder.files("blobs"), before, "{what}");
        let all = store.list().unwrap();
        assert_eq!(
            (all.images.len(), all.damaged.len()),
            (0, 1),
            "{what}: {all:?}"
        );
        // Whoever pulls it again has it again, and then the rest can go.
        pull(&store, &registry, "a:1").unwrap();
        assert_eq!(there(&store, &registry, "a:1").unwrap(), ["a"], "{what}");
        assert_eq!(store.clean_up(&mut on).unwrap().files, 1, "{what}");
        assert!(!unused.exists(), "{what}");
    }
}

/// Somebody pulls an image again because it's damaged. A blob that only looks right isn't good enough then, and other
/// images may share it, so a clean-up would never take it away.
#[test]
fn a_pull_mends_a_damaged_image() {
    let made = image(CPU, &["a layer", "another"]);
    let all = made.blobs.iter().chain([&made.manifest]);
    for bytes in all {
        // Other bytes, fewer bytes, and none at all.
        let rotten: Vec<u8> = bytes.iter().map(|byte| byte ^ 1).collect();
        for damage in [Some(&rotten[..]), Some(&bytes[..3]), None] {
            let (registry, folder) = (Registry::new(), Folder::new());
            registry.add("a", "1", &made);
            let store = Store::open(folder.path()).unwrap();
            pull(&store, &registry, "a:1").unwrap();
            let file = blob_file(&folder, &Digest::of(bytes));
            match damage {
                Some(damage) => fs::write(&file, damage).unwrap(),
                None => fs::remove_file(&file).unwrap(),
            }
            pull(&store, &registry, "a:1").unwrap();
            let what = String::from_utf8_lossy(bytes);
            assert!(
                fs::read(&file).unwrap() == *bytes,
                "it's still damaged: {what}"
            );
            // And only that one came again.
            let path = format!("/blobs/{}", Digest::of(bytes));
            let again = usize::from(*bytes != made.manifest);
            let asked = registry.asked();
            assert_eq!(Registry::count(&asked, "/blobs/"), made.blobs.len() + again);
            assert_eq!(Registry::count(&asked, &path), 2 * again);
        }
    }
}

/// `foo:bar` was once a folder, and `foo/bar:baz` was in it (#4368).
#[test]
fn a_removal_takes_nobody_else_along() {
    let all = [
        "foo:bar",
        "foo/bar:baz",
        "foo/bar/baz:x",
        "foo:bar2",
        "foo/bar:BAZ",
    ];
    for goes in all {
        for by_id in [false, true] {
            let (registry, folder) = (Registry::new(), Folder::new());
            let each = all.map(|name| (name, [name]));
            let each: Vec<_> = each
                .iter()
                .map(|(name, layers)| (*name, &layers[..]))
                .collect();
            let mut store = filled(&registry, &folder, &each);
            let what = match by_id {
                true => image(CPU, &[goes]).id().to_string(),
                false => registry.name(goes),
            };
            let gone = store.remove(&what).unwrap();
            assert_eq!(gone.iter().map(short).collect::<Vec<_>>(), [goes]);
            store.clean_up(&mut on).unwrap();
            for name in all {
                let wanted = (name != goes).then(|| vec![name.to_owned()]);
                assert_eq!(
                    there(&store, &registry, name),
                    wanted,
                    "{goes} has gone, by ID: {by_id}"
                );
            }
        }
    }
}

/// So many images that two IDs begin with the same digit (#4369). Docker 26 removes nothing then either.
#[test]
fn an_id_that_fits_two_images_removes_none() {
    let mut texts = Vec::<String>::new();
    let first = |text: &str| image(CPU, &[text]).id().hex()[..1].to_owned();
    let (start, two) = loop {
        let next = format!("image {}", texts.len());
        if let Some(other) = texts.iter().find(|it| first(it) == first(&next)) {
            break (first(&next), [other.clone(), next]);
        }
        texts.push(next);
    };
    let (registry, folder) = (Registry::new(), Folder::new());
    let each: Vec<_> = [("a:1", [&*two[0]]), ("b:1", [&*two[1]])].into();
    let each: Vec<_> = each
        .iter()
        .map(|(name, layers)| (*name, &layers[..]))
        .collect();
    let store = filled(&registry, &folder, &each);
    for what in [start.clone(), format!("sha256:{start}")] {
        let why = store.remove(&what);
        assert!(
            matches!(&why, Err(Error::SeveralImages { ids, .. }) if ids.len() == 2),
            "it removed something: {why:?}"
        );
        assert_eq!(names(&store), ["a:1", "b:1"]);
    }
    // As much of it as only one of them has.
    let ids = two.map(|it| image(CPU, &[&it]).id().hex().to_owned());
    let long = (1..).find(|&n| ids[0][..n] != ids[1][..n]).unwrap();
    assert_eq!(store.remove(&ids[0][..long]).unwrap().len(), 1);
    assert_eq!(names(&store), ["b:1"]);
}

/// One image, and somebody else may still need its other name. Docker 26 removes nothing here either.
#[test]
fn an_id_with_two_names_keeps_both() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let store = filled(&registry, &folder, &[("a:1", &["one"]), ("b:1", &["one"])]);
    let id = image(CPU, &["one"]).id().to_string();
    let why = store.remove(&id);
    assert!(
        matches!(&why, Err(Error::SeveralNames { names, .. }) if names.len() == 2),
        "it removed something: {why:?}"
    );
    assert!(why.unwrap_err().to_string().contains(&registry.name("b:1")));
    assert_eq!(names(&store), ["a:1", "b:1"]);
    store.remove(&registry.name("a:1")).unwrap();
    assert_eq!(names(&store), ["b:1"]);
    store.remove(&id).unwrap();
    assert_eq!(names(&store), [""; 0]);
}

/// Whoever puts a link into the store gets the link deleted, and never what it leads to.
#[test]
fn nothing_is_deleted_through_a_link() {
    let elsewhere = Folder::new();
    let (registry, folder) = (Registry::new(), Folder::new());
    let mut store = filled(&registry, &folder, &[("a:1", &["one"])]);
    let link = |inside: PathBuf, name: &str| {
        let outside = elsewhere.path().join(name);
        fs::rename(&inside, &outside).unwrap();
        std::os::unix::fs::symlink(&outside, &inside).unwrap();
        outside
    };
    let entry = link(name_file(&folder), "name");
    let layer = link(blob_file(&folder, &Digest::of(b"one")), "layer");
    store.remove(&registry.name("a:1")).unwrap();
    store.clean_up(&mut on).unwrap();
    assert!(entry.exists() && layer.exists());
    assert_eq!(folder.files("blobs"), [""; 0]);

    // The store may be behind a link, but no folder of its own may.
    let store = elsewhere.path().join("store");
    std::os::unix::fs::symlink(folder.path(), &store).unwrap();
    Store::open(&store).unwrap();
    for inside in ["blobs", "names", "partial"] {
        let inside = folder.path().join(inside);
        let outside = link(inside.clone(), "folder");
        let why = Store::open(&store).unwrap_err();
        assert!(why.to_string().contains("is a link"), "{why}");
        fs::remove_file(&inside).unwrap();
        fs::rename(outside, inside).unwrap();
    }
    Store::open(&store).unwrap();
}
