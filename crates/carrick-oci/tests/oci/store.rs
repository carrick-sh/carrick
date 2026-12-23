//! What the store does with the images that it has.
use super::{registry::*, *};
use carrick_oci::{Digest, Name};
use std::{fs, path::PathBuf};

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
    assert_eq!(store.clean_up().unwrap().files, 0);
    // Somebody else's, and not ours to delete.
    fs::write(folder.path().join("blobs/sha256/.DS_Store"), "").unwrap();
    assert_eq!(store.remove(&registry.name("a:1")).unwrap().len(), 1);
    let gone = image(CPU, two[0].1);
    let freed = store.clean_up().unwrap();
    // Its manifest, its settings and its own layer. The settings of the two are the same.
    let size = gone.manifest.len() + "only a".len();
    assert_eq!((freed.files, freed.bytes), (2, size as u64));
    assert_eq!(there(&store, &registry, "b:1").unwrap(), ["both", "only b"]);
    assert!(folder.path().join("blobs/sha256/.DS_Store").exists());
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
    let mut left = vec![folder.path().join("images")];
    while let Some(path) = left.pop() {
        if !path.is_dir() {
            return path;
        }
        left.extend(fs::read_dir(path).unwrap().map(|it| it.unwrap().path()));
    }
    panic!("there is no name")
}
fn blob_file(folder: &Folder, digest: &Digest) -> PathBuf {
    folder.path().join("blobs/sha256").join(digest.hex())
}

/// Whatever can't be read may need any blob. So a clean-up keeps even those that nobody seems to need.
#[test]
fn a_damaged_image_stops_the_clean_up() {
    type Damage = fn(&Folder, &Digest);
    let cases: [(&str, Damage); 5] = [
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
        let before = folder.files("blobs/sha256");

        let why = store.clean_up().expect_err(what);
        assert!(
            matches!(&why, Error::Unreadable(all) if all.len() == 1),
            "{what}: {why}"
        );
        assert_eq!(folder.files("blobs/sha256"), before, "{what}");
        let all = store.list().unwrap();
        assert_eq!(
            (all.images.len(), all.damaged.len()),
            (0, 1),
            "{what}: {all:?}"
        );
        // Whoever pulls it again has it again, and then the rest can go.
        pull(&store, &registry, "a:1").unwrap();
        assert_eq!(there(&store, &registry, "a:1").unwrap(), ["a"], "{what}");
        assert_eq!(store.clean_up().unwrap().files, 1, "{what}");
        assert!(!unused.exists(), "{what}");
    }
}
