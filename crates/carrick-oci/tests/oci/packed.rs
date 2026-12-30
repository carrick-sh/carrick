//! An image becomes one file, and a machine can use that. Each test reads it as the kernel does.
use super::{
    archive::*,
    other::{Other, say, that_folder, that_name},
    reader::{self, Inside, Packed},
    registry::*,
    rules::{Rule, rules},
    tree::{SECOND, image_with, list, numbers, plain, with},
    *,
};
use carrick_linux::PackError;
use carrick_oci::{Digest, TreeLimits, What};
use carrick_wire::image::{BLOCK, VERSION};
use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path};

type PackedImage = carrick_linux::Image;
type Found = reader::Found<carrick_linux_abi::Owner>;

fn packed(image: &Image<'_>) -> PackedImage {
    image.packed(&TreeLimits::default(), &mut on).unwrap()
}
/// As [`list`] writes the names of a tree. A packed file has no extended attributes.
pub fn list_packed(image: &PackedImage) -> Vec<String> {
    let all = Packed::of(image.file()).tree().unwrap();
    let mut all: Vec<_> = all.into_iter().collect();
    // A folder comes before what is in it, and that before the next one.
    let names =
        |path: &[u8]| -> Vec<Vec<u8>> { path.split(|&it| it == b'/').map(Into::into).collect() };
    all.sort_by_key(|(path, _)| names(path));
    let mut first = BTreeMap::new();
    let line = |(path, it): (Vec<u8>, Found)| {
        let name = plain(&path[1..]);
        let (kind, what) = match (first.get(&it.nr), &it.what, it.owner.mode.0 & 0o170_000) {
            (Some(first), ..) => ('=', String::clone(first)),
            (None, Inside::Folder, _) => ('d', "-".into()),
            (None, Inside::File(bytes), _) => {
                ('f', format!("{},{}", bytes.len(), Digest::of(bytes).hex()))
            }
            (None, Inside::Link(to), _) => ('l', plain(to)),
            (None, Inside::Special, 0o020_000) => ('c', numbers(it.owner.is)),
            (None, Inside::Special, 0o060_000) => ('b', numbers(it.owner.is)),
            (None, Inside::Special, _) => ('p', "-".into()),
        };
        first.entry(it.nr).or_insert(name.clone());
        let (mode, (user, group), time) = (
            it.owner.mode.0 & 0o7777,
            (it.owner.user.0, it.owner.group.0),
            it.modified / SECOND,
        );
        format!("{kind} {mode:o} {user}:{group} {time} {what} - {name}")
    };
    let all = all.into_iter().filter(|(path, _)| path != b"/");
    all.map(line).collect()
}
/// Without the files that carrick puts into each image, and without its folders if the image has none.
pub fn without_ours(mut list: Vec<String>, tree: &[String]) -> Vec<String> {
    let name = |line: &str| line.rsplit(' ').next().unwrap().to_owned();
    let files = ["dev/null", "etc/hostname", "etc/hosts", "etc/resolv.conf"];
    list.retain(|line| !files.contains(&&*name(line)));
    let folders = ["dev", "etc", "proc", "sys", "tmp"];
    list.retain(|line| {
        !folders.contains(&&*name(line)) || tree.iter().any(|it| name(it) == name(line))
    });
    list
}

/// Everything that we can make of the layers in `rules.rs`, which has what Docker makes of them.
#[test]
fn a_packed_file_has_what_the_tree_has() {
    let mut number = 0;
    for Rule { name, tars, .. } in rules() {
        with(&image_with(&tars), |image, _| {
            let Ok(tree) = image.tree(&TreeLimits::default(), &mut on) else {
                return;
            };
            number += 1;
            // No packed file has extended attributes yet.
            let without = |line: String| {
                let mut words: Vec<_> = line.splitn(7, ' ').collect();
                words[5] = "-";
                words.join(" ")
            };
            let mut wanted: Vec<_> = list(&tree).into_iter().map(without).collect();
            wanted.sort();
            let mut ours = without_ours(list_packed(&packed(image)), &wanted);
            ours.sort();
            assert_eq!(ours, wanted, "{name}");
        });
    }
    assert!(number > 50, "{number}");
}

/// The first two are `/etc/hostname` and `/etc/hosts` in each image. Nobody ever asks for their bytes.
#[test]
fn a_file_that_carrick_replaces_is_passed_over() {
    let old = [
        folder("etc"),
        file("etc/hostname", "the image's"),
        file("a", "first"),
        file("gone", "gone"),
    ];
    let new = [
        file(".wh.gone", ""),
        file("etc/hosts", "the image's too"),
        file("b", "second"),
        file("nothing", ""),
        same("etc/a", "a"),
        same("etc/other", "etc/hosts"),
    ];
    with(&image_with(&[tar(&old), tar(&new)]), |image, _| {
        let tree: BTreeMap<_, Found> = Packed::of(packed(image).file()).tree().unwrap();
        let has = |path: &str| {
            let what = &tree[path.as_bytes()].what;
            let Inside::File(bytes) = what else {
                panic!("{path} is {what:?}")
            };
            String::from_utf8(bytes.clone()).unwrap()
        };
        let all = ["/a", "/b", "/nothing", "/etc/a", "/etc/hostname"].map(has);
        let wanted = ["first", "second", "", "first", "carrick\n"];
        assert_eq!(all, wanted, "it has the bytes of another file");
        // It has lost one of its names, and not the other.
        assert_eq!(has("/etc/other"), "the image's too");
        assert!(has("/etc/hosts").contains("carrick"));
        assert!(!tree.contains_key(&b"/gone"[..]));
    });
}

/// The same image has the same name in every store. If other bytes come out of the same layers, that needs another one, or
/// files from before that would be used for ever.
#[test]
fn other_layers_have_another_version() {
    /// Of the layers below, one for each version. **Add a line, and change none.** If these layers change, every line does.
    const DIGESTS: &[(u32, u64)] = &[(1, 0xd659_bd9c_57ea_b5e4)];
    let old = [
        folder("d").mode(0o2750).owner(5, 6),
        file("d/f", "one"),
        link("l", "d"),
        folder("emptied"),
        file("emptied/old", "old"),
        file("gone", "gone"),
        file("large", &"0123456789".repeat(1000)),
        file("runs", "runs").mode(0o755),
    ];
    let new = [
        file(".wh.gone", ""),
        file("emptied/.wh..wh..opq", ""),
        file("emptied/new", "new"),
        // Behind a link of the layer below.
        file("l/x", "x"),
        same("d/same", "runs"),
        one("c", b'3', ""),
        one("p", b'6', ""),
        file("empty", ""),
        link("nowhere", "/nope"),
    ];
    let digest = with(&image_with(&[tar(&old), tar(&new)]), |image, _| {
        let all = Packed::of(packed(image).file()).all;
        // FNV-1a. It only has to notice a change.
        all.iter().fold(0xcbf2_9ce4_8422_2325, |digest: u64, byte| {
            (digest ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
        })
    });
    let last = *DIGESTS.last().unwrap();
    assert_eq!(
        (VERSION, digest),
        last,
        "the same layers give other bytes: raise `VERSION` in `carrick_wire::image`, and add ({}, {digest:#x}) here",
        last.0 + 1
    );
}

#[test]
fn a_packed_image_says_how_it_is_started() {
    let tar = tar(&[file("f", "f")]);
    let mut made = image_with(std::slice::from_ref(&tar));
    let settings = json_settings(&tar);
    made.manifest = {
        let mut manifest: serde_json::Value = serde_json::from_slice(&made.manifest).unwrap();
        manifest["config"] = blob(SETTINGS, &settings);
        serde_json::to_vec(&manifest).unwrap()
    };
    made.blobs[0] = settings;
    with(&made, |image, _| {
        // Also when it was packed before.
        for _ in 0..2 {
            let packed = packed(image);
            let words = |all: &[&str]| all.iter().map(|&it| it.into()).collect::<Vec<Vec<u8>>>();
            let wanted = carrick_linux::Settings {
                entry_point: words(&["/init", "--"]),
                args: words(&["serve"]),
                env: words(&["PATH=/opt/bin", "PORT=80"]),
                folder: "/srv".into(),
                user: "nobody:nogroup".into(),
            };
            assert_eq!(*packed.settings(), wanted, "that isn't what the image says");
            let refused = carrick_linux::Container::new(packed).launch().map(drop);
            assert!(refused.unwrap_err().to_string().contains("nobody:nogroup"));
        }
    });
}
fn json_settings(tar: &[u8]) -> Vec<u8> {
    let mut settings: serde_json::Value = serde_json::from_slice(&settings_for(&[tar])).unwrap();
    settings["config"] = serde_json::json!({
        "Entrypoint": ["/init", "--"], "Cmd": ["serve"], "Env": ["PATH=/opt/bin", "PORT=80"],
        "WorkingDir": "/srv", "User": "nobody:nogroup", "StopSignal": "SIGQUIT"
    });
    serde_json::to_vec(&settings).unwrap()
}

/// The second time nobody reads a layer, and nobody can write to the file by mistake. It's the image's own: whatever has
/// the same name and another digest has a file of its own.
#[test]
fn an_image_is_packed_once() {
    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", &image_with(&[tar(&[file("f", "old")])]));
    let store = Store::open(folder.path()).unwrap();
    let image = pull(&store, &registry, "a:1").unwrap();
    let first = list_packed(&packed(&image));
    let name = format!("{}.{VERSION}", image.id().hex());
    assert_eq!(
        folder.files("packed"),
        [name.clone(), format!("{name}.lock")]
    );
    let there = fs::metadata(folder.path().join("packed").join(&name)).unwrap();
    assert_eq!(there.permissions().mode() & 0o7777, 0o444);
    let again = image.packed(&TreeLimits::default(), &mut |step| panic!("{step:?}"));
    assert_eq!(list_packed(&again.unwrap()), first);

    registry.add("a", "1", &image_with(&[tar(&[file("f", "new")])]));
    let image = pull(&store, &registry, "a:1").unwrap();
    assert_ne!(list_packed(&packed(&image)), first);
    assert_eq!(folder.files("packed").len(), 4);
    assert_eq!(folder.files("partial"), [""; 0]);
}

/// Whoever packs with small limits gets none, and neither does anybody who only opens what others have packed. All other
/// limits are for the work.
#[test]
fn a_packed_file_can_be_too_large() {
    let tar = tar(&[file("f", &"0123456789abcdef".repeat(1 << 17))]);
    with(&image_with(&[tar]), |image, folder| {
        let limits = |packed| TreeLimits {
            packed,
            ..TreeLimits::default()
        };
        let refused = |most: u64| {
            let why = image.packed(&limits(most), &mut on);
            let why = why.expect_err("it's larger than allowed").to_string();
            let says = format!("the packed image is too big: we take {most} bytes at most");
            assert_eq!(why, says);
        };
        // Two mebibytes for the file, and the tables make it one block more.
        let size = 2 * BLOCK;
        refused(size - 1);
        refused(BLOCK / 2);
        assert_eq!(folder.files("partial"), [""; 0]);
        let packed = image.packed(&limits(size), &mut on).unwrap();
        assert_eq!(packed.file().metadata().unwrap().len(), size);
        refused(size - 1);
        let no_work = TreeLimits {
            unpacked: 0,
            names: 0,
            packed: size,
        };
        image
            .packed(&no_work, &mut on)
            .expect("there is no work to do");
    });
}

/// `/etc` is a link in such an image, or a file, and carrick has files of its own there.
#[test]
fn an_image_that_nobody_can_pack_says_why() {
    let bad = [
        vec![link("etc", "usr/etc")],
        vec![file("etc", "")],
        vec![file("dev", "")],
    ];
    for files in bad {
        with(&image_with(&[tar(&files)]), |image, folder| {
            let why = image.packed(&TreeLimits::default(), &mut on).unwrap_err();
            let which = matches!(&why, Error::Unpackable(PackError::NoFolder(_)));
            assert!(which, "{why:?}");
            assert!(
                why.to_string().starts_with("nobody can pack this image: "),
                "{why}"
            );
            assert_eq!(folder.files("partial"), [""; 0]);
        });
    }
}

#[test]
fn a_damaged_pack_is_made_again() {
    with(&image_with(&[tar(&[file("f", "f")])]), |image, folder| {
        let first = list_packed(&packed(image));
        let name = format!("{}.{VERSION}", image.id().hex());
        let path = folder.path().join("packed").join(name);
        let whole = fs::read(&path).unwrap();
        for damaged in [&whole[..100], &vec![0; whole.len()], b""] {
            fs::remove_file(&path).unwrap();
            fs::write(&path, damaged).unwrap();
            assert_eq!(list_packed(&packed(image)), first);
            assert!(fs::read(&path).unwrap() == whole);
        }
    });
}

/// At any step. Nothing of it stays.
#[test]
fn whoever_packs_can_be_stopped() {
    let layers = [
        tar(&[file("a", &"a".repeat(1 << 18)), file("b", "b")]),
        tar(&[file("c", &"c".repeat(1 << 18))]),
    ];
    let made = image_with(&layers);
    let steps = with(&made, |image, _| {
        let mut steps = Vec::new();
        let mut tells = |step: Step<'_>| {
            steps.push(format!("{step:?}"));
            ControlFlow::Continue(())
        };
        image.packed(&TreeLimits::default(), &mut tells).unwrap();
        steps
    });
    let ends = [What::Packed(&made.id())].map(|it| {
        [
            format!("{:?}", Step::Checked(it)),
            format!("{:?}", Step::Kept(it)),
        ]
    });
    assert!(steps.ends_with(&ends[0]), "{steps:#?}");
    let (last, unpacks) = steps.split_last().unwrap();
    assert!(unpacks.len() > 10, "{steps:#?}");
    for stop in 0..steps.len() {
        with(&made, |image, folder| {
            let mut at = 0;
            let mut stops = |step: Step<'_>| {
                assert_eq!(format!("{step:?}"), steps[at]);
                at += 1;
                if at > stop {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            };
            let done = image.packed(&TreeLimits::default(), &mut stops);
            assert!(matches!(done, Err(Error::Stopped)), "{}", steps[stop]);
            assert_eq!(folder.files("partial"), [""; 0], "{}", steps[stop]);
            // At the last step it has its name already.
            let files = 1 + usize::from(steps[stop] == *last);
            assert_eq!(folder.files("packed").len(), files, "{}", steps[stop]);
            assert_eq!(list_packed(&packed(image)).len(), 3 + 9);
        });
    }
}

/// None of these files has any bytes, and all names are in two pieces of a layer. So all that takes time is the paths.
#[test]
fn whoever_waits_is_asked_between_paths() {
    let deep = "a/".repeat(1500);
    let links = [folder(&deep), link("l", &deep)];
    let files: Vec<_> = (0..400).map(|n| file(&format!("l/{n}"), "")).collect();
    with(
        &image_with(&[tar(&[&links[..], &files].concat())]),
        |image, _| {
            // That counts as names do, and isn't for nothing. It comes first: once the image is packed, nobody counts.
            let few = TreeLimits {
                names: 4 << 20,
                ..TreeLimits::default()
            };
            assert!(image.tree(&few, &mut on).is_ok());
            let why = image.packed(&few, &mut on).unwrap_err().to_string();
            assert!(
                why.starts_with("the list of the image's files is too big"),
                "{why}"
            );
            let mut heard = [0, 0];
            for (n, heard) in heard.iter_mut().enumerate() {
                let mut counts = |_: Step<'_>| {
                    *heard += 1;
                    ControlFlow::Continue(())
                };
                match n {
                    0 => drop(image.tree(&TreeLimits::default(), &mut counts).unwrap()),
                    _ => drop(image.packed(&TreeLimits::default(), &mut counts).unwrap()),
                }
            }
            // 1,500 folders have 2.3 MB of paths, and 400 files have 1.2 MB.
            let [tree, packed] = heard;
            assert!(packed >= tree + 3, "nobody was asked: {tree}, {packed}");
        },
    );
}

/// One file has a very long path, and then many short names, which come after that one. The packer goes along the first path
/// for each of them.
#[test]
fn a_long_name_counts_for_each_other_one() {
    let deep = "a/".repeat(1500);
    let first = [folder(&deep), file(&format!("{deep}f"), "f")];
    let first = [&first[..], &[same("z", &format!("{deep}f"))]].concat();
    let more: Vec<_> = (0..500).map(|n| same(&format!("z{n}"), "z")).collect();
    with(&image_with(&[tar(&[first, more].concat())]), |image, _| {
        let limits = TreeLimits {
            names: 4 << 20,
            ..TreeLimits::default()
        };
        // The folders' paths have 3 MB, and all short names 0.3. To go along the first each time is 1.5 MB more.
        assert!(image.tree(&limits, &mut on).is_ok());
        let why = image.packed(&limits, &mut on).map(drop);
        let why = why.expect_err("it isn't refused").to_string();
        assert!(
            why.starts_with("the list of the image's files is too big"),
            "{why}"
        );
        packed(image);
    });
}

/// What the other process does in the tests below: it packs an image that is there, and says each step.
fn packs(folder: &Path) {
    let store = Store::open(folder).unwrap();
    let image = store.image(&that_name(), CPU).unwrap().unwrap();
    let packed = image.packed(&TreeLimits::default(), &mut |step| {
        say(&format!("{step:?}"));
        ControlFlow::Continue(())
    });
    drop(packed.unwrap());
    drop(image);
    say("done");
}
/// Two layers, and each of them has something that stays.
fn two_layers() -> Made {
    image_with(&[
        tar(&[folder("d"), file("d/f", "old"), file("a", "a")]),
        tar(&[file("d/f", "new")]),
    ])
}
/// How a packed file of [`two_layers`] looks.
fn is_whole(packed: &PackedImage) {
    let list = list_packed(packed);
    let has = |end: &str| list.iter().any(|line| line.ends_with(end));
    assert!(
        has(" - a") && has(" - d/f") && list.len() == 3 + 9,
        "{list:#?}"
    );
}
fn is_packing(step: &str) -> bool {
    step.starts_with("Unpacks") || step.starts_with("Checked")
}

/// A second process is stopped at each step in turn, while this one wants the same image. Then it goes on, or it dies.
#[test]
fn two_processes_pack_once() {
    if let Some(folder) = that_folder() {
        return packs(&folder);
    }
    let registry = Registry::new();
    registry.add("a", "1", &two_layers());
    for dies in [false, true] {
        let mut waited = 0;
        for at in 0.. {
            let folder = Folder::new();
            let store = Store::open(folder.path()).unwrap();
            let image = pull(&store, &registry, "a:1").unwrap();
            let test = "packed::two_processes_pack_once";
            let mut other = Other::new(test, &folder, &registry.name("a:1"));
            let mut step = other.step();
            for _ in 0..at {
                other.go();
                step = other.step();
            }
            let mut other = Some(other);
            let (mut waits, mut unpacks) = (0, 0);
            let packed = image.packed(&TreeLimits::default(), &mut |mine| {
                if matches!(mine, Step::Waits) {
                    waits += 1;
                    if dies {
                        other.take().unwrap().kill();
                    } else {
                        other.as_mut().unwrap().go_until("done");
                    }
                }
                unpacks += u32::from(matches!(mine, Step::Unpacks { .. }));
                ControlFlow::Continue(())
            });
            is_whole(&packed.unwrap());
            let wanted = u32::from(is_packing(&step));
            assert_eq!(waits, wanted, "it doesn't wait for the other one at {step}");
            waited += waits;
            if dies && waits == 1 {
                assert!(unpacks > 0, "nobody has packed it, at {step}");
            } else {
                assert_eq!(unpacks, 0, "it packs once more, at {step}");
            }
            // Also nothing of the dead one.
            assert_eq!(folder.files("partial"), [""; 0], "{step}");
            assert_eq!(folder.files("packed").len(), 2, "{step}");
            if step == "done" {
                break;
            }
        }
        // Each layer comes twice, and then the file is checked.
        assert!(waited > 4, "{waited}");
    }
}

/// It's killed at each step in turn, and nobody waits for it.
#[test]
fn a_pack_that_was_interrupted_isnt_used() {
    if let Some(folder) = that_folder() {
        return packs(&folder);
    }
    let registry = Registry::new();
    registry.add("a", "1", &two_layers());
    for at in 0.. {
        let folder = Folder::new();
        let mut store = Store::open(folder.path()).unwrap();
        drop(pull(&store, &registry, "a:1").unwrap());
        let test = "packed::a_pack_that_was_interrupted_isnt_used";
        let mut other = Other::new(test, &folder, &registry.name("a:1"));
        let mut step = other.step();
        for _ in 0..at {
            other.go();
            step = other.step();
        }
        other.kill();
        let halves = usize::from(is_packing(&step));
        let there = folder.files("packed");
        let named = there.iter().filter(|it| !it.ends_with(".lock")).count();
        assert_eq!(named, 1 - halves, "half of it has a name, at {step}");
        assert_eq!(folder.files("partial").len(), halves, "{step}");

        // A clean-up takes the half and the lock, and leaves the file if it's whole.
        store.clean_up(&mut on).unwrap();
        assert_eq!(folder.files("partial"), [""; 0], "{step}");
        assert_eq!(folder.files("packed").len(), named, "{step}");
        let image = store.image(&name(&registry, "a:1"), CPU);
        is_whole(&packed(&image.unwrap().unwrap()));
        if step == "done" {
            break;
        }
    }
}

/// Forces the order behind #5142: the child's input closes while it is paused in `say` at the first `Unpacks`, before
/// `SIGKILL` stops that thread. It must not unwind and delete the half-written file that a killed process leaves behind.
#[test]
fn closing_input_while_packing_keeps_the_half() {
    if let Some(folder) = that_folder() {
        return packs(&folder);
    }
    let registry = Registry::new();
    registry.add("a", "1", &two_layers());
    let folder = Folder::new();
    let store = Store::open(folder.path()).unwrap();
    drop(pull(&store, &registry, "a:1").unwrap());
    let test = "packed::closing_input_while_packing_keeps_the_half";
    let mut other = Other::new(test, &folder, &registry.name("a:1"));
    let step = other.step();
    assert!(is_packing(&step), "expected a packing step, got {step}");
    other.close_input_and_wait();
    let there = folder.files("packed");
    let named = there.iter().filter(|it| !it.ends_with(".lock")).count();
    assert_eq!(named, 0, "half of it has a name, at {step}");
    assert_eq!(folder.files("partial").len(), 1, "{step}");
}

/// Three processes die one after the other while they pack the same image. Each has deleted what the one before has left.
#[test]
fn whoever_packs_next_deletes_the_half() {
    if let Some(folder) = that_folder() {
        return packs(&folder);
    }
    let registry = Registry::new();
    registry.add("a", "1", &two_layers());
    let folder = Folder::new();
    let store = Store::open(folder.path()).unwrap();
    let image = pull(&store, &registry, "a:1").unwrap();
    // Somebody may be pulling the same manifest, and whoever packs has no lock for that.
    let foreign = format!("{}.0", image.id().hex());
    fs::write(folder.path().join("partial").join(&foreign), "?").unwrap();
    for _ in 0..3 {
        let test = "packed::whoever_packs_next_deletes_the_half";
        let mut other = Other::new(test, &folder, &registry.name("a:1"));
        while !is_packing(&other.step()) {
            other.go();
        }
        other.kill();
        let left = folder.files("partial");
        assert!(left.len() <= 2, "more than one half: {left:?}");
        assert!(left.len() == 2 && left.contains(&foreign), "{left:?}");
    }
    is_whole(&packed(&image));
    assert_eq!(folder.files("partial"), [foreign]);
}

/// The image loses its name while another process packs it. It still gets what it wanted.
#[test]
fn a_clean_up_waits_for_whoever_packs() {
    if let Some(folder) = that_folder() {
        return packs(&folder);
    }
    let registry = Registry::new();
    registry.add("a", "1", &two_layers());
    for at in 0.. {
        let folder = Folder::new();
        let mut store = Store::open(folder.path()).unwrap();
        drop(pull(&store, &registry, "a:1").unwrap());
        let test = "packed::a_clean_up_waits_for_whoever_packs";
        let mut other = Other::new(test, &folder, &registry.name("a:1"));
        let mut step = other.step();
        for _ in 0..at {
            other.go();
            step = other.step();
        }
        store.remove(&registry.name("a:1")).unwrap();
        let all = || ["blobs", "packed", "partial"].map(|it| folder.files(it));
        let (before, mut waits) = (all(), 0);
        let freed = store.clean_up(&mut |mine| {
            if mine == Step::Waits {
                assert_eq!(all(), before, "{step}");
                waits += 1;
                other.go_until("done");
            }
            ControlFlow::Continue(())
        });
        let is_done = step == "done";
        assert_eq!(waits, u32::from(!is_done), "{step}");
        // The manifest, the settings, two layers, the packed file and its lock.
        assert_eq!(freed.unwrap().files, 6, "{step}");
        assert_eq!(all(), [[""; 0]; 3], "{step}");
        if is_done {
            break;
        }
    }
}

/// Files of other versions, of images that are gone, and locks. What isn't ours stays, and so does what somebody can start.
#[test]
fn a_clean_up_takes_what_nobody_can_name() {
    let (registry, folder) = (Registry::new(), Folder::new());
    let mut store = Store::open(folder.path()).unwrap();
    let mut open = Vec::new();
    for name in ["goes", "stays"] {
        registry.add(name, "1", &image_with(&[tar(&[file("f", name)])]));
        let image = pull(&store, &registry, &format!("{name}:1")).unwrap();
        open.push((image.id().hex().to_owned(), packed(&image)));
    }
    let [(goes, held), (stays, _)] = &open[..] else {
        panic!("two images")
    };
    let path = |name: &str| folder.path().join("packed").join(name);
    let old = format!("{stays}.{}", VERSION - 1);
    let foreign = [
        "notes.txt",
        &format!("{stays}.txt"),
        &format!("{stays}.1.2"),
    ];
    for name in foreign.into_iter().chain([&*old, &format!("{old}.lock")]) {
        fs::write(path(name), "?").unwrap();
    }
    store.remove(&registry.name("goes:1")).unwrap();
    let before = list_packed(held);
    let freed = store.clean_up(&mut on).unwrap().files;
    let left = folder.files("packed");
    assert!(
        !left.contains(&format!("{goes}.{VERSION}")),
        "it's still there: {left:?}"
    );
    let mut wanted: Vec<_> = foreign.map(str::to_owned).into();
    wanted.push(format!("{stays}.{VERSION}"));
    wanted.sort();
    assert_eq!(left, wanted);
    // The manifest, the settings and the layer, its packed file, two locks, and two files of the old version.
    assert_eq!(freed, 8);
    // Whoever has it open keeps it, and can give it to a machine now.
    assert_eq!(list_packed(held), before);
}
