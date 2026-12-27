//! What Docker makes of layers: `src/layers.rs`. And whether our own image is the same in each of its forms: `src/yardstick.rs`.

#[cfg(target_os = "linux")]
use carrick_ladder::{
    early::{Image, SLICES},
    folder::Folder,
    layers::Unpacks,
    native::{self, Linux},
    programs::{self, TargetArch},
    yardstick,
};
use carrick_ladder::{
    layers::{BELOW, ODD, Odd, Outcome, entries},
    yardstick::archive,
};
use carrick_oci::{Digest, Kind, Limits, Platform, Step, Store, TreeLimits};
use serde_json::json;
use std::{collections::BTreeMap, io::Read, ops::ControlFlow};
#[cfg(target_os = "linux")]
use std::{env, fs, io, sync::Mutex};

#[path = "../../../carrick-oci/tests/registry/mod.rs"]
#[expect(dead_code, reason = "the tests of `carrick-oci` use the rest of it")]
mod registry;

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn docker_says_what_the_list_says() {
    #[cfg(target_os = "linux")]
    {
        let arch = TargetArch::host().expect("supported Linux architecture");
        let unpacks = native::unpacks().expect("Docker says how it does that");
        // A machine that is there to ask for one of the two says which.
        if let Some(wanted) = env::var_os("CARRICK_UNPACKS") {
            assert_eq!(
                wanted.to_str(),
                Some(unpacks.name()),
                "this Docker unpacks in the other way"
            )
        }
        let wrong = Mutex::new(Vec::new());
        super::side_by_side(ODD, |odd| {
            if let Err(why) = asked(odd, unpacks, arch) {
                let mut wrong = wrong.lock().expect("nobody panics with it");
                wrong.push(format!("{}: {why}", odd.name))
            }
        });
        let wrong = wrong.into_inner().expect("nobody panics with it");
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}

/// An image of [`BELOW`] and this layer, as Docker has it.
#[cfg(target_os = "linux")]
fn asked(odd: &Odd, unpacks: Unpacks, arch: TargetArch) -> Result<(), String> {
    let docker = Linux::of_layers(arch, &[entries(BELOW), entries(odd.layer)]);
    match (docker, odd.docker(unpacks)) {
        (Ok(image), Outcome::Shows(want)) => {
            let got = shown(&image).map_err(|why| why.to_string())?;
            if got != want {
                return Err(format!("it shows {got}"));
            }
        }
        (Err(why), Outcome::Refuses(want)) if why.to_string().contains(want) => {}
        (Err(why), _) => return Err(why.to_string()),
        (Ok(image), Outcome::Refuses(_)) => {
            let got = shown(&image).map_err(|why| why.to_string())?;
            return Err(format!("it takes that, and shows {got}"));
        }
    }
    Ok(())
}

/// All that is in it but for Docker's own, as [`Outcome::Shows`] has it.
#[cfg(target_os = "linux")]
fn shown(image: &Linux) -> io::Result<String> {
    let folder = Folder::new("export")?;
    let path = folder.join("tar");
    image.export(&path)?;
    let mut all = Vec::new();
    for entry in tar::Archive::new(fs::File::open(path)?).entries()? {
        let mut entry = entry?;
        let path = entry.path()?.display().to_string();
        let first = path.split('/').next().unwrap_or_default();
        if [".dockerenv", "dev", "etc", "proc", "sys"].contains(&first) {
            continue;
        }
        let kind = entry.header().entry_type();
        let link = entry.link_name()?.map(|to| to.display().to_string());
        let mut text = String::new();
        entry.read_to_string(&mut text)?;
        let (more, usual) = match link {
            _ if kind.is_dir() => (String::new(), 0o755),
            Some(to) if kind.is_symlink() => (format!(">{to}"), 0o777),
            // Two names of one file: the archive has its text only once.
            Some(first) => (format!("={}", text_of(&all, &first)), 0o644),
            None => (format!("={text}"), 0o644),
        };
        let mode = entry.header().mode()?;
        let rights = match mode == usual {
            true => String::new(),
            false => format!("({mode:o})"),
        };
        all.push(format!("{path}{more}{rights}"))
    }
    all.sort();
    Ok(all.join(" "))
}
#[cfg(target_os = "linux")]
fn text_of(all: &[String], name: &str) -> String {
    let mut texts = all
        .iter()
        .filter_map(|one| one.strip_prefix(name)?.strip_prefix('='));
    texts.next().unwrap_or("nobody has this name").to_owned()
}

/// Carrick's own answers to the same list: `carrick-oci` pulls each image from a registry on this machine.
#[test]
fn carrick_does_what_the_list_says() {
    let store = registry::Folder::new();
    let store = Store::open(store.path()).expect("an empty store");
    let ours = registry::Registry::new();
    let mut wrong = Vec::new();
    for (at, odd) in ODD.iter().enumerate() {
        let name = format!("layers:{at}");
        ours.add("layers", &at.to_string(), &made(odd));
        let got = our_outcome(&store, &ours.name(&name));
        let fits = match (&got, odd.carrick()) {
            (Ok(got), Outcome::Shows(want)) => got == want,
            (Err(why), Outcome::Refuses(want)) => odd.strange.is_none() || why.contains(want),
            _ => false,
        };
        if !fits {
            wrong.push(format!("{}: {got:?}", odd.name))
        }
        if odd.strange.is_some_and(|(_, ours)| ours == odd.alone) {
            wrong.push(format!("{}: that isn't strange", odd.name))
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// The image that [`asked`] gives to Docker, as a registry has it.
fn made(odd: &Odd) -> registry::Made {
    const PLAIN: &str = "application/vnd.oci.image.layer.v1.tar";
    let layers = [BELOW, odd.layer].map(|layer| archive(&entries(layer)).expect("a tar"));
    let digests = layers.each_ref().map(|tar| Digest::of(tar).to_string());
    let settings = json!({
        "architecture": "arm64", "os": "linux", "config": {}, "rootfs": { "type": "layers", "diff_ids": digests },
    });
    let settings = settings.to_string().into_bytes();
    let list = layers.each_ref().map(|tar| registry::blob(PLAIN, tar));
    let manifest = registry::manifest(&registry::blob(registry::SETTINGS, &settings), &list);
    let blobs = [settings].into_iter().chain(layers).collect();
    registry::Made { manifest, blobs }
}
/// As [`Outcome::Shows`] has it, or why carrick refuses it.
fn our_outcome(store: &Store, name: &str) -> Result<String, String> {
    let mut go_on = |_: Step<'_>| ControlFlow::Continue(());
    let name = name.parse().expect("a name");
    let image = store.pull(&name, Platform::Arm64, &Limits::default(), &mut go_on);
    let image = image.map_err(|why| why.to_string())?;
    let mut go_on = |_: Step<'_>| ControlFlow::Continue(());
    let tree = image.tree(&TreeLimits::default(), &mut go_on);
    let tree = tree.map_err(|why| why.to_string())?;
    let mut texts = BTreeMap::new();
    let mut go_on = |_: Step<'_>| ControlFlow::Continue(());
    let mut contents = tree.contents(&mut go_on);
    while let Some(mut file) = contents.next().map_err(|why| why.to_string())? {
        let mut text = String::new();
        file.read_to_string(&mut text).expect("it's text");
        texts.insert(file.id(), text);
    }
    let mut names = BTreeMap::<_, String>::new();
    let mut all = Vec::new();
    for entry in tree.walk() {
        let above = names.get(&entry.folder()).cloned().unwrap_or_default();
        let path = format!("{above}{}", String::from_utf8_lossy(entry.name()));
        let (more, usual) = match entry.kind() {
            Kind::Folder => ("/".to_owned(), 0o755),
            Kind::File { .. } => {
                let text = texts.get(&entry.id()).cloned().unwrap_or_default();
                (format!("={text}"), 0o644)
            }
            Kind::Link(to) => (format!(">{}", String::from_utf8_lossy(to)), 0o777),
            Kind::Characters(_) | Kind::Blocks(_) | Kind::Pipe => ("?".to_owned(), 0),
        };
        if entry.name().is_empty() {
            continue;
        }
        if more == "/" {
            names.insert(entry.id(), format!("{path}/"));
        }
        let mode = entry.attributes().mode.0;
        let rights = match mode == usual {
            true => String::new(),
            false => format!("({mode:o})"),
        };
        all.push(format!("{path}{more}{rights}"))
    }
    all.sort();
    Ok(all.join(" "))
}

/// The programs run in the one of layers. `lists` says the same of both.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn our_image_is_the_same_in_layers_and_as_one() {
    #[cfg(target_os = "linux")]
    {
        let arch = TargetArch::host().expect("supported Linux architecture");
        let early = SLICES.iter().find(|early| early.image == Image::Yardstick);
        let early = early.expect("a slice asks about it");
        let mut cases = early.cases(arch);
        let lists = cases.find(|case| case.name == "lists-ours");
        let lists = lists.expect("somebody lists it");

        let mut one = yardstick::entries(arch).expect("the image");
        for spec in [&programs::START, lists.spec()] {
            one.push(yardstick::program(spec, arch).expect("it is committed"))
        }
        let most = std::time::Duration::from_secs(120);
        let [one, layers] =
            [Linux::of_layers(arch, &[one]), Linux::early(arch, early)].map(|image| {
                image
                    .and_then(|image| image.run(lists, most))
                    .expect("a list")
            });
        assert!(
            one.stdout_bytes > 10_000,
            "it lists next to nothing: {one:?}"
        );
        assert_eq!(one, layers);
    }
}

/// Regression test for #5324: two calls to `Linux::of_layers` with identical layers and settings
/// must get distinct Docker image IDs so dropping one image while loading the other cannot let
/// `docker rmi` delete the image that `docker load` just returned.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn a_loaded_image_has_its_own_id() {
    #[cfg(target_os = "linux")]
    {
        let arch = TargetArch::host().expect("supported Linux architecture");
        let layer = entries(BELOW);
        let first = Linux::of_layers(arch, std::slice::from_ref(&layer)).expect("first image");
        let second = Linux::of_layers(arch, &[layer]).expect("second image");
        let id_of = |image: &Linux| {
            let out = std::process::Command::new("docker")
                .args(["image", "inspect", "--format", "{{.Id}}", image.image()])
                .output()
                .expect("docker image inspect");
            assert!(
                out.status.success(),
                "inspect failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout)
                .expect("utf-8")
                .trim()
                .to_owned()
        };
        let (first_id, second_id) = (id_of(&first), id_of(&second));
        assert_ne!(
            first_id, second_id,
            "two loaded images shared one Docker image ID ({first_id}); concurrent rmi and load can delete it (#5324)"
        );
    }
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "another system can't have these names"
)]
fn a_folder_has_what_our_image_has() {
    #[cfg(target_os = "linux")]
    {
        use std::{
            os::unix::{ffi::OsStrExt, fs::MetadataExt},
            path::Path,
        };
        use yardstick::What;

        /// What is there, by its path. A file that has several names is once a file, and then the same as the first one.
        fn walk(root: &Path, folder: &Path, all: &mut BTreeMap<Vec<u8>, (What, u32, u64)>) {
            for one in fs::read_dir(folder).expect("a folder") {
                let path = one.expect("a name").path();
                let about = fs::symlink_metadata(&path).expect("it's there");
                let what = match about.file_type() {
                    kind if kind.is_dir() => What::Folder,
                    kind if kind.is_symlink() => {
                        let to = fs::read_link(&path).expect("a link");
                        What::Link(to.as_os_str().as_bytes().to_vec())
                    }
                    _ => What::File(fs::read(&path).expect("anybody may read it")),
                };
                if what == What::Folder {
                    walk(root, &path, all)
                }
                let path = path.strip_prefix(root).expect("it's in there");
                let path = path.as_os_str().as_bytes().to_vec();
                all.insert(path, (what, about.mode() & 0o7777, about.ino()));
            }
        }

        let ours = yardstick::entries(TargetArch::X86_64).expect("the image");
        let folder = Folder::new("yardstick").expect("a folder");
        yardstick::into_folder(&ours, &folder).expect("Linux takes all of it");
        let mut found = BTreeMap::new();
        walk(&folder, &folder, &mut found);
        assert_eq!(found.len(), ours.len(), "names that aren't there twice");
        for entry in ours {
            let name = String::from_utf8_lossy(&entry.path).into_owned();
            let (what, mode, number) = &found[&entry.path];
            match &entry.what {
                What::Same(first) => assert_eq!(*number, found[first].2, "{name} is another file"),
                What::Folder | What::File(_) | What::Link(_) => {
                    assert_eq!(what, &entry.what, "{name}")
                }
            }
            // Whoever packs the folder has to read it.
            let readable = match what {
                What::Folder => 0o700,
                What::File(_) => 0o400,
                What::Link(_) | What::Same(_) => 0,
            };
            assert_eq!(
                *mode,
                entry.mode.0 | readable,
                "{name} has the rights {mode:o}"
            );
        }
    }
}
