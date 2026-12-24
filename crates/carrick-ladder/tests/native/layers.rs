//! What Docker makes of layers: `src/layers.rs`. And whether our own image is the same in each of its forms: `src/yardstick.rs`.

#[cfg(target_os = "linux")]
use carrick_ladder::{
    early::{Image, SLICES},
    folder::Folder,
    layers::{BELOW, Docker, ODD, Odd, Unpacks, entries},
    native::{self, Linux},
    programs::{self, TargetArch},
    yardstick,
};
#[cfg(target_os = "linux")]
use std::{fs, io, io::Read, sync::Mutex};

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn docker_says_what_the_list_says() {
    #[cfg(target_os = "linux")]
    {
        let arch = TargetArch::host().expect("supported Linux architecture");
        let unpacks = native::unpacks().expect("Docker says how it does that");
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
    let says = match &docker {
        Ok(image) => shown(image).unwrap_or_else(|why| format!("no export: {why}")),
        Err(why) => format!("refused: {why}"),
    };
    native::say_now(&format!("LIST {}: {}", odd.name, says.replace('\n', " ")));
    match (docker, odd.docker(unpacks)) {
        (Ok(image), Docker::Shows(want)) => {
            let got = shown(&image).map_err(|why| why.to_string())?;
            if got != want {
                return Err(format!("it shows {got}"));
            }
        }
        (Err(why), Docker::Refuses(want)) if why.to_string().contains(want) => {}
        (Err(why), _) => return Err(why.to_string()),
        (Ok(image), Docker::Refuses(_)) => {
            let got = shown(&image).map_err(|why| why.to_string())?;
            return Err(format!("it takes that, and shows {got}"));
        }
    }
    Ok(())
}

/// All that is in it but for Docker's own, as [`Docker::Shows`] has it.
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

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "another system can't have these names"
)]
fn a_folder_has_what_our_image_has() {
    #[cfg(target_os = "linux")]
    {
        use std::{
            collections::BTreeMap,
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
            let rights = mode & entry.mode.0;
            assert_eq!(rights, entry.mode.0, "{name} has the rights {mode:o}");
        }
    }
}
