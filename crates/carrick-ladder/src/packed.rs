//! The images of [`early`](mod@crate::early)'s cases, packed for carrick. [`Linux::early`](crate::native::Linux::early) gives Docker the same.
//!
//! Each of ours becomes one archive first, and `unpacked` reads that. The layers of an official image are put together by carrick itself:
//! `official`.

use crate::{
    directly::{its_limit, its_mounts},
    early::{self, Early},
    facts::Tasks,
    images::{self, Official},
    programs::{Case, Input, TargetArch, named},
    run::places_for,
    yardstick::{self, Entry},
};
use carrick::{LaunchSpec, Stdin};
use carrick_linux::{About, Contents, Gid, Image, Mode, Packer, TreePath, Uid, WallTime};
use carrick_oci::{Kind, Step, TreeLimits};
use std::{
    collections::BTreeMap,
    ffi::CString,
    io::{self, Read},
    ops::ControlFlow,
    sync::Mutex,
};
use tar::Archive;

/// What the cases of one entry find on carrick.
pub struct ForCarrick {
    image: Image,
    /// The folder that our programs are in, with a slash at its end.
    ours: &'static str,
}
impl ForCarrick {
    pub fn new(early: &Early, arch: TargetArch) -> io::Result<ForCarrick> {
        let (mut packer, ours) = tree(early.image, arch)?;
        let mut entries = Vec::new();
        let mut programs: Vec<_> = early.programs.iter().collect();
        programs.extend(early.cases(arch).filter_map(Case::ours));
        programs.sort_unstable_by_key(|spec| spec.name);
        programs.dedup_by_key(|spec| spec.name);
        for spec in programs.into_iter().filter(|spec| spec.is_for(arch)) {
            let program = yardstick::program(spec, arch)?;
            let path = [ours.trim_start_matches('/').as_bytes(), &program.path].concat();
            entries.push(Entry { path, ..program })
        }
        unpacked(&mut packer, &yardstick::archive(&entries)?[..])?;
        for case in early.cases(arch) {
            places_for(its_mounts(case), &mut packer)
        }
        let image = Image::of(packer).map_err(io::Error::other)?;
        Ok(ForCarrick { image, ours })
    }
    /// The case as process 1 of a container, as Docker starts it, with the variables that its record names and its trees in memory.
    pub fn launch(&self, case: &Case) -> LaunchSpec {
        let texts = |all: Vec<String>| -> Vec<CString> {
            let all = all.into_iter().map(CString::new);
            all.collect::<Result<_, _>>().expect("no zeros")
        };
        let args = texts(case.started_in(self.ours));
        let env = texts(case.env.iter().map(|one| one.to_string()).collect());
        crate::run::with_output(LaunchSpec {
            stdin: match case.input {
                Input::Letters => Stdin::Piped,
                input @ (Input::Nothing | Input::Counted(_) | Input::Sequences { .. }) => {
                    input.bytes().map_or(Stdin::Null, Stdin::Bytes)
                }
            },
            most_threads: its_limit(case).and_then(Tasks::most),
            ..crate::run::with_trees(
                (its_mounts(case), crate::run::root_of(case)),
                carrick_linux::Features::default(),
                self.image.clone(),
                &args,
                &env,
            )
        })
    }
}

/// All of this image, so that programs can go in too, and the folder for ours, with a slash at its end.
pub fn tree(image: early::Image, arch: TargetArch) -> io::Result<(Packer<'static>, &'static str)> {
    let mut packer = Packer::new();
    let (entries, ours) = match image {
        early::Image::Small => (small(arch)?, "/"),
        early::Image::Yardstick => (yardstick::entries(arch)?, "/"),
        early::Image::Official(which) => {
            official(&mut packer, which, arch)?;
            (vec![yardstick::folder("carrick")], "/carrick/")
        }
    };
    unpacked(&mut packer, &yardstick::archive(&entries)?[..])?;
    Ok((packer, ours))
}
/// An official image, and the [`lines`](crate::lines) in it. It is packed once for a process, because that takes a second or more.
pub fn with_the_lines(which: Official, arch: TargetArch) -> io::Result<Image> {
    static ALL: Mutex<Vec<(Official, TargetArch, Image)>> = Mutex::new(Vec::new());
    let mut all = ALL.lock().expect("a panic ends the test");
    let has = (all.iter()).find(|(its, on, _)| (*its, *on) == (which, arch));
    if let Some((.., image)) = has {
        return Ok(image.clone());
    }
    let mut packer = Packer::new();
    official(&mut packer, which, arch)?;
    let lines = yardstick::archive(&[yardstick::four_million_lines()])?;
    unpacked(&mut packer, &lines[..])?;
    let image = Image::of(packer).map_err(io::Error::other)?;
    all.push((which, arch, image.clone()));
    Ok(image)
}
/// [`early::Image::Small`], as `Linux::small` has it for Docker.
fn small(arch: TargetArch) -> io::Result<Vec<Entry>> {
    let mut all = Vec::new();
    all.extend(early::FOLDERS.iter().map(|path| yardstick::folder(*path)));
    let texts = early::TEXTS.iter();
    all.extend(texts.map(|(path, text)| yardstick::runs(*path, *text)));
    for (path, program) in early::PROGRAMS {
        let path = path.as_bytes().to_vec();
        let program = yardstick::program(named(program), arch)?;
        all.push(Entry { path, ..program })
    }
    Ok(all)
}

/// All files of an official image go into the tree, as an embedder gets them. Docker has no part in that: on a Mac it may not run beside
/// carrick.
fn official(packer: &mut Packer<'_>, which: Official, arch: TargetArch) -> io::Result<()> {
    let store = images::store()?;
    let image = which.get(&store, arch)?;
    let mut go_on = |_: Step<'_>| ControlFlow::Continue(());
    let tree = image.tree(&TreeLimits::default(), &mut go_on);
    let tree = tree.map_err(io::Error::other)?;

    let mut bytes = BTreeMap::new();
    let mut contents = tree.contents(&mut go_on);
    while let Some(mut file) = contents.next().map_err(io::Error::other)? {
        let mut all = Vec::new();
        file.read_to_end(&mut all)?;
        bytes.insert(file.id(), all);
    }
    // Where each file is that has had a name already. The root comes first, and each folder before what is in it.
    let mut there = BTreeMap::new();
    for entry in tree.walk() {
        let folder: &[u8] = there
            .get(&entry.folder())
            .map_or(b"", |folder: &TreePath| folder.bytes());
        let folder = folder.strip_suffix(b"/").unwrap_or(folder);
        let path = TreePath::new([folder, b"/", entry.name()].concat());
        let path = path.map_err(io::Error::other)?;
        let its = entry.attributes();
        let about = About {
            user: its.user,
            group: its.group,
            mode: its.mode,
            modified: its.modified,
        };
        let packed = if let Some(first) = there.get(&entry.id()) {
            packer.same_file(&path, first)
        } else {
            match entry.kind() {
                Kind::Folder => packer.folder(&path, about),
                Kind::File { size } => {
                    // An empty file isn't among the contents.
                    let bytes = bytes.remove(&entry.id()).unwrap_or_default();
                    if u64::try_from(bytes.len()) != Ok(size) {
                        let has = bytes.len();
                        return Err(io::Error::other(format!(
                            "{path:?} has {has} bytes, not {size}"
                        )));
                    }
                    packer.file(&path, about, Contents::Here(bytes))
                }
                Kind::Link(leads_to) => packer.link(&path, about, leads_to),
                kind @ (Kind::Characters(_) | Kind::Blocks(_) | Kind::Pipe) => {
                    return Err(io::Error::other(format!("{path:?} is a {kind:?}")));
                }
            }
        };
        packed.map_err(io::Error::other)?;
        there.entry(entry.id()).or_insert(path);
    }
    Ok(())
}

/// All of this archive goes into the tree.
fn unpacked(packer: &mut Packer<'_>, archive: impl Read) -> io::Result<()> {
    let at = |path: &[u8]| {
        let path = path.strip_prefix(b"./").unwrap_or(path);
        let path = path.strip_suffix(b"/").unwrap_or(path);
        TreePath::new([b"/", path].concat()).map_err(io::Error::other)
    };
    // A file may come behind its other names.
    let mut names = Vec::new();
    for entry in Archive::new(archive).entries()? {
        let mut entry = entry?;
        let head = entry.header();
        let number = |number: u64| u32::try_from(number).map_err(io::Error::other);
        let about = About {
            user: Uid(number(head.uid()?)?),
            group: Gid(number(head.gid()?)?),
            mode: Mode(head.mode()? & 0o7777),
            modified: WallTime(
                i64::try_from(head.mtime()?).map_err(io::Error::other)? * 1_000_000_000,
            ),
        };
        let (kind, path) = (head.entry_type(), at(&entry.path_bytes())?);
        let leads_to = entry.link_name_bytes().unwrap_or_default().into_owned();
        let packed = if kind.is_dir() {
            packer.folder(&path, about)
        } else if kind.is_symlink() {
            packer.link(&path, about, &leads_to)
        } else if kind.is_hard_link() {
            names.push((path, at(&leads_to)?));
            Ok(())
        } else if kind.is_file() {
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            packer.file(&path, about, Contents::Here(bytes))
        } else {
            return Err(io::Error::other(format!("{path:?} is a {kind:?}")));
        };
        packed.map_err(io::Error::other)?
    }
    let mut names = names.iter();
    let named = names.try_for_each(|(path, first)| packer.same_file(path, first));
    named.map_err(io::Error::other)
}
