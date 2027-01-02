//! Walks over packed images, on the fake CPU.
extern crate std;

use super::*;
use crate::{
    calls::{DATA, PAGE, Texts, boot_on, call, file_with},
    exec::tests::{KILLED, killed_at},
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, FakeCpu, Refuse, Setup},
    hosted::{File, linux_files, stop},
    one_each::own_errands,
};
use carrick_linux::{About, Contents, Image, Packer, TreePath};
use carrick_linux_abi::{Features, FileSystemKind, Gid, Mode, Uid, x86_64::*};
use carrick_sync::{Current, Until};
use carrick_wire::{News, WallTime};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

mod stands;

/// A thread of the kernel, which counts its steps.
pub(crate) struct By<'a, 'b, 'c> {
    pub(crate) at: &'a mut At<'b, Top>,
    pub(crate) me: &'a Current<'c, Fake>,
    pub(crate) steps: usize,
}
impl Loader<Fake> for By<'_, '_, '_> {
    fn with<R>(&mut self, what: impl FnOnce(&mut At<'_, Top>, &Current<'_, Fake>) -> R) -> R {
        what(self.at, self.me)
    }
    fn with_a_clock<R>(
        &mut self,
        what: impl FnOnce(&mut At<'_, Top>, &dyn Fn() -> WallTime) -> R,
    ) -> R {
        what(self.at, &|| WallTime(0))
    }
    fn file_wait<T>(
        &mut self,
        mut once: impl FnMut(
            &mut At<'_, Top>,
            &carrick_files::Asker<'_, Fake>,
            Until,
        ) -> Result<T, FileEnd>,
    ) -> Result<T, FileEnd> {
        let asker = carrick_files::Asker::nobody(self.me);
        once(self.at, &asker, Until::default())
    }
    fn step(&mut self) -> Result<(), Killed> {
        self.steps += 1;
        Ok(())
    }
}
pub(crate) fn in_the_kernel(name: &str, test: impl Fn(&mut By<'_, '_, '_>) + Sync) {
    alone(name, || {
        let setup = Setup {
            cpus: 1,
            ram: 32 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |_, at, me| {
            let steps = 0;
            test(&mut By { at, me, steps })
        });
    })
}
impl By<'_, '_, '_> {
    pub(crate) fn path(&mut self, text: &str) -> Path<Fake> {
        let text = CString::new(text).expect("no zero");
        let path = Path::of(self.at, &[text.to_bytes()]).expect("room");
        path.expect("one that a program can give")
    }
    fn walk(
        &mut self,
        mounts: &Mounts<Fake>,
        from: &Location<Fake>,
        path: &str,
        last: Last,
    ) -> Result<Found<Fake>, WalkEnd> {
        let path = self.path(path);
        let end = walk(self, mounts, from.clone(), &path, last);
        // Nobody else gives back what it had. If it kept something, the memory would end.
        own_errands(&mut self.at.lend());
        end
    }
    /// What a program hears, if its walk ends so. Nobody ends these, and no image is damaged.
    pub(crate) fn early(&self, why: WalkEnd) -> Early {
        match why {
            WalkEnd::Refused(why) => why.into(),
            WalkEnd::File(_) | WalkEnd::Killed => panic!("{why:?}"),
        }
    }
    /// A folder below that one, by its plain names.
    pub(crate) fn below(
        &mut self,
        mounts: &Mounts<Fake>,
        above: &Place<Fake>,
        path: &str,
    ) -> Place<Fake> {
        let names = path.split('/').filter(|name| !name.is_empty());
        names.fold(above.clone(), |here, name| {
            let name = Name::new(name.as_bytes()).expect("a name");
            let there = mounts.lookup_by(self, &here, name);
            there.expect("it isn't damaged").expect("it's there")
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Is {
    File,
    Folder,
    Link(&'static str),
}
pub(crate) type Tree = BTreeMap<String, Is>;
fn image_of(tree: &Tree, mode: impl Fn(&str) -> u32) -> Packer<'static> {
    let mut packer = Packer::new();
    for (path, is) in tree {
        let about = About {
            user: Uid(7),
            group: Gid(8),
            mode: Mode(mode(path)),
            modified: WallTime(0),
        };
        let at = TreePath::new(format!("/{path}")).expect("a path");
        let new = match is {
            Is::File => packer.file(&at, about, Contents::Here(path.as_bytes().into())),
            Is::Folder => packer.folder(&at, about),
            Is::Link(way) => packer.link(&at, about, way.as_bytes()),
        };
        new.expect("each is there once")
    }
    packer
}
pub(crate) fn root_of(tree: &Tree, mode: impl Fn(&str) -> u32) -> Mounts<Fake> {
    let image = Image::of(image_of(tree, mode)).expect("room for a small file");
    let image = FakeCpu::image(image.file());
    let root = crate::node::Node::root_of(image).expect("a good image");
    Mounts::new(root, Writable::No)
}

/// The same walk, and much simpler: a link's text takes the place of its name in the path. It gives the names from the root to
/// what is there, and whether a slash was behind it.
fn by_its_text(
    tree: &Tree,
    from: &str,
    path: &str,
    last: Last,
) -> Result<(Option<String>, bool), Errno> {
    let mut here: Vec<String> = from.split('/').map(String::from).collect();
    if path.starts_with('/') || from.is_empty() {
        here.clear()
    }
    let (mut left, mut slash, mut links) = (path.to_string(), false, 0);
    loop {
        let text = left.trim_start_matches('/');
        if text.is_empty() {
            return Ok((Some(here.join("/")), slash));
        }
        if !here.is_empty() && tree[&here.join("/")] != Is::Folder {
            return Err(Errno::ENOTDIR);
        }
        let (name, rest) = text.split_at(text.find('/').unwrap_or(text.len()));
        let is_last = rest.trim_matches('/').is_empty();
        slash = is_last && !rest.is_empty();
        match name {
            "." => {}
            ".." => drop(here.pop()),
            _ => {
                if slash && matches!(last, Last::Make { .. }) {
                    return Err(Errno::EISDIR);
                }
                if name.len() > 255 {
                    return Err(Errno::ENAMETOOLONG);
                }
                here.push(name.into());
                match tree.get(&here.join("/")) {
                    None if is_last => return Ok((None, slash)),
                    None => return Err(Errno::ENOENT),
                    Some(Is::Link(way)) if !is_last || slash || last.follows() => {
                        links += 1;
                        if links > 40 {
                            return Err(Errno::ELOOP);
                        }
                        here.pop();
                        if way.starts_with('/') {
                            here.clear()
                        }
                        left = format!("{way}{rest}");
                        continue;
                    }
                    Some(_) => {}
                }
            }
        }
        left = rest.into()
    }
}
const PATH_NAMES: [&str; 11] = [
    ".",
    "..",
    "file",
    "folder",
    "to_folder",
    "to_file",
    "to_file_slash",
    "to_nothing",
    "to_up",
    "to_root",
    "circle",
];
/// Two disjoint halves of [`PATH_NAMES`] for depth 1, balancing the five folder-reaching names (2 vs 3).
/// The first half contains `..`, `to_file_slash`, `to_nothing`, and `.` (reaching `to_root` and `to_folder/..` at depth 2-3),
/// so `every_path_leads_where_it_should` still catches every planted mistake that names it.
const FIRST_NAMES: [&[&str]; 2] = [
    &[".", "..", "file", "to_file", "to_file_slash", "to_nothing"],
    &["folder", "to_folder", "to_up", "to_root", "circle"],
];
const PATH_LASTS: [Last; 4] = [
    Last::Follow,
    Last::Itself,
    Last::Make { follow: true },
    Last::Make { follow: false },
];

/// The process's root (`own`) and the outer image (`whole`) that wraps it in `in/` with the same names beside it,
/// so leaving the root finds the wrong nodes.
fn path_trees() -> (Tree, Tree) {
    let own = [
        ("file", Is::File),
        ("folder", Is::Folder),
        ("folder/file", Is::File),
        ("folder/folder", Is::Folder),
        ("folder/folder/to_up", Is::Link("../..//file")),
        ("folder/to_folder", Is::Link("folder/")),
        ("folder/to_file_slash", Is::Link("/file/")),
        ("folder/to_nothing", Is::Link("folder/nothing/")),
        ("folder/to_up", Is::Link("..")),
        ("folder/to_root", Is::Link("/folder/../../folder")),
        ("folder/circle", Is::Link("../circle")),
        ("to_folder", Is::Link("folder")),
        ("to_file", Is::Link("folder/file")),
        ("to_file_slash", Is::Link("file//")),
        ("to_nothing", Is::Link("nothing")),
        ("to_up", Is::Link("folder/folder/to_up")),
        ("to_root", Is::Link("/")),
        ("circle", Is::Link("folder/circle")),
    ];
    let own: Tree = own.map(|(path, is)| (path.to_string(), is)).into();
    let mut whole: Tree = own
        .iter()
        .map(|(path, is)| (format!("in/{path}"), *is))
        .collect();
    whole.insert("in".into(), Is::Folder);
    whole.insert("file".into(), Is::File);
    whole.insert("folder".into(), Is::Folder);
    (own, whole)
}

#[derive(Clone, Copy)]
struct PathSlice {
    from: &'static str,
    prefix: &'static str,
    first: &'static [&'static str],
}

/// Visits every path of 1 to 5 names in `slice`, pruning only after `parts >= 2` when `Last::Follow` does not reach a folder.
fn visit_paths(own: &Tree, slice: PathSlice, mut visit: impl FnMut(&str)) {
    let mut heads = vec![slice.prefix.to_string()];
    for parts in 1..=5 {
        let mut longer = Vec::new();
        let names = if parts == 1 { slice.first } else { &PATH_NAMES };
        for (head, name) in heads
            .iter()
            .flat_map(|head| names.iter().map(move |name| (head, *name)))
        {
            let path = format!("{head}{name}");
            visit(&path);
            // Whatever is behind a mistake is never looked at. Two parts show that, and more would be the same again.
            let there = by_its_text(own, slice.from, &path, Last::Follow);
            let is_folder = |path: &String| path.is_empty() || own[path] == Is::Folder;
            if parts < 2 || matches!(there, Ok((Some(there), _)) if is_folder(&there)) {
                longer.push(format!("{path}/"))
            }
        }
        heads = longer;
    }
}

/// Checks every path in `slice` against [`by_its_text`] inside its own bare machine.
fn paths_in_slice(test_name: &str, slice: PathSlice) {
    let (own, whole) = path_trees();
    in_the_kernel(test_name, |by| {
        let mounts = root_of(&whole, |_| 0o700);
        let image = mounts.root();
        let root = by.below(&mounts, &image, "in");
        let mut nodes: BTreeMap<_, _> = [(root.id().nr, String::new())].into();
        for path in own.keys() {
            nodes.insert(by.below(&mounts, &root, path).id().nr, path.clone());
        }
        let folder = by.below(&mounts, &root, slice.from);
        let place = Location {
            root: root.clone(),
            folder,
        };
        let mut asked = 0usize;
        visit_paths(&own, slice, |path| {
            for (path, last) in [path.to_string(), format!("{path}/")]
                .iter()
                .flat_map(|path| PATH_LASTS.map(|last| (path, last)))
            {
                let should = by_its_text(&own, slice.from, path, last);
                let found = by.walk(&mounts, &place, path, last);
                let is = match found {
                    Ok(Found { to, wants, .. }) => {
                        let there = match to {
                            To::There(there) => Some(match nodes.get(&there.place.id().nr) {
                                Some(names) => names.clone(),
                                None => "out of the root".into(),
                            }),
                            To::Free(_) | To::Nothing => None,
                        };
                        Ok((there, wants == Wants::AFolder))
                    }
                    Err(WalkEnd::Refused(why)) => Err(why),
                    Err(why) => panic!("{path}: {why:?}"),
                };
                assert_eq!(is, should, "{path} from /{}, {last:?}", slice.from);
                asked += 1;
            }
        });
        let mut all = 0;
        visit_paths(&own, slice, |_| all += 2 * PATH_LASTS.len());
        assert_eq!(asked, all, "not every path was tried");
    })
}

/// Generates both [`PATH_SLICES`] and one `#[test]` per slice from the same list so no slice can be added or dropped silently.
macro_rules! path_slices {
    ($($(#[$about:meta])* $test:ident: from = $from:literal, prefix = $prefix:literal, first = $first:expr;)+) => {
        const PATH_SLICES: &[PathSlice] = &[
            $(PathSlice { from: $from, prefix: $prefix, first: $first },)+
        ];
        $(
            $(#[$about])*
            #[test]
            #[cfg_attr(miri, ignore = "it takes Miri minutes")]
            fn $test() {
                paths_in_slice(
                    concat!("paths::tests::", stringify!($test)),
                    PathSlice { from: $from, prefix: $prefix, first: $first },
                );
            }
        )+
    };
}

// All paths of up to five of `PATH_NAMES`, split across 8 machines so no single machine approaches `Fake::run`'s
// 110 s limit on a busy host. `every_path_slice_leaves_no_path_out` checks that these slices partition the full set.
path_slices! {
    /// Relative paths from `/` beginning with `FIRST_NAMES[0]`; catches every planted mistake in `mistakes/paths.rs`.
    every_path_leads_where_it_should: from = "", prefix = "", first = FIRST_NAMES[0];
    every_path_from_root_other_names: from = "", prefix = "", first = FIRST_NAMES[1];
    every_absolute_path_from_root: from = "", prefix = "/", first = FIRST_NAMES[0];
    every_absolute_path_from_root_other_names: from = "", prefix = "/", first = FIRST_NAMES[1];
    every_relative_path_from_folder: from = "folder", prefix = "", first = FIRST_NAMES[0];
    every_relative_path_from_folder_other_names: from = "folder", prefix = "", first = FIRST_NAMES[1];
    every_absolute_path_from_folder: from = "folder", prefix = "/", first = FIRST_NAMES[0];
    every_absolute_path_from_folder_other_names: from = "folder", prefix = "/", first = FIRST_NAMES[1];
}

/// Proves that the split tests in [`PATH_SLICES`] cover every path of up to five names from `/` and `/folder`
/// (both relative and absolute) with no omissions and no duplicates.
/// No mistake: it only notices a gap in the list that these tests make themselves.
#[test]
#[cfg_attr(miri, ignore = "it takes Miri minutes")]
fn every_path_slice_leaves_no_path_out() {
    let (own, _) = path_trees();
    let mut expected = BTreeSet::new();
    for from in ["", "folder"] {
        let mut heads = vec![String::new(), "/".into()];
        for parts in 1..=5 {
            let mut longer = Vec::new();
            for (head, name) in heads
                .iter()
                .flat_map(|head| PATH_NAMES.map(|name| (head, name)))
            {
                let path = format!("{head}{name}");
                assert!(
                    expected.insert((from, path.clone())),
                    "duplicate expected path {path} from /{from}"
                );
                let there = by_its_text(&own, from, &path, Last::Follow);
                let is_folder = |path: &String| path.is_empty() || own[path] == Is::Folder;
                if parts < 2 || matches!(there, Ok((Some(there), _)) if is_folder(&there)) {
                    longer.push(format!("{path}/"))
                }
            }
            heads = longer;
        }
    }
    let mut covered = BTreeSet::new();
    let mut slice_total = 0usize;
    for &slice in PATH_SLICES {
        visit_paths(&own, slice, |path| {
            slice_total += 1;
            assert!(
                covered.insert((slice.from, path.to_string())),
                "overlapping path {path} from /{} across PATH_SLICES",
                slice.from
            );
        });
    }
    assert_eq!(covered.len(), slice_total);
    assert_eq!(
        covered,
        expected,
        "PATH_SLICES ({} paths) does not match full set ({} paths)",
        covered.len(),
        expected.len()
    );
    let asked = covered.len() * 2 * PATH_LASTS.len();
    assert!(asked > 100_000, "only {asked} were asked");
}
/// What is there, once a call wants it to be there.
#[test]
fn a_slash_wants_a_folder() {
    let tree = [
        ("file", Is::File),
        ("folder", Is::Folder),
        ("link", Is::Link("folder")),
    ];
    let tree: Tree = tree.map(|(path, is)| (path.to_string(), is)).into();
    in_the_kernel("paths::tests::a_slash_wants_a_folder", |by| {
        let mounts = root_of(&tree, |_| 0);
        let root = mounts.root();
        let place = Location {
            folder: root.clone(),
            root,
        };
        let rows = [
            ("file", Last::Follow, Ok(Kind::File)),
            ("file/", Last::Follow, Err(Errno::ENOTDIR)),
            ("folder/", Last::Follow, Ok(Kind::Folder)),
            ("link", Last::Itself, Ok(Kind::Link)),
            ("link/", Last::Itself, Ok(Kind::Folder)),
            ("nothing", Last::Follow, Err(Errno::ENOENT)),
            ("nothing/", Last::Follow, Err(Errno::ENOENT)),
        ];
        for (path, last, should) in rows {
            let found = by
                .walk(&mounts, &place, path, last)
                .expect("the way is there");
            let is = found.there().map(|there| there.attr.kind);
            assert_eq!(is, should, "{path}, {last:?}");
        }
    })
}
/// One inside the other, and one behind the other.
#[test]
fn forty_links() {
    let mut tree: Tree = [("0".to_string(), Is::File), ("here".into(), Is::Link("."))].into();
    for n in 1..=41 {
        let way: &'static str = String::leak(format!("{}", n - 1));
        tree.insert(n.to_string(), Is::Link(way));
    }
    in_the_kernel("paths::tests::forty_links", |by| {
        let mounts = root_of(&tree, |_| 0o700);
        let root = mounts.root();
        let place = Location {
            folder: root.clone(),
            root,
        };
        for (inside, behind) in [(40, 0), (0, 40), (17, 23), (41, 0), (0, 41), (17, 24)] {
            let path = format!("{}{inside}", "here/".repeat(behind));
            let found = by.walk(&mounts, &place, &path, Last::Follow);
            let ends = matches!(found, Err(WalkEnd::Refused(Errno::ELOOP)));
            let all = inside + behind;
            assert_eq!(
                ends,
                all > 40,
                "{inside} links inside each other behind {behind}"
            );
        }
    })
}
/// The longest ways there are. A thread that goes there gives way and hears of a kill, and one with an ordinary path doesn't.
#[test]
#[cfg_attr(miri, ignore = "it takes Miri minutes")]
fn a_long_walk_breathes() {
    let long: &'static str = String::leak(format!("{}.", "./".repeat(2047)));
    let tree: Tree = [
        ("link".to_string(), Is::Link(long)),
        ("usr".into(), Is::Folder),
    ]
    .into();
    in_the_kernel("paths::tests::a_long_walk_breathes", |by| {
        let mounts = root_of(&tree, |_| 0o700);
        let root = mounts.root();
        let place = Location {
            folder: root.clone(),
            root,
        };
        let links = format!("{}.", "link/".repeat(40));
        for (path, names) in [("usr/../usr/..", 4), (long, 2048), (&links, 40 * 2048)] {
            by.steps = 0;
            let found = by.walk(&mounts, &place, path, Last::Follow);
            found.expect("a long way to the root");
            let steps = by.steps;
            assert!(steps >= names, "{names} names in {steps} steps");
            assert!(
                steps <= names + 40 * A_LINK_COSTS + 1,
                "{names} names in {steps} steps"
            );
        }
    })
}
/// A program reads a link behind 80,000 names, and is killed before the first. There is one CPU, so nobody hears of the kill
/// unless the walk gives way.
#[test]
fn a_long_walk_is_killed() {
    /// The program comes here before its `readlink`. Its load has been at the path too.
    const LOADED: u32 = DATA + 2 * PAGE as u32;
    const SOON: u32 = LOADED + PAGE as u32;
    alone("paths::tests::a_long_walk_is_killed", || {
        let long: &'static str = String::leak(format!("{}.", "./".repeat(2047)));
        let tree = [("link", Is::Link(long)), ("end", Is::Link("somewhere"))];
        let tree: Tree = tree.map(|(path, is)| (path.to_string(), is)).into();
        let mut texts = Texts(vec![0; PAGE]);
        let path = texts.at(&format!("{}end", "link/".repeat(40)));
        let steps = [
            call(SYS_GETCWD, [LOADED, 2]),
            call(SYS_READLINK, [path, SOON, 100]),
        ];
        let program = file_with(&steps, &texts.0, 4 * PAGE);
        let program = linux_files(Features::default(), &[File::unnamed(&program)]);
        let mut host = boot_on(1);
        let image = image_of(&tree, |_| 0o700);
        let places = [LOADED, path];
        let news = killed_at(&mut host, image, 1, &program, &places, SOON, "a walk");
        assert_eq!(news, [News::Loaded, News::Ended(KILLED)]);
        stop(host)
    })
}
/// Wherever memory ends, that is ENOMEM.
#[test]
fn no_memory_on_the_way() {
    // Each text takes a page, so no piece of an old one is there for it.
    let long: &'static str = String::leak(format!("{}usr/link", "/".repeat(3000)));
    let tree = [
        ("usr", Is::Folder),
        ("usr/link", Is::Link("..")),
        ("link", Is::Link(long)),
    ];
    let tree: Tree = tree.map(|(path, is)| (path.to_string(), is)).into();
    in_the_kernel("paths::tests::no_memory_on_the_way", |by| {
        let mounts = root_of(&tree, |_| 0o700);
        let root = mounts.root();
        let place = Location {
            folder: root.clone(),
            root,
        };
        let mut nth = 0;
        loop {
            let path = by.path("link/usr");
            let from = place.clone();
            let go = || walk(by, &mounts, from, &path, Last::Follow);
            let (end, refused) = Refuse::Only(nth).during(go);
            own_errands(&mut by.at.lend());
            let is_there = end.as_ref().is_ok_and(|found| found.kind().is_some());
            let hears = matches!(
                end,
                Err(WalkEnd::Refused(Errno::ENOMEM) | WalkEnd::File(FileEnd::NoMemory))
            );
            assert_eq!(
                (is_there, hears),
                (!refused, refused),
                "request {nth} is refused"
            );
            if !refused {
                break;
            }
            nth += 1;
        }
        assert!(nth > 0, "a long text needs a page");
    })
}

/// For each of the nine bits that say who may read, write and run it.
#[test]
#[cfg_attr(miri, ignore = "it takes Miri minutes")]
fn root_may() {
    let both = |mode| {
        [
            (format!("file{mode:o}"), Is::File),
            (format!("folder{mode:o}"), Is::Folder),
        ]
    };
    let tree: Tree = (0..0o1000).flat_map(both).collect();
    let mode = |path: &str| {
        let bits = path.trim_start_matches(char::is_alphabetic);
        u32::from_str_radix(bits, 8).expect("its mode")
    };
    in_the_kernel("paths::tests::root_may", |by| {
        let mounts = root_of(&tree, mode);
        let root = mounts.root();
        for (path, is) in &tree {
            let node = by.below(&mounts, &root, path);
            let attr = node.attr_by(by);
            let attr = attr.expect("it isn't damaged");
            for bits in 0..8 {
                let [read, write, run] = [4, 2, 1].map(|bit| bits & bit != 0);
                let runs = *is == Is::Folder || mode(path) & 0o111 != 0;
                let should = if run && !runs {
                    Err(Errno::EACCES)
                } else {
                    Ok(())
                };
                let is = may(Who::Root, &attr, Wanted { read, write, run });
                assert_eq!(is, should, "{path}: root wants {bits:o}");
            }
        }
    })
}

/// Up to the process's root, and no further.
#[test]
fn the_way_to_a_folder() {
    let tree: Tree = ["a", "a/bc", "a/bc/d"]
        .map(|path| (path.to_string(), Is::Folder))
        .into();
    in_the_kernel("paths::tests::the_way_to_a_folder", |by| {
        let mounts = root_of(&tree, |_| 0o700);
        let image = mounts.root();
        let rows = [
            ("", "", "/"),
            ("", "a", "/a"),
            ("", "a/bc/d", "/a/bc/d"),
            ("a", "", "/"),
            ("a", "bc/d", "/bc/d"),
        ];
        for (root, path, should) in rows {
            let root = by.below(&mounts, &image, root);
            let folder = by.below(&mounts, &root, path);
            let way = way_to(by, &mounts, Location { root, folder }).expect("there is a way");
            assert_eq!(way.escape_ascii().to_string(), format!("{should}\\x00"));
        }
    })
}
/// 4096 bytes with the zero fit, and one more doesn't. Below that nobody climbs all the way up to find it out.
#[test]
#[cfg_attr(miri, ignore = "it takes Miri minutes")]
fn getcwd_stops_climbing() {
    const DEEP: usize = 5000;
    let path = |depth: usize| format!("dd{}", "/d".repeat(depth - 1));
    let tree: Tree = (1..=DEEP).map(|depth| (path(depth), Is::Folder)).collect();
    in_the_kernel("paths::tests::getcwd_stops_climbing", |by| {
        let mounts = root_of(&tree, |_| 0o700);
        let root = mounts.root();
        let mut here = root.clone();
        for depth in 1..=DEEP {
            let name = if depth == 1 { "dd" } else { "d" };
            here = by.below(&mounts, &here, name);
            if ![1, 2046, 2047, 2048, DEEP].contains(&depth) {
                continue;
            }
            by.steps = 0;
            let (root, folder) = (root.clone(), here.clone());
            let way = way_to(by, &mounts, Location { root, folder });
            let long = 2 * depth + 2;
            match way {
                Ok(way) => assert_eq!((way.len(), long <= 4096), (long, true), "{depth} folders"),
                Err(WalkEnd::Refused(Errno::ENAMETOOLONG)) => {
                    assert!(long > 4096, "{depth} folders");
                    assert!(by.steps < 2100, "it climbs {} folders", by.steps)
                }
                Err(why) => panic!("{depth} folders: {why:?}"),
            }
        }
    })
}

/// Every `carrick-files` operation reached by a Linux call must end when a fatal signal
/// (`SIGQUIT`, which leaves a core and is not `SIGKILL`) arrives while the thread waits.
#[cfg(carrick_planted)]
#[test]
fn a_fatal_signal_ends_every_file_wait() {
    use crate::{
        calls::{ENDED, forks},
        exec::tests::both_are_at,
    };
    use carrick_files::later::{Op, hold_next};
    use carrick_ladder::{
        fake_cpu::Step,
        hosted::{ROOM, Slow, launch_linux_in},
    };
    use carrick_wire::bytes_of;

    const CHILD: u32 = 2;
    const SIGQUIT: u32 = 3;
    const DIR_FD: u32 = 3;
    const FILE_FD: u32 = 4;
    alone("paths::tests::a_fatal_signal_ends_every_file_wait", || {
        let mut host = boot_on(2);
        let child_go = DATA + 1024;
        let parent_go = DATA + 1032;
        let status = DATA + 1040;
        let empty_list = DATA + 1048;
        let buf = DATA + 2048;
        let mut texts = Texts::default();
        let dir = texts.at("/dir");
        let file = texts.at("/dir/file");
        let link = texts.at("/dir/link");
        let dotdot = texts.at("..");
        let rows = [
            ("fstat -> Attr", Op::Attr, call(SYS_FSTAT, [FILE_FD, buf])),
            ("open -> Lookup", Op::Lookup, call(SYS_OPEN, [file, 0])),
            ("getcwd -> Called", Op::Called, call(SYS_GETCWD, [buf, 256])),
            ("open .. -> Parent", Op::Parent, call(SYS_OPEN, [dotdot, 0])),
            (
                "getdents64 -> Parent under PositionL",
                Op::Parent,
                call(SYS_GETDENTS64, [DIR_FD, buf, 512]),
            ),
            (
                "getdents64 -> List under PositionL",
                Op::List,
                call(SYS_GETDENTS64, [DIR_FD, buf, 512]),
            ),
            ("read -> Read", Op::Read, call(SYS_READ, [FILE_FD, buf, 11])),
            (
                "execve -> LookAt",
                Op::LookAt,
                call(SYS_EXECVE, [file, empty_list, empty_list]),
            ),
            (
                "statfs -> WholeTree",
                Op::WholeTree,
                call(SYS_STATFS, [file, buf]),
            ),
            (
                "fstatfs -> WholeTree",
                Op::WholeTree,
                call(SYS_FSTATFS, [DIR_FD, buf]),
            ),
            (
                "readlink -> Target",
                Op::Target,
                call(SYS_READLINK, [link, buf, 64]),
            ),
            (
                "open symlink -> Target",
                Op::Target,
                call(SYS_OPEN, [link, 0]),
            ),
        ];
        for (job, (what, op, child_step)) in (1u32..).zip(rows) {
            let parent = [
                Step::Load(parent_go.into()),
                call(SYS_KILL, [CHILD, SIGQUIT]),
                call(SYS_WAIT4, [CHILD, status, 0, 0]),
                call(SYS_WRITE, [1, status, 4]),
            ];
            let both = forks(&[Step::Load(child_go.into()), child_step], &parent);
            let setup = [
                call(SYS_OPEN, [dir, 0]),
                call(SYS_OPEN, [file, 0]),
                call(SYS_CHDIR, [dir]),
            ];
            let steps = [&setup[..], &both[..]].concat();
            let program = file_with(&steps, &texts.0, 2 * PAGE);
            let program = linux_files(Features::default(), &[File::unnamed(&program)]);
            let mut packer = Packer::new();
            let about = About {
                user: Uid(0),
                group: Gid(0),
                mode: Mode(0o755),
                modified: WallTime(0),
            };
            let path = |p: &str| TreePath::new(p).expect("path");
            packer.folder(&path("/dir"), about).expect("new");
            packer
                .file(
                    &path("/dir/file"),
                    about,
                    Contents::Here(b"hello world".to_vec()),
                )
                .expect("new");
            packer
                .link(&path("/dir/link"), about, b"file")
                .expect("new");
            host.hold(child_go.into());
            host.hold(parent_go.into());
            let mut slow = Slow::new(ROOM);
            launch_linux_in(&mut host, packer, job, [0, 1, 0], &program);
            slow.serve(&mut host, |_, _| ());
            both_are_at(&host, [child_go, parent_go]);
            let hold = hold_next(op);
            host.let_go(child_go.into());
            slow.serve(&mut host, |_, _| ());
            assert!(hold.arrived(), "{what}: never reached {op:?}");
            host.let_go(parent_go.into());
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(job, ENDED)),
                "{what}: SIGQUIT did not end the wait"
            );
            assert_eq!(slow.closed[0], bytes_of(&SIGQUIT), "{what}: child status");
        }
        stop(host)
    })
}

/// Waiting for a page of an object must follow the same rule as waiting on a file: a fatal signal
/// (`SIGQUIT`) ends the wait cleanly (whether triggered by a user page fault or a kernel `Transfer`),
/// while a caught signal (`SIGUSR1`) leaves the wait running and runs its handler on the way out.
#[cfg(carrick_planted)]
#[test]
fn a_fatal_signal_ends_a_page_wait() {
    use crate::{
        calls::{ENDED, forks, maps, with_handler},
        exec::tests::both_are_at,
    };
    use carrick_ladder::{
        fake_cpu::Step,
        hosted::{ROOM, Slow, launch_linux_in},
    };
    use carrick_mem::later::hold_next_page;
    use carrick_wire::bytes_of;

    const CHILD: u32 = 2;
    const SIGQUIT: u32 = 3;
    const SIGUSR1: u32 = 10;
    const SIGTERM: u32 = 15;
    const DIR_FD: u32 = 3;
    const FILE_FD: u32 = 4;
    const READ: u32 = 1;
    const WRITE: u32 = 2;
    const PRIVATE: u32 = 2;
    const FIXED: u32 = 0x10;
    const FREE: u32 = 0x1000_0000;
    alone("paths::tests::a_fatal_signal_ends_a_page_wait", || {
        let mut host = boot_on(2);
        let action_at = DATA + 512;
        let handled_at = DATA + 600;
        let child_go = DATA + 1024;
        let parent_go = DATA + 1032;
        let status = DATA + 1040;
        let dir_buf = DATA + 2048;
        let mut texts = Texts::default();
        let dir = texts.at("/dir");
        let file = texts.at("/dir/file");
        let make_image = || {
            let mut packer = Packer::new();
            let about = About {
                user: Uid(0),
                group: Gid(0),
                mode: Mode(0o755),
                modified: WallTime(0),
            };
            packer
                .folder(&TreePath::new("/dir").expect("path"), about)
                .expect("new");
            packer
                .file(
                    &TreePath::new("/dir/file").expect("path"),
                    about,
                    Contents::Here(b"hello world".to_vec()),
                )
                .expect("new");
            packer
        };
        let fatal_rows = [
            (
                "control: user fault + SIGTERM",
                SIGTERM,
                Step::Load(FREE.into()),
                false,
            ),
            (
                "user fault + SIGQUIT",
                SIGQUIT,
                Step::Load(FREE.into()),
                false,
            ),
            (
                "kernel transfer + SIGQUIT",
                SIGQUIT,
                call(SYS_WRITE, [1, FREE, 11]),
                false,
            ),
            (
                "getdents64 into file mmap (PositionL) + SIGQUIT",
                SIGQUIT,
                call(SYS_GETDENTS64, [DIR_FD, FREE, 512]),
                true,
            ),
        ];
        for (job, (what, sig, touch, check_shared_dir)) in (1u32..).zip(fatal_rows) {
            let mut parent = vec![
                Step::Load(parent_go.into()),
                call(SYS_KILL, [CHILD, sig]),
                call(SYS_WAIT4, [CHILD, status, 0, 0]),
                call(SYS_WRITE, [1, status, 4]),
            ];
            if check_shared_dir {
                // Verify the child released PositionL on DIR_FD so the parent sharing the open
                // folder descriptor does not hang waiting for the folder's turn.
                parent.push(call(SYS_GETDENTS64, [DIR_FD, dir_buf, 512]));
            }
            let child = [
                maps(FREE, PAGE as u32, READ | WRITE, PRIVATE | FIXED, FILE_FD, 0),
                Step::Load(child_go.into()),
                touch,
            ];
            let both = forks(&child, &parent);
            let setup = [call(SYS_OPEN, [dir, 0]), call(SYS_OPEN, [file, 0])];
            let steps = [&setup[..], &both[..]].concat();
            let program = file_with(&steps, &texts.0, 2 * PAGE);
            let program = linux_files(Features::default(), &[File::unnamed(&program)]);
            host.hold(child_go.into());
            host.hold(parent_go.into());
            let mut slow = Slow::new(ROOM);
            launch_linux_in(&mut host, make_image(), job, [0, 1, 0], &program);
            slow.serve(&mut host, |_, _| ());
            both_are_at(&host, [child_go, parent_go]);
            let hold = hold_next_page();
            host.let_go(child_go.into());
            slow.serve(&mut host, |_, _| ());
            assert!(hold.arrived(), "{what}: never reached wait_for_page");
            host.let_go(parent_go.into());
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(job, ENDED)),
                "{what}: signal did not end the wait"
            );
            assert_eq!(slow.closed[0], bytes_of(&sig), "{what}: child status");
        }
        let caught_rows = [
            (
                "user fault beside handler",
                vec![
                    Step::Load(FREE.into()),
                    call(SYS_WRITE, [1, FREE, 11]),
                    call(SYS_WRITE, [1, handled_at, 8]),
                ],
            ),
            (
                "kernel transfer beside handler",
                vec![
                    call(SYS_WRITE, [1, FREE, 11]),
                    call(SYS_WRITE, [1, handled_at, 8]),
                ],
            ),
        ];
        for (job, (what, after)) in (10u32..).zip(caught_rows) {
            let parent = [
                Step::Load(parent_go.into()),
                call(SYS_KILL, [CHILD, SIGUSR1]),
                call(SYS_WAIT4, [CHILD, status, 0, 0]),
                call(SYS_WRITE, [1, status, 4]),
            ];
            let mut child = vec![
                maps(FREE, PAGE as u32, READ, PRIVATE | FIXED, FILE_FD, 0),
                Step::Load(child_go.into()),
            ];
            child.extend(after);
            let setup = [call(SYS_OPEN, [dir, 0]), call(SYS_OPEN, [file, 0])];
            let body = [&setup[..], &forks(&child, &parent)[..]].concat();
            let steps = with_handler(SIGUSR1, action_at, handled_at, &body);
            let program = file_with(&steps, &texts.0, 2 * PAGE);
            let program = linux_files(Features::default(), &[File::unnamed(&program)]);
            host.hold(child_go.into());
            host.hold(parent_go.into());
            let mut slow = Slow::new(ROOM);
            launch_linux_in(&mut host, make_image(), job, [0, 1, 0], &program);
            slow.serve(&mut host, |_, _| ());
            both_are_at(&host, [child_go, parent_go]);
            let hold = hold_next_page();
            host.let_go(child_go.into());
            slow.serve(&mut host, |_, _| ());
            assert!(hold.arrived(), "{what}: never reached wait_for_page");
            host.let_go(parent_go.into());
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(job, ENDED)),
                "{what}: caught signal left the program stuck"
            );
            let out: Vec<u8> = slow.closed.iter().flatten().copied().collect();
            let want = [b"hello world".as_slice(), bytes_of(&1u64), bytes_of(&0u32)].concat();
            assert_eq!(out, want, "{what}: output and handler");
        }
        stop(host)
    })
}

/// How long walking a 10-name path takes with 1 mount and with 15 mounts in the table.
/// `cargo test --release --locked -p carrick-guest-linux --lib how_long_a_ten_name_walk_takes -- --ignored --nocapture`
#[test]
#[ignore = "it only measures"]
fn how_long_a_ten_name_walk_takes() {
    const OFTEN: usize = 50_000;
    let mut tree = Tree::new();
    let mut prefix = String::new();
    for i in 1..=9 {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(&format!("d{i}"));
        tree.insert(prefix.clone(), Is::Folder);
    }
    tree.insert(format!("{prefix}/file"), Is::File);
    for i in 0..14 {
        tree.insert(format!("m{i}"), Is::Folder);
    }
    let img = Image::of(image_of(&tree, |_| 0o755)).expect("image");
    let other_img = Image::of(image_of(&Tree::new(), |_| 0o755)).expect("other");
    let setup = Setup {
        cpus: 1,
        ram: 32 << 20,
        drain: own_errands,
    };
    Fake::run(setup, |_, at, me| {
        let by = &mut By { at, me, steps: 0 };
        let root_node = crate::node::Node::root_of(FakeCpu::image(img.file())).expect("good image");
        let other_root =
            crate::node::Node::root_of(FakeCpu::image(other_img.file())).expect("good other");
        let path = by.path("/d1/d2/d3/d4/d5/d6/d7/d8/d9/file");

        let one = Mounts::new(root_node.clone(), Writable::No);
        let loc_one = Location {
            root: one.root(),
            folder: one.root(),
        };
        let mut fifteen = Mounts::new(root_node, Writable::No);
        let root_place = fifteen.root();
        for i in 0..14 {
            let name_str = format!("m{i}");
            let name = Name::new(name_str.as_bytes()).expect("name");
            fifteen
                .mount(
                    by.at,
                    root_place.clone(),
                    name,
                    None,
                    other_root.clone(),
                    (Writable::No, FileSystemKind::Image),
                )
                .expect("mount");
        }
        let loc_fifteen = Location {
            root: fifteen.root(),
            folder: fifteen.root(),
        };

        // Warm up.
        for _ in 0..1_000 {
            let found = walk(by, &one, loc_one.clone(), &path, Last::Follow).expect("walk");
            assert!(found.there().is_ok());
        }

        let start = std::time::Instant::now();
        for _ in 0..OFTEN {
            let found = walk(by, &one, loc_one.clone(), &path, Last::Follow).expect("walk");
            std::hint::black_box(found);
        }
        let ns_one = start.elapsed().as_nanos() as f64 / OFTEN as f64;

        let start = std::time::Instant::now();
        for _ in 0..OFTEN {
            let found = walk(by, &fifteen, loc_fifteen.clone(), &path, Last::Follow).expect("walk");
            std::hint::black_box(found);
        }
        let ns_fifteen = start.elapsed().as_nanos() as f64 / OFTEN as f64;

        std::println!("1a_1mount_ns={ns_one:.2} 1a_15mounts_ns={ns_fifteen:.2}");
    });
}

/// Paths across mounts: outer, inner, `..`, `O_NOFOLLOW`, relative symlinks, and self-mounted image.
#[test]
fn a_walk_crosses_mounts() {
    fn tree(all: &[(&str, Is)]) -> Tree {
        all.iter().map(|(p, is)| (p.to_string(), *is)).collect()
    }
    let outer = tree(&[
        ("sub", Is::Folder),
        ("sub/hidden", Is::File),
        ("dir", Is::Folder),
        ("dir/b", Is::Folder),
        ("f", Is::File),
        ("tosub", Is::Link("sub/")),
        ("abs", Is::Link("/sub/d/../in")),
    ]);
    let inner = tree(&[
        ("in", Is::File),
        ("d", Is::Folder),
        ("d/up", Is::Link("../../dir/b")),
        ("rootlink", Is::Link("/dir")),
        ("loop", Is::Link("../sub/loop")),
        ("back", Is::Link("..")),
    ]);
    in_the_kernel("paths::tests::a_walk_crosses_mounts", |by| {
        for itself in [false, true] {
            // The second round mounts the outer image on its own folder: the same numbers in two places.
            let mut mounts = root_of(&outer, |_| 0o700);
            let root = mounts.root();
            let on = if itself {
                root.node()
            } else {
                root_of(&inner, |_| 0o700).root().node()
            };
            let name = Name::new(b"sub").unwrap();
            mounts
                .mount(
                    by.at,
                    root.clone(),
                    name,
                    None,
                    on,
                    (Writable::Yes, FileSystemKind::Image),
                )
                .unwrap();
            let start = Location {
                root: root.clone(),
                folder: root.clone(),
            };
            let mut ask = |from: &Location<Fake>, path: &str| {
                let path = by.path(path);
                let found = walk(by, &mounts, from.clone(), &path, Last::Follow);
                own_errands(&mut by.at.lend());
                match found.and_then(|f| {
                    let w = f.writable;
                    f.there().map(|t| (t, w)).map_err(Into::into)
                }) {
                    Err(WalkEnd::Refused(e)) => format!("{e:?}"),
                    Err(_) => "other".into(),
                    Ok((t, w)) if t.attr.kind == Kind::Folder => {
                        let l = Location {
                            root: from.root.clone(),
                            folder: t.place,
                        };
                        let way = way_to(by, &mounts, l).expect("way");
                        format!("{} {w:?}", way.escape_ascii())
                    }
                    Ok((t, w)) => format!("{:?} {w:?}", t.attr.kind),
                }
            };
            let rows: &[(&str, &str)] = if itself {
                &[
                    ("sub", "/sub\\x00 Yes"),
                    ("sub/..", "/\\x00 No"),
                    ("sub/../..", "/\\x00 No"),
                    ("sub/dir/b/../../..", "/\\x00 No"),
                    ("sub/dir/b", "/sub/dir/b\\x00 Yes"),
                    ("sub/sub", "/sub/sub\\x00 Yes"),
                    ("sub/sub/hidden", "File Yes"),
                    ("sub/sub/../..", "/\\x00 No"),
                ]
            } else {
                &[
                    ("sub", "/sub\\x00 Yes"),
                    ("sub/", "/sub\\x00 Yes"),
                    ("sub/..", "/\\x00 No"),
                    ("sub/hidden", "Errno(2)"),
                    ("sub/hidden/x", "Errno(2)"),
                    ("sub/in/", "Errno(20)"),
                    ("sub/in/..", "Errno(20)"),
                    ("sub/in", "File Yes"),
                    ("f/sub", "Errno(20)"),
                    ("tosub/d", "/sub/d\\x00 Yes"),
                    ("abs", "File Yes"),
                    ("sub/d/up", "/dir/b\\x00 No"),
                    ("sub/d/up/../..", "/\\x00 No"),
                    ("sub/rootlink/b", "/dir/b\\x00 No"),
                    ("sub/loop", "Errno(40)"),
                    ("sub/back/dir", "/dir\\x00 No"),
                    ("dir/sub", "Errno(2)"),
                    ("sub/d/../../../..", "/\\x00 No"),
                    ("sub/sub", "Errno(2)"),
                ]
            };
            for (path, should) in rows {
                let is = ask(&start, path);
                assert_eq!(
                    &is,
                    &should.replace("\\\\", "\\"),
                    "{path}, itself {itself}"
                );
            }
        }
    })
}

/// Before the walk asks its trees for the time `after`, something else happens.
struct Meanwhile<'x, 'a, 'b, 'c> {
    by: &'x mut By<'a, 'b, 'c>,
    after: usize,
    does: &'x mut dyn FnMut(&mut At<'_, Top>, &Current<'_, Fake>),
}
impl Loader<Fake> for Meanwhile<'_, '_, '_, '_> {
    fn with<R>(&mut self, what: impl FnOnce(&mut At<'_, Top>, &Current<'_, Fake>) -> R) -> R {
        self.by.with(what)
    }
    fn with_a_clock<R>(
        &mut self,
        what: impl FnOnce(&mut At<'_, Top>, &dyn Fn() -> WallTime) -> R,
    ) -> R {
        self.by.with_a_clock(what)
    }
    fn file_wait<T>(
        &mut self,
        once: impl FnMut(&mut At<'_, Top>, &carrick_files::Asker<'_, Fake>, Until) -> Result<T, FileEnd>,
    ) -> Result<T, FileEnd> {
        if self.after == 0 {
            (self.does)(self.by.at, self.by.me)
        }
        self.after = self.after.wrapping_sub(1);
        self.by.file_wait(once)
    }
    fn step(&mut self) -> Result<(), Killed> {
        self.by.step()
    }
}
/// A program walks to a file of its container's root, or through a folder there, and somebody removes that between two steps: between any two. The walk finds
/// what was there, or nothing, and never says that there is no such process.
#[test]
fn a_name_goes_while_somebody_walks() {
    use carrick_files::{Asker, Layers, NewLayer, Stamps, TreeId};
    use carrick_kernel::Secret;
    use carrick_mem::Tally;
    static LAYERS: Layers<Fake> = Layers::new();
    let mut tree = Tree::new();
    tree.insert("d".into(), Is::Folder);
    tree.insert("d/file".into(), Is::File);
    tree.insert("d/empty".into(), Is::Folder);
    in_the_kernel("paths::tests::a_name_goes_while_somebody_walks", |by| {
        let image = Image::of(image_of(&tree, |_| 0o755)).expect("room for a small file");
        let image = carrick_files::Node::root_of(FakeCpu::image(image.file()));
        let image = image.expect("a good image");
        for (goes, path) in [
            ("file", "/d/file"),
            ("empty", "/d/empty"),
            ("empty", "/d/empty/"),
            ("empty", "/d/empty/."),
            ("empty", "/d/empty/.."),
            ("empty", "/d/empty/nobody"),
        ] {
            let mut ends = [0, 0];
            for after in 0.. {
                let new = NewLayer {
                    id: TreeId::new(9600),
                    by: Tally::new(by.at).expect("there is memory"),
                    secret: Secret::new([1, 2]),
                };
                let root = LAYERS.over(by.at, &image, new);
                let root = root.expect("nobody changes an image");
                let (asker, d) = (Asker::nobody(by.me), Name::new(b"d").expect("a name"));
                let folder = root.lookup(by.at, &asker, d, Until::default());
                let folder = folder.expect("it isn't damaged").expect("it's there");
                let root = crate::node::Node::from_raw(root);
                let mounts = Mounts::new(root, Writable::Yes);
                let root = mounts.root();
                let from = Location {
                    root: root.clone(),
                    folder: root,
                };
                let path = &by.path(path);
                let mut has_gone = false;
                let does = &mut |at: &mut At<'_, Top>, me: &Current<'_, Fake>| {
                    let what = (
                        Some(Name::new(goes.as_bytes()).expect("a name")),
                        Stamps::default(),
                    );
                    let (asker, until) = (&Asker::nobody(me), Until::default());
                    let done = folder.remove(at, asker, what, until, &mut |_, _| Ok(()));
                    done.expect("it's there, and empty");
                    has_gone = true
                };
                let meanwhile = &mut Meanwhile { by, after, does };
                let end = walk(meanwhile, &mounts, from, path, Last::Follow);
                let found = match &end {
                    Ok(found) => matches!(found.to, super::To::There(_)),
                    Err(WalkEnd::Refused(Errno::ENOENT)) => false,
                    Err(why) => panic!("it has gone, and the walk says {why:?}"),
                };
                drop((end, mounts, folder));
                own_errands(&mut by.at.lend());
                if !has_gone {
                    break;
                }
                ends[usize::from(found)] += 1
            }
            assert!(ends[0] > 0, "{goes} never goes before the walk is there")
        }
    })
}

/// Condition (2) & (4) of #5439: a small made-up tree whose folder can go away.
/// `paths::walk` asks `MadeUp::alive` in each folder it looks into (for `..`, `../other`,
/// and missing names) and at the end (for `.`), returning `FileEnd::Gone` (`ESRCH`).
#[test]
fn a_gone_made_up_folder_refuses_every_walk() {
    carrick_ladder::alone::alone(
        "paths::tests::a_gone_made_up_folder_refuses_every_walk",
        || {
            use carrick_files::{
                AsTree, Asker, Attr, FileEnd, FileId, Key, Kind, MadeUp, Mark, More, NameBuf,
                Node as RawNode, OwnerBytes, Portion, RowNr, Times, Tree as AnyTree, TreeId,
                WallTime,
            };
            use carrick_linux_abi::{Device, Gid, Mode, Owner, Uid};
            use carrick_mem::{Array, Pool, Pooled, Ref, as_dyn};
            use carrick_sync::{ChangeL, Drain};
            use core::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};

            struct Vanishing {
                alive: AtomicBool,
                last_asks: AtomicU8,
            }
            impl Pooled for Vanishing {
                fn last(&mut self, _: &mut At<'_, Drain>) {}
            }
            const ROOT: RowNr = RowNr::new(0);
            const SUB: RowNr = RowNr::new(1);
            const LEAF: RowNr = RowNr::new(2);
            impl MadeUp<Fake> for Vanishing {
                fn id(&self, key: Key) -> FileId {
                    FileId {
                        tree: TreeId::new(0x2_0000),
                        nr: u64::from(key.row.get()) + 1,
                    }
                }
                fn attr(
                    &self,
                    _: &mut At<'_, Drain>,
                    _: &Asker<'_, Fake>,
                    key: Key,
                ) -> Result<Attr, FileEnd> {
                    let (kind, mode) = match key.row {
                        LEAF => (Kind::File, Mode(0o100_444)),
                        _ => (Kind::Folder, Mode(0o040_555)),
                    };
                    let owner = Owner::new(Device::NONE, Uid(0), Gid(0), mode);
                    Ok(Attr {
                        id: self.id(key),
                        kind,
                        size: 0,
                        links: if kind == Kind::Folder { 2 } else { 1 },
                        times: Times::all(WallTime(1)),
                        runnable: kind == Kind::Folder,
                        owner: OwnerBytes::of(&owner),
                    })
                }
                fn alive(
                    &self,
                    _: &mut At<'_, Drain>,
                    _: &Asker<'_, Fake>,
                    key: Key,
                    asks: carrick_files::Asks,
                ) -> Result<(), FileEnd> {
                    let tag = match asks {
                        carrick_files::Asks::Stands => 1,
                        carrick_files::Asks::Named => 2,
                        carrick_files::Asks::Used => 3,
                    };
                    self.last_asks.store(tag, Relaxed);
                    if key.row == ROOT || self.alive.load(Relaxed) {
                        Ok(())
                    } else {
                        Err(FileEnd::Gone)
                    }
                }
                fn above(
                    &self,
                    _: &mut At<'_, Drain>,
                    _: &Asker<'_, Fake>,
                    key: Key,
                    name: &mut NameBuf,
                ) -> Result<Option<Key>, FileEnd> {
                    match key.row {
                        ROOT => Ok(None),
                        SUB => {
                            let _ = name.set(b"sub");
                            Ok(Some(Key::row(ROOT)))
                        }
                        _ => Err(FileEnd::OtherKind),
                    }
                }
                fn find(
                    &self,
                    _: &mut At<'_, Drain>,
                    _: &Asker<'_, Fake>,
                    key: Key,
                    name: Name<'_>,
                ) -> Result<Option<Key>, FileEnd> {
                    match (key.row, name.bytes()) {
                        (ROOT, b"sub") => Ok(Some(Key::row(SUB))),
                        (SUB, b"leaf") => Ok(Some(Key::row(LEAF))),
                        (ROOT | SUB, _) => Ok(None),
                        _ => Err(FileEnd::OtherKind),
                    }
                }
                fn list(
                    &self,
                    _: &mut At<'_, Drain>,
                    _: &Asker<'_, Fake>,
                    _: Key,
                    _: Mark,
                    _: &mut Portion,
                ) -> Result<More, FileEnd> {
                    Ok(More::No)
                }
                fn text(
                    &self,
                    _: &mut At<'_, ChangeL>,
                    _: &Asker<'_, Fake>,
                    _: Key,
                    _: Mark,
                    _: &mut Array<u8, Fake>,
                ) -> Result<More, FileEnd> {
                    Ok(More::No)
                }
            }

            let mut outer = Tree::new();
            outer.insert("m".into(), Is::Folder);
            outer.insert("other".into(), Is::File);
            let img = Image::of(image_of(&outer, |_| 0o755)).expect("image");
            static POOL: Pool<AsTree<Vanishing>> = Pool::new::<Fake>();
            let setup = Setup {
                cpus: 1,
                ram: 16 << 20,
                drain: own_errands,
            };
            Fake::run(setup, |_, at, me| {
                let by = &mut By { at, me, steps: 0 };
                let root_node =
                    crate::node::Node::root_of(FakeCpu::image(img.file())).expect("root");
                let mut mounts = Mounts::new(root_node, Writable::No);
                let root = mounts.root();
                let tree = Ref::new(
                    by.at,
                    &POOL,
                    AsTree(Vanishing {
                        alive: AtomicBool::new(true),
                        last_asks: AtomicU8::new(0),
                    }),
                )
                .expect("tree");
                let mounted = crate::node::Node::from_raw(RawNode::of(
                    as_dyn!(tree.clone(), dyn AnyTree<Fake>),
                    Key::row(ROOT),
                ));
                let m = Name::new(b"m").expect("m");
                mounts
                    .mount(
                        by.at,
                        root.clone(),
                        m,
                        None,
                        mounted,
                        (Writable::Yes, FileSystemKind::Proc),
                    )
                    .expect("mount");

                // Walk into /m/sub while alive.
                let sub_path = by.path("/m/sub");
                let sub = walk(
                    by,
                    &mounts,
                    Location {
                        root: root.clone(),
                        folder: root.clone(),
                    },
                    &sub_path,
                    Last::Follow,
                )
                .expect("alive /m/sub")
                .there()
                .expect("there")
                .place;

                let loc = Location {
                    root: root.clone(),
                    folder: sub,
                };
                for p in [".", "leaf", "..", "../sub"] {
                    let path = by.path(p);
                    assert!(
                        walk(by, &mounts, loc.clone(), &path, Last::Follow).is_ok(),
                        "alive folder must allow walking {p:?}"
                    );
                }

                // `walk` must ask `Asks::Stands` (1), and `way_to` (`getcwd`) must ask `Asks::Named` (2).
                tree.last_asks.store(0, Relaxed);
                let dot = by.path(".");
                assert!(walk(by, &mounts, loc.clone(), &dot, Last::Follow).is_ok());
                assert_eq!(
                    tree.last_asks.load(Relaxed),
                    1,
                    "walk must ask Asks::Stands"
                );
                tree.last_asks.store(0, Relaxed);
                assert!(way_to(by, &mounts, loc.clone()).is_ok());
                assert_eq!(
                    tree.last_asks.load(Relaxed),
                    2,
                    "way_to must ask Asks::Named"
                );

                // Now /m/sub vanishes: every walk from it must fail with FileEnd::Gone (ESRCH).
                tree.alive.store(false, Relaxed);
                for p in [".", "./", "leaf", "nothing", "..", "../sub", "../../other"] {
                    let path = by.path(p);
                    let res = walk(by, &mounts, loc.clone(), &path, Last::Follow).err();
                    assert!(
                        matches!(res, Some(WalkEnd::File(FileEnd::Gone))),
                        "gone folder must refuse {p:?} with FileEnd::Gone, got {res:?}"
                    );
                }
            });
        },
    );
}

#[test]
fn walk_way_records_too_long_without_failing() {
    const DEEP: usize = 2050;
    let folder = |depth: usize| format!("dd{}", "/d".repeat(depth - 1));
    let mut tree: Tree = (1..=DEEP)
        .map(|depth| (folder(depth), Is::Folder))
        .collect();
    // Depth 2046: folder path is 4093 bytes (4094 with NUL), so adding "/prog" crosses 4096 in build_way.
    tree.insert(format!("{}/prog", folder(2046)), Is::File);
    // Depth 2050: folder path itself exceeds 4096 in way_to.
    tree.insert(format!("{}/prog", folder(DEEP)), Is::File);
    in_the_kernel(
        "paths::tests::walk_way_records_too_long_without_failing",
        |by| {
            let mounts = root_of(&tree, |_| 0o755);
            let root = mounts.root();
            let mut here = root.clone();
            for depth in 1..=DEEP {
                let name = if depth == 1 { "dd" } else { "d" };
                here = by.below(&mounts, &here, name);
                if depth != 2046 && depth != DEEP {
                    continue;
                }
                let loc = Location {
                    root: root.clone(),
                    folder: here.clone(),
                };
                let rel = by.path("./prog");
                let mut exe = None;
                let got = walk_way(by, &mounts, loc, &rel, Last::Follow, &mut exe);
                let found = got.expect("walk_way must succeed on >4096 byte path");
                assert!(
                    found.kind().is_some(),
                    "file at depth {depth} must be found"
                );
                assert!(
                    matches!(exe, Some(crate::about::ExePath::TooLong)),
                    "depth {depth} must record ExePath::TooLong"
                );
            }
        },
    );
}
