//! A tree becomes one packed file, and comes back from it as it was.
mod reader;

use carrick_linux::{
    About, Contents, Device, Gid, Image, Mode, PackError, Packer, Special, TreePath, Uid, WallTime,
};
use carrick_wire::image::{NodeNr, PAGE, PackedHead, VERSION, What};
use reader::{Found, Inside, Packed};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, PermissionsExt, symlink},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering::Relaxed},
    time::{Duration, SystemTime},
};

/// A folder of the host that goes when the test ends.
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Scratch {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "carrick-pack-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Scratch(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

fn tree(image: &Image) -> BTreeMap<Vec<u8>, Found> {
    reader::tree(&Packed::of(image.file())).unwrap()
}
/// Where carrick has files of its own, or folders if there are none.
const OURS: [&str; 9] = [
    "/dev",
    "/dev/null",
    "/etc",
    "/etc/hostname",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/proc",
    "/sys",
    "/tmp",
];
fn without_ours(mut tree: BTreeMap<Vec<u8>, Found>) -> BTreeMap<Vec<u8>, Found> {
    for path in OURS {
        assert!(tree.remove(path.as_bytes()).is_some(), "{path} isn't there");
    }
    tree
}

fn at(path: &str) -> TreePath {
    TreePath::new(path).unwrap()
}
const ABOUT: About = About {
    user: Uid(7),
    group: Gid(8),
    mode: Mode(0o640),
    modified: WallTime(-3),
};
fn here(text: &str) -> Contents<'static> {
    Contents::Here(text.into())
}

/// What the host itself says about a folder. A file is known by its device and its number there.
fn as_the_host_says(top: &Path) -> BTreeMap<Vec<u8>, (Found, (u64, u64))> {
    let mut all = BTreeMap::new();
    let mut paths = vec![top.to_owned()];
    while let Some(path) = paths.pop() {
        let is = path.symlink_metadata().unwrap();
        let kind = is.file_type();
        let (what, mode) = if kind.is_dir() {
            paths.extend(
                fs::read_dir(&path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
            (Inside::Folder, is.mode() & 0o1777 | 0o40000)
        } else if kind.is_symlink() {
            let way = path.read_link().unwrap().into_os_string().into_vec();
            (Inside::Link(way), 0o120777)
        } else {
            let bytes = fs::read(&path).unwrap();
            (Inside::File(bytes), is.mode() & 0o777 | 0o100000)
        };
        let links = if kind.is_dir() {
            let folders = fs::read_dir(&path).unwrap();
            let is_folder = |entry: &fs::DirEntry| entry.file_type().unwrap().is_dir();
            2 + folders.map(Result::unwrap).filter(is_folder).count() as u32
        } else {
            is.nlink() as u32
        };
        let found = Found {
            nr: 0,
            links,
            runnable: kind.is_file() && is.mode() & 0o111 != 0,
            modified: is.mtime() * 1_000_000_000 + is.mtime_nsec(),
            mode,
            owner: (0, 0),
            is: 0,
            what,
        };
        let inside = path.strip_prefix(top).unwrap().as_os_str().as_bytes();
        all.insert([b"/", inside].concat(), (found, (is.dev(), is.ino())));
    }
    all
}

/// Files with sizes on each side of a page, some deep folders, links, and an odd name. That one isn't text where the host
/// takes such a name. A Mac refuses it, and may take an accent off its letter, but not this stroke.
/// [`a_name_needs_no_text`] is for all hosts.
#[expect(clippy::disallowed_methods, reason = "nobody runs what is in there")]
fn some_folder() -> Scratch {
    let top = Scratch::new();
    let odd = match cfg!(target_os = "macos") {
        true => "\n ø".as_bytes(),
        false => b"\xff\n \xc3",
    };
    let odd = std::ffi::OsStr::from_bytes(odd);
    for (i, size) in [0, 1, 4095, 4096, 4097, 3 * 4096 + 17]
        .into_iter()
        .enumerate()
    {
        let folder = top.join(["a", "a/b", "z", "z/y/x"][i % 4]);
        fs::create_dir_all(&folder).unwrap();
        let bytes: Vec<_> = (0..size).map(|n: usize| (n * 7 + i) as u8 | 1).collect();
        let file = folder.join(format!("file{i}"));
        fs::write(&file, bytes).unwrap();
        let mode = [0o644, 0o755, 0o4755, 0o2510, 0o400, 0o666][i];
        fs::set_permissions(&file, PermissionsExt::from_mode(mode)).unwrap();
    }
    fs::create_dir(top.join(odd)).unwrap();
    fs::set_permissions(top.join(odd), PermissionsExt::from_mode(0o1777)).unwrap();
    fs::write(top.join(odd).join("in it"), "odd").unwrap();
    fs::hard_link(top.join("a/file0"), top.join("z/again")).unwrap();
    fs::hard_link(top.join("a/file4"), top.join(odd).join("again")).unwrap();
    fs::hard_link(top.join("a/file4"), top.join("a/b/again")).unwrap();
    symlink("../a", top.join("z/to a")).unwrap();
    symlink("nowhere at all", top.join("a/lost")).unwrap();
    top
}

#[test]
fn a_folder_comes_back_as_it_was() {
    let folder = some_folder();
    let says = as_the_host_says(&folder);
    let mut tree = without_ours(tree(&Image::pack(&*folder).unwrap()));
    assert!(tree.keys().eq(says.keys()), "{:?}", tree.keys());

    // The image has some folders more, and nothing else changes the root.
    tree.get_mut(&b"/"[..]).unwrap().links -= 5;
    let mut numbers = BTreeMap::new();
    for (path, (want, host)) in &says {
        let got = &tree[path];
        let shown = path.escape_ascii();
        let nr = got.nr;
        assert_eq!(*got, Found { nr, ..want.clone() }, "{shown}");
        let first = *numbers.entry(*host).or_insert(nr);
        assert_eq!(first, nr, "{shown} is a copy, and not the same file");
    }
    let different: BTreeSet<_> = numbers.values().collect();
    assert_eq!(different.len(), numbers.len(), "two files are one");
}

#[test]
fn packing_twice_gives_the_same_bytes() {
    let above = ["", "y/", "x/", "y/z/"];
    let names = (0..160).map(|i| format!("{}{:x}", above[i % 4], i * 7919 % 4093));
    let names: Vec<_> = names.collect();
    let one_file = names[3].clone();
    let folder = |names: &mut dyn Iterator<Item = &String>| {
        let top = Scratch::new();
        for name in names {
            let path = top.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, name).unwrap();
        }
        // One file with a name in each of two folders.
        fs::hard_link(top.join(&one_file), top.join("x/again")).unwrap();
        let when = SystemTime::UNIX_EPOCH + Duration::new(1_000_000_000, 5);
        for path in as_the_host_says(&top).keys() {
            let path = top.join(std::ffi::OsStr::from_bytes(&path[1..]));
            File::open(path).unwrap().set_modified(when).unwrap();
        }
        top
    };
    let (one, other) = (folder(&mut names.iter()), folder(&mut names.iter().rev()));
    let pack = |folder: &Path| Packed::of(Image::pack(folder).unwrap().file());
    let first = pack(&one);
    assert!(
        first.all == pack(&one).all,
        "the same folder gives other bytes"
    );

    // Each host lists a folder as it likes, and one may list both of these alike. That would hide that we do as it does. So
    // this looks at the order itself first: whoever is first by name also has the first bytes.
    let root = first.list(first.folder(NodeNr::ROOT).unwrap()).unwrap();
    let bytes = root
        .iter()
        .filter_map(|(_, _, nr)| match first.node(*nr).unwrap().1 {
            What::File(bytes) => Some(bytes.piece().at()),
            What::Folder(_) | What::Link(_) | What::Special => None,
        });
    let bytes: Vec<_> = bytes.collect();
    assert_eq!(bytes.len(), names.len() / above.len());
    assert!(
        bytes.is_sorted(),
        "the bytes lie as the host lists the names"
    );
    assert!(
        first.all == pack(&other).all,
        "the same names give other bytes"
    );
}

#[test]
fn a_link_out_of_the_folder_isnt_followed() {
    let outside = Scratch::new();
    fs::write(outside.join("secret"), "secret").unwrap();
    let folder = Scratch::new();
    symlink(outside.join("secret"), folder.join("file")).unwrap();
    symlink(&*outside, folder.join("folder")).unwrap();
    let image = Image::pack(&*folder).unwrap();
    let found = without_ours(tree(&image));
    let paths: Vec<_> = found
        .keys()
        .map(|path| path.escape_ascii().to_string())
        .collect();
    assert_eq!(paths, ["/", "/file", "/folder"], "somebody followed a link");
    for (path, target) in [
        ("/file", outside.join("secret")),
        ("/folder", outside.to_owned()),
    ] {
        let way = Inside::Link(target.into_os_string().into_vec());
        assert_eq!(found[path.as_bytes()].what, way, "somebody followed a link");
    }
    // The folder itself may be one: that is what the embedder named.
    let link = outside.join("link");
    symlink(&*folder, &link).unwrap();
    assert_eq!(without_ours(tree(&Image::pack(&link).unwrap())), found);
}

#[test]
fn what_cant_be_in_an_image_is_named() {
    let folder = Scratch::new();
    let socket = folder.join("socket");
    let _open = UnixListener::bind(&socket).unwrap();
    let says = Image::pack(&*folder).unwrap_err();
    assert!(
        matches!(&says, PackError::Unfit(path) if *path == socket),
        "{says}"
    );
    let nowhere = folder.join("nowhere");
    let says = Image::pack(&nowhere).unwrap_err();
    assert!(
        matches!(&says, PackError::Host { path, .. } if *path == nowhere),
        "{says}"
    );
}

#[test]
fn a_packer_keeps_its_promises() {
    let mut packer = Packer::new();
    packer.folder(&at("/a"), ABOUT).unwrap();
    packer.file(&at("/a/file"), ABOUT, here("file")).unwrap();
    packer.link(&at("/a/link"), ABOUT, b"file").unwrap();
    packer.same_file(&at("/b"), &at("/a/link")).unwrap();
    let disk = Special::Blocks(Device(0x801));
    packer.device(&at("/a/disk"), ABOUT, disk).unwrap();
    packer.device(&at("/a/pipe"), ABOUT, Special::Pipe).unwrap();
    let mode = Mode(0o700);
    packer.folder(&at("/a"), About { mode, ..ABOUT }).unwrap();
    packer.folder(&at("/"), ABOUT).unwrap();
    let tree = without_ours(tree(&Image::of(packer).unwrap()));
    let shown: Vec<_> = tree
        .iter()
        .map(|(path, it)| {
            format!(
                "{} {:o} {} {:x}",
                path.escape_ascii(),
                it.mode,
                it.links,
                it.is
            )
        })
        .collect();
    assert_eq!(
        shown,
        [
            "/ 40640 8 0",
            "/a 40700 2 0",
            "/a/disk 60640 1 801",
            "/a/file 100640 1 0",
            "/a/link 120640 2 0",
            "/a/pipe 10640 1 0",
            "/b 120640 2 0"
        ]
    );
    assert_eq!(tree[&b"/a/pipe"[..]].what, Inside::Special);
    let owner = |path: &str| (tree[path.as_bytes()].owner, tree[path.as_bytes()].modified);
    assert_eq!(owner("/a/file"), ((7, 8), -3));
}

#[test]
fn a_damaged_head_is_refused() {
    let folder = Scratch::new();
    let path = folder.join("packed");
    let whole = Packed::of(Image::of(Packer::new()).unwrap().file()).all;
    let opens = |bytes: &[u8]| {
        fs::write(&path, bytes).unwrap();
        Image::open(File::open(&path).unwrap())
    };
    assert!(tree(&opens(&whole).unwrap()).len() == 1 + OURS.len());
    for word in 0..size_of::<PackedHead>() / 4 {
        for bit in [0, 9, 31] {
            let mut damaged = whole.clone();
            damaged[word * 4 + bit / 8] ^= 1 << (bit % 8);
            let says = opens(&damaged);
            let refused = matches!(says, Err(PackError::BadImage(_)));
            assert!(
                refused,
                "bit {bit} of word {word} is wrong, and nobody says so"
            );
        }
    }
    for len in [0, 1, 87, 88, whole.len() - 1, whole.len() - PAGE as usize] {
        let refused = matches!(opens(&whole[..len]), Err(PackError::BadImage(_)));
        assert!(refused, "only {len} bytes, and nobody says so");
    }
    let twice = [&whole[..], &whole].concat();
    assert!(matches!(opens(&twice), Err(PackError::BadImage(_))));
}

#[test]
fn carrick_has_files_of_its_own() {
    let text = |tree: &BTreeMap<Vec<u8>, Found>, path: &str| match &tree[path.as_bytes()].what {
        Inside::File(bytes) => String::from_utf8(bytes.clone()).unwrap(),
        other @ (Inside::Folder | Inside::Link(_) | Inside::Special) => {
            panic!("{path} is {other:?}")
        }
    };
    let empty = tree(&Image::of(Packer::new()).unwrap());
    let paths: Vec<_> = empty.keys().skip(1).map(|path| path.as_slice()).collect();
    assert_eq!(paths, OURS.map(str::as_bytes));
    let name = carrick_linux_abi::HOST_NAME.to_str().unwrap();
    assert_eq!(text(&empty, "/etc/hostname"), format!("{name}\n"));
    let hosts = text(&empty, "/etc/hosts");
    assert!(
        hosts
            .lines()
            .any(|line| line == format!("127.0.1.1\t{name}")),
        "{hosts}"
    );
    assert!(hosts.starts_with("127.0.0.1\tlocalhost\n"), "{hosts}");
    assert_eq!(text(&empty, "/etc/resolv.conf"), "");
    let null = &empty[&b"/dev/null"[..]];
    assert_eq!((null.mode, null.is), (0o020_666, 0x103));
    assert_eq!(empty[&b"/tmp"[..]].mode, 0o041_777);

    // Whatever an image has there, Docker mounts over it.
    let mut packer = Packer::new();
    for folder in ["/etc", "/dev", "/tmp"] {
        packer.folder(&at(folder), ABOUT).unwrap();
    }
    packer.file(&at("/etc/hosts"), ABOUT, here("mine")).unwrap();
    packer
        .link(&at("/etc/resolv.conf"), ABOUT, b"../run/resolv.conf")
        .unwrap();
    packer.folder(&at("/dev/null"), ABOUT).unwrap();
    packer
        .file(&at("/dev/null/deep"), ABOUT, here("deep"))
        .unwrap();
    packer
        .file(&at("/etc/passwd"), ABOUT, here("root"))
        .unwrap();
    let image = Image::of(packer).unwrap_or_else(|why| panic!("the image's own files stay: {why}"));
    let full = tree(&image);
    for path in ["/etc/hostname", "/etc/hosts", "/etc/resolv.conf"] {
        assert_eq!(text(&full, path), text(&empty, path), "{path}");
    }
    assert_eq!(full[&b"/dev/null"[..]].what, Inside::Special);
    assert_eq!(text(&full, "/etc/passwd"), "root");
    assert_eq!(full[&b"/tmp"[..]].mode, 0o040_640);
    assert_eq!(full.len(), empty.len() + 1);

    // Nobody guesses where such a link leads.
    let mut packer = Packer::new();
    packer.link(&at("/etc"), ABOUT, b"usr/etc").unwrap();
    let says = Image::of(packer).unwrap_err().to_string();
    assert_eq!(says, "there is no folder for /etc/hostname");
}

/// Carrick has its own, so nobody looks for the image's in an archive.
#[test]
fn nobody_asks_for_the_images_own_hosts() {
    let mut packer = Packer::new();
    packer.folder(&at("/etc"), ABOUT).unwrap();
    let asked = Box::new(|_: &mut dyn Write| panic!("somebody asked for the image's own hosts"));
    packer
        .file(&at("/etc/hosts"), ABOUT, Contents::From(asked))
        .unwrap();
    Image::of(packer).unwrap();
}

/// Some of everything, and the same on every machine.
fn one_of_each() -> Packer<'static> {
    let mut packer = Packer::new();
    packer.folder(&at("/"), ABOUT).unwrap();
    for folder in ["/a", "/a/b", "/a/b/c", "/etc", "/z"] {
        packer.folder(&at(folder), ABOUT).unwrap();
    }
    for file in ["/a/b/file", "/a/one", "/a/two", "/z/last", "/etc/hosts"] {
        packer.file(&at(file), ABOUT, here(file)).unwrap();
    }
    let page = Contents::Here((0..PAGE).map(|n| (n % 251) as u8).collect());
    let runs = About {
        mode: Mode(0o755),
        ..ABOUT
    };
    packer.file(&at("/z/page"), runs, page).unwrap();
    packer.link(&at("/a/link"), ABOUT, b"../z/last").unwrap();
    packer.same_file(&at("/z/again"), &at("/a/b/file")).unwrap();
    for (path, which) in [
        ("/z/disk", Special::Blocks(Device(0x801))),
        ("/z/pipe", Special::Pipe),
        ("/z/terminal", Special::Characters(Device(0x400))),
    ] {
        packer.device(&at(path), ABOUT, which).unwrap();
    }
    packer
}

/// Its owner, its group or everybody else.
#[test]
fn whoever_may_run_it_counts() {
    let modes = [0o100, 0o010, 0o001, 0o111, 0o4755, 0o666, 0o7666, 0];
    let mut packer = Packer::new();
    packer.folder(&at("/"), ABOUT).unwrap();
    for mode in modes {
        let about = About {
            mode: Mode(mode),
            ..ABOUT
        };
        packer
            .file(&at(&format!("/{mode:o}")), about, here(""))
            .unwrap();
    }
    let tree = tree(&Image::of(packer).unwrap());
    let runs = modes.map(|mode| {
        let runs = tree[format!("/{mode:o}").as_bytes()].runnable;
        format!("mode {mode:o} runs: {runs}")
    });
    let should = [
        "mode 100 runs: true",
        "mode 10 runs: true",
        "mode 1 runs: true",
        "mode 111 runs: true",
        "mode 4755 runs: true",
        "mode 666 runs: false",
        "mode 7666 runs: false",
        "mode 0 runs: false",
    ];
    assert_eq!(runs, should);
}

/// Whoever keeps packed images looks for one by its version. If it said nothing about what the packer does, old ones would be
/// used for ever.
#[test]
fn other_bytes_have_another_version() {
    /// Of the image above, one for each version. **Add a line, and change none.**
    const DIGESTS: &[(u32, u64)] = &[(1, 0xd96c_6e4f_25b4_5c33)];
    let all = Packed::of(Image::of(one_of_each()).unwrap().file()).all;
    // FNV-1a. It only has to notice a change.
    let digest = all.iter().fold(0xcbf2_9ce4_8422_2325, |hash: u64, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    });
    let last = *DIGESTS.last().unwrap();
    assert_eq!(
        (VERSION, digest),
        last,
        "the same files give other bytes: raise `VERSION` in `carrick_wire::image`, and add ({}, {digest:#x}) here",
        last.0 + 1
    );
    assert!(
        DIGESTS.iter().map(|(version, _)| *version).eq(1..=VERSION),
        "a version has no digest"
    );
}
