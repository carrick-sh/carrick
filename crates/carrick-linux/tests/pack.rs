//! A tree becomes one packed file, and comes back from it as it was.
use carrick_linux::{
    About, Contents, Device, Gid, Image, Mode, PackError, Packer, Special, TreePath, Uid, WallTime,
};
use carrick_linux_abi::Owner;
use carrick_wire::{
    Cursor, Record,
    image::{BLOCK, NameNr, NodeNr, PAGE, PackedHead, PackedName, PackedNode, Piece, Tables, What},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{FileExt, MetadataExt, PermissionsExt, symlink},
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

/// What the packed file has for one path.
#[derive(Clone, Debug, PartialEq)]
struct Found {
    nr: u32,
    links: u32,
    runnable: bool,
    modified: i64,
    mode: u32,
    owner: (u32, u32),
    is: u64,
    what: Inside,
}
#[derive(Clone, Debug, PartialEq)]
enum Inside {
    Folder,
    File(Vec<u8>),
    Link(Vec<u8>),
    Special,
}
struct Packed {
    all: Vec<u8>,
    tables: Tables,
}
impl Packed {
    fn of(file: &File) -> Packed {
        let mut all = vec![0; file.metadata().unwrap().len() as usize];
        file.read_exact_at(&mut all, 0).unwrap();
        let head: PackedHead = Cursor::new(&all).take().unwrap();
        let tables = head.tables(all.len() as u64).unwrap();
        Packed { all, tables }
    }
    fn piece(&self, piece: Piece) -> &[u8] {
        &self.all[piece.at() as usize..][..piece.len() as usize]
    }
    fn record<T: Record>(&self, piece: Option<Piece>) -> T {
        Cursor::new(self.piece(piece.unwrap())).take().unwrap()
    }
    fn node(&self, nr: NodeNr) -> PackedNode {
        self.record(self.tables.node(nr))
    }
    fn name(&self, nr: NameNr) -> (&[u8], NodeNr) {
        let name: PackedName = self.record(self.tables.name(nr));
        (self.piece(self.tables.text(&name).unwrap()), name.node())
    }
    /// Every path in it. On the way it looks at what holds for any image.
    fn tree(&self) -> BTreeMap<Vec<u8>, Found> {
        let mut tree = BTreeMap::new();
        let mut folders = vec![(NodeNr::ROOT, Vec::new())];
        tree.insert(b"/".to_vec(), self.found(NodeNr::ROOT));
        while let Some((nr, path)) = folders.pop() {
            let Some(What::Folder(folder)) = self.tables.what(&self.node(nr)) else {
                panic!("{nr:?} is no folder");
            };
            let names: Vec<_> = (0..folder.len()).map(|i| folder.name(i).unwrap()).collect();
            let sorted = names.is_sorted_by(|a, b| self.name(*a).0 < self.name(*b).0);
            assert!(
                sorted,
                "the names in {:?} aren't sorted",
                path.escape_ascii()
            );
            for name in names {
                let (text, node) = self.name(name);
                let path = [&path, &b"/"[..], text].concat();
                if let Some(What::Folder(inner)) = self.tables.what(&self.node(node)) {
                    assert_eq!((inner.parent(), inner.own_name()), (nr, Some(name)));
                    folders.push((node, path.clone()));
                }
                tree.insert(path, self.found(node));
            }
        }
        tree
    }
    fn found(&self, nr: NodeNr) -> Found {
        let node = self.node(nr);
        let what = match self.tables.what(&node).unwrap() {
            What::Folder(_) => Inside::Folder,
            What::File(bytes) => Inside::File(self.piece(bytes).into()),
            What::Link(way) => Inside::Link(self.piece(way).into()),
            What::Special => Inside::Special,
        };
        let facts = node.facts();
        let owner: Owner = facts.owner.read();
        Found {
            nr: nr.get(),
            links: facts.links,
            runnable: facts.runnable,
            modified: facts.modified.0,
            mode: owner.mode.0,
            owner: (owner.user.0, owner.group.0),
            is: owner.is.0,
            what,
        }
    }
}
fn tree(image: &Image) -> BTreeMap<Vec<u8>, Found> {
    Packed::of(image.file()).tree()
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

/// Files with sizes on each side of a page, some deep folders, links, and names that aren't text.
#[expect(clippy::disallowed_methods, reason = "nobody runs what is in there")]
fn some_folder() -> Scratch {
    let top = Scratch::new();
    let odd = std::ffi::OsStr::from_bytes(b"\xff\n \xc3");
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
    let names: Vec<_> = (0..40).map(|i| format!("{:x}", i * 7919 % 4093)).collect();
    let folder = |names: &mut dyn Iterator<Item = &String>| {
        let top = Scratch::new();
        for name in names {
            fs::write(top.join(name), name).unwrap();
        }
        let when = SystemTime::UNIX_EPOCH + Duration::new(1_000_000_000, 5);
        for name in names_of(&top) {
            File::open(top.join(name))
                .unwrap()
                .set_modified(when)
                .unwrap();
        }
        File::open(&*top).unwrap().set_modified(when).unwrap();
        top
    };
    let (one, other) = (folder(&mut names.iter()), folder(&mut names.iter().rev()));
    let pack = |folder: &Path| Packed::of(Image::pack(folder).unwrap().file());
    let first = pack(&one);
    assert!(
        first.all == pack(&one).all,
        "the same folder gives other bytes"
    );
    assert!(
        first.all == pack(&other).all,
        "the same names give other bytes"
    );

    // Each host lists a folder as it likes. One that lists both of these alike would hide that we do as it does. So this
    // looks at the order itself: whoever is first by name also has the first bytes.
    let Some(What::Folder(root)) = first.tables.what(&first.node(NodeNr::ROOT)) else {
        panic!("the root is no folder");
    };
    let nodes = (0..root.len()).map(|place| first.name(root.name(place).unwrap()).1);
    let bytes = nodes.filter_map(|nr| match first.tables.what(&first.node(nr)) {
        Some(What::File(bytes)) => Some(bytes.at()),
        _ => None,
    });
    let bytes: Vec<_> = bytes.collect();
    assert_eq!(bytes.len(), names.len());
    assert!(
        bytes.is_sorted(),
        "the bytes lie as the host lists the names"
    );
}
fn names_of(folder: &Path) -> Vec<std::ffi::OsString> {
    let all = fs::read_dir(folder).unwrap();
    all.map(|entry| entry.unwrap().file_name()).collect()
}

#[test]
fn names_are_sorted_by_bytes() {
    let names = [
        &b"ab"[..],
        b"a",
        b"B",
        b"a.b",
        b"a-b",
        b"a b",
        b"\xff",
        "é".as_bytes(),
        b"0",
        b"10",
        b"9",
    ];
    let mut packer = Packer::new();
    packer.folder(&at("/names"), ABOUT).unwrap();
    for name in names {
        let path = TreePath::new([b"/names/", name].concat()).unwrap();
        packer
            .file(&path, ABOUT, Contents::Here(name.into()))
            .unwrap();
    }
    let packed = Packed::of(Image::of(packer).unwrap().file());
    // `tree` looks at the order.
    let tree = packed.tree();
    for name in names {
        let found = &tree[&[b"/names/", name].concat()];
        assert_eq!(found.what, Inside::File(name.into()));
    }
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
    for bad in [
        "", "a", "a/b", "//", "/a/", "//a", "/a//b", "/.", "/a/..", "/a\0b",
    ] {
        let says = TreePath::new(bad).unwrap_err();
        assert!(
            matches!(&says, PackError::BadPath(path) if path == bad.as_bytes()),
            "{bad:?}"
        );
    }
    assert!(TreePath::new(format!("/{}", "n".repeat(255))).is_ok());
    assert!(TreePath::new(format!("/{}", "n".repeat(256))).is_err());

    let mut packer = Packer::new();
    packer.folder(&at("/a"), ABOUT).unwrap();
    packer.file(&at("/a/file"), ABOUT, here("file")).unwrap();
    packer.link(&at("/a/link"), ABOUT, b"file").unwrap();
    let says = |what: Result<(), PackError>, want: &str| {
        assert_eq!(what.unwrap_err().to_string(), want);
    };
    says(
        packer.file(&at("/b/c"), ABOUT, here("")),
        "there is no folder for /b/c",
    );
    says(
        packer.file(&at("/a/file/c"), ABOUT, here("")),
        "there is no folder for /a/file/c",
    );
    // Whoever says `/a/link/c` could mean another place, so nobody guesses.
    says(
        packer.folder(&at("/a/link/c"), ABOUT),
        "there is no folder for /a/link/c",
    );
    says(
        packer.folder(&at("/a/file"), ABOUT),
        "/a/file is there already",
    );
    says(
        packer.file(&at("/a"), ABOUT, here("")),
        "/a is there already",
    );
    says(packer.file(&at("/"), ABOUT, here("")), "/ is there already");
    says(
        packer.same_file(&at("/b"), &at("/a")),
        "/a is no file that can have another name",
    );
    says(
        packer.same_file(&at("/b"), &at("/c")),
        "/c is no file that can have another name",
    );
    says(
        packer.link(&at("/b"), ABOUT, b""),
        "the link /b can't lead anywhere",
    );
    says(
        packer.link(&at("/b"), ABOUT, b"a\0"),
        "the link /b can't lead anywhere",
    );
    says(
        packer.link(&at("/b"), ABOUT, &[b'a'; 4096]),
        "the link /b can't lead anywhere",
    );

    // None of that left anything behind.
    packer.same_file(&at("/b"), &at("/a/link")).unwrap();
    let disk = Special::Blocks(Device(0x801));
    packer.device(&at("/a/disk"), ABOUT, disk).unwrap();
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
            "/b 120640 2 0"
        ]
    );
    let owner = |path: &str| (tree[path.as_bytes()].owner, tree[path.as_bytes()].modified);
    assert_eq!(owner("/a/file"), ((7, 8), -3));
}

/// A program that maps a file sees what is behind its end.
#[test]
fn nothing_lies_between_two_files() {
    let folder = Scratch::new();
    let path = folder.join("packed");
    // Somebody had more in there before.
    fs::write(&path, vec![0xee; BLOCK as usize + 5]).unwrap();
    let mut packer = Packer::new();
    let sizes = [1, 4095, 4096, 4097, 0, 9000];
    for size in sizes {
        let bytes = Contents::Here(vec![0xaa; size]);
        packer.file(&at(&format!("/{size}")), ABOUT, bytes).unwrap();
    }
    let mut file = File::options().read(true).write(true).open(&path).unwrap();
    packer.write(&mut file).unwrap();

    let mut packed = Packed::of(&file);
    let mut last = 0;
    let bytes: Vec<_> = (1..)
        .map_while(|nr| packed.tables.node(node_nr(nr)))
        .filter_map(
            |node| match packed.tables.what(&packed.record(Some(node))) {
                Some(What::File(bytes)) => Some(bytes),
                _ => None,
            },
        )
        .collect();
    assert_eq!(bytes.len(), sizes.len() + 3);
    for piece in bytes {
        assert!(piece.at().is_multiple_of(PAGE));
        let from = piece.at() as usize;
        packed.all[from..][..piece.len() as usize].fill(0);
        last = last.max(from);
    }
    let first: PackedHead = Cursor::new(&packed.all).take().unwrap();
    let data = &packed.all[first.data_at() as usize..];
    let stray = data.iter().position(|byte| *byte != 0);
    assert_eq!(stray, None, "something lies behind the end of a file");
    assert_eq!(packed.all.len() as u64, BLOCK);
}
fn node_nr(nr: u32) -> NodeNr {
    Cursor::new(carrick_wire::bytes_of(&nr)).take().unwrap()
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

/// Whoever reads files out of an archive can only do it in one order.
#[test]
fn contents_are_asked_for_in_their_order() {
    let asked = RefCell::new(Vec::new());
    let mut packer = Packer::new();
    packer.folder(&at("/etc"), ABOUT).unwrap();
    for name in ["/z", "/etc/hosts", "/a", "/m"] {
        let asked = &asked;
        let write = Box::new(move |out: &mut dyn Write| {
            asked.borrow_mut().push(name);
            for _ in 0..3 {
                out.write_all(name.as_bytes())?;
            }
            Ok(())
        });
        packer
            .file(&at(name), ABOUT, Contents::From(write))
            .unwrap();
    }
    let image = Image::of(packer).unwrap();
    assert_eq!(
        *asked.borrow(),
        ["/z", "/a", "/m"],
        "carrick has its own hosts"
    );
    assert_eq!(
        tree(&image)[&b"/a"[..]].what,
        Inside::File(b"/a/a/a".into())
    );

    let mut packer = Packer::new();
    let fails = Box::new(|_: &mut dyn Write| Err(std::io::Error::other("the archive is torn")));
    packer
        .file(&at("/a"), ABOUT, Contents::From(fails))
        .unwrap();
    let says = Image::of(packer).unwrap_err().to_string();
    assert_eq!(says, "couldn't get what is in /a: the archive is torn");
}
