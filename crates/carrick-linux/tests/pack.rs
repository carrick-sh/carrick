//! A tree becomes one packed file, and comes back from it as it was.
use carrick_linux::{
    About, Contents, Device, Gid, Image, Mode, PackError, Packer, Special, TreePath, Uid, WallTime,
};
use carrick_linux_abi::Owner;
use carrick_wire::{
    Cursor, Record, bytes_of,
    image::{
        BLOCK, BadImage, Folder, LONGEST_TARGET, Name, NameNr, NodeNr, PAGE, PackedHead,
        PackedName, PackedNode, Piece, Tables, VERSION, What,
    },
};
use std::{
    cell::RefCell,
    cmp::Ordering,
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
/// Reads a packed file as the kernel does: whatever the file says is checked first.
struct Packed {
    all: Vec<u8>,
    tables: Tables,
}
/// What is damaged.
type Damage = &'static str;
impl Packed {
    fn of(file: &File) -> Packed {
        let mut all = vec![0; file.metadata().unwrap().len() as usize];
        file.read_exact_at(&mut all, 0).unwrap();
        let tables = Packed::look_at(&all).unwrap();
        Packed { all, tables }
    }
    fn look_at(all: &[u8]) -> Result<Tables, BadImage> {
        let head: PackedHead = Cursor::new(all).take().unwrap();
        head.tables(all.len() as u64)
    }
    fn piece(&self, piece: Piece) -> &[u8] {
        let behind = self.all.get(piece.at() as usize..);
        let bytes = behind.and_then(|behind| behind.get(..piece.len() as usize));
        bytes.unwrap_or_else(|| panic!("{piece:?} is outside the file"))
    }
    fn record<T: Record>(&self, piece: Piece) -> T {
        Cursor::new(self.piece(piece)).take().unwrap()
    }
    fn node(&self, nr: NodeNr) -> Result<(PackedNode, What), Damage> {
        let node = self.tables.node(nr).ok_or("there is no such node")?;
        let node = self.record(node);
        let what = self.tables.what(nr, &node);
        Ok((node, what.ok_or("a node makes no sense")?))
    }
    fn folder(&self, nr: NodeNr) -> Result<Folder, Damage> {
        match self.node(nr)?.1 {
            What::Folder(folder) => Ok(folder),
            What::File(_) | What::Link(_) | What::Special => Err("this is no folder"),
        }
    }
    fn name(&self, nr: NameNr) -> Result<(Name<'_>, NodeNr), Damage> {
        let name = self.tables.name(nr).ok_or("there is no such name")?;
        let name: PackedName = self.record(name);
        let text = self.tables.text(&name).ok_or("a name has no place")?;
        let text = Name::new(self.piece(text)).map_err(|_| "this is no name")?;
        Ok((text, name.node()))
    }
    /// All names in a folder.
    fn list(&self, folder: Folder) -> Result<Vec<(NameNr, Name<'_>, NodeNr)>, Damage> {
        let nrs = (0..folder.len()).map(|place| folder.name(place).unwrap());
        let names = nrs.map(|nr| self.name(nr).map(|(name, node)| (nr, name, node)));
        let names = names.collect::<Result<Vec<_>, _>>()?;
        let sorted = names.is_sorted_by(|(_, one, _), (_, next, _)| one < next);
        sorted
            .then_some(names)
            .ok_or("the names in a folder aren't sorted")
    }
    /// One name in a folder, found by halves.
    fn look_up(&self, folder: Folder, wanted: Name<'_>) -> Result<Option<NodeNr>, Damage> {
        let (mut from, mut to) = (0, folder.len());
        while from < to {
            let middle = from + (to - from) / 2;
            let (name, node) = self.name(folder.name(middle).unwrap())?;
            match wanted.cmp(&name) {
                Ordering::Less => to = middle,
                Ordering::Equal => return Ok(Some(node)),
                Ordering::Greater => from = middle + 1,
            }
        }
        Ok(None)
    }
    /// The way from a folder up to the root, as getcwd(3) goes it.
    fn climb(&self, mut nr: NodeNr) -> Result<(), Damage> {
        let mut steps = 0;
        while nr != NodeNr::ROOT {
            let folder = self.folder(nr)?;
            self.name(folder.own_name().ok_or("a folder without a name")?)?;
            nr = folder.parent();
            steps += 1;
            assert!(steps < 1000, "{nr:?} never gets to the root");
        }
        Ok(())
    }
    /// Every path in it.
    fn tree(&self) -> Result<BTreeMap<Vec<u8>, Found>, Damage> {
        let mut tree = BTreeMap::new();
        let mut folders = vec![(NodeNr::ROOT, Vec::new())];
        tree.insert(b"/".to_vec(), self.found(NodeNr::ROOT)?);
        while let Some((nr, path)) = folders.pop() {
            for (name, text, node) in self.list(self.folder(nr)?)? {
                let path = [&path, &b"/"[..], text.bytes()].concat();
                if let What::Folder(inner) = self.node(node)?.1 {
                    // Otherwise a folder could be below itself, and there would be no end.
                    if (inner.parent(), inner.own_name()) != (nr, Some(name)) {
                        return Err("this isn't the way to the folder");
                    }
                    folders.push((node, path.clone()));
                }
                tree.insert(path, self.found(node)?);
            }
        }
        Ok(tree)
    }
    fn found(&self, nr: NodeNr) -> Result<Found, Damage> {
        let (node, what) = self.node(nr)?;
        let what = match what {
            What::Folder(_) => Inside::Folder,
            What::File(bytes) => Inside::File(self.piece(bytes.piece()).into()),
            What::Link(way) => Inside::Link(self.piece(way).into()),
            What::Special => Inside::Special,
        };
        let facts = node.facts();
        let owner: Owner = facts.owner.read();
        Ok(Found {
            nr: nr.get(),
            links: facts.links,
            runnable: facts.runnable,
            modified: facts.modified.0,
            mode: owner.mode.0,
            owner: (owner.user.0, owner.group.0),
            is: owner.is.0,
            what,
        })
    }
}
fn tree(image: &Image) -> BTreeMap<Vec<u8>, Found> {
    Packed::of(image.file()).tree().unwrap()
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
    let tree = packed.tree().unwrap();
    for name in names {
        let found = &tree[&[b"/names/", name].concat()];
        assert_eq!(found.what, Inside::File(name.into()));
    }
}

/// Any byte but `/` and zero, in the name of a folder, a file and a link, and in where a link leads. No folder of the host is
/// asked, because a Mac's can't have such names.
#[test]
fn a_name_needs_no_text() {
    let mut packer = Packer::new();
    let mut all = BTreeMap::new();
    for byte in (1..=u8::MAX).filter(|byte| *byte != b'/') {
        let folder = [&b"/folder"[..], &[byte]].concat();
        let file = [&folder[..], b"/", &[byte], b"\n \xc3"].concat();
        let link = [&folder[..], b"/link", &[byte]].concat();
        let at = |path: &Vec<u8>| TreePath::new(path.clone()).expect("a name of any bytes");
        packer.folder(&at(&folder), ABOUT).unwrap();
        let bytes = Contents::Here(vec![byte]);
        packer.file(&at(&file), ABOUT, bytes).unwrap();
        packer.link(&at(&link), ABOUT, &[byte]).unwrap();
        all.insert(folder, Inside::Folder);
        all.insert(file, Inside::File(vec![byte]));
        all.insert(link, Inside::Link(vec![byte]));
    }
    let tree = without_ours(tree(&Image::of(packer).unwrap())).into_iter();
    let tree = tree.map(|(path, found)| (path, found.what));
    let tree: BTreeMap<_, _> = tree.filter(|(path, _)| path != b"/").collect();
    assert!(tree == all, "a name of any bytes comes back as it was");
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
        packer.link(&at("/b"), ABOUT, &[b'a'; LONGEST_TARGET + 1]),
        "the link /b can't lead anywhere",
    );

    // None of that left anything behind.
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
    let nodes = (1..).map_while(|nr| packed.node(node_nr(nr)).ok());
    let bytes = nodes.filter_map(|(_, what)| match what {
        What::File(bytes) => Some(bytes.piece()),
        What::Folder(_) | What::Link(_) | What::Special => None,
    });
    let bytes: Vec<_> = bytes.collect();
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
    Cursor::new(bytes_of(&nr)).take().unwrap()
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
        "they came in another order, or somebody asked for the image's own hosts"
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

/// Folders, links and devices can come in any order, and the file is the same. If the files do, their bytes lie elsewhere,
/// and a program sees no difference, not even in a file's number.
#[test]
fn who_was_added_first_shows_nowhere() {
    let add = |others: [usize; 5], files: [usize; 3]| {
        let mut packer = Packer::new();
        packer.folder(&at("/"), ABOUT).unwrap();
        for which in others {
            match which {
                0 => packer.folder(&at("/b"), ABOUT),
                1 => packer.folder(&at("/a"), ABOUT),
                2 => packer.link(&at("/c"), ABOUT, b"a/one"),
                3 => packer.device(&at("/d"), ABOUT, Special::Pipe),
                _ => packer.link(&at("/0"), ABOUT, b"b"),
            }
            .unwrap();
        }
        for which in files {
            let path = ["/a/one", "/b/two", "/three"][which];
            packer.file(&at(path), ABOUT, here(path)).unwrap();
        }
        Packed::of(Image::of(packer).unwrap().file())
    };
    let first = add([0, 1, 2, 3, 4], [0, 1, 2]);
    for others in [[4, 3, 2, 1, 0], [2, 1, 4, 0, 3]] {
        let same = add(others, [0, 1, 2]).all == first.all;
        assert!(same, "somebody sees which folder came first");
    }
    let other = add([0, 1, 2, 3, 4], [2, 0, 1]);
    assert_eq!(other.tree(), first.tree());
}

/// The names and the ways of the links need many pages, and the files' bytes begin right behind them.
#[test]
fn long_texts_have_room() {
    let mut packer = Packer::new();
    packer.folder(&at("/"), ABOUT).unwrap();
    let mut all = BTreeMap::new();
    for i in 0..400 {
        let path = format!("/{i:03}{}", "n".repeat(240));
        let text = format!("{i:03}{}", "w".repeat(700));
        if i % 2 == 0 {
            packer.link(&at(&path), ABOUT, text.as_bytes()).unwrap();
            all.insert(path.into_bytes(), Inside::Link(text.into_bytes()));
        } else {
            packer.file(&at(&path), ABOUT, here(&text)).unwrap();
            all.insert(path.into_bytes(), Inside::File(text.into_bytes()));
        }
    }
    let there = Packed::of(Image::of(packer).unwrap().file()).tree();
    let there = there.map(|tree| {
        let named = without_ours(tree).into_iter();
        let named = named.filter(|(path, _)| path != b"/");
        named.map(|(path, found)| (path, found.what)).collect()
    });
    assert!(there == Ok(all), "a long text has lost its room");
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

/// One number after another is wrong in everything but the files' own bytes. Whoever reads the file then hears that it's
/// damaged, or gets something of this image. Nobody reads outside the file or goes round in a circle.
#[test]
fn whatever_is_damaged_has_an_answer() {
    let mut packed = Packed::of(Image::of(one_of_each()).unwrap().file());
    let right = packed.tree().unwrap();
    let head: PackedHead = packed.record(Piece::HEAD);
    let many = (1..)
        .map_while(|nr| packed.tables.node(node_nr(nr)))
        .count() as u32;
    let (text, data, len) = (head.text_at(), head.data_at(), head.file_len());
    let used = packed.all[..data as usize]
        .iter()
        .rposition(|byte| *byte != 0)
        .unwrap()
        + 1;
    let wanted = [&b"a"[..], b"file", b"zz"].map(|name| Name::new(name).unwrap());
    let kinds = (1..=many).map(|nr| match packed.node(node_nr(nr)).unwrap().1 {
        What::File(_) => "file",
        What::Folder(_) => "folder",
        What::Link(_) => "link",
        What::Special => "special",
    });
    let kinds: Vec<_> = kinds.collect();
    let nodes = packed.tables.node(NodeNr::ROOT).unwrap().at() as usize;

    let (mut heads, mut trees) = (0, 0);
    // The words that nobody looks at: whose, and which.
    let mut unseen = BTreeSet::new();
    for at in (0..used.next_multiple_of(8)).step_by(8) {
        let word = packed.all[at..][..8].to_vec();
        let was: u64 = Cursor::new(&word).take().unwrap();
        let all = [
            0,
            1,
            2,
            3,
            5,
            9,
            u64::from(many),
            text,
            data,
            data + PAGE,
            len,
            1 << 31,
        ];
        let ends = [1 << 63, u64::MAX, u64::MAX - PAGE + 1, u64::MAX - was];
        let near = [was ^ 1, was.wrapping_add(1), was.wrapping_sub(1)];
        let dots = u64::MAX / 255 * u64::from(b'.');
        let slashes = u64::MAX / 255 * u64::from(b'/');
        let whole = all
            .into_iter()
            .chain(ends)
            .chain(near)
            .chain([dots, slashes]);
        // All of it, and either half.
        let (low, high) = (0xffff_ffff, 0xffff_ffff << 32);
        let news = whole.flat_map(|is| [is, was & high | is & low, was & low | is << 32]);
        let mut seen = false;
        for is in news.filter(|is| *is != was) {
            packed.all[at..][..8].copy_from_slice(bytes_of(&is));
            let Ok(tables) = Packed::look_at(&packed.all) else {
                heads += 1;
                seen = true;
                continue;
            };
            packed.tables = tables;
            // Also what no name leads to any more.
            for nr in (0..=many + 1).map(node_nr) {
                let Ok(folder) = packed.folder(nr) else {
                    // It's an answer, and that is enough.
                    _ = packed.found(nr);
                    continue;
                };
                _ = packed.climb(nr);
                for (_, name, _) in packed.list(folder).unwrap_or_default() {
                    let bad = name.bytes().contains(&b'/');
                    assert!(!bad, "a slash in a name: {name:?}");
                }
                for name in wanted {
                    _ = packed.look_up(folder, name);
                }
            }
            let tree = packed.tree();
            trees += u32::from(tree.is_err());
            seen |= tree.as_ref() != Ok(&right);
        }
        packed.all[at..][..8].copy_from_slice(&word);
        if !seen {
            let of = at.checked_sub(nodes).map(|at| at / size_of::<PackedNode>());
            let whose = of.and_then(|nr| kinds.get(nr)).unwrap_or(&"no node");
            unseen.insert((*whose, at.wrapping_sub(nodes) % size_of::<PackedNode>()));
        }
    }
    assert!(heads > 11 * 20, "only {heads} heads were refused");
    assert!(trees > 1000, "only {trees} trees were damaged");
    // Only a folder has a name of its own, and a device has no bytes. Any other word is noticed or shows somewhere.
    let (size, begins, own) = (16, 24, 40);
    let nobodys = [
        ("file", own),
        ("link", own),
        ("special", size),
        ("special", begins),
        ("special", own),
    ];
    assert_eq!(unseen, BTreeSet::from(nobodys));
}

/// What a tree can't be, and somebody makes a file of it all the same.
#[test]
fn a_tree_that_isnt_one_is_refused() {
    let mut packed = Packed::of(Image::of(one_of_each()).unwrap().file());
    let tree = packed.tree().unwrap();
    let nr = |path: &str| node_nr(tree[path.as_bytes()].nr);
    let whole = packed.all.clone();
    let (a, b, c, z) = (nr("/a"), nr("/a/b"), nr("/a/b/c"), nr("/z"));
    // The place of a folder's name number `place`, in the file.
    let name = |packed: &Packed, folder: NodeNr, place: u32| {
        let nr = packed.folder(folder).unwrap().name(place).unwrap();
        packed.tables.name(nr).unwrap().at() as usize
    };
    let of_node = |packed: &Packed, nr: NodeNr| packed.tables.node(nr).unwrap().at() as usize;
    let (first, second) = (name(&packed, a, 0), name(&packed, a, 1));
    let to_c = name(&packed, b, 0);
    let (of_a, of_b) = (of_node(&packed, a), of_node(&packed, b));
    let mut says = |change: &dyn Fn(&mut Vec<u8>)| {
        packed.all.clone_from(&whole);
        change(&mut packed.all);
        packed.tree().unwrap_err()
    };
    let node_of_a_name = 12;
    let parent_of_a_folder = 12;
    let put = |at: usize, nr: NodeNr| {
        move |all: &mut Vec<u8>| all[at..][..4].copy_from_slice(bytes_of(&nr))
    };

    // `/a/b/c` is `/a` again, or `/a/b` itself, or the root.
    for above in [a, b, NodeNr::ROOT] {
        let said = says(&put(to_c + node_of_a_name, above));
        assert_eq!(said, "this isn't the way to the folder");
    }
    // `/a/b/c` is `/z`, so that would be in two folders.
    let said = says(&put(to_c + node_of_a_name, z));
    assert_eq!(said, "this isn't the way to the folder");
    // `/a` says that it's in `/a/b/c`, or in itself.
    for below in [c, a] {
        let said = says(&put(of_a + parent_of_a_folder, below));
        assert_eq!(said, "a node makes no sense");
    }
    // `/a/b` says that it's in `/z`, which comes before it.
    let said = says(&put(of_b + parent_of_a_folder, z));
    assert_eq!(said, "this isn't the way to the folder");
    // The first two names of `/a` change places.
    let said = says(&|all| {
        let (one, two) = all.split_at_mut(second);
        one[first..][..16].swap_with_slice(&mut two[..16]);
    });
    assert_eq!(said, "the names in a folder aren't sorted");
}
