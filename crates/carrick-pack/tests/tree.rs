//! A tree becomes one packed file, and comes back from it as it was. No personality is asked: whose a file is are bytes here.
mod reader;

use carrick_pack::{About, Contents, OwnerBytes, PackError, Tree, TreePath, WallTime};
use carrick_wire::{
    Cursor, bytes_of,
    image::{BLOCK, LONGEST_TARGET, Name, NodeNr, PAGE, PackedHead, PackedNode, Piece, What},
};
use reader::{Inside, Packed};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File},
    io::{self, Write},
    process,
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};

type Found = reader::Found<OwnerBytes>;

/// A file of the host without a name.
fn nameless() -> File {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = format!(
        "carrick-tree-{}-{}",
        process::id(),
        NEXT.fetch_add(1, Relaxed)
    );
    let path = env::temp_dir().join(name);
    let mut how = File::options();
    let file = how.read(true).write(true).create_new(true).open(&path);
    fs::remove_file(path).unwrap();
    file.unwrap()
}
fn write(files: Tree<'_>) -> Result<File, PackError> {
    let mut file = nameless();
    files.write(&mut file)?;
    Ok(file)
}
fn packed(files: Tree<'_>) -> Packed {
    Packed::of(&write(files).unwrap())
}
/// All paths but the root.
fn below_the_root(tree: BTreeMap<Vec<u8>, Found>) -> BTreeMap<Vec<u8>, Inside> {
    let tree = tree.into_iter().filter(|(path, _)| path != b"/");
    tree.map(|(path, found)| (path, found.what)).collect()
}

fn at(path: &str) -> TreePath {
    TreePath::new(path).unwrap()
}
/// Whoever reads the file gets the very bytes that somebody gave.
fn owned_by(whose: u64) -> OwnerBytes {
    OwnerBytes::of(&[whose, 0x0807_0605_0403_0201, u64::MAX - whose])
}
const ABOUT: About = About {
    owner: OwnerBytes::ZERO,
    runnable: false,
    modified: WallTime(-3),
};
fn here(text: &str) -> Contents<'static> {
    Contents::Here(text.into())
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
    let mut files = Tree::new(ABOUT);
    files.folder(&at("/names"), ABOUT).unwrap();
    for name in names {
        let path = TreePath::new([b"/names/", name].concat()).unwrap();
        files
            .file(&path, ABOUT, Contents::Here(name.into()))
            .unwrap();
    }
    let packed = packed(files);
    // `tree` looks at the order.
    let tree = packed.tree::<OwnerBytes>().unwrap();
    for name in names {
        let found = &tree[&[b"/names/", name].concat()];
        assert_eq!(found.what, Inside::File(name.into()));
    }
}

/// Any byte but `/` and zero, in the name of a folder, a file and a link, and in where a link leads. No folder of the host is
/// asked, because a Mac's can't have such names.
#[test]
fn a_name_needs_no_text() {
    let mut files = Tree::new(ABOUT);
    let mut all = BTreeMap::new();
    for byte in (1..=u8::MAX).filter(|byte| *byte != b'/') {
        let folder = [&b"/folder"[..], &[byte]].concat();
        let file = [&folder[..], b"/", &[byte], b"\n \xc3"].concat();
        let link = [&folder[..], b"/link", &[byte]].concat();
        let at = |path: &Vec<u8>| TreePath::new(path.clone()).expect("a name of any bytes");
        files.folder(&at(&folder), ABOUT).unwrap();
        let bytes = Contents::Here(vec![byte]);
        files.file(&at(&file), ABOUT, bytes).unwrap();
        files.link(&at(&link), ABOUT, &[byte]).unwrap();
        all.insert(folder, Inside::Folder);
        all.insert(file, Inside::File(vec![byte]));
        all.insert(link, Inside::Link(vec![byte]));
    }
    let tree = below_the_root(packed(files).tree().unwrap());
    assert!(tree == all, "a name of any bytes comes back as it was");
}

#[test]
fn a_tree_keeps_its_promises() {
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

    let mut files = Tree::new(ABOUT);
    files.folder(&at("/a"), ABOUT).unwrap();
    files.file(&at("/a/file"), ABOUT, here("file")).unwrap();
    files.link(&at("/a/link"), ABOUT, b"file").unwrap();
    let says = |what: Result<(), PackError>, want: &str| {
        assert_eq!(what.unwrap_err().to_string(), want);
    };
    says(
        files.file(&at("/b/c"), ABOUT, here("")),
        "there is no folder for /b/c",
    );
    says(
        files.file(&at("/a/file/c"), ABOUT, here("")),
        "there is no folder for /a/file/c",
    );
    // Whoever says `/a/link/c` could mean another place, so nobody guesses.
    says(
        files.folder(&at("/a/link/c"), ABOUT),
        "there is no folder for /a/link/c",
    );
    says(
        files.folder(&at("/a/file"), ABOUT),
        "/a/file is there already",
    );
    says(
        files.file(&at("/a"), ABOUT, here("")),
        "/a is there already",
    );
    says(files.file(&at("/"), ABOUT, here("")), "/ is there already");
    says(
        files.same_file(&at("/b"), &at("/a")),
        "/a is no file that can have another name",
    );
    says(
        files.same_file(&at("/b"), &at("/c")),
        "/c is no file that can have another name",
    );
    says(
        files.link(&at("/b"), ABOUT, b""),
        "the link /b can't lead anywhere",
    );
    says(
        files.link(&at("/b"), ABOUT, b"a\0"),
        "the link /b can't lead anywhere",
    );
    says(
        files.link(&at("/b"), ABOUT, &[b'a'; LONGEST_TARGET + 1]),
        "the link /b can't lead anywhere",
    );

    says(files.remove(&at("/b/c")), "there is no folder for /b/c");
    says(files.remove(&at("/")), "/ is there already");

    // None of that left anything behind.
    files.same_file(&at("/b"), &at("/a/link")).unwrap();
    let about = |whose, runnable| About {
        owner: owned_by(whose),
        runnable,
        ..ABOUT
    };
    files.special(&at("/a/disk"), about(1, true)).unwrap();
    files
        .file(&at("/a/runs"), about(2, true), here(""))
        .unwrap();
    files.folder(&at("/a"), about(3, true)).unwrap();
    files.folder(&at("/"), about(4, false)).unwrap();
    // What has one more name is still there without the first, and a folder goes with all that is in it.
    files.file(&at("/one"), ABOUT, here("both")).unwrap();
    files.same_file(&at("/other"), &at("/one")).unwrap();
    files.remove(&at("/one")).unwrap();
    files.folder(&at("/gone"), ABOUT).unwrap();
    files.file(&at("/gone/deep"), ABOUT, here("")).unwrap();
    files.remove(&at("/gone")).unwrap();
    files.remove(&at("/never")).unwrap();
    let there = ["/", "/a/file", "/one", "/gone", "/gone/deep"].map(|path| files.has(&at(path)));
    assert_eq!(there, [true, true, false, false, false]);

    let tree: BTreeMap<_, Found> = packed(files).tree().unwrap();
    let shown = tree.iter().map(|(path, it)| {
        let whose = (0..5).find(|whose| match whose {
            0 => it.owner == OwnerBytes::ZERO,
            _ => it.owner == owned_by(*whose),
        });
        let runs = if it.runnable { " runs" } else { "" };
        let whose = whose.expect("the bytes that somebody gave");
        assert_eq!(it.modified, -3);
        format!("{} {} {whose}{runs}", path.escape_ascii(), it.links)
    });
    let shown: Vec<_> = shown.collect();
    assert_eq!(
        shown,
        [
            "/ 3 4",
            "/a 2 3",
            "/a/disk 1 1",
            "/a/file 1 0",
            "/a/link 2 0",
            "/a/runs 1 2 runs",
            "/b 2 0",
            "/other 1 0"
        ]
    );
    assert_eq!(tree[&b"/a/disk"[..]].what, Inside::Special);
    assert_eq!(tree[&b"/other"[..]].what, Inside::File(b"both".into()));
}

/// A program that maps a file sees what is behind its end.
#[test]
fn nothing_lies_between_two_files() {
    let mut file = nameless();
    // Somebody had more in there before.
    file.write_all(&vec![0xee; BLOCK as usize + 5]).unwrap();
    let mut files = Tree::new(ABOUT);
    let sizes = [1, 4095, 4096, 4097, 0, 9000];
    for size in sizes {
        let bytes = Contents::Here(vec![0xaa; size]);
        files.file(&at(&format!("/{size}")), ABOUT, bytes).unwrap();
    }
    files.write(&mut file).unwrap();

    let mut packed = Packed::of(&file);
    let mut last = 0;
    let nodes = (1..).map_while(|nr| packed.node(node_nr(nr)).ok());
    let bytes = nodes.filter_map(|(_, what)| match what {
        What::File(bytes) => Some(bytes.piece()),
        What::Folder(_) | What::Link(_) | What::Special => None,
    });
    let bytes: Vec<_> = bytes.collect();
    assert_eq!(bytes.len(), sizes.len());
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

/// With less room than a machine has, or the test would write 16 GiB.
#[test]
fn an_image_that_no_machine_can_map_is_refused() {
    let write = |second: usize, says_so: bool| {
        let mut files = Tree::new(ABOUT);
        let mut file = |name: &str, bytes: usize| {
            let writer = move |out: &mut dyn Write| {
                let done = (0..bytes).try_for_each(|_| out.write_all(&[1; 4096]));
                if says_so { done } else { Ok(()) }
            };
            let done = files.file(&at(name), ABOUT, Contents::From(Box::new(writer)));
            done.expect("a new file");
        };
        file("/first", 100);
        file("/second", second);
        files.write_up_to(BLOCK, &mut nameless())
    };
    // One page has the tables, and 100 are the first file.
    let room = usize::try_from(BLOCK / PAGE).expect("few") - 101;
    write(room, true).expect("it just fits");
    for says_so in [true, false] {
        let why = write(room + 1, says_so).expect_err("there is no room");
        let which = matches!(&why, PackError::TooLarge(_));
        assert!(which, "nobody saw that it is too large: {why}");
    }
    let why = write(1000, true).expect_err("there is no room");
    assert_eq!(why.to_string(), "with /second, the image is too large");
}

/// Whoever reads files out of an archive can only do it in one order.
#[test]
fn contents_are_asked_for_in_their_order() {
    let asked = RefCell::new(Vec::new());
    let mut files = Tree::new(ABOUT);
    files.folder(&at("/etc"), ABOUT).unwrap();
    for name in ["/z", "/etc/gone", "/a", "/m"] {
        let asked = &asked;
        let write = Box::new(move |out: &mut dyn Write| {
            asked.borrow_mut().push(name);
            for _ in 0..3 {
                out.write_all(name.as_bytes())?;
            }
            Ok(())
        });
        files.file(&at(name), ABOUT, Contents::From(write)).unwrap();
    }
    files.remove(&at("/etc/gone")).unwrap();
    let tree: BTreeMap<_, Found> = packed(files).tree().unwrap();
    assert_eq!(
        *asked.borrow(),
        ["/z", "/a", "/m"],
        "they came in another order, or somebody asked for one without a name"
    );
    assert_eq!(tree[&b"/a"[..]].what, Inside::File(b"/a/a/a".into()));

    let mut files = Tree::new(ABOUT);
    let fails = Box::new(|_: &mut dyn Write| Err(io::Error::other("the archive is torn")));
    files.file(&at("/a"), ABOUT, Contents::From(fails)).unwrap();
    let says = write(files).unwrap_err().to_string();
    assert_eq!(says, "couldn't get what is in /a: the archive is torn");
}

/// Some of everything.
fn one_of_each() -> Tree<'static> {
    let mut files = Tree::new(ABOUT);
    files.folder(&at("/"), ABOUT).unwrap();
    for folder in ["/a", "/a/b", "/a/b/c", "/e", "/z"] {
        files.folder(&at(folder), ABOUT).unwrap();
    }
    for file in ["/a/b/file", "/a/one", "/a/two", "/z/last", "/e/hosts"] {
        files.file(&at(file), ABOUT, here(file)).unwrap();
    }
    let page = Contents::Here((0..PAGE).map(|n| (n % 251) as u8).collect());
    let runs = About {
        runnable: true,
        ..ABOUT
    };
    files.file(&at("/z/page"), runs, page).unwrap();
    files.link(&at("/a/link"), ABOUT, b"../z/last").unwrap();
    files.same_file(&at("/z/again"), &at("/a/b/file")).unwrap();
    for (path, whose) in [("/z/disk", 1), ("/z/pipe", 2), ("/z/terminal", 3)] {
        let owner = owned_by(whose);
        files.special(&at(path), About { owner, ..ABOUT }).unwrap();
    }
    files
}

/// Folders, links and special files can come in any order, and the file is the same. If the files do, their bytes lie elsewhere,
/// and a program sees no difference, not even in a file's number.
#[test]
fn who_was_added_first_shows_nowhere() {
    let add = |others: [usize; 5], contents: [usize; 3]| {
        let mut files = Tree::new(ABOUT);
        files.folder(&at("/"), ABOUT).unwrap();
        for which in others {
            match which {
                0 => files.folder(&at("/b"), ABOUT),
                1 => files.folder(&at("/a"), ABOUT),
                2 => files.link(&at("/c"), ABOUT, b"a/one"),
                3 => files.special(&at("/d"), ABOUT),
                _ => files.link(&at("/0"), ABOUT, b"b"),
            }
            .unwrap();
        }
        for which in contents {
            let path = ["/a/one", "/b/two", "/three"][which];
            files.file(&at(path), ABOUT, here(path)).unwrap();
        }
        packed(files)
    };
    let first = add([0, 1, 2, 3, 4], [0, 1, 2]);
    for others in [[4, 3, 2, 1, 0], [2, 1, 4, 0, 3]] {
        let same = add(others, [0, 1, 2]).all == first.all;
        assert!(same, "somebody sees which folder came first");
    }
    let other = add([0, 1, 2, 3, 4], [2, 0, 1]);
    assert_eq!(other.tree::<OwnerBytes>(), first.tree());
}

/// The names and the ways of the links need many pages, and the files' bytes begin right behind them.
#[test]
fn long_texts_have_room() {
    let mut files = Tree::new(ABOUT);
    files.folder(&at("/"), ABOUT).unwrap();
    let mut all = BTreeMap::new();
    for i in 0..400 {
        let path = format!("/{i:03}{}", "n".repeat(240));
        let text = format!("{i:03}{}", "w".repeat(700));
        if i % 2 == 0 {
            files.link(&at(&path), ABOUT, text.as_bytes()).unwrap();
            all.insert(path.into_bytes(), Inside::Link(text.into_bytes()));
        } else {
            files.file(&at(&path), ABOUT, here(&text)).unwrap();
            all.insert(path.into_bytes(), Inside::File(text.into_bytes()));
        }
    }
    let there = packed(files).tree().map(below_the_root);
    assert!(there == Ok(all), "a long text has lost its room");
}

/// One number after another is wrong in everything but the files' own bytes. Whoever reads the file then hears that it's
/// damaged, or gets something of this image. Nobody reads outside the file or goes round in a circle.
#[test]
fn whatever_is_damaged_has_an_answer() {
    let mut packed = packed(one_of_each());
    let right: BTreeMap<_, Found> = packed.tree().unwrap();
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
                    _ = packed.found::<OwnerBytes>(nr);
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
    // A device has no bytes. Any other word is noticed or shows somewhere.
    let (size, begins) = (16, 24);
    let nobodys = [("special", size), ("special", begins)];
    assert_eq!(unseen, BTreeSet::from(nobodys));
}

/// What a tree can't be, and somebody makes a file of it all the same.
#[test]
fn a_tree_that_isnt_one_is_refused() {
    let mut packed = packed(one_of_each());
    let tree: BTreeMap<_, Found> = packed.tree().unwrap();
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
        packed.tree::<OwnerBytes>().unwrap_err()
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
