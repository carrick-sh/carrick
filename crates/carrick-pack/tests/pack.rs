//! A tree becomes one packed file, and comes back from it as it was. Nothing here knows what kind of program the image is for.
mod reader;

use carrick_pack::{Attributes, Contents, OwnerBytes, PackError, Packer, TreePath, WallTime};
use carrick_wire::{
    Cursor, bytes_of,
    image::{
        BLOCK, Folder, LONGEST_TARGET, Name, NodeNr, PAGE, PackedHead, PackedNode, Piece, What,
    },
};
use reader::{Damage, Inside, Packed};
use std::{
    cell::RefCell,
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File},
    io::Write,
    process,
};

fn at(path: &str) -> TreePath {
    TreePath::new(path).unwrap()
}
fn here(text: &str) -> Contents<'static> {
    Contents::Here(text.into())
}
/// Of something that nobody runs. Each number is somebody else's.
fn of(owner: u64) -> Attributes {
    Attributes {
        runnable: false,
        modified: WallTime(-3),
        owner: OwnerBytes::of(&[owner, 0, !owner]),
    }
}
/// Only the root is there.
fn new() -> Packer<'static> {
    Packer::new(of(0))
}
fn packed(packer: Packer<'_>) -> Packed {
    Packed::of(&packer.into_file().unwrap())
}
/// Without the root.
fn inside(packed: &Packed) -> BTreeMap<Vec<u8>, Inside> {
    let tree = packed.tree().unwrap().into_iter();
    let tree = tree.map(|(path, found)| (path, found.what));
    tree.filter(|(path, _)| path != b"/").collect()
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
    let mut packer = new();
    packer.folder(&at("/names"), of(1)).unwrap();
    for name in names {
        let path = TreePath::new([b"/names/", name].concat()).unwrap();
        packer
            .file(&path, of(1), Contents::Here(name.into()))
            .unwrap();
    }
    let packed = packed(packer);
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
    let mut packer = new();
    let mut all = BTreeMap::new();
    for byte in (1..=u8::MAX).filter(|byte| *byte != b'/') {
        let folder = [&b"/folder"[..], &[byte]].concat();
        let file = [&folder[..], b"/", &[byte], b"\n \xc3"].concat();
        let link = [&folder[..], b"/link", &[byte]].concat();
        let at = |path: &Vec<u8>| TreePath::new(path.clone()).expect("a name of any bytes");
        packer.folder(&at(&folder), of(1)).unwrap();
        let bytes = Contents::Here(vec![byte]);
        packer.file(&at(&file), of(1), bytes).unwrap();
        packer.link(&at(&link), of(1), &[byte]).unwrap();
        all.insert(folder, Inside::Folder);
        all.insert(file, Inside::File(vec![byte]));
        all.insert(link, Inside::Link(vec![byte]));
    }
    assert!(
        inside(&packed(packer)) == all,
        "a name of any bytes comes back as it was"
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

    let mut packer = new();
    packer.folder(&at("/a"), of(1)).unwrap();
    packer.file(&at("/a/file"), of(1), here("file")).unwrap();
    packer.link(&at("/a/link"), of(1), b"file").unwrap();
    let says = |what: Result<(), PackError>, want: &str| {
        assert_eq!(what.unwrap_err().to_string(), want);
    };
    says(
        packer.file(&at("/b/c"), of(1), here("")),
        "there is no folder for /b/c",
    );
    says(
        packer.file(&at("/a/file/c"), of(1), here("")),
        "there is no folder for /a/file/c",
    );
    // Whoever says `/a/link/c` could mean another place, so nobody guesses.
    says(
        packer.folder(&at("/a/link/c"), of(1)),
        "there is no folder for /a/link/c",
    );
    says(
        packer.folder(&at("/a/file"), of(1)),
        "/a/file is there already",
    );
    says(
        packer.file(&at("/a"), of(1), here("")),
        "/a is there already",
    );
    says(packer.file(&at("/"), of(1), here("")), "/ is there already");
    says(
        packer.same_file(&at("/b"), &at("/a")),
        "/a is no file that can have another name",
    );
    says(
        packer.same_file(&at("/b"), &at("/c")),
        "/c is no file that can have another name",
    );
    says(
        packer.link(&at("/b"), of(1), b""),
        "the link /b can't lead anywhere",
    );
    says(
        packer.link(&at("/b"), of(1), b"a\0"),
        "the link /b can't lead anywhere",
    );
    says(
        packer.link(&at("/b"), of(1), &[b'a'; LONGEST_TARGET + 1]),
        "the link /b can't lead anywhere",
    );

    // None of that left anything behind.
    packer.same_file(&at("/b"), &at("/a/link")).unwrap();
    packer.special(&at("/a/special"), of(5)).unwrap();
    let runs = Attributes {
        runnable: true,
        ..of(6)
    };
    packer.file(&at("/a/runs"), runs, here("")).unwrap();
    packer.folder(&at("/a"), of(7)).unwrap();
    packer.folder(&at("/"), of(8)).unwrap();
    let packed = packed(packer);
    let tree = packed.tree().unwrap();
    let shown = tree.iter().map(|(path, it)| {
        let [owner, zero, not]: [u64; 3] = it.owner.read();
        assert_eq!((zero, not), (0, !owner), "all of its bytes");
        assert_eq!(it.modified, -3);
        let runs = if it.runnable { ", runs" } else { "" };
        format!(
            "{} of {owner}, links: {}{runs}",
            path.escape_ascii(),
            it.links
        )
    });
    assert_eq!(
        shown.collect::<Vec<_>>(),
        [
            "/ of 8, links: 3",
            "/a of 7, links: 2",
            "/a/file of 1, links: 1",
            "/a/link of 1, links: 2",
            "/a/runs of 6, links: 1, runs",
            "/a/special of 5, links: 1",
            "/b of 1, links: 2",
        ]
    );
    assert_eq!(tree[&b"/a/special"[..]].what, Inside::Special);
}
/// Whoever packs may have something of its own there. A folder goes with all that is in it.
#[test]
fn what_is_forgotten_makes_room() {
    let mut packer = new();
    packer.folder(&at("/a"), of(1)).unwrap();
    let asked = Box::new(|_: &mut dyn Write| panic!("somebody asked for a file without a name"));
    packer
        .file(&at("/a/file"), of(1), Contents::From(asked))
        .unwrap();
    packer.same_file(&at("/again"), &at("/a/file")).unwrap();
    assert!(packer.has(&at("/a/file")) && !packer.has(&at("/a/other")));
    packer.forget(&at("/a")).unwrap();
    assert!(!packer.has(&at("/a")), "what was forgotten is still there");
    packer.forget(&at("/again")).unwrap();
    // It needn't be there, but its folder does.
    packer.forget(&at("/again")).unwrap();
    let says = packer.forget(&at("/a/file")).unwrap_err().to_string();
    assert_eq!(says, "there is no folder for /a/file");
    packer.file(&at("/a"), of(1), here("new")).unwrap();
    let want = BTreeMap::from([(b"/a".to_vec(), Inside::File(b"new".into()))]);
    assert_eq!(inside(&packed(packer)), want);
}

/// A program that maps a file sees what is behind its end.
#[test]
fn nothing_lies_between_two_files() {
    let path = env::temp_dir().join(format!("carrick-packed-{}", process::id()));
    // Somebody had more in there before.
    fs::write(&path, vec![0xee; BLOCK as usize + 5]).unwrap();
    let mut packer = new();
    let sizes = [1, 4095, 4096, 4097, 0, 9000];
    for size in sizes {
        let bytes = Contents::Here(vec![0xaa; size]);
        packer.file(&at(&format!("/{size}")), of(1), bytes).unwrap();
    }
    let mut file = File::options().read(true).write(true).open(&path).unwrap();
    fs::remove_file(&path).unwrap();
    packer.write(&mut file).unwrap();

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

/// Whoever reads files out of an archive can only do it in one order.
#[test]
fn contents_are_asked_for_in_their_order() {
    let asked = RefCell::new(Vec::new());
    let mut packer = new();
    for name in ["/z", "/a", "/m"] {
        let asked = &asked;
        let write = Box::new(move |out: &mut dyn Write| {
            asked.borrow_mut().push(name);
            for _ in 0..3 {
                out.write_all(name.as_bytes())?;
            }
            Ok(())
        });
        packer
            .file(&at(name), of(1), Contents::From(write))
            .unwrap();
    }
    let packed = packed(packer);
    assert_eq!(
        *asked.borrow(),
        ["/z", "/a", "/m"],
        "they came in another order"
    );
    assert_eq!(inside(&packed)[&b"/a"[..]], Inside::File(b"/a/a/a".into()));

    let mut packer = new();
    let fails = Box::new(|_: &mut dyn Write| Err(std::io::Error::other("the archive is torn")));
    packer
        .file(&at("/a"), of(1), Contents::From(fails))
        .unwrap();
    let says = packer.into_file().unwrap_err().to_string();
    assert_eq!(says, "couldn't get what is in /a: the archive is torn");
}

/// Some of everything, and the same on every machine.
fn one_of_each() -> Packer<'static> {
    let mut packer = new();
    for folder in ["/a", "/a/b", "/a/b/c", "/z"] {
        packer.folder(&at(folder), of(1)).unwrap();
    }
    for file in ["/a/b/file", "/a/one", "/a/two", "/z/last"] {
        packer.file(&at(file), of(1), here(file)).unwrap();
    }
    let page = Contents::Here((0..PAGE).map(|n| (n % 251) as u8).collect());
    let runs = Attributes {
        runnable: true,
        ..of(2)
    };
    packer.file(&at("/z/page"), runs, page).unwrap();
    packer.link(&at("/a/link"), of(3), b"../z/last").unwrap();
    packer.same_file(&at("/z/again"), &at("/a/b/file")).unwrap();
    packer.special(&at("/z/special"), of(4)).unwrap();
    packer
}

/// Folders, links and devices can come in any order, and the file is the same. If the files do, their bytes lie elsewhere,
/// and a program sees no difference, not even in a file's number.
#[test]
fn who_was_added_first_shows_nowhere() {
    let add = |others: [usize; 5], files: [usize; 3]| {
        let mut packer = new();
        packer.folder(&at("/"), of(1)).unwrap();
        for which in others {
            match which {
                0 => packer.folder(&at("/b"), of(1)),
                1 => packer.folder(&at("/a"), of(1)),
                2 => packer.link(&at("/c"), of(1), b"a/one"),
                3 => packer.special(&at("/d"), of(1)),
                _ => packer.link(&at("/0"), of(1), b"b"),
            }
            .unwrap();
        }
        for which in files {
            let path = ["/a/one", "/b/two", "/three"][which];
            packer.file(&at(path), of(1), here(path)).unwrap();
        }
        packed(packer)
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
    let mut packer = new();
    packer.folder(&at("/"), of(1)).unwrap();
    let mut all = BTreeMap::new();
    for i in 0..400 {
        let path = format!("/{i:03}{}", "n".repeat(240));
        let text = format!("{i:03}{}", "w".repeat(700));
        if i % 2 == 0 {
            packer.link(&at(&path), of(1), text.as_bytes()).unwrap();
            all.insert(path.into_bytes(), Inside::Link(text.into_bytes()));
        } else {
            packer.file(&at(&path), of(1), here(&text)).unwrap();
            all.insert(path.into_bytes(), Inside::File(text.into_bytes()));
        }
    }
    let there = packed(packer).tree();
    let there = there.map(|tree| {
        let named = tree.into_iter().filter(|(path, _)| path != b"/");
        named.map(|(path, found)| (path, found.what)).collect()
    });
    assert!(there == Ok(all), "a long text has lost its room");
}

impl Packed {
    /// One name in a folder, found by halves.
    pub fn look_up(&self, folder: Folder, wanted: Name<'_>) -> Result<Option<NodeNr>, Damage> {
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
    pub fn climb(&self, mut nr: NodeNr) -> Result<(), Damage> {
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
}
/// One number after another is wrong in everything but the files' own bytes. Whoever reads the file then hears that it's
/// damaged, or gets something of this image. Nobody reads outside the file or goes round in a circle.
#[test]
fn whatever_is_damaged_has_an_answer() {
    let mut packed = packed(one_of_each());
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
    // A device has no bytes. Any other word is noticed or shows somewhere.
    let (size, begins) = (16, 24);
    let nobodys = [("special", size), ("special", begins)];
    assert_eq!(unseen, BTreeSet::from(nobodys));
}

/// What a tree can't be, and somebody makes a file of it all the same.
#[test]
fn a_tree_that_isnt_one_is_refused() {
    let mut packed = packed(one_of_each());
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
