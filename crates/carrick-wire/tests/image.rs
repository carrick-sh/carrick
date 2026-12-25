//! The packed image's format, and what becomes of a file that is damaged.
use carrick_wire::{
    Cursor, Record, WallTime, bytes_of,
    image::{
        BLOCK, BadName, Facts, LONGEST_TARGET, MOST, Name, NameNr, NodeNr, OwnerBytes, PAGE,
        PackedHead, PackedName, PackedNode, Piece, Sizes, Tables, What,
    },
    record,
};

record! { struct Owner { first: u64, rest: [u32; 4] } }

fn facts() -> Facts {
    let owner = Owner {
        first: 1 << 63 | 5,
        rest: [1, 2, 3, u32::MAX],
    };
    Facts {
        links: 3,
        runnable: true,
        modified: WallTime(-5),
        owner: OwnerBytes::of(&owner),
    }
}
fn from_bytes<T: Record>(bytes: &[u8]) -> T {
    Cursor::new(bytes).take().unwrap()
}
fn node_nr(nr: u32) -> NodeNr {
    from_bytes(bytes_of(&nr))
}
fn name_nr(nr: u32) -> NameNr {
    NameNr::new(nr).expect("no name is number 0")
}
/// Any but the root. No file, link or device cares about its number.
const SOME: u32 = 3;
/// A tree with some of everything, and the smallest one that there can be.
const TREES: [Sizes; 2] = [
    Sizes {
        nodes: 3,
        names: 5,
        text: 100,
        data: 2 * PAGE,
    },
    Sizes {
        nodes: 1,
        names: 0,
        text: 0,
        data: 0,
    },
];

#[test]
fn a_head_says_where_everything_is() {
    for sizes in TREES {
        let head = PackedHead::new(sizes).unwrap();
        let after_names = 88 + 72 * u64::from(sizes.nodes) + 16 * u64::from(sizes.names);
        assert_eq!(head.text_at(), after_names);
        assert!(head.data_at() >= after_names + sizes.text);
        assert!(head.data_at().is_multiple_of(PAGE));
        assert!(head.file_len() >= head.data_at() + sizes.data);
        assert!(head.file_len().is_multiple_of(BLOCK) && head.file_len() != 0);
        head.tables(head.file_len()).unwrap();
    }
    let too_much = |sizes| assert_eq!(PackedHead::new(sizes), None);
    let [some, _] = TREES;
    too_much(Sizes {
        text: u64::MAX,
        ..some
    });
    too_much(Sizes {
        data: u64::MAX - PAGE,
        ..some
    });
    // All images of a machine have so much room together, so none has more.
    let mut head = None;
    for (data, fits) in [(MOST - BLOCK, true), (MOST, false)] {
        let sizes = Sizes { data, ..some };
        let is = PackedHead::new(sizes);
        assert_eq!(is.is_some(), fits, "an image with {data} bytes of data");
        head = head.or(is);
    }
    let longest: [u64; 11] = from_bytes(bytes_of(&head.unwrap()));
    for (more, fits) in [(0, true), (BLOCK, false)] {
        let mut words = longest;
        words[2] += more;
        words[10] += more;
        let head: PackedHead = from_bytes(bytes_of(&words));
        let says = head.tables(MOST + more).is_ok();
        assert_eq!(says, fits, "a file with {more} bytes more than any has");
    }
}

#[test]
fn a_damaged_head_is_refused() {
    for sizes in TREES {
        let head = PackedHead::new(sizes).unwrap();
        let len = head.file_len();
        for wrong in [0, len - 1, len - BLOCK, len + 1, len + BLOCK, u64::MAX] {
            let says = head.tables(wrong);
            assert!(says.is_err(), "{wrong} bytes instead of {len}");
        }
        for nr in 0..size_of::<PackedHead>() / 8 {
            let mut words: [u64; 11] = from_bytes(bytes_of(&head));
            let was = words[nr];
            let bits = (0..64).map(|bit| was ^ 1 << bit);
            let others = [0, u64::MAX, was.wrapping_add(1), was.wrapping_sub(1)];
            for is in bits.chain(others).filter(|is| *is != was) {
                words[nr] = is;
                let damaged: PackedHead = from_bytes(bytes_of(&words));
                let says = damaged.tables(len);
                assert!(says.is_err(), "word {nr} is {is:#x} and not {was:#x}");
            }
        }
    }
}

/// Somebody can make a head in which every part begins where the one before it ends, if one counts without the bits that no
/// number has room for. Then a table begins in the middle of another.
#[test]
fn no_part_lies_over_another() {
    let len = 2 * BLOCK;
    let good: [u64; 11] = from_bytes(bytes_of(&PackedHead::new(TREES[0]).unwrap()));
    let [magic, version, ..] = good;
    // With so many, all of them together have as many bytes as a few. Or as none.
    let round = |one: u64| {
        let whole = (u64::MAX / one).wrapping_add(1);
        edges(&[3, whole, u64::MAX / 2 + 1, whole.wrapping_add(len / one)])
    };
    let (mut taken, mut refused) = (0, 0);
    for nodes in round(72) {
        for names in round(16) {
            for data_at in [0, PAGE, 5 * PAGE, len, len + PAGE, 1 << 63] {
                let names_at = nodes.wrapping_mul(72).wrapping_add(88);
                let text_at = names.wrapping_mul(16).wrapping_add(names_at);
                let (text, data) = (data_at.wrapping_sub(text_at), len.wrapping_sub(data_at));
                let words = [
                    magic, version, len, 88, nodes, names_at, names, text_at, text, data_at, data,
                ];
                let head: PackedHead = from_bytes(bytes_of(&words));
                let bytes = [(88, 1), (nodes, 72), (names, 16), (text, 1), (data, 1)];
                let bytes = bytes.map(|(many, one)| u128::from(many) * one);
                let right = nodes > 0 && bytes.iter().sum::<u128>() == u128::from(len);
                let says = head.tables(len);
                assert_eq!(
                    says.is_ok(),
                    right,
                    "the parts lie over each other: {head:?}"
                );
                *(if right { &mut taken } else { &mut refused }) += 1;
            }
        }
    }
    assert!(
        taken > 5 && refused > 500,
        "{taken} taken, {refused} refused"
    );
}

/// Numbers around each border, and those with which a sum wraps around.
fn edges(borders: &[u64]) -> Vec<u64> {
    let around = |border: &u64| [border.wrapping_sub(1), *border, border.wrapping_add(1)];
    let mut all: Vec<_> = borders.iter().flat_map(around).collect();
    all.extend([0, 1, 1 << 32, 1 << 63, u64::MAX - PAGE + 1, u64::MAX]);
    all
}
/// Is it all in there? With numbers that can't wrap around.
fn inside(at: u64, len: u64, from: u64, to: u64) -> bool {
    at >= from && u128::from(at) + u128::from(len) <= u128::from(to)
}

#[test]
fn what_isnt_in_the_file_isnt_found() {
    let [sizes, _] = TREES;
    let head = PackedHead::new(sizes).unwrap();
    let tables = head.tables(head.file_len()).unwrap();
    let (text, data, end) = (head.text_at(), head.data_at(), head.file_len());

    let row = |piece: Option<Piece>| piece.map(|piece| (piece.at(), piece.len()));
    for nr in [0, 1, 2, 3, 4, 5, 6, 1 << 31, u32::MAX] {
        let there = |many, from: u64, each: u64| {
            (1..=many)
                .contains(&nr)
                .then(|| (from + each * u64::from(nr - 1), each))
        };
        let node = row(tables.node(node_nr(nr)));
        assert_eq!(node, there(3, 88, 72), "there is no such node: {nr}");
        let name = row(NameNr::new(nr).and_then(|nr| tables.name(nr)));
        let names = 88 + 3 * 72;
        assert_eq!(name, there(5, names, 16), "there is no such name: {nr}");
    }

    let mut found = 0;
    let mut same = |is: Option<Piece>, at: u64, len: u64, right: bool, why: &str| {
        let wants = right.then_some((at, len));
        assert_eq!(row(is), wants, "{len} bytes at {at:#x}: {why}");
        found += usize::from(right);
    };
    for at in edges(&[text, data, data + PAGE, end - PAGE, end]) {
        for len in edges(&[100, 255, 4095, data - text, PAGE, end - data, end]) {
            let link = match tables.what(node_nr(SOME), &PackedNode::link(facts(), at, len)) {
                Some(What::Link(way)) => Some(way),
                other => other.map(|other| panic!("a link is {other:?}")),
            };
            let fits = (1..=LONGEST_TARGET as u64).contains(&len);
            let there = inside(at, len, text, data);
            let why = if fits {
                "it isn't inside the text"
            } else {
                "it's too long, or empty"
            };
            same(link, at, len, there && fits, why);

            let file = match tables.what(node_nr(SOME), &PackedNode::file(facts(), at, len)) {
                Some(What::File(bytes)) => Some(bytes.piece()),
                other => other.map(|other| panic!("a file is {other:?}")),
            };
            let there = inside(at, len, data, end);
            let why = if there && !at.is_multiple_of(PAGE) {
                "it begins in the middle of a page"
            } else {
                "it isn't inside the data"
            };
            same(file, at, len, there && at.is_multiple_of(PAGE), why);

            let Ok(short) = u32::try_from(len) else {
                continue;
            };
            let name = tables.text(&PackedName::new(at, short, NodeNr::ROOT));
            let fits = (1..=Name::LONGEST as u64).contains(&len);
            let why = if fits {
                "it isn't inside the text"
            } else {
                "it's too long, or empty"
            };
            same(name, at, len, inside(at, len, text, data) && fits, why);
        }
    }
    assert!(found > 50, "only {found} were right");
}

#[test]
fn a_folder_has_its_own_names_only() {
    let [sizes, _] = TREES;
    let head = PackedHead::new(sizes).unwrap();
    let tables = head.tables(head.file_len()).unwrap();
    let nr = name_nr;
    let folder = |first, many| {
        let node = PackedNode::folder(facts(), nr(first), many, NodeNr::ROOT, Some(nr(1)));
        match tables.what(node_nr(SOME), &node)? {
            What::Folder(folder) => Some(folder),
            other @ (What::File(_) | What::Link(_) | What::Special) => {
                panic!("a folder is {other:?}")
            }
        }
    };
    let some = folder(2, 3).unwrap();
    assert_eq!((some.len(), some.is_empty()), (3, false));
    assert_eq!(
        (some.parent(), some.own_name()),
        (NodeNr::ROOT, Some(nr(1)))
    );
    let names: Vec<_> = (0..5).map(|place| some.name(place)).collect();
    assert_eq!(names, [Some(nr(2)), Some(nr(3)), Some(nr(4)), None, None]);
    assert_eq!(some.name(u32::MAX), None);
    assert!(folder(6, 0).unwrap().is_empty());
    for (first, many) in [(1, 6), (6, 1), (7, 0), (3, u32::MAX), (u32::MAX, 1)] {
        let says = folder(first, many);
        assert_eq!(
            says, None,
            "{many} names from number {first} on aren't inside"
        );
    }
}

/// If it isn't, whoever goes up from it never arrives. The packer gives a folder its number before all that is in it.
#[test]
fn a_folder_is_in_one_before_it() {
    let [sizes, _] = TREES;
    let head = PackedHead::new(sizes).unwrap();
    let tables = head.tables(head.file_len()).unwrap();
    let all = [0, 1, 2, 3, 4, 5, 6, 1 << 31, u32::MAX];
    for nr in all {
        for parent in all {
            for own in all {
                let own = NameNr::new(own);
                let node = PackedNode::folder(facts(), name_nr(1), 0, node_nr(parent), own);
                let says = tables.what(node_nr(nr), &node);
                // The table has five names.
                let named = own.is_some_and(|own| own <= name_nr(5));
                let is_root = nr == 1;
                let (above, called) = if is_root {
                    (parent == 1, own.is_none())
                } else {
                    (1 <= parent && parent < nr, named)
                };
                let word = if called { "is in folder" } else { "is called" };
                assert_eq!(
                    says.is_some(),
                    above && called,
                    "folder {nr} {word} {parent}, {own:?}"
                );
            }
        }
    }
}

#[test]
fn the_root_is_a_folder() {
    let [sizes, _] = TREES;
    let head = PackedHead::new(sizes).unwrap();
    let tables = head.tables(head.file_len()).unwrap();
    let (text, data) = (head.text_at(), head.data_at());
    for node in [
        PackedNode::file(facts(), data, 1),
        PackedNode::link(facts(), text, 1),
        PackedNode::special(facts()),
    ] {
        let elsewhere = tables.what(node_nr(SOME), &node);
        assert!(elsewhere.is_some());
        let root = tables.what(NodeNr::ROOT, &node);
        assert_eq!(root, None, "{elsewhere:?} is the root");
    }
}

#[test]
fn the_head_is_where_it_was_written() {
    let head = PackedHead::new(TREES[0]).unwrap();
    let mut file = bytes_of(&head).to_vec();
    file.resize(head.file_len() as usize, 0);
    let piece = &file[Piece::HEAD.at() as usize..][..Piece::HEAD.len() as usize];
    assert_eq!(from_bytes::<PackedHead>(piece), head);
    assert_eq!(piece.len(), bytes_of(&head).len());
}

/// Each byte that a name may have, and what makes it none.
#[test]
fn a_name_is_one_step() {
    let is = |bytes: &[u8]| Name::new(bytes).map(|name| name.bytes().to_vec());
    for byte in 0..=u8::MAX {
        let want = |bytes: &[u8]| match byte {
            0 => Err(BadName::HasZero),
            b'/' => Err(BadName::HasSlash),
            _ => Ok(bytes.to_vec()),
        };
        for name in [&[b'a', byte][..], &[byte, b'a'], &[b'.', b'.', byte]] {
            assert_eq!(is(name), want(name), "{:?}", name.escape_ascii());
        }
    }
    let longest = [b'n'; Name::LONGEST];
    assert_eq!(is(&longest), Ok(longest.to_vec()));
    assert_eq!(is(&[b'/'; Name::LONGEST + 1]), Err(BadName::TooLong));
    assert_eq!(is(b""), Err(BadName::Empty));
    for dots in [&b"."[..], b".."] {
        assert_eq!(is(dots), Err(BadName::Dots));
    }
    for name in [&b"..."[..], b".a", b"a.", b"..a"] {
        assert_eq!(is(name), Ok(name.to_vec()));
    }
    // This is the order of the names in a folder.
    let sorted = [&b"B"[..], b"a", b"a b", b"a-b", b"a.b", b"ab", b"\xff"];
    let sorted = sorted.map(|name| Name::new(name).unwrap());
    assert!(sorted.is_sorted_by(|one, next| one < next));
    assert_eq!(format!("{:?}", sorted[6]), r#""\xff""#);
}

#[test]
fn a_node_says_what_went_into_it() {
    let [sizes, _] = TREES;
    let tables: Tables = {
        let head = PackedHead::new(sizes).unwrap();
        head.tables(head.file_len()).unwrap()
    };
    let special = PackedNode::special(facts());
    assert_eq!(tables.what(node_nr(SOME), &special), Some(What::Special));
    assert_eq!(special.facts(), facts());
    let owner: Owner = special.facts().owner.read();
    assert_eq!(
        (owner.first, owner.rest),
        (1 << 63 | 5, [1, 2, 3, u32::MAX])
    );

    let right: [u32; 18] = from_bytes(bytes_of(&special));
    for (word, name, others) in [
        (0, "kind", &[0, 5, 1 << 31, u32::MAX][..]),
        (2, "runnable", &[2, 1 << 31, u32::MAX]),
        (11, "spare", &[1, 1 << 31, u32::MAX]),
    ] {
        for other in others {
            let mut words = right;
            words[word] = *other;
            let damaged: PackedNode = from_bytes(bytes_of(&words));
            let says = tables.what(node_nr(SOME), &damaged);
            assert_eq!(says, None, "the word `{name}` is {other}");
        }
    }
}
