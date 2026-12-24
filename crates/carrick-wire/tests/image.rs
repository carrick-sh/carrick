//! The packed image's format, and what becomes of a file that is damaged.
use carrick_wire::{
    Cursor, Record, WallTime, bytes_of,
    image::{
        BLOCK, Facts, NameNr, NodeNr, OwnerBytes, PAGE, PackedHead, PackedName, PackedNode, Piece,
        Sizes, Tables, What,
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
        let node = row(tables.node(from_bytes(bytes_of(&nr))));
        assert_eq!(node, there(3, 88, 72), "there is no such node: {nr}");
        let name = row(tables.name(from_bytes(bytes_of(&nr))));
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
        for len in edges(&[100, 255, data - text, PAGE, end - data, end]) {
            let link = match tables.what(&PackedNode::link(facts(), at, len)) {
                Some(What::Link(way)) => Some(way),
                other => other.map(|other| panic!("a link is {other:?}")),
            };
            same(
                link,
                at,
                len,
                inside(at, len, text, data),
                "it isn't inside the text",
            );

            let file = match tables.what(&PackedNode::file(facts(), at, len)) {
                Some(What::File(bytes)) => Some(bytes),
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
            let right = inside(at, len, text, data) && (1..=255).contains(&len);
            same(name, at, len, right, "it isn't inside the text, or no name");
        }
    }
    assert!(found > 50, "only {found} were right");
}

#[test]
fn a_folder_has_its_own_names_only() {
    let [sizes, _] = TREES;
    let head = PackedHead::new(sizes).unwrap();
    let tables = head.tables(head.file_len()).unwrap();
    let nr = |nr: u32| from_bytes::<NameNr>(bytes_of(&nr));
    let folder = |first, many| {
        let node = PackedNode::folder(facts(), nr(first), many, NodeNr::ROOT, Some(nr(1)));
        match tables.what(&node)? {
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

#[test]
fn a_node_says_what_went_into_it() {
    let [sizes, _] = TREES;
    let tables: Tables = {
        let head = PackedHead::new(sizes).unwrap();
        head.tables(head.file_len()).unwrap()
    };
    let special = PackedNode::special(facts());
    assert_eq!(tables.what(&special), Some(What::Special));
    assert_eq!(special.facts(), facts());
    let owner: Owner = special.facts().owner.read();
    assert_eq!(
        (owner.first, owner.rest),
        (1 << 63 | 5, [1, 2, 3, u32::MAX])
    );

    // The kind is the first word. No other number is one.
    let mut words: [u32; 18] = from_bytes(bytes_of(&special));
    for kind in [0, 5, 1 << 31, u32::MAX] {
        words[0] = kind;
        let damaged: PackedNode = from_bytes(bytes_of(&words));
        assert_eq!(tables.what(&damaged), None, "kind {kind}");
    }
}
