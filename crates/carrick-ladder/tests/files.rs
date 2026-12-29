//! `carrick-files` over packed images, as the kernel uses it. The machine is the fake CPU's, and its host maps the files.
use carrick_arch::{PAGE, Pages, Rights, UserVa, VaRange};
use carrick_files::{
    Attr, Called, FileEnd, Kind, Listed, Mark, Name, OwnerBytes, ReadEnd, TreeSize,
};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, FakeCpu, Refuse, Setup},
    one_each::own_errands,
    toy::map_pages,
};
use carrick_linux::{
    About, Contents, Device, Gid, Image, Mode, Packer, Special, TreePath, Uid, WallTime,
};
use carrick_linux_abi::Owner;
use carrick_mem::{AccessError, ImageBytes, Space, Transfer, UserRange};
use carrick_sync::{At, Current, Top, Until};
use carrick_wire::{
    Cursor, Gpa, Racy, Record, bytes_of,
    image::{BLOCK, NodeNr, PackedHead, PackedName, PackedNode, Piece, Tables, What},
};
use std::{
    collections::BTreeSet,
    env,
    fs::{self, File},
    ops::ControlFlow,
    os::unix::fs::FileExt,
    process,
};

type Node = carrick_files::Node<Fake>;
/// A thread of the kernel.
struct Cx<'a, 'b, 'c> {
    at: &'a mut At<'b, Top>,
    me: &'a Current<'c, Fake>,
}
fn in_the_kernel(name: &str, test: impl Fn(&mut Cx<'_, '_, '_>) + Sync) {
    alone(name, || {
        let setup = Setup {
            cpus: 1,
            ram: 32 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |_, at, me| test(&mut Cx { at, me }));
    })
}
impl Cx<'_, '_, '_> {
    fn attr(&mut self, of: &Node) -> Result<Attr, FileEnd> {
        of.attr(self.at, self.me, Until::default())
    }
    fn lookup(&mut self, folder: &Node, name: &[u8]) -> Result<Option<Node>, FileEnd> {
        let name = Name::new(name).expect("a name");
        folder.lookup(self.at, self.me, name, Until::default())
    }
    /// A path from the root, one name after the other.
    fn go(&mut self, root: &Node, path: &str) -> Node {
        path.split('/').fold(root.clone(), |here, name| {
            let there = self
                .lookup(&here, name.as_bytes())
                .expect("it isn't damaged");
            there.unwrap_or_else(|| panic!("{path} isn't there"))
        })
    }
    fn target(&mut self, link: &Node) -> Result<Vec<u8>, FileEnd> {
        let way = link.target(self.at, self.me, Until::default())?;
        Ok(way.to_vec())
    }
    fn parent(&mut self, folder: &Node) -> Result<Node, FileEnd> {
        folder.parent(self.at, self.me, Until::default())
    }
    fn called(&mut self, folder: &Node) -> Result<Option<Called<Fake>>, FileEnd> {
        folder.called(self.at, self.me, Until::default())
    }
    /// Up to `most` names behind `after`, and where the next call would go on.
    fn list(
        &mut self,
        folder: &Node,
        after: Mark,
        most: usize,
    ) -> Result<(Listing, Mark), FileEnd> {
        let (mut all, mut mark) = (Vec::new(), after);
        let each = |_: &mut At<'_, _>, one: Listed<'_>| {
            all.push((one.name.bytes().to_vec(), one.nr, one.kind));
            mark = one.mark;
            match all.len() < most {
                true => ControlFlow::Continue(()),
                false => ControlFlow::Break(()),
            }
        };
        let end = folder.list(self.at, self.me, after, Until::default(), each)?;
        assert_eq!(end.is_break(), all.len() == most, "it says who broke off");
        Ok((all, mark))
    }
    fn look_at(&mut self, file: &Node, from: u64, len: usize) -> Result<Vec<u8>, FileEnd> {
        let mut to = vec![0; len];
        let n = file.look_at(self.at, self.me, from, &mut to, Until::default())?;
        to.truncate(n);
        Ok(to)
    }
}
/// The name, the number and the kind of each.
type Listing = Vec<(Vec<u8>, u64, Kind)>;

const ABOUT: About = About {
    user: Uid(7),
    group: Gid(8),
    mode: Mode(0o640),
    modified: WallTime(-3),
};
fn at(path: &str) -> TreePath {
    TreePath::new(path).expect("a path")
}
fn here(text: &[u8]) -> Contents<'static> {
    Contents::Here(text.into())
}
fn packed(fill: impl FnOnce(&mut Packer<'_>)) -> Image {
    let mut packer = Packer::new();
    fill(&mut packer);
    Image::of(packer).expect("room for a small file")
}
/// Links that lead to their own names, so whoever has one knows which it is. They take no page each.
fn folder_of_links(packer: &mut Packer<'_>, path: &str, names: &[String]) {
    packer.folder(&at(path), ABOUT).expect("a new folder");
    for name in names {
        let path = at(&format!("{path}/{name}"));
        packer
            .link(&path, ABOUT, name.as_bytes())
            .expect("a new name")
    }
}
fn root_of(image: &Image) -> Node {
    Node::root_of(FakeCpu::image(image.file())).expect("a good image")
}

/// The bytes of a small packed file, to be damaged. What lies behind these is zero.
struct Whole {
    all: Vec<u8>,
    tables: Tables,
}
impl Whole {
    fn of(image: &Image) -> Whole {
        let len = image.file().metadata().expect("its length").len();
        let mut all = vec![0; len as usize];
        image.file().read_exact_at(&mut all, 0).expect("its bytes");
        let head: PackedHead = Cursor::new(&all).take().expect("a head");
        let tables = head.tables(len).expect("a good head");
        assert_eq!(len, BLOCK, "a small one");
        // Whole pages first, because Miri needs too long for two million single bytes.
        let is_empty = |page: &&[u8]| **page == [0; PAGE];
        let empty = all.rchunks(PAGE).take_while(is_empty).count();
        all.truncate(all.len() - empty * PAGE);
        let last = all.iter().rposition(|byte| *byte != 0);
        all.truncate(last.expect("a head") + 1);
        Whole { all, tables }
    }
    fn record<T: Record>(&self, at: Option<Piece>) -> (usize, T) {
        let at = at.expect("it's there").at() as usize;
        let record = Cursor::new(&self.all[at..]).take();
        (at, record.expect("it's inside"))
    }
    /// Where a node is in the file.
    fn node(&self, nr: u64) -> usize {
        self.record::<PackedNode>(self.tables.node(number(nr))).0
    }
    /// Where name number `place` of a folder is in the file.
    fn name(&self, folder: u64, place: u32) -> usize {
        let (_, node) = self.record(self.tables.node(number(folder)));
        let Some(What::Folder(folder)) = self.tables.what(number(folder), &node) else {
            panic!("it's a folder")
        };
        let name = self.tables.name(folder.name(place).expect("a name"));
        self.record::<PackedName>(name).0
    }
    fn with(&self, change: impl FnOnce(&mut [u8])) -> Vec<u8> {
        let mut all = self.all.clone();
        change(&mut all);
        all
    }
}
fn number(nr: u64) -> NodeNr {
    let nr = u32::try_from(nr).expect("a small number");
    Cursor::new(bytes_of(&nr)).take().expect("as long as one")
}
/// Where these are in a [`PackedName`].
const LENGTH: usize = 8;
const LEADS_TO: usize = 12;
/// And in a [`PackedNode`].
const KIND: usize = 0;
const PARENT: usize = 12;
const SIZE: usize = 16;
const PLACE: usize = 24;
const OWN: usize = 40;

/// Many images of one block each, one behind the other in one file.
struct Many {
    file: File,
    many: u64,
}
impl Many {
    fn new() -> Many {
        let path = env::temp_dir().join(format!("carrick-files-{}", process::id()));
        let mut how = File::options();
        let file = how.read(true).write(true).create_new(true).open(&path);
        fs::remove_file(&path).expect("nobody else needs its name");
        let file = file.expect("a new file");
        Many { file, many: 0 }
    }
    fn add(&mut self, image: &[u8]) {
        let first = self.many * BLOCK;
        self.file.write_all_at(image, first).expect("room for it");
        self.many += 1;
        self.file.set_len(self.many * BLOCK).expect("room for it");
    }
    fn mapped(&self) -> impl Iterator<Item = ImageBytes> {
        let first = FakeCpu::map_image(&self.file).start.0;
        (0..self.many).map(move |nr| {
            // SAFETY: the file has `many` blocks, and all of it was mapped just now.
            let image = unsafe { ImageBytes::new::<Fake>(Gpa(first + nr * BLOCK), BLOCK) };
            image.expect("it's in its area")
        })
    }
}
fn damaged(image: Vec<u8>) -> Node {
    let mut one = Many::new();
    one.add(&image);
    let image = one.mapped().next().expect("the only one");
    Node::root_of(image).expect("the head and the root are as they were")
}

/// Folders of any size, and beside each name also those that differ from it by a letter.
#[test]
fn every_name_is_found_and_no_other() {
    const MANY: u32 = if cfg!(miri) { 20 } else { 3000 };
    in_the_kernel("every_name_is_found_and_no_other", |cx| {
        let sizes = [0, 1, 2, 3, MANY];
        let names = |n: u32| (0..n).map(|i| format!("{:x}", i * 7919 % 100_003));
        let image = packed(|packer| {
            for n in sizes {
                folder_of_links(packer, &format!("/{n}"), &names(n).collect::<Vec<_>>())
            }
        });
        let root = root_of(&image);
        for n in sizes {
            let there: BTreeSet<Vec<u8>> = names(n).map(String::into_bytes).collect();
            assert_eq!(there.len(), n as usize, "each name is another one");
            let folder = cx.go(&root, &n.to_string());
            let near = there.iter().flat_map(|name| {
                let (last, rest) = name.split_last().expect("a letter");
                let other = |last: u8| [rest, &[last]].concat();
                let longer = [&name[..], b"0"].concat();
                let all = [other(last - 1), other(last + 1), longer, rest.to_vec()];
                all.into_iter()
                    .chain([name.clone(), name.to_ascii_uppercase()])
            });
            for name in near.chain([b"a".to_vec(), b"\xff".to_vec()]) {
                // A zero without its last letter is empty, and the letter before 0 is a slash.
                if Name::new(&name).is_err() {
                    continue;
                }
                let found = cx.lookup(&folder, &name).expect("it isn't damaged");
                let found = found.map(|link| cx.target(&link).expect("where it leads"));
                let should = there.get(&name);
                let text = name.escape_ascii();
                assert_eq!(found.as_ref(), should, "{text} is in a folder of {n}");
            }
        }
    })
}
/// All names lie in one table, and those of the next folder come right behind a folder's own.
#[test]
fn a_lookup_never_leaves_its_folder() {
    in_the_kernel("a_lookup_never_leaves_its_folder", |cx| {
        let folders = [("a", "12"), ("b", "3"), ("c", ""), ("d", "4"), ("e", "56")];
        let names = |all: &str| all.chars().map(String::from).collect::<Vec<_>>();
        let image = packed(|packer| {
            for (folder, all) in folders {
                folder_of_links(packer, &format!("/{folder}"), &names(all))
            }
        });
        let root = root_of(&image);
        for (folder, all) in folders {
            let its = cx.go(&root, folder);
            for name in names("123456") {
                let found = cx.lookup(&its, name.as_bytes()).expect("it isn't damaged");
                let should = all.contains(&name);
                let what = format!("{name}, asked in {folder}, is in the folder next to it");
                assert_eq!(found.is_some(), should, "{what}");
            }
        }
    })
}

/// Two folders in a folder, and one of each kind.
fn one_of_each(packer: &mut Packer<'_>) {
    let about = |n| About {
        modified: WallTime(n),
        ..ABOUT
    };
    packer.folder(&at("/a"), about(1)).expect("new");
    packer.folder(&at("/a/b"), about(2)).expect("new");
    packer.folder(&at("/a/b/c"), about(3)).expect("new");
    packer
        .file(&at("/a/file"), about(4), here(b"some bytes"))
        .expect("new");
    packer.link(&at("/a/link"), about(5), b"b/c").expect("new");
    let null = Special::Characters(Device::NULL);
    packer.device(&at("/a/null"), about(6), null).expect("new");
    packer.folder(&at("/z"), about(7)).expect("new");
}
/// All that one can ask about a tree, from the root on. Damage is an answer like others.
fn everything(cx: &mut Cx<'_, '_, '_>, root: &Node) -> Vec<String> {
    let (mut says, mut folders) = (Vec::new(), vec![root.clone()]);
    while let Some(folder) = folders.pop() {
        assert!(says.len() < 1000, "this tree has no end");
        let own = cx.attr(&folder);
        let above = cx.parent(&folder).map(|above| above.id());
        let called = cx.called(&folder);
        let called = called.map(|it| it.map(|it| (it.above.id(), it.name.to_vec())));
        says.push(format!("{own:?} {above:?} {called:?}"));
        let list = cx.list(&folder, Mark::default(), usize::MAX);
        says.push(format!("{list:?}"));
        for (name, nr, kind) in list.map(|(list, _)| list).unwrap_or_default() {
            let there = cx.lookup(&folder, &name).expect("it was listed");
            let there = there.expect("it was listed, and a search doesn't find it");
            assert_eq!(there.id().nr, nr, "one name leads to two places");
            let attr = cx.attr(&there).expect("it was listed");
            assert_eq!(attr.kind, kind, "it's of two kinds");
            let bytes = cx.look_at(&there, 0, 64);
            let way = cx.target(&there);
            says.push(format!("{attr:?} {bytes:?} {way:?}"));
            if kind == Kind::Folder {
                folders.push(there)
            }
        }
    }
    says
}
/// Each number of a small image is another one, and all that can be asked gets an answer: of this image, or that it's
/// damaged.
#[test]
#[cfg_attr(
    miri,
    ignore = "it asks more than a thousand images, and Miri takes seconds for each"
)]
fn each_word_changed() {
    const WORD: usize = 4;
    in_the_kernel("each_word_changed", |cx| {
        let image = packed(one_of_each);
        let whole = Whole::of(&image);
        let right = everything(cx, &root_of(&image));
        let nodes = whole.node(1);
        let kinds: Vec<_> = (1..)
            .map_while(|nr| {
                let at = whole.tables.node(number(nr))?;
                let (_, node) = whole.record(Some(at));
                whole.tables.what(number(nr), &node)
            })
            .map(|what| match what {
                What::File(_) => "file",
                What::Folder(_) => "folder",
                What::Link(_) => "link",
                What::Special => "special",
            })
            .collect();
        let head: PackedHead = whole.record(Some(Piece::HEAD)).1;
        let tables = &whole.all[..head.data_at() as usize];
        let used = tables.iter().rposition(|byte| *byte != 0).expect("a name");

        let (mut changed, mut whose) = (Many::new(), Vec::new());
        for at in (0..=used).step_by(WORD) {
            let was: u32 = Cursor::new(&whole.all[at..]).take().expect("a word");
            let slashes = u32::MAX / 255 * u32::from(b'/');
            let news = [
                0,
                1,
                2,
                kinds.len() as u32,
                was ^ 1,
                was.wrapping_add(1),
                was.wrapping_sub(1),
                1 << 31,
                u32::MAX,
                slashes,
            ];
            for new in BTreeSet::from(news).into_iter().filter(|new| *new != was) {
                changed.add(&whole.with(|all| all[at..][..WORD].copy_from_slice(bytes_of(&new))));
                whose.push(at);
            }
        }
        let (mut refused, mut seen) = (0, BTreeSet::new());
        for (image, at) in changed.mapped().zip(&whose) {
            let shows = match Node::root_of(image) {
                Err(_) => {
                    refused += 1;
                    true
                }
                // Another image has another number, and nothing else in it differs.
                Ok(root) => {
                    let tree = |nr| format!("tree: TreeId({nr})");
                    let own = tree(root.id().tree.get());
                    let says = everything(cx, &root).into_iter();
                    let says: Vec<_> = says.map(|line| line.replace(&own, &tree(1))).collect();
                    says != right
                }
            };
            if shows {
                seen.insert(*at);
            }
        }
        assert!(refused > 100, "only {refused} heads were refused");
        // A word that nobody looks at: only a folder is somewhere and is called something, and a device has no bytes.
        let unseen = whose.iter().filter(|at| !seen.contains(at)).map(|at| {
            let at = at - nodes;
            (
                kinds[at / size_of::<PackedNode>()],
                at % size_of::<PackedNode>(),
            )
        });
        let begins = [16, 20, 24, 28];
        let nobodys = ["file", "link", "special"].map(|kind| [PARENT, OWN].map(|at| (kind, at)));
        let nobodys = nobodys.into_iter().flatten();
        let nobodys = nobodys.chain(begins.map(|at| ("special", at)));
        assert_eq!(unseen.collect::<BTreeSet<_>>(), nobodys.collect());
    })
}

/// Damage that takes two numbers, so whoever changes one at a time never meets it.
#[test]
fn two_wrong_numbers_are_damage() {
    in_the_kernel("two_wrong_numbers_are_damage", |cx| {
        let image = packed(one_of_each);
        let (root, whole) = (root_of(&image), Whole::of(&image));
        let paths = ["a", "a/b", "a/b/c", "a/file", "z"];
        let [a, b, c, file, z] = paths.map(|path| cx.go(&root, path).id().nr);
        let head: PackedHead = whole.record(Some(Piece::HEAD)).1;
        let (data, last_page) = (head.data_at(), u64::MAX - PAGE as u64 + 1);
        // How much node number `nr` has, and where.
        let has = |nr: u64, size: u64, place: u64| {
            let node = whole.node(nr);
            vec![
                (node + SIZE, bytes_of(&size).to_vec()),
                (node + PLACE, bytes_of(&place).to_vec()),
            ]
        };
        let as_much = |nr: u64, as_: u64| {
            let of = |field| {
                let mut number = Cursor::new(&whole.all[whole.node(as_) + field..]);
                number.take::<u64>().expect("it's inside")
            };
            has(nr, of(SIZE), of(PLACE))
        };
        let file_kind = (whole.node(1) + KIND, bytes_of(&1_u32).to_vec());
        let first_name = whole.name(a, 0);
        let its_text: u64 = Cursor::new(&whole.all[first_name..])
            .take()
            .expect("it's inside");
        let dots = vec![
            (its_text as usize, b"..".to_vec()),
            (first_name + LENGTH, bytes_of(&2_u32).to_vec()),
        ];
        let rows = [
            ("a folder has the names of another one", as_much(z, a)),
            ("a folder has the root's names", as_much(z, 1)),
            ("a folder is in itself", as_much(c, b)),
            ("a folder's names go round 2^64", has(z, 2, u64::MAX)),
            ("a folder's names begin at 2^32", has(z, 1, 1 << 32)),
            ("a folder has 2^64 names", has(z, u64::MAX, 0)),
            ("a file goes round 2^64", has(file, PAGE as u64, last_page)),
            ("a file is longer than all", has(file, u64::MAX, data)),
            (
                "the root is a file",
                [has(1, 1, data), vec![file_kind]].concat(),
            ),
            ("a name is `..`", dots),
        ];
        let is_whole = everything(cx, &damaged(whole.all.clone()));
        let hears_of_damage = |says: &[String]| says.iter().any(|line| line.contains("Damaged"));
        assert!(!hears_of_damage(&is_whole), "nothing is changed yet");
        for (what, changes) in rows {
            let mut changed = Many::new();
            changed.add(&whole.with(|all| {
                for (at, new) in changes {
                    all[at..][..new.len()].copy_from_slice(&new)
                }
            }));
            let image = changed.mapped().next().expect("the only one");
            let noticed = match Node::root_of(image) {
                Ok(root) => hears_of_damage(&everything(cx, &root)),
                Err(_) => true,
            };
            assert!(noticed, "{what}, and nobody hears of it");
        }
    })
}
/// Up to four numbers of a small image are other ones, picked at random but the same in every run. Each question still gets
/// an answer, and no way through the tree goes on for ever.
#[test]
fn any_numbers_get_an_answer() {
    const IMAGES: u64 = if cfg!(miri) { 6 } else { 3000 };
    in_the_kernel("any_numbers_get_an_answer", |cx| {
        let whole = Whole::of(&packed(one_of_each));
        let head: PackedHead = whole.record(Some(Piece::HEAD)).1;
        let tables = head.data_at();
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let mut changed = Many::new();
        for _ in 0..IMAGES {
            changed.add(&whole.with(|all| {
                for _ in 0..=below(4) {
                    // Rarely one of the head, because then nobody gets any further.
                    let (from, to) = match below(12) {
                        0 => (0, size_of::<PackedHead>() as u64),
                        _ => (whole.node(1) as u64, tables),
                    };
                    let width = [4, 8][below(2) as usize];
                    let at = (from + below(to - from - width)) / width * width;
                    let was: u64 = Cursor::new(&all[at as usize..]).take().expect("a number");
                    let new = match below(8) {
                        0 => below(u64::MAX),
                        1 => 0,
                        2 => was.wrapping_add(1),
                        3 => was.wrapping_sub(1),
                        4 => below(20),
                        5 => u64::MAX - below(3),
                        6 => below(3 * PAGE as u64),
                        _ => was ^ 1 << below(64),
                    };
                    let new = &bytes_of(&new)[..width as usize];
                    all[at as usize..][..new.len()].copy_from_slice(new)
                }
            }));
        }
        let (mut refused, mut answers) = (0, 0);
        for image in changed.mapped() {
            match Node::root_of(image) {
                Err(_) => refused += 1,
                Ok(root) => {
                    let says = everything(cx, &root);
                    answers += u64::from(says.iter().any(|line| line.contains("Damaged")))
                }
            }
        }
        // Miri's few say nothing about how many there should be.
        let some = IMAGES / 20;
        let is_enough = |many: u64| cfg!(miri) || many > some;
        assert!(is_enough(refused), "only {refused} were refused");
        assert!(
            is_enough(answers),
            "only {answers} showed their damage later"
        );
    })
}

/// A name leads to a folder that is somewhere else, or a folder says that it is.
#[test]
fn a_folder_says_the_way_to_it() {
    in_the_kernel("a_folder_says_the_way_to_it", |cx| {
        let image = packed(one_of_each);
        let (root, whole) = (root_of(&image), Whole::of(&image));
        let nr = |cx: &mut Cx<'_, '_, '_>, path| cx.go(&root, path).id().nr;
        let [a, b, c, z] = ["a", "a/b", "a/b/c", "z"].map(|path| nr(cx, path));
        let put = |at: usize, nr: u64| {
            whole.with(|all| all[at..][..4].copy_from_slice(bytes_of(&number(nr))))
        };
        // `/a/b/c` is the root, or `/a` again, or `/a/b` itself, or `/z`, which would be in two places.
        for other in [1, a, b, z] {
            let root = damaged(put(whole.name(b, 0) + LEADS_TO, other));
            let folder = cx.go(&root, "a/b");
            let found = cx.lookup(&folder, b"c").map(|it| it.map(|it| it.id().nr));
            let what = "this isn't the way to it";
            assert!(matches!(found, Err(FileEnd::Damaged)), "{what}: {found:?}");
            let list = cx.list(&folder, Mark::default(), 9);
            assert!(matches!(list, Err(FileEnd::Damaged)), "{what}: {list:?}");
        }
        // The name is right, and the folder says that it's in another one, or called something else.
        let first = 1;
        let wrong = [
            ("a/b", "c", whole.node(c) + PARENT, z),
            ("a", "b", whole.node(b) + PARENT, z),
            ("a", "b", whole.node(b) + OWN, first),
        ];
        for (above, name, at, other) in wrong {
            let folder = cx.go(&damaged(put(at, other)), above);
            let found = cx.lookup(&folder, name.as_bytes());
            let found = found.map(|it| it.map(|it| it.id().nr));
            let is_noticed = matches!(found, Err(FileEnd::Damaged));
            assert!(is_noticed, "{above}/{name} is somewhere else: {found:?}");
        }
    })
}
/// Up to the root, and no further.
#[test]
fn the_roots_parent_is_the_root() {
    in_the_kernel("the_roots_parent_is_the_root", |cx| {
        let root = root_of(&packed(one_of_each));
        let above = cx.parent(&root).map(|above| above.id());
        let is_itself = matches!(above, Ok(id) if id == root.id());
        assert!(is_itself, "the root is in itself, and not in {above:?}");
        assert!(matches!(cx.called(&root), Ok(None)), "the root has no name");

        let (mut folder, mut way) = (cx.go(&root, "a/b/c"), Vec::new());
        while let Some(Called { above, name }) = cx.called(&folder).expect("it isn't damaged") {
            assert_eq!(cx.parent(&folder).expect("the same").id(), above.id());
            way.push(name.to_vec());
            folder = above;
        }
        assert_eq!(way, [b"c", b"b", b"a"], "the way up");
        assert_eq!(folder.id(), root.id());
    })
}

/// In parts of any size, and from each place.
#[test]
fn list_goes_on_where_it_was() {
    in_the_kernel("list_goes_on_where_it_was", |cx| {
        let names: Vec<_> = (0..50).map(|i| format!("{i:02}")).collect();
        let folder = |packer: &mut Packer<'_>| folder_of_links(packer, "/f", &names);
        let folder = cx.go(&root_of(&packed(folder)), "f");
        let all = cx
            .list(&folder, Mark::default(), usize::MAX)
            .expect("all")
            .0;
        let listed = all.iter().map(|(name, ..)| name.clone());
        let should = names.iter().map(|name| name.clone().into_bytes());
        assert!(listed.eq(should), "sorted by their bytes");
        for some in [1, 2, 7, 49, 50, 51] {
            let (mut mark, mut parts) = (Mark::default(), Vec::new());
            // One more than there are, so that it ends whatever happens.
            for _ in 0..=names.len() {
                let (part, next) = cx.list(&folder, mark, some).expect("a part");
                parts.extend(part);
                mark = next;
            }
            assert!(parts == all, "{some} at a time, it went on somewhere else");
        }
        for behind in [51, u64::from(u32::MAX), 1 << 32, u64::MAX] {
            let (none, mark) = cx.list(&folder, Mark(behind), 9).expect("the end");
            assert_eq!((none.len(), mark), (0, Mark(behind)));
        }
    })
}
#[test]
fn names_out_of_order_are_noticed() {
    in_the_kernel("names_out_of_order_are_noticed", |cx| {
        let names = ["1", "2", "3"].map(String::from);
        let image = packed(|packer| folder_of_links(packer, "/f", &names));
        let whole = Whole::of(&image);
        let nr = cx.go(&root_of(&image), "f").id().nr;
        let (first, second) = (whole.name(nr, 0), whole.name(nr, 1));
        let len = size_of::<PackedName>();
        let changed = whole.with(|all| {
            let (one, two) = all.split_at_mut(second);
            one[first..].swap_with_slice(&mut two[..len])
        });
        let twice = whole.with(|all| all.copy_within(first..first + len, second));
        for (image, what) in [(changed, "changed"), (twice, "twice")] {
            let folder = cx.go(&damaged(image), "f");
            let list = cx.list(&folder, Mark::default(), 9);
            let is_noticed = matches!(list, Err(FileEnd::Damaged));
            assert!(is_noticed, "{what}, one after the other: {list:?}");
            // Whoever broke off has the first one, which is good by itself.
            let (_, mark) = cx.list(&folder, Mark::default(), 1).expect("the first");
            let list = cx.list(&folder, mark, 9);
            let is_noticed = matches!(list, Err(FileEnd::Damaged));
            assert!(is_noticed, "{what}, in two parts: {list:?}");
        }
    })
}

const WRITE: Rights = Rights {
    write: true,
    execute: false,
};
#[expect(
    clippy::disallowed_methods,
    reason = "a test says itself where its bytes are"
)]
fn range(at: u64, len: usize) -> UserRange {
    UserRange::new(at, len).expect("in the user half")
}
/// From each place and with each length, also into two pieces, and into memory that ends too early.
#[test]
fn a_read_ends_with_the_file() {
    const START: u64 = 1 << 21;
    const PAGES: usize = 4;
    const END: u64 = START + (PAGES * PAGE) as u64;
    /// A page. Miri needs too long for so many bytes, so there it's the last few of one, and what is longer still goes on in the
    /// next page.
    const PART: usize = if cfg!(miri) { 40 } else { PAGE };
    const TO: u64 = START + (PAGE - PART) as u64;
    const ROOM: usize = 4 * PART;
    const LONG: usize = if cfg!(miri) { 110 } else { 10_000 };
    /// Miri takes only each seventh read. So it still meets each place and each length.
    const EACH: usize = if cfg!(miri) { 7 } else { 1 };
    in_the_kernel("a_read_ends_with_the_file", |cx| {
        let text: Vec<u8> = (0..LONG).map(|n| (n % 251) as u8 + 1).collect();
        let sizes = [0, 1, PART, LONG];
        let root = root_of(&packed(|packer| {
            for size in sizes {
                let path = at(&format!("/{size}"));
                packer.file(&path, ABOUT, here(&text[..size])).expect("new")
            }
        }));
        let space = Space::<Fake>::new(cx.at).expect("room");
        let pages = VaRange {
            start: UserVa::new(START).expect("an address of a program"),
            pages: Pages(PAGES),
        };
        map_pages(&space, cx.at, cx.me, pages, WRITE).expect("room");
        let mut reads = 0_usize;
        for size in sizes {
            let file = cx.go(&root, &size.to_string());
            assert_eq!(cx.attr(&file).expect("its size").size, size as u64);
            let places = [0, 1, PART - 1, PART, size.saturating_sub(1), size, size + 1];
            let places = places.into_iter().map(|place| place as u64);
            for from in places.chain([i64::MAX as u64, u64::MAX]) {
                let rest = text[..size].get(from as usize..).unwrap_or_default();
                for len in [0, 1, PART, size, size + 10, ROOM] {
                    reads += 1;
                    if !reads.is_multiple_of(EACH) {
                        continue;
                    }
                    let should = &rest[..len.min(rest.len())];
                    let looked = cx.look_at(&file, from, len).expect("it isn't damaged");
                    assert_eq!(looked, should, "{len} bytes of {size}, from {from} on");

                    let mut empty = vec![0; ROOM];
                    let mut all = Transfer::new(&space, range(TO, ROOM));
                    let wiped = all.put(cx.at, cx.me, &Racy::of(&mut empty));
                    wiped.expect("it may be written");
                    // A piece of its own for the first byte.
                    let first = len.min(1);
                    let pieces = [range(TO, first), range(TO + 1, len - first)];
                    let mut to = Transfer::of_pieces(&space, pieces.into_iter(), len);
                    let got = file.read(cx.at, cx.me, from, &mut to, Until::default());
                    let got = got.expect("there is room");
                    assert_eq!(
                        got,
                        should.len(),
                        "how many bytes it got, of {size} from {from} on"
                    );
                    let mut there = vec![0; ROOM];
                    let mut all = Transfer::new(&space, range(TO, ROOM));
                    let read = all.get(cx.at, cx.me, &Racy::of(&mut there));
                    read.expect("it may be read");
                    let (its, others) = there.split_at(got);
                    assert_eq!(its, should, "{len} bytes of {size}, from {from} on");
                    assert!(others == &[0; ROOM][got..], "it wrote behind them");
                }
            }
        }
        // The last page ends where the program's memory does.
        let (long, room) = (cx.go(&root, &LONG.to_string()), 100);
        let mut to = Transfer::new(&space, range(END - room as u64, 200));
        let end = long.read(cx.at, cx.me, 5, &mut to, Until::default());
        let fault =
            matches!(end, Err(ReadEnd::Memory(AccessError::Fault { done })) if done == room);
        assert!(fault, "it stops at the hole: {end:?}");
        // At the end of the file, nobody asks whether there is memory.
        let mut to = Transfer::new(&space, range(END, 200));
        let end = long.read(cx.at, cx.me, LONG as u64, &mut to, Until::default());
        assert!(matches!(end, Ok(0)), "at the end: {end:?}");
    })
}

/// Each question to each kind.
#[test]
fn another_kind_is_an_answer() {
    in_the_kernel("another_kind_is_an_answer", |cx| {
        let root = root_of(&packed(one_of_each));
        let is_other = |end: Option<FileEnd>| matches!(end, Some(FileEnd::OtherKind));
        let all = [
            ("a/file", Kind::File),
            ("a/b", Kind::Folder),
            ("a/link", Kind::Link),
            ("a/null", Kind::Special),
        ];
        for (path, kind) in all {
            let node = cx.go(&root, path);
            assert_eq!(cx.attr(&node).expect("it isn't damaged").kind, kind);
            let reads = is_other(cx.look_at(&node, 0, 9).err());
            assert_eq!(reads, kind != Kind::File, "a folder isn't read, nor {path}");
            let leads = is_other(cx.target(&node).err());
            assert_eq!(
                leads,
                kind != Kind::Link,
                "only a link leads anywhere: {path}"
            );
            let of_a_folder = [
                cx.lookup(&node, b"c").err(),
                cx.parent(&node).err(),
                cx.called(&node).err(),
                cx.list(&node, Mark::default(), 9).err(),
            ];
            for end in of_a_folder.map(is_other) {
                assert_eq!(end, kind != Kind::Folder, "only a folder has names: {path}");
            }
        }
    })
}
/// A path ends at a zero, so no link can have one, and whoever goes on behind it goes somewhere else.
#[test]
fn a_zero_in_a_link_is_damage() {
    in_the_kernel("a_zero_in_a_link_is_damage", |cx| {
        let image = packed(one_of_each);
        let whole = Whole::of(&image);
        let link = cx.go(&root_of(&image), "a/link");
        assert_eq!(cx.target(&link).expect("where it leads"), b"b/c");
        let nr = number(link.id().nr);
        let (_, node) = whole.record(whole.tables.node(nr));
        let Some(What::Link(way)) = whole.tables.what(nr, &node) else {
            panic!("it's a link")
        };
        let root = damaged(whole.with(|all| all[way.at() as usize + 1] = 0));
        let link = cx.go(&root, "a/link");
        let end = cx.target(&link);
        let is_noticed = matches!(end, Err(FileEnd::Damaged));
        assert!(is_noticed, "a zero in the middle: {end:?}");
    })
}
/// Programs compare the numbers of two files' trees to see whether they are one file.
#[test]
fn a_tree_has_its_images_number() {
    in_the_kernel("a_tree_has_its_images_number", |cx| {
        let long = vec![1; BLOCK as usize];
        let first = root_of(&packed(|packer| {
            packer.file(&at("/long"), ABOUT, here(&long)).expect("new")
        }));
        let second = root_of(&packed(one_of_each));
        let tree = |node: &Node| node.id().tree.get();
        assert_eq!(
            (tree(&first), tree(&second)),
            (1, 3),
            "one for each block of 2 MiB"
        );
        let below = cx.go(&second, "a/b/c");
        assert_eq!(tree(&below), tree(&second), "a tree is one tree");
    })
}

/// `stat` and `execve` go by this. Each number here was known before anybody packed anything.
#[test]
fn attr_says_what_was_packed() {
    in_the_kernel("attr_says_what_was_packed", |cx| {
        let about = |mode, modified| About {
            mode: Mode(mode),
            modified: WallTime(modified),
            ..ABOUT
        };
        let image = packed(|packer| {
            let null = Special::Characters(Device::NULL);
            let program = at("/folder/program");
            let all = [
                packer.folder(&at("/folder"), about(0o751, 1)),
                packer.folder(&at("/folder/below"), about(0o700, 2)),
                packer.file(&program, about(0o601, 3), here(b"twelve bytes")),
                packer.same_file(&at("/again"), &program),
                packer.file(&at("/text"), about(0o644, -4), here(b"")),
                packer.link(&at("/link"), about(0o777, 5), b"folder/program"),
                packer.device(&at("/null"), about(0o666, 6), null),
            ];
            for one in all {
                one.expect("a new name")
            }
        });
        let root = root_of(&image);
        let program = (Kind::File, 12, 2, true, 3, 0o100_601);
        let all = [
            ("folder", (Kind::Folder, 0, 3, false, 1, 0o040_751)),
            ("folder/below", (Kind::Folder, 0, 2, false, 2, 0o040_700)),
            ("folder/program", program),
            ("again", program),
            ("text", (Kind::File, 0, 1, false, -4, 0o100_644)),
            ("link", (Kind::Link, 14, 1, false, 5, 0o120_777)),
            ("null", (Kind::Special, 0, 1, false, 6, 0o020_666)),
        ];
        for (path, (kind, size, links, runnable, modified, mode)) in all {
            let there = cx.go(&root, path);
            let is = match kind {
                Kind::Special => Device::NULL,
                Kind::File | Kind::Folder | Kind::Link => Device::NONE,
            };
            let owner = Owner::new(is, ABOUT.user, ABOUT.group, Mode(mode));
            let want = Attr {
                id: there.id(),
                kind,
                size,
                links,
                modified: WallTime(modified),
                runnable,
                owner: OwnerBytes::of(&owner),
            };
            assert_eq!(cx.attr(&there).expect("it's whole"), want, "what {path} is");
        }
    })
}
/// `statfs` goes by this. A file with two names counts once, and the root counts too. Whatever is in the tree says the same. The packer adds a
/// few files to each image, so whoever goes through all of it says how many there are.
#[test]
fn whatever_is_in_a_tree_knows_how_much_there_is() {
    in_the_kernel("whatever_is_in_a_tree_knows_how_much_there_is", |cx| {
        let image = packed(|packer| {
            let null = Special::Characters(Device::NULL);
            let program = at("/folder/program");
            let all = [
                packer.folder(&at("/folder"), ABOUT),
                packer.file(&program, ABOUT, here(b"twelve bytes")),
                packer.same_file(&at("/again"), &program),
                packer.link(&at("/link"), ABOUT, b"folder/program"),
                packer.device(&at("/null"), ABOUT, null),
            ];
            for one in all {
                one.expect("a new name")
            }
        });
        let root = root_of(&image);
        let mut all = BTreeSet::from([root.id().nr]);
        let mut folders = vec![root.clone()];
        while let Some(folder) = folders.pop() {
            let (names, _) = cx.list(&folder, Mark::default(), 1000).expect("it's whole");
            for (name, nr, kind) in names {
                all.insert(nr);
                if kind == Kind::Folder {
                    let below = cx.lookup(&folder, &name).expect("it's whole");
                    folders.push(below.expect("it was listed"))
                }
            }
        }
        let bytes = image.file().metadata().expect("its length").len();
        let files = all.len() as u64;
        let want = TreeSize { bytes, files };
        for path in ["", "folder", "folder/program", "link", "null"] {
            let there = match path {
                "" => root.clone(),
                _ => cx.go(&root, path),
            };
            let size = there.whole_tree(cx.at, cx.me, Until::default());
            assert_eq!(
                size.expect("it's whole"),
                want,
                "how much there is around /{path}"
            );
        }
    })
}
/// Takes one after the other, until there is no memory for the next. Then all of them go back.
fn takes_all<T>(what: &str, mut one: impl FnMut() -> Result<T, FileEnd>) {
    let mut all = Vec::new();
    let (end, refused) = Refuse::From(1).during(|| {
        loop {
            match one() {
                Ok(it) if all.len() < 1000 => all.push(it),
                end => break end.map(drop),
            }
        }
    });
    let is_none = refused && matches!(end, Err(FileEnd::NoMemory));
    assert!(is_none, "no memory for {what}: {end:?}");
}
/// Only a link's way and a folder's own name take any. Without it nobody hears of damage, and later they are there again.
#[test]
fn without_memory_nothing_is_damaged() {
    in_the_kernel("without_memory_nothing_is_damaged", |cx| {
        let (name, way) = ("n".repeat(255), "w".repeat(4095));
        let image = packed(|packer| {
            let folder = packer.folder(&at(&format!("/{name}")), ABOUT);
            folder.expect("a new name");
            let link = packer.link(&at("/link"), ABOUT, way.as_bytes());
            link.expect("a new name")
        });
        let root = root_of(&image);
        let (link, folder) = (cx.go(&root, "link"), cx.go(&root, &name));
        for _ in 0..3 {
            takes_all("a link's way", || {
                link.target(cx.at, cx.me, Until::default())
            });
            takes_all("a folder's name", || cx.called(&folder));
            assert_eq!(cx.target(&link).expect("memory again"), way.as_bytes());
            let called = cx.called(&folder).expect("memory again");
            assert_eq!(&*called.expect("it's in the root").name, name.as_bytes());
        }
        let (_, asked) = Refuse::nothing(|| {
            cx.list(&root, Mark::default(), usize::MAX).expect("two");
            cx.attr(&folder).expect("it's whole");
            cx.parent(&folder).expect("the root");
            cx.go(&root, &name)
        });
        assert_eq!(asked, 0, "all the others take none");
    })
}

/// Every operation of `carrick-files` reaches its always-open wait gate in a planted build,
/// parks when held, resumes cleanly when let go, and ends with `Ended::Killed` if killed there.
#[cfg(carrick_planted)]
#[test]
fn every_file_op_waits_and_hears_a_kill() {
    use carrick_bare::Meeting;
    use carrick_files::later::{self, Op};
    use carrick_ladder::one_each::{OneEach, OwnSeat, Place};
    use carrick_sync::{Ended, Word};
    use std::sync::atomic::{AtomicPtr, Ordering::*};

    static SLEEPS: Meeting = Meeting::new("file op parks at its wait gate");
    static KILLED: Meeting = Meeting::new("file op parks to be killed");
    static VICTIM: AtomicPtr<Word<Fake>> = AtomicPtr::new(std::ptr::null_mut());
    const OPS: [Op; 9] = [
        Op::Attr,
        Op::Lookup,
        Op::Called,
        Op::Parent,
        Op::List,
        Op::Read,
        Op::LookAt,
        Op::Target,
        Op::WholeTree,
    ];
    alone("every_file_op_waits_and_hears_a_kill", || {
        let image = packed(|packer| {
            packer.folder(&at("/dir"), ABOUT).expect("new");
            packer
                .file(&at("/dir/file"), ABOUT, here(b"hello world"))
                .expect("new");
            packer.link(&at("/dir/link"), ABOUT, b"file").expect("new");
        });
        let barrier = std::sync::Barrier::new(2);
        let setup = Setup {
            cpus: 2,
            ram: 32 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |cpu, at, me| {
            let root = root_of(&image);
            let run_op = |at: &mut At<'_, Top>,
                          me: &Current<'_, Fake>,
                          space: &Space<Fake>,
                          dir: &Node,
                          file: &Node,
                          link: &Node,
                          op: Op|
             -> Result<(), FileEnd> {
                match op {
                    Op::Attr => file.attr(at, me, Until::default()).map(drop),
                    Op::Lookup => {
                        let name = Name::new(b"file").expect("name");
                        let got = dir.lookup(at, me, name, Until::default())?;
                        assert!(got.is_some(), "lookup found file");
                        Ok(())
                    }
                    Op::Called => {
                        let got = dir.called(at, me, Until::default())?;
                        assert!(got.is_some(), "dir has a name");
                        Ok(())
                    }
                    Op::Parent => {
                        let got = dir.parent(at, me, Until::default())?;
                        assert_eq!(got.id(), root.id(), "parent is root");
                        Ok(())
                    }
                    Op::List => dir
                        .list(at, me, Mark::default(), Until::default(), |_, _| {
                            ControlFlow::<()>::Continue(())
                        })
                        .map(drop),
                    Op::Read => {
                        let mut to = Transfer::new(space, range(0x10_0000, 11));
                        match file.read(at, me, 0, &mut to, Until::default()) {
                            Ok(n) => {
                                assert_eq!(n, 11, "read whole file");
                                Ok(())
                            }
                            Err(ReadEnd::File(why)) => Err(why),
                            Err(ReadEnd::Memory(why)) => panic!("unexpected memory error: {why:?}"),
                        }
                    }
                    Op::LookAt => {
                        let mut buf = [0u8; 11];
                        let n = file.look_at(at, me, 0, &mut buf, Until::default())?;
                        assert_eq!(&buf[..n], b"hello world");
                        Ok(())
                    }
                    Op::Target => {
                        let way = link.target(at, me, Until::default())?;
                        assert_eq!(&*way, b"file");
                        Ok(())
                    }
                    Op::WholeTree => {
                        let size = link.whole_tree(at, me, Until::default())?;
                        let bytes = image.file().metadata().expect("its length").len();
                        assert_eq!(size.bytes, bytes, "the whole image");
                        Ok(())
                    }
                }
            };

            let space = Space::new(at).expect("space");
            let range = VaRange {
                start: UserVa::new(0x10_0000).expect("va"),
                pages: Pages(1),
            };
            map_pages(
                &space,
                at,
                me,
                range,
                Rights {
                    write: true,
                    execute: false,
                },
            )
            .expect("mapped");
            let mut cx = Cx { at, me };
            let dir = cx.go(&root, "dir");
            let file = cx.go(&root, "dir/file");
            let link = cx.go(&root, "dir/link");
            barrier.wait();

            // Phase 1: open gate counts every operation.
            if cpu.0 == 0 {
                for op in OPS {
                    let before = later::seen::<Fake, _>(cx.at, op);
                    run_op(cx.at, cx.me, &space, &dir, &file, &link, op)
                        .unwrap_or_else(|why| panic!("{op:?} failed when open: {why:?}"));
                    let after = later::seen::<Fake, _>(cx.at, op);
                    assert_eq!(after, before + 1, "{op:?} waits at the gate");
                }
            }
            barrier.wait();

            // Phase 2: hold each op, verify it parks, let go, verify it completes cleanly.
            if cpu.0 == 0 {
                let mut stays = SLEEPS.stays(OPS.len() as u32);
                for op in OPS {
                    later::hold::<Fake, _>(cx.at, op);
                    let done = OneEach::during(
                        Place::Sleeps,
                        || stays.stay(),
                        || run_op(cx.at, cx.me, &space, &dir, &file, &link, op),
                    );
                    assert!(
                        done.is_ok(),
                        "{op:?} resumed cleanly after let_go: {done:?}"
                    );
                }
            } else {
                let mut comes = SLEEPS.comes(OPS.len() as u32);
                for _ in OPS {
                    comes.wait();
                    later::let_go::<Fake, _>(cx.at);
                    comes.come();
                }
            }
            barrier.wait();

            // Phase 3: hold each op, kill the parked waiter, verify Ended::Killed.
            if cpu.0 == 0 {
                let mut stays = KILLED.stays(OPS.len() as u32);
                for op in OPS {
                    let word = Box::leak(Box::new(Word::new(OwnSeat::default())));
                    VICTIM.store(word, Release);
                    // SAFETY: leaked word owned solely by this CPU for this op.
                    let victim = unsafe { Current::new(word) };
                    OneEach::runs(&victim);
                    later::hold::<Fake, _>(cx.at, op);
                    let done = OneEach::during(
                        Place::Sleeps,
                        || stays.stay(),
                        || run_op(cx.at, &victim, &space, &dir, &file, &link, op),
                    );
                    later::let_go::<Fake, _>(cx.at);
                    assert!(
                        matches!(done, Err(FileEnd::Ended(Ended::Killed(_)))),
                        "{op:?} ended by kill while held: {done:?}"
                    );
                }
            } else {
                let mut comes = KILLED.comes(OPS.len() as u32);
                for _ in OPS {
                    comes.wait();
                    // SAFETY: leaked word stored with Release before CPU 0 parked.
                    let word = unsafe { &*VICTIM.load(Acquire) };
                    word.kill(cx.at);
                    comes.come();
                }
            }
            barrier.wait();
        });
    })
}

/// Mounting one image on a folder of another crosses downward on lookup and upward on `..` and
/// `called` (catches `DotsStayInTheMount`).
#[test]
fn a_mount_crosses_both_ways() {
    use carrick_files::{Mounts, Writable};
    let outer = packed(|p| {
        p.folder(&at("/sub"), ABOUT).unwrap();
        p.file(&at("/sub/outer.txt"), ABOUT, here(b"outer"))
            .unwrap();
    });
    let inner = packed(|p| {
        p.file(&at("/inner.txt"), ABOUT, here(b"inner")).unwrap();
    });
    in_the_kernel("a_mount_crosses_both_ways", |cx| {
        let outer_root = root_of(&outer);
        let inner_root = root_of(&inner);
        let mut mounts = Mounts::new(outer_root, Writable::No);
        let top = mounts.root();
        let m_nr = mounts
            .mount(
                cx.at,
                top.clone(),
                Name::new(b"sub").unwrap(),
                inner_root,
                Writable::Yes,
            )
            .expect("mount");
        assert_eq!(mounts.count(), 2);
        assert_eq!(mounts.writable(&top), Writable::No);

        // Downward crossing: lookup("sub") enters inner image's root.
        let sub = mounts
            .lookup(
                cx.at,
                cx.me,
                &top,
                Name::new(b"sub").unwrap(),
                Until::default(),
            )
            .expect("lookup sub")
            .expect("sub exists");
        assert_eq!(sub.mount(), m_nr);
        assert_eq!(mounts.writable(&sub), Writable::Yes);
        let inside = mounts
            .lookup(
                cx.at,
                cx.me,
                &sub,
                Name::new(b"inner.txt").unwrap(),
                Until::default(),
            )
            .expect("lookup inner")
            .expect("inner.txt exists");
        assert_eq!(cx.look_at(inside.node(), 0, 16).unwrap(), b"inner");
        assert!(
            mounts
                .lookup(
                    cx.at,
                    cx.me,
                    &sub,
                    Name::new(b"outer.txt").unwrap(),
                    Until::default(),
                )
                .unwrap()
                .is_none(),
            "outer.txt is hidden under mount"
        );

        // Upward crossing: parent("..") and called() cross back out of mount into outer's root.
        let back = mounts
            .parent(cx.at, cx.me, &sub, Until::default())
            .expect("parent of mount root");
        assert!(back.same(&top), "parent crosses up out of mount");

        let called = mounts
            .called(cx.at, cx.me, &sub, Until::default())
            .expect("called of mount root")
            .expect("called crosses up out of mount");
        assert!(
            called.above.same(&top),
            "called.above crosses up out of mount"
        );
        assert_eq!(&*called.name, b"sub");
    });
}

/// No mistake: mount matching by `(parent_place, name)` is structural in `Mounts::mounted_on`.
/// Mounting on one hard link of a file does not cover another hard link with the same `FileId`.
#[test]
fn a_mount_is_by_folder_and_name_not_file_id() {
    use carrick_files::{Mounts, Writable};
    let outer = packed(|p| {
        p.folder(&at("/dir"), ABOUT).unwrap();
        p.file(&at("/dir/a"), ABOUT, here(b"orig")).unwrap();
        p.same_file(&at("/dir/b"), &at("/dir/a")).unwrap();
    });
    let over = packed(|p| {
        p.file(&at("/only"), ABOUT, here(b"over")).unwrap();
    });
    in_the_kernel("a_mount_is_by_folder_and_name_not_file_id", |cx| {
        let mut mounts = Mounts::new(root_of(&outer), Writable::No);
        let top = mounts.root();
        let dir = mounts
            .lookup(
                cx.at,
                cx.me,
                &top,
                Name::new(b"dir").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        // Verify /dir/a and /dir/b share the exact same FileId before mounting.
        let a_before = mounts
            .lookup(
                cx.at,
                cx.me,
                &dir,
                Name::new(b"a").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        let b_before = mounts
            .lookup(
                cx.at,
                cx.me,
                &dir,
                Name::new(b"b").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(a_before.id(), b_before.id(), "hard links share FileId");

        // Mount `over` on (/dir, "a") only.
        let m_nr = mounts
            .mount(
                cx.at,
                dir.clone(),
                Name::new(b"a").unwrap(),
                root_of(&over),
                Writable::No,
            )
            .unwrap();
        let a_after = mounts
            .lookup(
                cx.at,
                cx.me,
                &dir,
                Name::new(b"a").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        let b_after = mounts
            .lookup(
                cx.at,
                cx.me,
                &dir,
                Name::new(b"b").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(a_after.mount(), m_nr, "/dir/a crosses into mount");
        assert_eq!(b_after.mount(), top.mount(), "/dir/b stays in outer image");
        assert_eq!(cx.look_at(b_after.node(), 0, 16).unwrap(), b"orig");
    });
}

/// No mistake: reverse iteration over `Mounts::others` makes stacked mounts return the top mount.
/// Mounting a second tree on the same `(parent, name)` stacks on top and `..` still returns to parent.
#[test]
fn stacked_mounts_show_the_top_one() {
    use carrick_files::{Mounts, Writable};
    let outer = packed(|p| {
        p.folder(&at("/sub"), ABOUT).unwrap();
    });
    let first = packed(|p| {
        p.file(&at("/who"), ABOUT, here(b"first")).unwrap();
    });
    let second = packed(|p| {
        p.file(&at("/who"), ABOUT, here(b"second")).unwrap();
    });
    in_the_kernel("stacked_mounts_show_the_top_one", |cx| {
        let mut mounts = Mounts::new(root_of(&outer), Writable::No);
        let top = mounts.root();
        let _m1 = mounts
            .mount(
                cx.at,
                top.clone(),
                Name::new(b"sub").unwrap(),
                root_of(&first),
                Writable::No,
            )
            .unwrap();
        let m2 = mounts
            .mount(
                cx.at,
                top.clone(),
                Name::new(b"sub").unwrap(),
                root_of(&second),
                Writable::Yes,
            )
            .unwrap();
        let sub = mounts
            .lookup(
                cx.at,
                cx.me,
                &top,
                Name::new(b"sub").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(sub.mount(), m2, "top mount wins");
        let who = mounts
            .lookup(
                cx.at,
                cx.me,
                &sub,
                Name::new(b"who").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(cx.look_at(who.node(), 0, 16).unwrap(), b"second");
        let back = mounts.parent(cx.at, cx.me, &sub, Until::default()).unwrap();
        assert!(back.same(&top), "parent of stacked mount crosses to outer");
    });
}

/// No mistake: `Mounts::MAX_MOUNTS` is a hard cap bounding every table scan.
#[test]
fn mounts_enforce_max_limit() {
    use carrick_files::{MountError, Mounts, Writable};
    let img = packed(|p| {
        p.folder(&at("/m"), ABOUT).unwrap();
    });
    in_the_kernel("mounts_enforce_max_limit", |cx| {
        let root = root_of(&img);
        let mut mounts = Mounts::new(root.clone(), Writable::No);
        let top = mounts.root();
        let name = Name::new(b"m").unwrap();
        for _ in 1..Mounts::<Fake>::MAX_MOUNTS {
            mounts
                .mount(cx.at, top.clone(), name, root.clone(), Writable::No)
                .expect("under MAX_MOUNTS");
        }
        assert_eq!(mounts.count(), Mounts::<Fake>::MAX_MOUNTS);
        assert_eq!(
            mounts.mount(cx.at, top, name, root, Writable::No),
            Err(MountError::TooMany),
            "exceeding MAX_MOUNTS is refused"
        );
    });
}

/// Mounting the same image at `/sub` gives a distinct `Place` (`!same`), and a `/dir/sub` in
/// another folder does not match the mount on `(/, "sub")`.
#[test]
fn a_mount_matches_folder_and_name() {
    use carrick_files::{Mounts, Writable};
    let outer = packed(|p| {
        p.folder(&at("/sub"), ABOUT).unwrap();
        p.folder(&at("/dir"), ABOUT).unwrap();
        p.folder(&at("/dir/sub"), ABOUT).unwrap();
    });
    in_the_kernel("a_mount_matches_folder_and_name", |cx| {
        let root = root_of(&outer);
        let mut mounts = Mounts::new(root.clone(), Writable::No);
        let top = mounts.root();
        let m1 = mounts
            .mount(
                cx.at,
                top.clone(),
                Name::new(b"sub").unwrap(),
                root,
                Writable::No,
            )
            .unwrap();
        let sub = mounts
            .lookup(
                cx.at,
                cx.me,
                &top,
                Name::new(b"sub").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(sub.mount(), m1);
        assert!(
            !top.same(&sub),
            "same image mounted elsewhere is not the same place"
        );

        let dir = mounts
            .lookup(
                cx.at,
                cx.me,
                &top,
                Name::new(b"dir").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        let dir_sub = mounts
            .lookup(
                cx.at,
                cx.me,
                &dir,
                Name::new(b"sub").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            dir_sub.mount(),
            top.mount(),
            "different folder must not match mount"
        );
    });
}
