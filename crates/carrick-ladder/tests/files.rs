//! `carrick-files` over packed images, as the kernel uses it. The machine is the fake CPU's, and its host maps the files.
use carrick_arch::{PAGE, Pages, Rights, UserVa, VaRange};
use carrick_files::{
    Attr, Called, FileEnd, FileNr, Kind, Mark, Name, OwnerBytes, ReadEnd, Times, TreeSize,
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
    image::{BLOCK, BadImage, NodeNr, PackedHead, PackedName, PackedNode, Piece, Tables, What},
};
use std::{
    collections::BTreeSet,
    env,
    fs::{self, File},
    ops::ControlFlow,
    os::unix::fs::FileExt,
    process,
};

/// As in `carrick_wire`, but the mistakes are in the list of `carrick-files`.
macro_rules! wrong {
    ($name:ident) => {
        carrick_wire::planted()
            == carrick_wire::mistake_number(concat!("carrick_files::", stringify!($name)))
    };
}

#[path = "files/attributes.rs"]
mod attributes;
#[path = "files/bytes.rs"]
mod bytes;
#[path = "files/layer.rs"]
mod layer;
#[path = "files/memory.rs"]
mod memory;
#[path = "files/piped.rs"]
mod piped;
#[path = "files/shelf.rs"]
mod shelf;

type Node = carrick_files::Node<Fake>;
/// A thread of the kernel.
struct Cx<'a, 'b, 'c> {
    at: &'a mut At<'b, Top>,
    me: &'a Current<'c, Fake>,
    through: Through,
}
/// What a test has between itself and an image. All three say the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Through {
    Nothing,
    /// An empty layer, as a container has one.
    ALayer,
    /// The same, and somebody keeps each file that they have looked up.
    AnOpenFile,
}
/// Miri looks at the pointers into an image, and a layer has none of its own.
const EACH_WAY: &[Through] = if cfg!(miri) {
    &[Through::Nothing]
} else {
    &[Through::Nothing, Through::ALayer, Through::AnOpenFile]
};
/// Each test that asks an image something asks an empty layer over it too.
fn through_a_layer_too(name: &str, test: impl Fn(&mut Cx<'_, '_, '_>) + Sync) {
    in_the_kernel(name, |cx| {
        for &through in EACH_WAY {
            println!("through {through:?}");
            test(&mut cx.through(through))
        }
    })
}
fn in_the_kernel(name: &str, test: impl Fn(&mut Cx<'_, '_, '_>) + Sync) {
    alone(name, || {
        let setup = Setup {
            cpus: 1,
            ram: 32 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |_, at, me| {
            let through = Through::Nothing;
            test(&mut Cx { at, me, through })
        });
    })
}
impl Cx<'_, '_, '_> {
    fn attr(&mut self, of: &Node) -> Result<Attr, FileEnd> {
        let asker = carrick_files::Asker::nobody(self.me);
        of.attr(self.at, &asker, Until::default())
    }
    fn lookup(&mut self, folder: &Node, name: &[u8]) -> Result<Option<Node>, FileEnd> {
        let name = Name::new(name).expect("a name");
        let asker = carrick_files::Asker::nobody(self.me);
        let found = folder.lookup(self.at, &asker, name, Until::default())?;
        if self.through != Through::AnOpenFile {
            return Ok(found);
        }
        // Nobody can keep what is damaged, and whoever asks it hears why.
        let keeps = |found: Node| self.keeps(&found, None).unwrap_or(found);
        Ok(found.map(keeps))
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
        let asker = carrick_files::Asker::nobody(self.me);
        let way = link.target(self.at, &asker, Until::default())?;
        Ok(way.to_vec())
    }
    fn parent(&mut self, folder: &Node) -> Result<Node, FileEnd> {
        let asker = carrick_files::Asker::nobody(self.me);
        folder.parent(self.at, &asker, Until::default())
    }
    fn called(&mut self, folder: &Node) -> Result<Option<Called<Fake>>, FileEnd> {
        let asker = carrick_files::Asker::nobody(self.me);
        folder.called(self.at, &asker, Until::default())
    }
    /// Up to `most` names behind `after`, and where the next call would go on.
    fn list(
        &mut self,
        folder: &Node,
        after: Mark,
        most: usize,
    ) -> Result<(Listing, Mark), FileEnd> {
        let (mut all, mut mark) = (Vec::new(), after);
        loop {
            let asker = carrick_files::Asker::nobody(self.me);
            let end = folder.list(self.at, &asker, mark, Until::default(), |_, one| {
                all.push((one.name.bytes().to_vec(), one.nr, one.kind));
                mark = one.mark;
                match all.len() < most {
                    true => ControlFlow::Continue(()),
                    false => ControlFlow::Break(()),
                }
            })?;
            match end {
                carrick_files::ListedEnd::Done => {
                    assert_ne!(all.len(), most, "it says who broke off");
                    break;
                }
                carrick_files::ListedEnd::More(next) => mark = next,
                carrick_files::ListedEnd::Break(()) => {
                    assert_eq!(all.len(), most, "it says who broke off");
                    break;
                }
            }
        }
        Ok((all, mark))
    }
    fn look_at(&mut self, file: &Node, from: u64, len: usize) -> Result<Vec<u8>, FileEnd> {
        let mut to = vec![0; len];
        let n = file.look_at(self.at, self.me, from, &mut to, Until::default())?;
        to.truncate(n);
        Ok(to)
    }
}
impl<'b, 'c> Cx<'_, 'b, 'c> {
    fn through(&mut self, through: Through) -> Cx<'_, 'b, 'c> {
        let (at, me) = (&mut *self.at, self.me);
        Cx { at, me, through }
    }
}
impl Cx<'_, '_, '_> {
    /// The root that a container would have.
    fn root(&mut self, image: ImageBytes) -> Result<Node, BadImage> {
        let root = Node::root_of(image)?;
        Ok(match self.through {
            Through::Nothing => root,
            Through::ALayer | Through::AnOpenFile => layer::over(self, &root),
        })
    }
    fn root_of(&mut self, image: &Image) -> Node {
        (self.root(FakeCpu::image(image.file()))).expect("a good image")
    }
    /// The root of a damaged image, whose head and root are as they were.
    fn damaged(&mut self, image: Vec<u8>) -> Node {
        let mut one = Many::new();
        one.add(&image);
        let image = one.mapped().next().expect("the only one");
        (self.root(image)).expect("the head and the root are as they were")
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

/// Folders of any size, and beside each name also those that differ from it by a letter.
#[test]
fn every_name_is_found_and_no_other() {
    const MANY: u32 = if cfg!(miri) { 20 } else { 3000 };
    through_a_layer_too("every_name_is_found_and_no_other", |cx| {
        let sizes = [0, 1, 2, 3, MANY];
        let names = |n: u32| (0..n).map(|i| format!("{:x}", i * 7919 % 100_003));
        let image = packed(|packer| {
            for n in sizes {
                folder_of_links(packer, &format!("/{n}"), &names(n).collect::<Vec<_>>())
            }
        });
        let root = cx.root_of(&image);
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
    through_a_layer_too("a_lookup_never_leaves_its_folder", |cx| {
        let folders = [("a", "12"), ("b", "3"), ("c", ""), ("d", "4"), ("e", "56")];
        let names = |all: &str| all.chars().map(String::from).collect::<Vec<_>>();
        let image = packed(|packer| {
            for (folder, all) in folders {
                folder_of_links(packer, &format!("/{folder}"), &names(all))
            }
        });
        let root = cx.root_of(&image);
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
/// The same each way, or `None` if its root is refused. Each tree has another number, so that one isn't in it.
fn each_way_says(cx: &mut Cx<'_, '_, '_>, image: ImageBytes) -> Option<Vec<String>> {
    let mut all = EACH_WAY.iter().map(|through| {
        let cx = &mut cx.through(*through);
        let root = cx.root(image).ok()?;
        let own = format!("{:?}", root.id().tree);
        let says = everything(cx, &root).into_iter();
        // There are thousands of images, and each root goes before the next one comes.
        drop(root);
        cx.settles();
        Some(says.map(|line| line.replace(&own, "its own")).collect())
    });
    let first = all.next().expect("the image itself");
    for other in all {
        assert_eq!(other, first, "a layer says something else than its image")
    }
    first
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
        let right = each_way_says(cx, FakeCpu::image(image.file()));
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
            let says = each_way_says(cx, image);
            refused += u32::from(says.is_none());
            if says != right {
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
    through_a_layer_too("two_wrong_numbers_are_damage", |cx| {
        let image = packed(one_of_each);
        let (root, whole) = (cx.root_of(&image), Whole::of(&image));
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
        let root = cx.damaged(whole.all.clone());
        let is_whole = everything(cx, &root);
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
            let noticed = match cx.root(image) {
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
            match each_way_says(cx, image) {
                None => refused += 1,
                Some(says) => {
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
    through_a_layer_too("a_folder_says_the_way_to_it", |cx| {
        let image = packed(one_of_each);
        let (root, whole) = (cx.root_of(&image), Whole::of(&image));
        let nr = |cx: &mut Cx<'_, '_, '_>, path| cx.go(&root, path).id().nr;
        let [a, b, c, z] = ["a", "a/b", "a/b/c", "z"].map(|path| nr(cx, path));
        let put = |at: usize, nr: u64| {
            whole.with(|all| all[at..][..4].copy_from_slice(bytes_of(&number(nr))))
        };
        // `/a/b/c` is the root, or `/a` again, or `/a/b` itself, or `/z`, which would be in two places.
        for other in [1, a, b, z] {
            let root = cx.damaged(put(whole.name(b, 0) + LEADS_TO, other));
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
            let root = cx.damaged(put(at, other));
            let folder = cx.go(&root, above);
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
    through_a_layer_too("the_roots_parent_is_the_root", |cx| {
        let root = cx.root_of(&packed(one_of_each));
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
    through_a_layer_too("list_goes_on_where_it_was", |cx| {
        let names: Vec<_> = (0..50).map(|i| format!("{i:02}")).collect();
        let folder = |packer: &mut Packer<'_>| folder_of_links(packer, "/f", &names);
        let root = cx.root_of(&packed(folder));
        let folder = cx.go(&root, "f");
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
        for behind in [51, u64::from(u32::MAX), 1 << 32, Mark::LAST.get()] {
            let (none, mark) = cx.list(&folder, Mark::at(behind), 9).expect("the end");
            assert_eq!((none.len(), mark), (0, Mark::at(behind)));
        }
    })
}
#[test]
fn names_out_of_order_are_noticed() {
    through_a_layer_too("names_out_of_order_are_noticed", |cx| {
        let names = ["1", "2", "3"].map(String::from);
        let image = packed(|packer| folder_of_links(packer, "/f", &names));
        let whole = Whole::of(&image);
        let root = cx.root_of(&image);
        let nr = cx.go(&root, "f").id().nr;
        let (first, second) = (whole.name(nr, 0), whole.name(nr, 1));
        let len = size_of::<PackedName>();
        let changed = whole.with(|all| {
            let (one, two) = all.split_at_mut(second);
            one[first..].swap_with_slice(&mut two[..len])
        });
        let twice = whole.with(|all| all.copy_within(first..first + len, second));
        for (image, what) in [(changed, "changed"), (twice, "twice")] {
            let root = cx.damaged(image);
            let folder = cx.go(&root, "f");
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
    through_a_layer_too("a_read_ends_with_the_file", |cx| {
        let text: Vec<u8> = (0..LONG).map(|n| (n % 251) as u8 + 1).collect();
        let sizes = [0, 1, PART, LONG];
        let root = cx.root_of(&packed(|packer| {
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
                    // The kernel's own look goes the same way.
                    let looked = cx.look_at(&file, from, len).expect("it isn't damaged");
                    assert_eq!(looked, should, "{len} bytes of {size}, from {from} on");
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
    through_a_layer_too("another_kind_is_an_answer", |cx| {
        let root = cx.root_of(&packed(one_of_each));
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
    through_a_layer_too("a_zero_in_a_link_is_damage", |cx| {
        let image = packed(one_of_each);
        let whole = Whole::of(&image);
        let root = cx.root_of(&image);
        let link = cx.go(&root, "a/link");
        assert_eq!(cx.target(&link).expect("where it leads"), b"b/c");
        let nr = number(link.id().nr);
        let (_, node) = whole.record(whole.tables.node(nr));
        let Some(What::Link(way)) = whole.tables.what(nr, &node) else {
            panic!("it's a link")
        };
        let root = cx.damaged(whole.with(|all| all[way.at() as usize + 1] = 0));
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
    through_a_layer_too("attr_says_what_was_packed", |cx| {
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
        let root = cx.root_of(&image);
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
                times: Times::all(WallTime(modified)),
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
    through_a_layer_too("whatever_is_in_a_tree_knows_how_much_there_is", |cx| {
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
        let root = cx.root_of(&image);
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
        // Nobody can write to an image, and a layer over it has what all files in memory may still have.
        let may_grow = cx.through != Through::Nothing;
        for path in ["", "folder", "folder/program", "link", "null"] {
            let there = match path {
                "" => root.clone(),
                _ => cx.go(&root, path),
            };
            let size = there.whole_tree(
                cx.at,
                &carrick_files::Asker::nobody(cx.me),
                Until::default(),
            );
            let TreeSize {
                bytes: has,
                files: many,
                free,
            } = size.expect("it's whole");
            assert_eq!(
                (has, many, free > 0),
                (bytes, files, may_grow),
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
    through_a_layer_too("without_memory_nothing_is_damaged", |cx| {
        let (name, way) = ("n".repeat(255), "w".repeat(4095));
        let image = packed(|packer| {
            let folder = packer.folder(&at(&format!("/{name}")), ABOUT);
            folder.expect("a new name");
            let link = packer.link(&at("/link"), ABOUT, way.as_bytes());
            link.expect("a new name")
        });
        let root = cx.root_of(&image);
        let (link, folder) = (cx.go(&root, "link"), cx.go(&root, &name));
        for _ in 0..3 {
            takes_all("a link's way", || {
                let asker = carrick_files::Asker::nobody(cx.me);
                link.target(cx.at, &asker, Until::default())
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

/// One function of the half that writes, on an image: it's read-only, or the wait before that has ended.
#[cfg(carrick_planted)]
fn writes(
    at: &mut At<'_, Top>,
    by: &carrick_files::Asker<'_, Fake>,
    space: &Space<Fake>,
    (dir, file): (&Node, &Node),
    op: carrick_files::later::Op,
) -> Result<(), FileEnd> {
    use carrick_files::{
        ChangeEnd, Grows, IfThere, Keeps, KeptRoom, MayGetAName, New, NewKind, NewNameless,
        NewTimes, Seen, SeenCut, SeenMove, Stamps, SyncLevel, Target, WriteAt, WriteEnd, WriteTo,
        later::Op,
    };
    let (until, name) = (Until::default(), Name::new(b"new").expect("a name"));
    let (stamps, times) = (Stamps::default(), NewTimes::default());
    let look = &mut |_: &mut At<'_, _>, _: Seen<'_>| panic!("nobody looks at an image");
    let look_at_change = &mut |_: &mut At<'_, _>, _: Seen<'_>| panic!("nobody changes an image");
    let look_at_move = &mut |_: &mut At<'_, _>, _: SeenMove<'_>| panic!("nobody moves anything");
    let look_at_cut = &mut |_: &mut At<'_, _>, _: SeenCut| panic!("nobody cuts anything");
    let to = Target {
        folder: dir,
        name,
        there: IfThere::Replace,
        stamps,
    };
    let end = match op {
        Op::Make => {
            let new = New {
                name,
                kind: NewKind::File,
                runnable: false,
                owner: OwnerBytes::ZERO,
                stamps,
            };
            dir.make(at, by, new, until, look).map(drop)
        }
        // There is nothing with this name, so nobody looks either.
        Op::Ask => match dir.ask(at, by, Some(name), Keeps::File, until, look) {
            Err(ChangeEnd::Missing) => Err(ChangeEnd::ReadOnly),
            other => other.map(drop),
        },
        Op::MakeNameless => {
            let new = NewNameless {
                runnable: false,
                owner: OwnerBytes::ZERO,
                times,
                later: MayGetAName::No,
            };
            dir.make_nameless(at, by, new, until, look).map(drop)
        }
        Op::Remove => dir.remove(at, by, (None, stamps), until, look),
        Op::Rename => dir.rename(at, by, Some(name), to, until, look_at_move),
        Op::Link => file.link(at, by, to, until, look_at_move),
        Op::Change => file.change(at, by, until, look_at_change),
        Op::Write => {
            let mut from = Transfer::new(space, range(0, 0));
            let written = file.write(
                at,
                by,
                WriteTo {
                    at: WriteAt::End,
                    most: u64::MAX,
                    times: &|| times,
                },
                &mut from,
                until,
            );
            written.map(drop).map_err(|why| match why {
                WriteEnd::Change(why) => why,
                WriteEnd::Memory(why) => panic!("nothing is copied: {why:?}"),
            })
        }
        Op::Cut => file.cut(at, by, (0, &|| times), until, look_at_cut),
        Op::KeepsRoom => {
            let (from, len, most) = (0, 1, u64::MAX);
            let end = Grows::No;
            let room = KeptRoom {
                from,
                len,
                most,
                end,
            };
            file.keeps_room(at, by, (room, &|| times), until)
        }
        // There is nothing to do.
        Op::Sync => match file.sync(at, by, SyncLevel::Data, until) {
            Ok(()) => Err(ChangeEnd::ReadOnly),
            Err(why) => Err(why),
        },
        Op::Attr
        | Op::Lookup
        | Op::Called
        | Op::Parent
        | Op::List
        | Op::LastMark
        | Op::Read
        | Op::LookAt
        | Op::Target
        | Op::Object
        | Op::Finds
        | Op::WholeTree => panic!("{op:?} only reads"),
    };
    match end {
        Err(ChangeEnd::ReadOnly) => Ok(()),
        Err(ChangeEnd::File(why)) => Err(why),
        other => panic!("{op:?} of an image says {other:?}"),
    }
}
/// Every operation of `carrick-files` reaches its always-open wait gate in a planted build,
/// parks when held, resumes cleanly when let go, and ends with `Ended::Killed` if killed there.
#[cfg(carrick_planted)]
#[test]
fn every_file_op_waits_and_hears_a_kill() {
    use carrick_bare::Meeting;
    use carrick_files::{
        ChangeEnd, MayWrite, Sought,
        later::{self, Op},
    };
    use carrick_ladder::one_each::{OneEach, OwnSeat, Place};
    use carrick_sync::{Ended, Word};
    use std::sync::atomic::{AtomicPtr, Ordering::*};

    static SLEEPS: Meeting = Meeting::new("file op parks at its wait gate");
    static KILLED: Meeting = Meeting::new("file op parks to be killed");
    static VICTIM: AtomicPtr<Word<Fake>> = AtomicPtr::new(std::ptr::null_mut());
    const OPS: [Op; 23] = [
        Op::Attr,
        Op::Lookup,
        Op::Called,
        Op::Parent,
        Op::List,
        Op::LastMark,
        Op::Read,
        Op::LookAt,
        Op::Target,
        Op::WholeTree,
        Op::Make,
        Op::Ask,
        Op::Remove,
        Op::Rename,
        Op::Link,
        Op::Change,
        Op::Write,
        Op::Cut,
        Op::Sync,
        Op::Object,
        Op::MakeNameless,
        Op::Finds,
        Op::KeepsRoom,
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
                let asker = carrick_files::Asker::nobody(me);
                match op {
                    Op::Attr => file.attr(at, &asker, Until::default()).map(drop),
                    Op::Lookup => {
                        let name = Name::new(b"file").expect("name");
                        let got = dir.lookup(at, &asker, name, Until::default())?;
                        assert!(got.is_some(), "lookup found file");
                        Ok(())
                    }
                    Op::Called => {
                        let got = dir.called(at, &asker, Until::default())?;
                        assert!(got.is_some(), "dir has a name");
                        Ok(())
                    }
                    Op::Parent => {
                        let got = dir.parent(at, &asker, Until::default())?;
                        assert_eq!(got.id(), root.id(), "parent is root");
                        Ok(())
                    }
                    Op::List => dir
                        .list(at, &asker, Mark::default(), Until::default(), |_, _| {
                            ControlFlow::<()>::Continue(())
                        })
                        .map(drop),
                    Op::LastMark => {
                        let last = dir.last_mark(at, &asker, Until::default())?;
                        assert_eq!(last, Mark::LAST, "nobody changes an image");
                        Ok(())
                    }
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
                        let way = link.target(at, &asker, Until::default())?;
                        assert_eq!(&*way, b"file");
                        Ok(())
                    }
                    Op::WholeTree => {
                        let size = link.whole_tree(at, &asker, Until::default())?;
                        let bytes = image.file().metadata().expect("its length").len();
                        assert_eq!(size.bytes, bytes, "the whole image");
                        Ok(())
                    }
                    Op::Finds => {
                        let found = file.finds(at, &asker, 3, Sought::AHole, Until::default())?;
                        assert_eq!(found, Some(11), "its only hole is its end");
                        Ok(())
                    }
                    Op::Object => {
                        let object = file.object(at, &asker, MayWrite::No, Until::default());
                        match object.map(drop) {
                            Ok(()) => Ok(()),
                            Err(ChangeEnd::File(why)) => Err(why),
                            other => panic!("a mapping that reads says {other:?}"),
                        }
                    }
                    // Nobody can write an image. So whoever has waited hears just that.
                    Op::Make
                    | Op::Ask
                    | Op::Remove
                    | Op::Rename
                    | Op::Link
                    | Op::Change
                    | Op::Write
                    | Op::Cut
                    | Op::MakeNameless
                    | Op::KeepsRoom
                    | Op::Sync => writes(at, &asker, space, (dir, file), op),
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
            let through = Through::Nothing;
            let mut cx = Cx { at, me, through };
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
                // All of it is bytes. Each operation above asks once, so these questions are here.
                let asker = carrick_files::Asker::nobody(cx.me);
                for (from, sought, next) in [
                    (3, Sought::Bytes, Some(3)),
                    (11, Sought::Bytes, None),
                    (11, Sought::AHole, None),
                ] {
                    let found = file.finds(cx.at, &asker, from, sought, Until::default());
                    assert_eq!(
                        found.expect("the gate is open"),
                        next,
                        "{sought:?} from {from} on"
                    );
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
                None,
                inner_root,
                Writable::Yes,
            )
            .expect("mount");
        assert_eq!(mounts.count(), 2);
        assert_eq!(mounts.writable(&top), Writable::No);

        let asker = carrick_files::Asker::nobody(cx.me);
        // Downward crossing: lookup("sub") enters inner image's root.
        let sub = mounts
            .lookup(
                cx.at,
                &asker,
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
                &asker,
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
                    &asker,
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
            .parent(cx.at, &asker, &sub, Until::default())
            .expect("parent of mount root");
        assert!(back.same(&top), "parent crosses up out of mount");

        let called = mounts
            .called(cx.at, &asker, &sub, Until::default())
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
        let asker = carrick_files::Asker::nobody(cx.me);
        let dir = mounts
            .lookup(
                cx.at,
                &asker,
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
                &asker,
                &dir,
                Name::new(b"a").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        let b_before = mounts
            .lookup(
                cx.at,
                &asker,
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
                None,
                root_of(&over),
                Writable::No,
            )
            .unwrap();
        let a_after = mounts
            .lookup(
                cx.at,
                &asker,
                &dir,
                Name::new(b"a").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        let b_after = mounts
            .lookup(
                cx.at,
                &asker,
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
                None,
                root_of(&first),
                Writable::No,
            )
            .unwrap();
        let m2 = mounts
            .mount(
                cx.at,
                top.clone(),
                Name::new(b"sub").unwrap(),
                None,
                root_of(&second),
                Writable::Yes,
            )
            .unwrap();
        let asker = carrick_files::Asker::nobody(cx.me);
        let sub = mounts
            .lookup(
                cx.at,
                &asker,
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
                &asker,
                &sub,
                Name::new(b"who").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(cx.look_at(who.node(), 0, 16).unwrap(), b"second");
        let back = mounts
            .parent(cx.at, &asker, &sub, Until::default())
            .unwrap();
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
                .mount(cx.at, top.clone(), name, None, root.clone(), Writable::No)
                .expect("under MAX_MOUNTS");
        }
        assert_eq!(mounts.count(), Mounts::<Fake>::MAX_MOUNTS);
        assert_eq!(
            mounts.mount(cx.at, top, name, None, root, Writable::No),
            Err(MountError::TooMany),
            "exceeding MAX_MOUNTS is refused"
        );
    });
}

/// A tree that no path leads to: nobody finds it in the list of mounts, it takes no mount's room, and it counts as a file system of its own.
#[test]
fn a_tree_kept_apart_is_in_no_list() {
    use carrick_files::{Mounts, Writable};
    let img = packed(|p| {
        p.folder(&at("/m"), ABOUT).unwrap();
    });
    in_the_kernel("a_tree_kept_apart_is_in_no_list", |cx| {
        let root = root_of(&img);
        let mut mounts = Mounts::new(root.clone(), Writable::No);
        assert!(mounts.apart().is_none(), "nobody has made one");
        mounts
            .keeps_apart(cx.at, root.clone(), Writable::No)
            .expect("there is room");
        let (top, apart) = (mounts.root(), mounts.apart().expect("it's kept"));
        assert!(apart.node().same(top.node()), "it's the tree that came");
        assert!(!apart.same(&top), "another mount of the same tree");
        let name = Name::new(b"m").unwrap();
        for _ in 1..Mounts::<Fake>::MAX_MOUNTS {
            mounts
                .mount(cx.at, top.clone(), name, None, root.clone(), Writable::No)
                .expect("the tree kept apart takes no mount's room");
        }
        assert!(
            mounts.all().all(|one| !one.root.same(&apart)),
            "the list of mounts has a tree that no path leads to"
        );
    });
}

/// Mounting the same image at `/sub` gives a distinct `Place` (`!same`), and a `/dir/sub` in
/// another folder does not match the mount on `(/, "sub")`.
#[test]
fn a_mount_matches_folder_and_name() {
    use carrick_files::{Asker, Mounts, Writable};
    let outer = packed(|p| {
        p.folder(&at("/sub"), ABOUT).unwrap();
        p.folder(&at("/dir"), ABOUT).unwrap();
        p.folder(&at("/dir/sub"), ABOUT).unwrap();
    });
    in_the_kernel("a_mount_matches_folder_and_name", |cx| {
        let root = root_of(&outer);
        let mut mounts = Mounts::new(root.clone(), Writable::No);
        let top = mounts.root();
        let asker = Asker::nobody(cx.me);
        let m1 = mounts
            .mount(
                cx.at,
                top.clone(),
                Name::new(b"sub").unwrap(),
                None,
                root,
                Writable::No,
            )
            .unwrap();
        let sub = mounts
            .lookup(
                cx.at,
                &asker,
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
                &asker,
                &top,
                Name::new(b"dir").unwrap(),
                Until::default(),
            )
            .unwrap()
            .unwrap();
        let dir_sub = mounts
            .lookup(
                cx.at,
                &asker,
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

mod made_up_tests {
    use super::*;
    use carrick_files::{
        AsTree, Asker, Attr, Can, Custody, Data, FileEnd, FileId, Key, Kind, Lasts, MadeUp, Mark,
        More, Mounts, Name, NameBuf, Node as RawNode, OwnerBytes, Portion, RowNr, Shown, Times,
        Tree, TreeId, WallTime, Writable,
    };
    use carrick_mem::{Array, Pool, Pooled, Ref, Sys, TakeError, as_dyn};
    use carrick_sync::{At, ChangeL, Drain, Mutex, PositionL, Until};
    use std::num::NonZeroU64;
    use std::sync::atomic::{AtomicU64, Ordering};

    const ROW_ROOT: RowNr = RowNr::new(0);
    const ROW_HELLO: RowNr = RowNr::new(1);
    const ROW_LINK: RowNr = RowNr::new(2);
    const ROW_SUB: RowNr = RowNr::new(3);
    const ROW_DEEP: RowNr = RowNr::new(4);
    const ROW_WHOAMI: RowNr = RowNr::new(5);
    const ROW_SPARSE: RowNr = RowNr::new(6);

    struct ToyCaller(u64);

    struct ToyTree {
        tree: TreeId,
        reads: AtomicU64,
    }
    impl Pooled for ToyTree {
        fn last(&mut self, _: &mut At<'_, Drain>) {}
    }
    impl<S: Sys> MadeUp<S> for ToyTree {
        fn id(&self, key: Key) -> FileId {
            FileId {
                tree: self.tree,
                nr: u64::from(key.row.get()) + 1,
            }
        }
        fn attr(
            &self,
            _: &mut At<'_, Drain>,
            by: &Asker<'_, S>,
            key: Key,
        ) -> Result<Attr, FileEnd> {
            if key.row == ROW_WHOAMI && by.who.downcast_ref::<ToyCaller>().is_none() {
                return Err(FileEnd::Gone);
            }
            let kind = match key.row {
                ROW_ROOT | ROW_SUB | ROW_SPARSE => Kind::Folder,
                ROW_HELLO | ROW_DEEP | ROW_WHOAMI => Kind::File,
                ROW_LINK => Kind::Link,
                _ => return Err(FileEnd::Gone),
            };
            Ok(Attr {
                id: <ToyTree as MadeUp<S>>::id(self, key),
                kind,
                size: 0,
                links: 1,
                times: Times::all(WallTime(0)),
                runnable: false,
                owner: OwnerBytes::of(&[0u8; 24]),
            })
        }
        fn above(
            &self,
            _: &mut At<'_, Drain>,
            _: &Asker<'_, S>,
            key: Key,
            name: &mut NameBuf,
        ) -> Result<Option<Key>, FileEnd> {
            match key.row {
                ROW_ROOT => Ok(None),
                ROW_SUB => {
                    name.set(b"sub");
                    Ok(Some(Key::row(ROW_ROOT)))
                }
                ROW_SPARSE => {
                    name.set(b"sparse");
                    Ok(Some(Key::row(ROW_ROOT)))
                }
                ROW_HELLO => {
                    name.set(b"hello");
                    Ok(Some(Key::row(ROW_ROOT)))
                }
                ROW_DEEP => {
                    name.set(b"deep");
                    Ok(Some(Key::row(ROW_SUB)))
                }
                _ => Err(FileEnd::Gone),
            }
        }
        fn find(
            &self,
            _: &mut At<'_, Drain>,
            by: &Asker<'_, S>,
            key: Key,
            name: Name<'_>,
        ) -> Result<Option<Key>, FileEnd> {
            match key.row {
                ROW_ROOT => match name.bytes() {
                    b"hello" => Ok(Some(Key::row(ROW_HELLO))),
                    b"link" => Ok(Some(Key::row(ROW_LINK))),
                    b"sub" => Ok(Some(Key::row(ROW_SUB))),
                    b"whoami" => {
                        if by.who.downcast_ref::<ToyCaller>().is_none() {
                            return Err(FileEnd::Gone);
                        }
                        Ok(Some(Key::row(ROW_WHOAMI)))
                    }
                    b"sparse" => Ok(Some(Key::row(ROW_SPARSE))),
                    _ => Ok(None),
                },
                ROW_SUB => match name.bytes() {
                    b"deep" => Ok(Some(Key::row(ROW_DEEP))),
                    _ => Ok(None),
                },
                ROW_SPARSE => Ok(None),
                _ => Err(FileEnd::OtherKind),
            }
        }
        fn list(
            &self,
            _: &mut At<'_, Drain>,
            _: &Asker<'_, S>,
            key: Key,
            after: Mark,
            to: &mut Portion,
        ) -> Result<More, FileEnd> {
            let owner = OwnerBytes::of(&[0u8; 24]);
            match key.row {
                ROW_SPARSE => {
                    if after.get() == 0 {
                        // First portion is intentionally empty, asking caller to continue.
                        return Ok(More::Yes(Mark::at(1)));
                    }
                    if after.get() == 1 {
                        assert!(to.push(
                            Name::new(b"alpha").unwrap(),
                            10,
                            Kind::File,
                            owner,
                            Mark::at(2)
                        ));
                        assert!(to.push(
                            Name::new(b"beta").unwrap(),
                            11,
                            Kind::File,
                            owner,
                            Mark::at(3)
                        ));
                        return Ok(More::No);
                    }
                    Ok(More::No)
                }
                ROW_ROOT => {
                    if after.get() == 0 {
                        assert!(to.push(
                            Name::new(b"hello").unwrap(),
                            2,
                            Kind::File,
                            owner,
                            Mark::at(1)
                        ));
                        assert!(to.push(
                            Name::new(b"sub").unwrap(),
                            4,
                            Kind::Folder,
                            owner,
                            Mark::at(2)
                        ));
                    }
                    Ok(More::No)
                }
                _ => Err(FileEnd::OtherKind),
            }
        }
        fn text(
            &self,
            at: &mut At<'_, ChangeL>,
            by: &Asker<'_, S>,
            key: Key,
            _: Mark,
            to: &mut Array<u8, S>,
        ) -> Result<More, FileEnd> {
            let msg = match key.row {
                ROW_HELLO => {
                    let n = self.reads.fetch_add(1, Ordering::Relaxed) + 1;
                    format!("hello-{n}\n")
                }
                ROW_LINK => String::from("/hello"),
                ROW_DEEP => String::from("deep-value"),
                ROW_WHOAMI => {
                    let Some(caller) = by.who.downcast_ref::<ToyCaller>() else {
                        return Err(FileEnd::Gone);
                    };
                    format!("caller={}", caller.0)
                }
                _ => return Err(FileEnd::OtherKind),
            };
            to.reserve(at, msg.len())?;
            for &b in msg.as_bytes() {
                to.push(b).unwrap();
            }
            Ok(More::No)
        }
    }

    static TOY_POOL: Pool<AsTree<ToyTree>> = Pool::new::<Fake>();

    pub fn make_toy_node(at: &mut At<'_, carrick_sync::Top>, key: Key) -> RawNode<Fake> {
        let tree = Ref::new(
            at,
            &TOY_POOL,
            AsTree(ToyTree {
                tree: TreeId::new(9001),
                reads: AtomicU64::new(0),
            }),
        )
        .expect("toy pool room");
        RawNode::of(as_dyn!(tree, dyn Tree<Fake>), key)
    }

    #[test]
    fn toy_made_up_tree_on_a_mount() {
        let outer = packed(|p| {
            p.folder(&at("/toy"), ABOUT).unwrap();
        });
        in_the_kernel("made_up_tests::toy_made_up_tree_on_a_mount", |cx| {
            let outer_root = root_of(&outer);
            assert_eq!(outer_root.can(), Can::READ);
            assert_eq!(outer_root.custody(), Custody::Frozen);

            let toy_root = make_toy_node(cx.at, Key::row(ROW_ROOT));
            assert_eq!(toy_root.can().data, Data::AsAText);
            assert_eq!(toy_root.lasts(), Lasts::AsLongAsItsTree);

            let mut mounts = Mounts::new(outer_root, Writable::No);
            let top = mounts.root();
            let m_toy = mounts
                .mount(
                    cx.at,
                    top.clone(),
                    Name::new(b"toy").unwrap(),
                    None,
                    toy_root,
                    Writable::No,
                )
                .unwrap();

            let nobody = Asker::nobody(cx.me);
            let caller = ToyCaller(42);
            let known = Asker::new(cx.me, &caller);

            // Cross down into /toy.
            let toy = mounts
                .lookup(
                    cx.at,
                    &nobody,
                    &top,
                    Name::new(b"toy").unwrap(),
                    Until::default(),
                )
                .unwrap()
                .unwrap();
            assert_eq!(toy.mount(), m_toy);

            // Read generated file /toy/hello twice.
            let hello = mounts
                .lookup(
                    cx.at,
                    &nobody,
                    &toy,
                    Name::new(b"hello").unwrap(),
                    Until::default(),
                )
                .unwrap()
                .unwrap();
            let mut shown = Shown::new();
            shown.fill(hello.node(), cx.at, &nobody).unwrap();
            assert_eq!(shown.bytes(), Some(b"hello-1\n".as_slice()));

            // Symlink /toy/link target.
            let link = mounts
                .lookup(
                    cx.at,
                    &nobody,
                    &toy,
                    Name::new(b"link").unwrap(),
                    Until::default(),
                )
                .unwrap()
                .unwrap();
            assert_eq!(
                &*link
                    .node()
                    .target(cx.at, &nobody, Until::default())
                    .unwrap(),
                b"/hello"
            );

            // Identity-aware lookup /toy/whoami: unknown asker gets Gone, ToyCaller(42) succeeds.
            assert!(matches!(
                mounts.lookup(
                    cx.at,
                    &nobody,
                    &toy,
                    Name::new(b"whoami").unwrap(),
                    Until::default()
                ),
                Err(FileEnd::Gone)
            ));
            let whoami = mounts
                .lookup(
                    cx.at,
                    &known,
                    &toy,
                    Name::new(b"whoami").unwrap(),
                    Until::default(),
                )
                .unwrap()
                .unwrap();
            let mut who_shown = Shown::new();
            who_shown.fill(whoami.node(), cx.at, &known).unwrap();
            assert_eq!(who_shown.bytes(), Some(b"caller=42".as_slice()));

            // Subfolder upward crossing: /toy/sub -> /toy ("sub") -> / ("toy").
            let sub = mounts
                .lookup(
                    cx.at,
                    &nobody,
                    &toy,
                    Name::new(b"sub").unwrap(),
                    Until::default(),
                )
                .unwrap()
                .unwrap();
            let called_sub = mounts
                .called(cx.at, &nobody, &sub, Until::default())
                .unwrap()
                .unwrap();
            assert_eq!(&*called_sub.name, b"sub");
            assert!(called_sub.above.same(&toy));
            let called_toy = mounts
                .called(cx.at, &nobody, &called_sub.above, Until::default())
                .unwrap()
                .unwrap();
            assert_eq!(&*called_toy.name, b"toy");
            assert!(called_toy.above.same(&top));

            // Birth distinction: same row/of/inside with different birth are NOT the same node.
            let k1 = Key::new(
                ROW_SUB,
                Some(carrick_files::Named::new(7, NonZeroU64::new(1).unwrap())),
                None,
            );
            let k2 = Key::new(
                ROW_SUB,
                Some(carrick_files::Named::new(7, NonZeroU64::new(2).unwrap())),
                None,
            );
            let n1 = make_toy_node(cx.at, k1);
            let n2 = make_toy_node(cx.at, k2);
            assert!(!n1.same(&n2), "different births must not compare equal");
            // Mounting on a folder whose key carries a birth is refused (#5480 design point 4).
            let mut m = Mounts::new(n1.clone(), Writable::No);
            let err = m.mount(
                cx.at,
                m.root(),
                Name::new(b"x").unwrap(),
                None,
                n2.clone(),
                Writable::No,
            );
            assert_eq!(
                err,
                Err(carrick_files::MountError::HasBirth),
                "mounting inside a folder with a birth must be refused"
            );
            // Mounting ON a child whose key carries a birth (inside a birth-less made-up root,
            // like `/proc/<pid>`) is also refused (#5480 P1).
            let err_covered = mounts.mount(
                cx.at,
                toy.clone(),
                Name::new(b"7").unwrap(),
                Some(&n1),
                n2.clone(),
                Writable::No,
            );
            assert_eq!(
                err_covered,
                Err(carrick_files::MountError::HasBirth),
                "mount on child with birth must be refused"
            );
            // Mounting on a made-up parent without supplying the covered node is also refused.
            let err_missing = mounts.mount(
                cx.at,
                toy.clone(),
                Name::new(b"7").unwrap(),
                None,
                n2.clone(),
                Writable::No,
            );
            assert_eq!(
                err_missing,
                Err(carrick_files::MountError::HasBirth),
                "mount on made-up folder without covered node must be refused"
            );
            // Mounting on a birth-less child inside a made-up folder (like `/proc/sys`) succeeds.
            let extra = make_toy_node(cx.at, Key::row(ROW_ROOT));
            mounts
                .mount(
                    cx.at,
                    toy,
                    Name::new(b"sub").unwrap(),
                    Some(sub.node()),
                    extra,
                    Writable::No,
                )
                .expect("mount on birth-less made-up child succeeds");
        });
    }

    #[test]
    fn shown_keeps_old_text_when_refresh_fails() {
        in_the_kernel(
            "made_up_tests::shown_keeps_old_text_when_refresh_fails",
            |cx| {
                let mut shown = Shown::<Fake>::new();
                shown
                    .anew(|buf| -> Result<(), TakeError> {
                        buf.reserve(cx.at, 20)?;
                        for &b in b"first complete text\n" {
                            buf.push(b).unwrap();
                        }
                        Ok(())
                    })
                    .expect("first text fits");
                assert_eq!(shown.bytes(), Some(b"first complete text\n".as_slice()));

                // Second refresh makes two page-backed allocations; refuse the second one (From(1)) after writing partial bytes.
                let (res, _) = Refuse::From(1).during(|| {
                    shown.anew(|buf| -> Result<(), TakeError> {
                        buf.reserve(cx.at, 4096)?;
                        for &b in b"partial!" {
                            buf.push(b).unwrap();
                        }
                        buf.reserve(cx.at, 16384)?;
                        Ok(())
                    })
                });
                assert!(res.is_err(), "second allocation was refused");
                assert_eq!(
                    shown.bytes(),
                    Some(b"first complete text\n".as_slice()),
                    "old complete text must survive a failed refresh"
                );
            },
        );
    }

    #[test]
    fn made_up_list_continues_past_empty_portion() {
        in_the_kernel(
            "made_up_tests::made_up_list_continues_past_empty_portion",
            |cx| {
                let sparse = make_toy_node(cx.at, Key::row(ROW_SPARSE));
                let (entries, _) = cx
                    .list(&sparse, Mark::at(0), usize::MAX)
                    .expect("list sparse");
                let names: Vec<&[u8]> = entries.iter().map(|(n, _, _)| n.as_slice()).collect();
                assert_eq!(
                    names,
                    vec![b"alpha".as_slice(), b"beta".as_slice()],
                    "entries after empty portion must be listed"
                );
            },
        );
    }

    /// A reader paused *inside* `MadeUp::text` (holding its own per-open `Shown` lock) must never
    /// block another reader from listing the folder, opening the same file, and reading all of it.
    #[test]
    fn slow_made_up_reader_does_not_block_another() {
        use std::sync::atomic::AtomicBool;
        struct PauseFirst {
            tree: TreeId,
            paused: AtomicBool,
            release: AtomicBool,
        }
        impl Pooled for PauseFirst {
            fn last(&mut self, _: &mut At<'_, Drain>) {}
        }
        impl<S: Sys> MadeUp<S> for PauseFirst {
            fn id(&self, key: Key) -> FileId {
                FileId {
                    tree: self.tree,
                    nr: u64::from(key.row.get()) + 1,
                }
            }
            fn attr(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                key: Key,
            ) -> Result<Attr, FileEnd> {
                let kind = if key.row == ROW_ROOT {
                    Kind::Folder
                } else {
                    Kind::File
                };
                Ok(Attr {
                    id: <Self as MadeUp<S>>::id(self, key),
                    kind,
                    size: 0,
                    links: 1,
                    times: Times::all(WallTime(0)),
                    runnable: false,
                    owner: OwnerBytes::ZERO,
                })
            }
            fn above(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                _: Key,
                _: &mut NameBuf,
            ) -> Result<Option<Key>, FileEnd> {
                Ok(None)
            }
            fn find(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                key: Key,
                name: Name<'_>,
            ) -> Result<Option<Key>, FileEnd> {
                if key.row == ROW_ROOT && name.bytes() == b"slow" {
                    Ok(Some(Key::row(ROW_HELLO)))
                } else {
                    Ok(None)
                }
            }
            fn list(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                key: Key,
                after: Mark,
                to: &mut Portion,
            ) -> Result<More, FileEnd> {
                if key.row == ROW_ROOT && after.get() == 0 {
                    let _ = to.push(
                        Name::new(b"slow").unwrap(),
                        2,
                        Kind::File,
                        OwnerBytes::ZERO,
                        Mark::at(1),
                    );
                }
                Ok(More::No)
            }
            fn text(
                &self,
                at: &mut At<'_, ChangeL>,
                by: &Asker<'_, S>,
                _: Key,
                _: Mark,
                to: &mut Array<u8, S>,
            ) -> Result<More, FileEnd> {
                let who = by.who.downcast_ref::<ToyCaller>().map(|c| c.0);
                if who == Some(1) {
                    // Reader 1 stops INSIDE the tree's `text` until Reader 2 finishes.
                    self.paused.store(true, Ordering::Release);
                    while !self.release.load(Ordering::Acquire) {
                        std::hint::spin_loop();
                    }
                    to.reserve(at, 4)?;
                    for &b in b"one\n" {
                        to.push(b).unwrap();
                    }
                } else {
                    to.reserve(at, 4)?;
                    for &b in b"two\n" {
                        to.push(b).unwrap();
                    }
                }
                Ok(More::No)
            }
        }

        alone(
            "made_up_tests::slow_made_up_reader_does_not_block_another",
            || {
                static POOL: Pool<AsTree<PauseFirst>> = Pool::new::<Fake>();
                let setup = Setup {
                    cpus: 2,
                    ram: 32 << 20,
                    drain: own_errands,
                };
                let ready = AtomicU64::new(0);
                let done = AtomicU64::new(0);
                type Slot = Option<(RawNode<Fake>, Ref<AsTree<PauseFirst>>)>;
                let root_slot: std::sync::Mutex<Slot> = std::sync::Mutex::new(None);
                Fake::run(setup, |cpu, at, me| {
                    if cpu == carrick_arch::CpuId(0) {
                        let tree = Ref::new(
                            at,
                            &POOL,
                            AsTree(PauseFirst {
                                tree: TreeId::new(0x2_0010),
                                paused: AtomicBool::new(false),
                                release: AtomicBool::new(false),
                            }),
                        )
                        .expect("tree");
                        let dyn_tree: Ref<dyn Tree<Fake>> = as_dyn!(tree.clone(), dyn Tree<Fake>);
                        let root = RawNode::of(dyn_tree, Key::row(ROW_ROOT));
                        *root_slot.lock().unwrap() = Some((root.clone(), tree));
                        ready.store(1, Ordering::Release);

                        let c1 = ToyCaller(1);
                        let asker1 = Asker::new(me, &c1);
                        let file1 = root
                            .lookup(at, &asker1, Name::new(b"slow").unwrap(), Until::default())
                            .expect("lookup")
                            .expect("slow");
                        let open1 = Mutex::<Shown<Fake>, PositionL, Fake>::new(Shown::new());
                        open1
                            .with(at, me, Until::default(), |shown, at| {
                                shown.fill(&file1, at, &asker1).expect("r1 text");
                                assert_eq!(shown.bytes(), Some(b"one\n".as_slice()));
                            })
                            .expect("open1");
                        *root_slot.lock().unwrap() = None;
                        done.fetch_add(1, Ordering::Release);
                    } else {
                        while ready.load(Ordering::Acquire) == 0 {
                            std::hint::spin_loop();
                        }
                        let (root, tree_ref) = root_slot.lock().unwrap().clone().unwrap();
                        // Wait until Reader 1 is actually stopped inside `MadeUp::text`.
                        while !tree_ref.paused.load(Ordering::Acquire) {
                            std::hint::spin_loop();
                        }
                        let c2 = ToyCaller(2);
                        let asker2 = Asker::new(me, &c2);
                        // Reader 2 lists the folder, looks up the same file, and reads all of it.
                        let mut names = Vec::new();
                        let end = root
                            .list(at, &asker2, Mark::at(0), Until::default(), |_, one| {
                                names.push(one.name.bytes().to_vec());
                                ControlFlow::<()>::Continue(())
                            })
                            .expect("r2 list");
                        assert_eq!(end, carrick_files::ListedEnd::Done);
                        assert_eq!(names, vec![b"slow".to_vec()]);

                        let file2 = root
                            .lookup(at, &asker2, Name::new(b"slow").unwrap(), Until::default())
                            .expect("r2 lookup")
                            .expect("slow");
                        let open2 = Mutex::<Shown<Fake>, PositionL, Fake>::new(Shown::new());
                        open2
                            .with(at, me, Until::default(), |shown, at| {
                                shown.fill(&file2, at, &asker2).expect("r2 text");
                                assert_eq!(shown.bytes(), Some(b"two\n".as_slice()));
                            })
                            .expect("open2");
                        tree_ref.release.store(true, Ordering::Release);
                        done.fetch_add(1, Ordering::Release);
                    }
                });
                assert_eq!(done.load(Ordering::Acquire), 2);
            },
        );
    }

    /// Empty portions return `ListedEnd::More(next)` so the caller breathes and can be killed.
    #[test]
    fn made_up_empty_portions_yield_to_caller_and_hear_kill() {
        use carrick_files::ListedEnd;
        struct SparseEmpty {
            tree: TreeId,
            empties: u64,
        }
        impl Pooled for SparseEmpty {
            fn last(&mut self, _: &mut At<'_, Drain>) {}
        }
        impl<S: Sys> MadeUp<S> for SparseEmpty {
            fn id(&self, _: Key) -> FileId {
                FileId {
                    tree: self.tree,
                    nr: 1,
                }
            }
            fn attr(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                key: Key,
            ) -> Result<Attr, FileEnd> {
                Ok(Attr {
                    id: <Self as MadeUp<S>>::id(self, key),
                    kind: Kind::Folder,
                    size: 0,
                    links: 2,
                    times: Times::all(WallTime(0)),
                    runnable: false,
                    owner: OwnerBytes::ZERO,
                })
            }
            fn above(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                _: Key,
                _: &mut NameBuf,
            ) -> Result<Option<Key>, FileEnd> {
                Ok(None)
            }
            fn find(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                _: Key,
                _: Name<'_>,
            ) -> Result<Option<Key>, FileEnd> {
                Ok(None)
            }
            fn list(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                _: Key,
                after: Mark,
                to: &mut Portion,
            ) -> Result<More, FileEnd> {
                if after.get() < self.empties {
                    Ok(More::Yes(Mark::at(after.get() + 1)))
                } else {
                    let _ = to.push(
                        Name::new(b"end").unwrap(),
                        2,
                        Kind::File,
                        OwnerBytes::ZERO,
                        Mark::at(after.get() + 1),
                    );
                    Ok(More::No)
                }
            }
            fn text(
                &self,
                _: &mut At<'_, ChangeL>,
                _: &Asker<'_, S>,
                _: Key,
                _: Mark,
                _: &mut Array<u8, S>,
            ) -> Result<More, FileEnd> {
                Err(FileEnd::OtherKind)
            }
        }

        // Part A: 100 empty portions yield 100 turns to the caller before emitting "end".
        in_the_kernel(
            "made_up_tests::made_up_empty_portions_yield_to_caller_and_hear_kill",
            |cx| {
                static POOL: Pool<AsTree<SparseEmpty>> = Pool::new::<Fake>();
                let tree = Ref::new(
                    cx.at,
                    &POOL,
                    AsTree(SparseEmpty {
                        tree: TreeId::new(0x2_0020),
                        empties: 100,
                    }),
                )
                .expect("tree");
                let root = RawNode::of(as_dyn!(tree, dyn Tree<Fake>), Key::row(ROW_ROOT));
                let asker = Asker::nobody(cx.me);
                let mut mark = Mark::at(0);
                let mut turns = 0u64;
                let mut names = Vec::new();
                loop {
                    let end = root
                        .list(cx.at, &asker, mark, Until::default(), |_, one| {
                            names.push(one.name.bytes().to_vec());
                            ControlFlow::<()>::Continue(())
                        })
                        .expect("list");
                    match end {
                        ListedEnd::More(next) => {
                            turns += 1;
                            mark = next;
                        }
                        ListedEnd::Done => break,
                        ListedEnd::Break(()) => panic!("unexpected break"),
                    }
                }
                assert_eq!(turns, 100, "caller must get a turn on every empty portion");
                assert_eq!(names, vec![b"end".to_vec()]);

                // Part B: a caller killed mid-way stops after the next empty-portion yield.
                let inf = Ref::new(
                    cx.at,
                    &POOL,
                    AsTree(SparseEmpty {
                        tree: TreeId::new(0x2_0021),
                        empties: u64::MAX,
                    }),
                )
                .expect("inf");
                let inf_root = RawNode::of(as_dyn!(inf, dyn Tree<Fake>), Key::row(ROW_ROOT));
                let mut mark = Mark::at(0);
                let mut seen = 0u64;
                let killed_at = 5u64;
                loop {
                    if seen == killed_at {
                        break;
                    }
                    match inf_root
                        .list(cx.at, &asker, mark, Until::default(), |_, _| {
                            ControlFlow::<()>::Continue(())
                        })
                        .expect("list inf")
                    {
                        ListedEnd::More(next) => {
                            seen += 1;
                            mark = next;
                        }
                        ListedEnd::Done | ListedEnd::Break(()) => panic!("infinite empties ended"),
                    }
                }
                assert_eq!(seen, killed_at, "kill stops listing between empty portions");

                // Part C: single-entry portions also yield ListedEnd::More(next) after MAX_PORTIONS
                // so a caller breathes even when portions are non-empty.
                struct OnePerPortion(TreeId);
                impl Pooled for OnePerPortion {
                    fn last(&mut self, _: &mut At<'_, Drain>) {}
                }
                impl<S: Sys> MadeUp<S> for OnePerPortion {
                    fn id(&self, _: Key) -> FileId {
                        FileId {
                            tree: self.0,
                            nr: 1,
                        }
                    }
                    fn attr(
                        &self,
                        _: &mut At<'_, Drain>,
                        _: &Asker<'_, S>,
                        key: Key,
                    ) -> Result<Attr, FileEnd> {
                        Ok(Attr {
                            id: <Self as MadeUp<S>>::id(self, key),
                            kind: Kind::Folder,
                            size: 0,
                            links: 2,
                            times: Times::all(WallTime(0)),
                            runnable: false,
                            owner: OwnerBytes::ZERO,
                        })
                    }
                    fn above(
                        &self,
                        _: &mut At<'_, Drain>,
                        _: &Asker<'_, S>,
                        _: Key,
                        _: &mut NameBuf,
                    ) -> Result<Option<Key>, FileEnd> {
                        Ok(None)
                    }
                    fn find(
                        &self,
                        _: &mut At<'_, Drain>,
                        _: &Asker<'_, S>,
                        _: Key,
                        _: Name<'_>,
                    ) -> Result<Option<Key>, FileEnd> {
                        Ok(None)
                    }
                    fn list(
                        &self,
                        _: &mut At<'_, Drain>,
                        _: &Asker<'_, S>,
                        _: Key,
                        after: Mark,
                        to: &mut Portion,
                    ) -> Result<More, FileEnd> {
                        if after.get() < 20 {
                            let s = format!("n{}", after.get());
                            let _ = to.push(
                                Name::new(s.as_bytes()).unwrap(),
                                after.get() + 10,
                                Kind::File,
                                OwnerBytes::ZERO,
                                Mark::at(after.get() + 1),
                            );
                            Ok(More::Yes(Mark::at(after.get() + 1)))
                        } else {
                            Ok(More::No)
                        }
                    }
                    fn text(
                        &self,
                        _: &mut At<'_, ChangeL>,
                        _: &Asker<'_, S>,
                        _: Key,
                        _: Mark,
                        _: &mut Array<u8, S>,
                    ) -> Result<More, FileEnd> {
                        Err(FileEnd::OtherKind)
                    }
                }
                static ONE_POOL: Pool<AsTree<OnePerPortion>> = Pool::new::<Fake>();
                let one_tree = Ref::new(
                    cx.at,
                    &ONE_POOL,
                    AsTree(OnePerPortion(TreeId::new(0x2_0022))),
                )
                .expect("one");
                let one_root = RawNode::of(as_dyn!(one_tree, dyn Tree<Fake>), Key::row(ROW_ROOT));
                let mut mark = Mark::at(0);
                let mut yields = 0u64;
                let mut count = 0u64;
                loop {
                    match one_root
                        .list(cx.at, &asker, mark, Until::default(), |_, _| {
                            count += 1;
                            ControlFlow::<()>::Continue(())
                        })
                        .expect("list one-per-portion")
                    {
                        ListedEnd::More(next) => {
                            yields += 1;
                            mark = next;
                        }
                        ListedEnd::Done => break,
                        ListedEnd::Break(()) => panic!("unexpected break"),
                    }
                }
                assert_eq!(count, 20, "all 20 single-entry portions listed");
                assert!(
                    yields >= 2,
                    "single-entry portions must yield after MAX_PORTIONS (got {yields})"
                );
            },
        );
    }

    /// `Node::same` compares tree instances (not just `TreeId`) and `Node` fits in 6 words
    /// (16-byte trait ref + 32-byte `Key` carrying two `Option<Named>`).
    #[test]
    fn made_up_same_distinguishes_trees_with_same_id() {
        assert!(
            size_of::<RawNode<Fake>>() <= 48,
            "Node must fit in 6 words (48 bytes)"
        );
        // Packed 32-byte Key preserves full widths (no bit cut) and distinguishes every part.
        let max_named = carrick_files::Named::new(u32::MAX, NonZeroU64::MAX);
        let one_named = carrick_files::Named::new(1, NonZeroU64::new(1).unwrap());
        let base = Key::new(RowNr::new(u32::MAX), Some(max_named), Some(one_named));
        assert_eq!(base.row, RowNr::new(u32::MAX));
        assert_eq!(base.of(), Some(max_named));
        assert_eq!(base.inside(), Some(one_named));
        let variants = [
            Key::new(RowNr::new(0), Some(max_named), Some(one_named)),
            Key::new(
                RowNr::new(u32::MAX),
                Some(carrick_files::Named::new(u32::MAX - 1, NonZeroU64::MAX)),
                Some(one_named),
            ),
            Key::new(
                RowNr::new(u32::MAX),
                Some(carrick_files::Named::new(
                    u32::MAX,
                    NonZeroU64::new(u64::MAX - 1).unwrap(),
                )),
                Some(one_named),
            ),
            Key::new(RowNr::new(u32::MAX), None, Some(one_named)),
            Key::new(
                RowNr::new(u32::MAX),
                Some(max_named),
                Some(carrick_files::Named::new(2, NonZeroU64::new(1).unwrap())),
            ),
            Key::new(
                RowNr::new(u32::MAX),
                Some(max_named),
                Some(carrick_files::Named::new(1, NonZeroU64::new(2).unwrap())),
            ),
            Key::new(RowNr::new(u32::MAX), Some(max_named), None),
            Key::new(RowNr::new(u32::MAX), None, None),
        ];
        for (i, other) in variants.iter().enumerate() {
            assert_ne!(
                base, *other,
                "variant {i} differs from base and must not compare equal"
            );
            for (j, peer) in variants.iter().enumerate() {
                if i != j {
                    assert_ne!(other, peer, "variants {i} and {j} must not compare equal");
                }
            }
        }
        in_the_kernel(
            "made_up_tests::made_up_same_distinguishes_trees_with_same_id",
            |cx| {
                let a = make_toy_node(cx.at, Key::row(ROW_HELLO));
                let b = make_toy_node(cx.at, Key::row(ROW_HELLO));
                assert_eq!(a.id(), b.id(), "both trees share TreeId and nr");
                assert!(
                    !a.same(&b),
                    "distinct made-up trees with the same TreeId must not be same"
                );
                assert!(a.same(&a.clone()), "same tree and key must be same");
                // Same tree instance, same row/of/inside, different birth -> must not be same.
                let tree = Ref::new(
                    cx.at,
                    &TOY_POOL,
                    AsTree(ToyTree {
                        tree: TreeId::new(0x2_0001),
                        reads: AtomicU64::new(0),
                    }),
                )
                .expect("toy tree");
                let dyn_tree: Ref<dyn Tree<Fake>> = as_dyn!(tree, dyn Tree<Fake>);
                let b1 = RawNode::of(
                    dyn_tree.clone(),
                    Key::new(
                        ROW_HELLO,
                        Some(carrick_files::Named::new(1, NonZeroU64::new(1).unwrap())),
                        None,
                    ),
                );
                let b2 = RawNode::of(
                    dyn_tree,
                    Key::new(
                        ROW_HELLO,
                        Some(carrick_files::Named::new(1, NonZeroU64::new(2).unwrap())),
                        None,
                    ),
                );
                assert!(
                    !b1.same(&b2),
                    "different birth on same tree must not be same"
                );
            },
        );
    }

    /// Multi-portion listing (25 entries), break-and-resume mid-portion, and entries changing
    /// between two portions.
    #[test]
    fn made_up_multi_portion_and_break_resume() {
        use carrick_files::ListedEnd;
        struct ManyTree {
            tree: TreeId,
            items: std::sync::Mutex<Vec<String>>,
        }
        impl Pooled for ManyTree {
            fn last(&mut self, _: &mut At<'_, Drain>) {}
        }
        impl<S: Sys> MadeUp<S> for ManyTree {
            fn id(&self, key: Key) -> FileId {
                FileId {
                    tree: self.tree,
                    nr: key.of().map_or(0, |n| u64::from(n.nr())) + 1,
                }
            }
            fn attr(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                key: Key,
            ) -> Result<Attr, FileEnd> {
                Ok(Attr {
                    id: <Self as MadeUp<S>>::id(self, key),
                    kind: Kind::Folder,
                    size: 0,
                    links: 2,
                    times: Times::all(WallTime(0)),
                    runnable: false,
                    owner: OwnerBytes::ZERO,
                })
            }
            fn above(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                _: Key,
                _: &mut NameBuf,
            ) -> Result<Option<Key>, FileEnd> {
                Ok(None)
            }
            fn find(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                _: Key,
                _: Name<'_>,
            ) -> Result<Option<Key>, FileEnd> {
                Ok(None)
            }
            fn list(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                _: Key,
                after: Mark,
                to: &mut Portion,
            ) -> Result<More, FileEnd> {
                let items = self.items.lock().unwrap();
                let start = usize::try_from(after.get()).unwrap_or(items.len());
                for (i, name) in items.iter().enumerate().skip(start) {
                    let next = (i + 1) as u64;
                    if !to.push(
                        Name::new(name.as_bytes()).unwrap(),
                        next + 10,
                        Kind::File,
                        OwnerBytes::ZERO,
                        Mark::at(next),
                    ) {
                        return Ok(More::Yes(Mark::at(i as u64)));
                    }
                }
                Ok(More::No)
            }
            fn text(
                &self,
                _: &mut At<'_, ChangeL>,
                _: &Asker<'_, S>,
                _: Key,
                _: Mark,
                _: &mut Array<u8, S>,
            ) -> Result<More, FileEnd> {
                Err(FileEnd::OtherKind)
            }
        }

        in_the_kernel(
            "made_up_tests::made_up_multi_portion_and_break_resume",
            |cx| {
                static POOL: Pool<AsTree<ManyTree>> = Pool::new::<Fake>();
                let want: Vec<String> = (0..25).map(|i| format!("entry-{i:02}")).collect();
                let tree = Ref::new(
                    cx.at,
                    &POOL,
                    AsTree(ManyTree {
                        tree: TreeId::new(0x2_0030),
                        items: std::sync::Mutex::new(want.clone()),
                    }),
                )
                .expect("tree");
                let root = RawNode::of(as_dyn!(tree.clone(), dyn Tree<Fake>), Key::row(ROW_ROOT));
                let asker = Asker::nobody(cx.me);

                // 1. Full multi-portion listing (> 16 entries): all 25 appear once, in order.
                let (all, _) = cx.list(&root, Mark::at(0), usize::MAX).expect("all 25");
                let got: Vec<String> = all
                    .iter()
                    .map(|(n, _, _)| String::from_utf8(n.clone()).unwrap())
                    .collect();
                assert_eq!(got, want, "all 25 entries across 2 portions without dupes");

                // 2. Break off after 5 entries mid-portion, then resume from the returned mark.
                let mut part1 = Vec::new();
                let mut resume = Mark::at(0);
                let end = root
                    .list(cx.at, &asker, Mark::at(0), Until::default(), |_, one| {
                        part1.push(String::from_utf8(one.name.bytes().to_vec()).unwrap());
                        resume = one.mark;
                        if part1.len() == 5 {
                            ControlFlow::Break(())
                        } else {
                            ControlFlow::Continue(())
                        }
                    })
                    .expect("break");
                assert_eq!(end, ListedEnd::Break(()));
                assert_eq!(
                    part1.len(),
                    5,
                    "callback break must stop listing immediately"
                );

                // Mutate entries between two portions (drop last, append "added-25").
                {
                    let mut items = tree.items.lock().unwrap();
                    items.pop();
                    items.push("added-25".to_string());
                }
                let (part2, _) = cx.list(&root, resume, usize::MAX).expect("resume");
                let mut combined = part1;
                combined.extend(
                    part2
                        .iter()
                        .map(|(n, _, _)| String::from_utf8(n.clone()).unwrap()),
                );
                let mut expected_after = want;
                expected_after.pop();
                expected_after.push("added-25".to_string());
                assert_eq!(
                    combined, expected_after,
                    "resumed listing sees updated tail"
                );
            },
        );
    }

    /// Asker identity is checked on every method (`attr`, `list`, `lookup`, `text`, `target`,
    /// `parent`, `called`), a node whose subject ends returns `Gone`, and child `parent()` != self.
    #[test]
    fn made_up_asker_identity_and_gone() {
        use std::sync::atomic::AtomicBool;
        struct GuardedTree {
            tree: TreeId,
            alive: AtomicBool,
        }
        impl Pooled for GuardedTree {
            fn last(&mut self, _: &mut At<'_, Drain>) {}
        }
        impl GuardedTree {
            fn allow<S: Sys>(&self, by: &Asker<'_, S>) -> Result<(), FileEnd> {
                if !self.alive.load(Ordering::Acquire) {
                    return Err(FileEnd::Gone);
                }
                match by.who.downcast_ref::<ToyCaller>() {
                    Some(ToyCaller(7)) => Ok(()),
                    _ => Err(FileEnd::Gone),
                }
            }
        }
        impl<S: Sys> MadeUp<S> for GuardedTree {
            fn id(&self, key: Key) -> FileId {
                FileId {
                    tree: self.tree,
                    nr: u64::from(key.row.get()) + 1,
                }
            }
            fn attr(
                &self,
                _: &mut At<'_, Drain>,
                by: &Asker<'_, S>,
                key: Key,
            ) -> Result<Attr, FileEnd> {
                self.allow(by)?;
                let kind = match key.row {
                    ROW_ROOT | ROW_SUB => Kind::Folder,
                    ROW_LINK => Kind::Link,
                    _ => Kind::File,
                };
                Ok(Attr {
                    id: <Self as MadeUp<S>>::id(self, key),
                    kind,
                    size: 0,
                    links: 1,
                    times: Times::all(WallTime(0)),
                    runnable: false,
                    owner: OwnerBytes::ZERO,
                })
            }
            fn alive(
                &self,
                _: &mut At<'_, Drain>,
                by: &Asker<'_, S>,
                _: Key,
                _: carrick_files::Asks,
            ) -> Result<(), FileEnd> {
                self.allow(by)
            }
            fn above(
                &self,
                _: &mut At<'_, Drain>,
                by: &Asker<'_, S>,
                key: Key,
                name: &mut NameBuf,
            ) -> Result<Option<Key>, FileEnd> {
                self.allow(by)?;
                if key.row == ROW_SUB {
                    assert!(name.set(b"sub"));
                    Ok(Some(Key::row(ROW_ROOT)))
                } else {
                    Ok(None)
                }
            }
            fn find(
                &self,
                _: &mut At<'_, Drain>,
                by: &Asker<'_, S>,
                key: Key,
                name: Name<'_>,
            ) -> Result<Option<Key>, FileEnd> {
                self.allow(by)?;
                if key.row == ROW_ROOT {
                    match name.bytes() {
                        b"sub" => Ok(Some(Key::row(ROW_SUB))),
                        b"f" => Ok(Some(Key::row(ROW_HELLO))),
                        b"l" => Ok(Some(Key::row(ROW_LINK))),
                        _ => Ok(None),
                    }
                } else {
                    Ok(None)
                }
            }
            fn list(
                &self,
                _: &mut At<'_, Drain>,
                by: &Asker<'_, S>,
                key: Key,
                after: Mark,
                to: &mut Portion,
            ) -> Result<More, FileEnd> {
                self.allow(by)?;
                if key.row == ROW_ROOT && after.get() == 0 {
                    let _ = to.push(
                        Name::new(b"sub").unwrap(),
                        4,
                        Kind::Folder,
                        OwnerBytes::ZERO,
                        Mark::at(1),
                    );
                }
                Ok(More::No)
            }
            fn text(
                &self,
                at: &mut At<'_, ChangeL>,
                by: &Asker<'_, S>,
                _: Key,
                _: Mark,
                to: &mut Array<u8, S>,
            ) -> Result<More, FileEnd> {
                self.allow(by)?;
                to.reserve(at, 2)?;
                for &b in b"ok" {
                    to.push(b).unwrap();
                }
                Ok(More::No)
            }
        }

        in_the_kernel("made_up_tests::made_up_asker_identity_and_gone", |cx| {
            static POOL: Pool<AsTree<GuardedTree>> = Pool::new::<Fake>();
            let tree = Ref::new(
                cx.at,
                &POOL,
                AsTree(GuardedTree {
                    tree: TreeId::new(0x2_0040),
                    alive: AtomicBool::new(true),
                }),
            )
            .expect("tree");
            let root = RawNode::of(as_dyn!(tree.clone(), dyn Tree<Fake>), Key::row(ROW_ROOT));
            let ok_caller = ToyCaller(7);
            let bad_caller = ToyCaller(99);
            let good = Asker::new(cx.me, &ok_caller);
            let bad = Asker::new(cx.me, &bad_caller);
            let nobody = Asker::nobody(cx.me);

            let sub = root
                .lookup(cx.at, &good, Name::new(b"sub").unwrap(), Until::default())
                .expect("lookup sub")
                .expect("sub");
            let file = root
                .lookup(cx.at, &good, Name::new(b"f").unwrap(), Until::default())
                .expect("lookup f")
                .expect("f");
            let link = root
                .lookup(cx.at, &good, Name::new(b"l").unwrap(), Until::default())
                .expect("lookup l")
                .expect("l");

            // Authorized asker succeeds on attr, list, parent, and called.
            assert_eq!(
                root.attr(cx.at, &good, Until::default())
                    .expect("authorized asker can attr")
                    .kind,
                Kind::Folder
            );
            let mut good_names = Vec::new();
            assert_eq!(
                root.list(cx.at, &good, Mark::at(0), Until::default(), |_, one| {
                    good_names.push(one.name.bytes().to_vec());
                    ControlFlow::<()>::Continue(())
                })
                .expect("authorized asker can list"),
                carrick_files::ListedEnd::Done
            );
            assert_eq!(good_names, vec![b"sub".to_vec()]);

            // Child folder parent must be root, NOT itself.
            let parent = sub.parent(cx.at, &good, Until::default()).expect("parent");
            assert!(parent.same(&root), "child parent must be root, not self");
            assert!(!parent.same(&sub), "child parent must not be itself");
            let called = sub
                .called(cx.at, &good, Until::default())
                .expect("called")
                .expect("has parent");
            assert!(called.above.same(&root));
            assert_eq!(&*called.name, b"sub");

            // Unauthorized askers are refused with Gone on every operation.
            for who in [&bad, &nobody] {
                assert!(matches!(
                    root.attr(cx.at, who, Until::default()),
                    Err(FileEnd::Gone)
                ));
                assert!(matches!(
                    root.list(cx.at, who, Mark::at(0), Until::default(), |_, _| {
                        ControlFlow::<()>::Continue(())
                    }),
                    Err(FileEnd::Gone)
                ));
                assert!(matches!(
                    root.lookup(cx.at, who, Name::new(b"sub").unwrap(), Until::default()),
                    Err(FileEnd::Gone)
                ));
                assert!(matches!(
                    sub.parent(cx.at, who, Until::default()),
                    Err(FileEnd::Gone)
                ));
                assert!(matches!(
                    sub.called(cx.at, who, Until::default()),
                    Err(FileEnd::Gone)
                ));
                let mut s = Shown::new();
                assert!(matches!(s.fill(&file, cx.at, who), Err(FileEnd::Gone)));
                assert!(matches!(
                    link.target(cx.at, who, Until::default()),
                    Err(FileEnd::Gone)
                ));
            }

            // Once the backing entity exits, even the authorized asker gets Gone on held nodes.
            tree.alive.store(false, Ordering::Release);
            assert!(matches!(
                file.attr(cx.at, &good, Until::default()),
                Err(FileEnd::Gone)
            ));
            let mut s = Shown::new();
            assert!(matches!(s.fill(&file, cx.at, &good), Err(FileEnd::Gone)));
            assert!(matches!(
                file.alive(cx.at, &good, carrick_files::Asks::Stands),
                Err(FileEnd::Gone)
            ));
            assert!(matches!(
                link.target(cx.at, &good, Until::default()),
                Err(FileEnd::Gone)
            ));
            assert!(matches!(
                sub.parent(cx.at, &good, Until::default()),
                Err(FileEnd::Gone)
            ));
        });
    }

    /// Contracts for `target`, `text`, and `called` on made-up nodes: multi-portion links,
    /// non-link `target` -> `OtherKind`, empty/NUL/overlong targets -> `Damaged`, overlong `text`
    /// -> `Damaged`, empty `above` name -> `Damaged`.
    #[test]
    fn made_up_target_and_text_contracts() {
        const ROW_TWO_PART_LINK: RowNr = RowNr::new(10);
        const ROW_EMPTY_LINK: RowNr = RowNr::new(11);
        const ROW_NUL_LINK: RowNr = RowNr::new(12);
        const ROW_HUGE_LINK: RowNr = RowNr::new(13);
        const ROW_HUGE_FILE: RowNr = RowNr::new(14);
        const ROW_PLAIN_FILE: RowNr = RowNr::new(15);
        const ROW_EMPTY_ABOVE: RowNr = RowNr::new(16);

        struct OddTree(TreeId);
        impl Pooled for OddTree {
            fn last(&mut self, _: &mut At<'_, Drain>) {}
        }
        impl<S: Sys> MadeUp<S> for OddTree {
            fn id(&self, key: Key) -> FileId {
                FileId {
                    tree: self.0,
                    nr: u64::from(key.row.get()) + 1,
                }
            }
            fn attr(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                key: Key,
            ) -> Result<Attr, FileEnd> {
                let kind = match key.row {
                    ROW_TWO_PART_LINK | ROW_EMPTY_LINK | ROW_NUL_LINK | ROW_HUGE_LINK => Kind::Link,
                    ROW_PLAIN_FILE | ROW_HUGE_FILE => Kind::File,
                    _ => Kind::Folder,
                };
                Ok(Attr {
                    id: <Self as MadeUp<S>>::id(self, key),
                    kind,
                    size: 0,
                    links: 1,
                    times: Times::all(WallTime(0)),
                    runnable: false,
                    owner: OwnerBytes::ZERO,
                })
            }
            fn above(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                key: Key,
                _name: &mut NameBuf,
            ) -> Result<Option<Key>, FileEnd> {
                if key.row == ROW_EMPTY_ABOVE {
                    // Buggy tree returns Some(parent) without writing a name.
                    Ok(Some(Key::row(ROW_ROOT)))
                } else {
                    Ok(None)
                }
            }
            fn find(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                _: Key,
                _: Name<'_>,
            ) -> Result<Option<Key>, FileEnd> {
                Ok(None)
            }
            fn list(
                &self,
                _: &mut At<'_, Drain>,
                _: &Asker<'_, S>,
                _: Key,
                _: Mark,
                _: &mut Portion,
            ) -> Result<More, FileEnd> {
                Ok(More::No)
            }
            fn text(
                &self,
                at: &mut At<'_, ChangeL>,
                _: &Asker<'_, S>,
                key: Key,
                after: Mark,
                to: &mut Array<u8, S>,
            ) -> Result<More, FileEnd> {
                match key.row {
                    ROW_TWO_PART_LINK => {
                        if after.get() == 0 {
                            to.reserve(at, 6)?;
                            for &b in b"/first" {
                                to.push(b).unwrap();
                            }
                            Ok(More::Yes(Mark::at(1)))
                        } else {
                            to.reserve(at, 7)?;
                            for &b in b"/second" {
                                to.push(b).unwrap();
                            }
                            Ok(More::No)
                        }
                    }
                    ROW_EMPTY_LINK => Ok(More::No),
                    ROW_NUL_LINK => {
                        to.reserve(at, 4)?;
                        for &b in b"a\0bc" {
                            to.push(b).unwrap();
                        }
                        Ok(More::No)
                    }
                    ROW_HUGE_LINK | ROW_HUGE_FILE => {
                        let n = carrick_files::MAX_TEXT_LEN + 1;
                        to.reserve(at, n)?;
                        for _ in 0..n {
                            to.push(b'x').unwrap();
                        }
                        Ok(More::No)
                    }
                    ROW_PLAIN_FILE => {
                        to.reserve(at, 5)?;
                        for &b in b"hello" {
                            to.push(b).unwrap();
                        }
                        Ok(More::No)
                    }
                    _ => Err(FileEnd::OtherKind),
                }
            }
        }

        in_the_kernel("made_up_tests::made_up_target_and_text_contracts", |cx| {
            static POOL: Pool<AsTree<OddTree>> = Pool::new::<Fake>();
            let tree =
                Ref::new(cx.at, &POOL, AsTree(OddTree(TreeId::new(0x2_0050)))).expect("tree");
            let dyn_tree: Ref<dyn Tree<Fake>> = as_dyn!(tree, dyn Tree<Fake>);
            let node = |row| RawNode::of(dyn_tree.clone(), Key::row(row));
            let asker = Asker::nobody(cx.me);

            let two = node(ROW_TWO_PART_LINK)
                .target(cx.at, &asker, Until::default())
                .expect("two-part link");
            assert_eq!(&*two, b"/first/second", "multi-portion link target joined");

            assert!(matches!(
                node(ROW_PLAIN_FILE).target(cx.at, &asker, Until::default()),
                Err(FileEnd::OtherKind)
            ));
            assert!(matches!(
                node(ROW_EMPTY_LINK).target(cx.at, &asker, Until::default()),
                Err(FileEnd::Damaged)
            ));
            assert!(matches!(
                node(ROW_NUL_LINK).target(cx.at, &asker, Until::default()),
                Err(FileEnd::Damaged)
            ));
            assert!(matches!(
                node(ROW_HUGE_LINK).target(cx.at, &asker, Until::default()),
                Err(FileEnd::Damaged)
            ));
            let mut s = Shown::new();
            assert!(matches!(
                s.fill(&node(ROW_HUGE_FILE), cx.at, &asker),
                Err(FileEnd::Damaged)
            ));
            // Multi-portion file text is joined by Shown::fill.
            s.fill(&node(ROW_TWO_PART_LINK), cx.at, &asker)
                .expect("Shown::fill joins multi-portion text");
            assert_eq!(s.bytes(), Some(b"/first/second".as_slice()));
            assert!(matches!(
                node(ROW_EMPTY_ABOVE).called(cx.at, &asker, Until::default()),
                Err(FileEnd::Damaged)
            ));
        });
    }

    /// `NameBuf` and `Portion` accept names up to 255 bytes without truncation and report `false`
    /// when full.
    #[test]
    fn made_up_long_names_and_portion_full() {
        let mut nb = NameBuf::new();
        let long200 = [b'a'; 200];
        assert!(nb.set(&long200), "200-byte name fits in NameBuf");
        assert_eq!(nb.as_bytes(), &long200[..], "200-byte name not truncated");
        let max255 = [b'b'; 255];
        assert!(nb.set(&max255), "255-byte name fits in NameBuf");
        assert_eq!(nb.as_bytes().len(), 255);
        let too_long = [b'c'; 256];
        assert!(!nb.set(&too_long), "256-byte name rejected by NameBuf");

        let mut p = Portion::new();
        assert!(
            p.push(
                Name::new(&max255).unwrap(),
                1,
                Kind::File,
                OwnerBytes::ZERO,
                Mark::at(1)
            ),
            "255-byte name fits in empty Portion"
        );
        assert!(
            !p.push(
                Name::new(b"xx").unwrap(),
                2,
                Kind::File,
                OwnerBytes::ZERO,
                Mark::at(2)
            ),
            "Portion byte overflow returns false"
        );
        p.clear();
        for i in 0..Portion::MAX_ENTRIES {
            let s = format!("e{i}");
            assert!(
                p.push(
                    Name::new(s.as_bytes()).unwrap(),
                    i as u64 + 1,
                    Kind::File,
                    OwnerBytes::ZERO,
                    Mark::at(i as u64 + 1)
                ),
                "entry {i} fits"
            );
        }
        assert!(
            !p.push(
                Name::new(b"overflow").unwrap(),
                99,
                Kind::File,
                OwnerBytes::ZERO,
                Mark::at(99)
            ),
            "entry past MAX_ENTRIES returns false when Portion is full"
        );
    }
}

/// Programs get a mark as a signed number and may give back any. A tree over another one needs a bit for itself.
#[test]
fn a_mark_has_two_bits_to_spare() {
    let last = 1_u64 << 62;
    assert_eq!(Mark::new(last - 1), Some(Mark::LAST));
    assert!(Mark::new(last).is_none(), "nobody can have got it");
    assert!(Mark::new(u64::MAX).is_none(), "nobody can have got it");
}
/// An image has no record of a file, and nobody can write one. So it says what is there, and a mapping only reads.
#[test]
fn an_image_hears_a_question_and_keeps_nothing() {
    use carrick_files::{ChangeEnd, HasNames, Keeps, MayWrite, Refused, Seen, TakesNotes};
    in_the_kernel("an_image_hears_a_question_and_keeps_nothing", |cx| {
        let root = root_of(&packed(one_of_each));
        assert_eq!(root.can().notes, TakesNotes::No);
        // Something of each kind is in there.
        let folder = cx.lookup(&root, b"a").expect("a folder");
        let root = folder.expect("it's there");
        let mut kinds = Vec::new();
        let names: Vec<_> = {
            let mut names = Vec::new();
            let by = &carrick_files::Asker::nobody(cx.me);
            root.list(cx.at, by, Mark::FIRST, Until::default(), |_, one| {
                names.push((one.name.bytes().to_vec(), one.kind));
                ControlFlow::<()>::Continue(())
            })
            .expect("a folder");
            names
        };
        let (by, until) = (&carrick_files::Asker::nobody(cx.me), Until::default());
        for (name, kind) in names {
            let name = Name::new(&name).expect("a name");
            kinds.push(kind);
            let mut looked = false;
            let look = &mut |_: &mut At<'_, _>, seen: Seen<'_>| {
                let node = seen.node.expect("it's there");
                assert_eq!(node.attr.kind, kind, "the look sees another node");
                assert!(
                    node.notes.is_none() && node.entry.is_none(),
                    "nobody keeps one"
                );
                assert_eq!(node.names == HasNames::Yes, kind == Kind::Folder);
                assert!(seen.folder.is_some());
                looked = true;
                Ok(())
            };
            let kept = root.ask(cx.at, by, Some(name), Keeps::File, until, look);
            let kept = kept.expect("it's there");
            assert!(looked, "a look at {name:?}");
            let found = root.lookup(cx.at, by, name, until).expect("a folder");
            assert!(kept.same(&found.expect("it's there")), "{name:?}");
            let no = &mut |_: &mut At<'_, _>, _: Seen<'_>| Err(Refused);
            let end = kept.ask(cx.at, by, None, Keeps::File, until, no);
            assert!(matches!(end.map(drop), Err(ChangeEnd::Refused(Refused))));
            let writes = kept.object(cx.at, by, MayWrite::Yes, until).map(drop);
            match kind {
                Kind::File => {
                    let refused = matches!(writes, Err(ChangeEnd::ReadOnly));
                    assert!(refused, "a file of an image is mapped to write: {writes:?}");
                    kept.object(cx.at, by, MayWrite::No, until).expect("a file");
                }
                Kind::Folder | Kind::Link | Kind::Special => {
                    let other = matches!(writes, Err(ChangeEnd::File(FileEnd::OtherKind)));
                    assert!(other, "{name:?}: {writes:?}");
                }
            }
        }
        for kind in [Kind::Folder, Kind::File, Kind::Link, Kind::Special] {
            assert!(kinds.contains(&kind), "nobody has asked for {kind:?}")
        }
    })
}
/// What a layer over an image asks in a hold. It agrees with what everybody else hears.
#[test]
fn an_image_answers_whoever_lies_over_it() {
    in_the_kernel("an_image_answers_whoever_lies_over_it", |cx| {
        let root = root_of(&packed(|packer| {
            one_of_each(packer);
            (packer.same_file(&at("/a/other"), &at("/a/file"))).expect("new")
        }));
        let below = root.frozen().expect("nobody changes an image");
        let name = |name: &'static str| Name::new(name.as_bytes()).expect("a name");
        let nr = |node: &Node| FileNr(node.id().nr);
        let free = below.free_numbers();
        let a = nr(&cx.go(&root, "a"));
        let [file, other] = ["file", "other"].map(|one| {
            let found = below.entry(a, name(one)).expect("whole");
            found.expect("it's there")
        });
        assert_eq!(file.file, other.file, "it's one file");
        assert_ne!(file.entry, other.entry, "two names are two entries");
        let mut entries = BTreeSet::new();
        for folder in ["", "a", "a/b", "a/b/c", "z"] {
            let folder = if folder.is_empty() {
                root.clone()
            } else {
                cx.go(&root, folder)
            };
            let above = cx.parent(&folder).expect("it isn't damaged");
            assert_eq!(below.folder_above(nr(&folder)).expect("whole"), nr(&above));
            let (names, _) = cx.list(&folder, Mark::FIRST, usize::MAX).expect("whole");
            assert_eq!(below.count(nr(&folder)).expect("whole"), names.len() as u64);
            for (name, file, _) in names {
                let name = Name::new(&name).expect("a name");
                let found = below.entry(nr(&folder), name).expect("whole");
                let found = found.expect("it's listed");
                assert_eq!(found.file, FileNr(file));
                assert!(found.file < free.file && found.entry < free.entry);
                let is_new = entries.insert(found.entry);
                assert!(is_new, "no two entries have one number");
                assert_eq!(below.called(found.entry).expect("whole"), name);
                let which =
                    Node::id(&cx.go(&folder, str::from_utf8(name.bytes()).expect("letters")));
                assert_eq!(which.nr, file)
            }
        }
        assert!(below.entry(a, name("nobody")).expect("whole").is_none());
        for end in [
            below.count(file.file),
            below.count(free.file),
            below.count(FileNr(1 << 32 | 1)),
        ] {
            assert!(end.is_err(), "it has no names: {end:?}")
        }
        assert!(below.called(free.entry).is_err(), "nobody has that entry")
    })
}
