//! The files of an image, out of its layers: from a registry through the store, as anybody gets them.
use super::{
    archive::*,
    registry::*,
    rules::{Ours, Rule, rules},
    *,
};
use carrick_linux::{Device, WallTime};
use carrick_oci::{Attributes, Digest, FileId, Kind, Packed, Tree, TreeLimits};
use std::{collections::BTreeMap, fs, io::BufRead, path::Path};

pub const SECOND: i64 = 1_000_000_000;

/// Every name but the root, as `docker/list.py` writes them.
pub fn list(tree: &Tree<'_>) -> Vec<String> {
    let mut digests = BTreeMap::new();
    let mut watch = on;
    let mut contents = tree.contents(&mut watch);
    while let Some(mut file) = contents.next().unwrap() {
        let (id, size) = (file.id(), file.left());
        let mut all = Vec::new();
        file.read_to_end(&mut all).unwrap();
        assert_eq!(all.len() as u64, size);
        let before = digests.insert(id, Digest::of(&all));
        assert_eq!(before, None, "each file comes once");
    }
    let mut names = BTreeMap::<FileId, Vec<u8>>::new();
    let mut list = Vec::new();
    for entry in tree.walk() {
        let mut name = names.get(&entry.folder()).cloned().unwrap_or_default();
        if !name.is_empty() {
            name.push(b'/');
        }
        name.extend(entry.name());
        let first = names.get(&entry.id()).cloned();
        names.entry(entry.id()).or_insert(name.clone());
        if entry.name().is_empty() {
            continue;
        }
        let (kind, what) = match (first, entry.kind()) {
            (Some(first), _) => ('=', plain(&first)),
            (None, Kind::Folder) => ('d', "-".into()),
            (None, Kind::File { size }) => {
                let digest = digests.remove(&entry.id()).unwrap_or(Digest::of(b""));
                ('f', format!("{size},{}", digest.hex()))
            }
            (None, Kind::Link(text)) => ('l', plain(text)),
            (None, Kind::Characters(it)) => ('c', numbers(it)),
            (None, Kind::Blocks(it)) => ('b', numbers(it)),
            (None, Kind::Pipe) => ('p', "-".into()),
        };
        let Attributes {
            mode,
            user,
            group,
            modified,
            extended,
        } = entry.attributes();
        let capability = extended.get(&b"security.capability"[..]);
        let capability = capability.map_or("-".into(), |it| {
            it.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        });
        list.push(format!(
            "{kind} {:o} {}:{} {} {what} {capability} {}",
            mode.0,
            user.0,
            group.0,
            modified.0 / SECOND,
            plain(&name)
        ));
    }
    assert_eq!(digests, BTreeMap::new(), "each of these has a name");
    list
}
pub fn numbers(device: Device) -> String {
    device.numbers().map(|it| it.to_string()).join(",")
}
pub fn plain(text: &[u8]) -> String {
    let one = |&byte: &u8| match byte {
        b'\\' | 0..=0x20 | 0x7f.. => format!("\\x{byte:02x}"),
        _ => char::from(byte).to_string(),
    };
    text.iter().map(one).collect()
}

/// Pulls an image, and gives its files to somebody.
pub fn with<R>(made: &Made, look: impl FnOnce(&Image<'_>, &Folder) -> R) -> R {
    let (registry, folder) = (Registry::new(), Folder::new());
    registry.add("a", "1", made);
    let store = Store::open(folder.path()).unwrap();
    let image = pull(&store, &registry, "a:1").unwrap();
    look(&image, &folder)
}
fn try_list(made: &Made, limits: &TreeLimits) -> Result<Vec<String>, String> {
    with(made, |image, _| {
        let tree = image.tree(limits, &mut on);
        tree.map(|tree| list(&tree)).map_err(|why| why.to_string())
    })
}
/// An image with these tars, each packed in another way.
pub fn image_with(tars: &[Vec<u8>]) -> Made {
    let ways = [Packed::Plain, Packed::Gzip];
    let layers = tars.iter().zip(ways.iter().cycle());
    let layers = layers.map(|(tar, &how)| (how, pack(how, tar), &**tar));
    image_of(&layers.collect::<Vec<_>>())
}
/// What we say of a single tar that nobody can read.
fn refused(tar: &[u8]) -> String {
    let made = image_with(&[tar.into()]);
    try_list(&made, &TreeLimits::default()).expect_err("it should have been refused")
}

/// What Docker makes of each rule's layers: a list, or that it refuses them.
pub fn docker() -> BTreeMap<String, Vec<String>> {
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/oci/docker/rules.txt");
    let text = fs::read_to_string(here).unwrap();
    let mut all = BTreeMap::new();
    let mut last = String::new();
    for line in text.lines().filter(|it| !it.starts_with('#')) {
        if let Some(name) = line.strip_prefix("= ").filter(|it| !it.contains(' ')) {
            last = name.to_owned();
            all.insert(last.clone(), Vec::new());
        } else {
            all.get_mut(&last).unwrap().push(line.to_owned());
        }
    }
    all
}

/// Every rule alone, against what Docker shows for the same layers.
#[test]
fn rules_are_dockers_or_said() {
    let docker = docker();
    let mut wrong = Vec::new();
    let rules = rules();
    assert_eq!(rules.len(), docker.len(), "the record is of other rules");
    for Rule { name, tars, ours } in &rules {
        let got = try_list(&image_with(tars), &TreeLimits::default());
        let record = &docker[*name];
        let docker_refuses = record.first().is_some_and(|it| it.starts_with("refused: "));
        // A folder that only we make up has no time of its own. Docker takes the moment at which it unpacks.
        let record: Vec<_> = record.iter().map(|it| it.replace(" new ", " 0 ")).collect();
        let fits = match (ours, &got) {
            (Ours::AsDocker, Ok(got)) => !docker_refuses && *got == record,
            (Ours::Instead(wanted), Ok(got)) => got == wanted && *got != record,
            (Ours::BothRefuse(says), Err(why)) => docker_refuses && why.contains(says),
            (Ours::Refused(says), Err(why)) => !docker_refuses && why.contains(says),
            (Ours::AsDocker | Ours::Instead(_), Err(_))
            | (Ours::BothRefuse(_) | Ours::Refused(_), Ok(_)) => false,
        };
        if !fits {
            wrong.push(format!("{name}\n  ours: {got:#?}\n  Docker: {record:#?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `docker run` shows it as 755 and root's, whatever an archive says (Docker 26.1.5, with `./` as 700 and 5:6).
#[test]
fn the_root_belongs_to_root() {
    let root = folder("./").mode(0o700).owner(5, 6);
    with(&image_with(&[tar(&[root])]), |image, _| {
        let tree = image.tree(&TreeLimits::default(), &mut on).unwrap();
        let root = tree.walk().next().unwrap();
        let about = root.attributes();
        assert_eq!((root.name(), root.kind()), (&b""[..], Kind::Folder));
        assert_eq!(root.folder(), root.id());
        assert_eq!((about.mode.0, about.user.0, about.group.0), (0o755, 0, 0));
        assert_eq!(tree.walk().count(), 1);
    });
}

#[test]
fn attributes_are_all_there() {
    let more = file("f", "x")
        .more("SCHILY.xattr.user.k", b"v\0=\n")
        .more("SCHILY.xattr.user.empty", "")
        .more("mtime", "5.7500000019");
    // The second name says more, and what the first one has said stays.
    let again = same("h", "f")
        .more("SCHILY.xattr.user.l", "w")
        .more("mtime", "6");
    with(&image_with(&[tar(&[more, again])]), |image, _| {
        let tree = image.tree(&TreeLimits::default(), &mut on).unwrap();
        let f = tree.walk().nth(1).unwrap();
        let extended: Vec<_> = f
            .attributes()
            .extended
            .iter()
            .map(|(k, v)| (&**k, &**v))
            .collect();
        assert_eq!(
            extended,
            [(&b"user.k"[..], &b"v\0=\n"[..]), (b"user.l", b"w")]
        );
        assert_eq!(f.attributes().modified, WallTime(6 * SECOND));
        assert_eq!(f.id(), tree.walk().nth(2).unwrap().id());
    });
    let fraction = file("f", "x").more("mtime", "5.7500000019");
    with(&image_with(&[tar(&[fraction])]), |image, _| {
        let tree = image.tree(&TreeLimits::default(), &mut on).unwrap();
        let time = tree.walk().nth(1).unwrap().attributes().modified;
        assert_eq!(time, WallTime(5 * SECOND + 750_000_001));
    });
}

/// This layer lies over a private folder `d`, and three links: `l` leads to it, `to-a-file` to a private file, and
/// `to-nothing` to nothing. What becomes of the first name that the layer has?
fn over_a_private_folder<R>(files: &[One], look: impl FnOnce(&Attributes) -> R) -> R {
    over_private_things("l", files, look)
}
fn over_private_things<R>(name: &str, files: &[One], look: impl FnOnce(&Attributes) -> R) -> R {
    let private = |name: &str| {
        let acl = [2, 0, 0, 0];
        let folder = folder(name).mode(0o2750).owner(5, 6);
        folder.more("SCHILY.xattr.system.posix_acl_access", &acl)
    };
    let below = [
        private("d"),
        private("d/sub"),
        link("l", "d"),
        file("f", "").mode(0o600).owner(5, 6),
        link("to-a-file", "f"),
        link("to-nothing", "nope"),
    ];
    with(&image_with(&[tar(&below), tar(files)]), |image, _| {
        let tree = image.tree(&TreeLimits::default(), &mut on).unwrap();
        let root = tree.walk().next().unwrap().id();
        let mut all = tree.walk();
        let it = all.find(|it| it.folder() == root && it.name() == name.as_bytes());
        let it = it.expect("a new folder");
        assert_eq!(it.kind(), Kind::Folder);
        look(it.attributes())
    })
}
/// Containerd puts a real folder in the place of a link, with whatever the link's folder says about its owner.
#[test]
fn a_folder_in_the_place_of_a_link_keeps_the_owner() {
    let whose = |files: &[One]| over_a_private_folder(files, |it| (it.user.0, it.group.0));
    let says = "it belongs to somebody else";
    assert_eq!(whose(&[file("l/x", "x")]), (5, 6), "{says}");
    // A mark is behind the link too.
    assert_eq!(whose(&[file("l/.wh.x", "")]), (5, 6), "{says}");
    // The layer itself says more, first or last.
    let own = folder("l").owner(7, 8);
    assert_eq!(whose(&[own, file("l/x", "x")]), (7, 8), "{says}");
}
/// The same with who may look into it.
#[test]
fn a_folder_in_the_place_of_a_link_keeps_the_mode() {
    let rights = |files: &[One]| over_a_private_folder(files, |it| (it.mode.0, it.extended.len()));
    let says = "it has other rights";
    assert_eq!(rights(&[file("l/x", "x")]), (0o2750, 1), "{says}");
    assert_eq!(rights(&[folder("l").mode(0o711)]), (0o711, 0), "{says}");
    // Such a folder is as new as one in no place at all.
    let new = (0o755, 0);
    let says = "the layer has removed the link";
    for mark in [".wh.l", ".wh..wh..opq"] {
        assert_eq!(rights(&[file(mark, ""), file("l/x", "x")]), new, "{says}");
        assert_eq!(rights(&[file("l/x", "x"), file(mark, "")]), new, "{says}");
    }
}
/// There is no folder whose owner it could have. Containerd makes one of root's with mode 755 in both cases, and
/// Docker's record has both, as `in-a-lower-link-to-a-file` and `in-a-lower-link-to-nothing`. The file there is root's
/// too. That containerd takes nothing from a private one either is only read in its code (`mkparent` in v2.2.0).
#[test]
fn a_folder_in_the_place_of_a_link_to_no_folder_is_roots() {
    for name in ["to-a-file", "to-nothing"] {
        let files = [file(&format!("{name}/x"), "x")];
        let is = over_private_things(name, &files, |it| {
            (it.mode.0, it.user.0, it.group.0, it.extended.len())
        });
        assert_eq!(is, (0o755, 0, 0, 0), "{name}");
    }
}

/// Whoever reads the files may read some of one, or none, and still gets the right bytes of the next. What was removed
/// or replaced never comes, and a file with two names comes once.
#[test]
fn contents_come_once_and_in_order() {
    let large = "0123456789abcdef".repeat(20_000);
    let layers = [
        tar(&[
            file("gone", "gone"),
            file("old", "old"),
            file("large", &large),
            file("empty", ""),
            file("b", "b"),
            same("a", "b"),
        ]),
        tar(&[file("all-gone", "all-gone")]),
        tar(&[
            file(".wh.gone", ""),
            file(".wh.all-gone", ""),
            file("old", "new"),
            file("z", "z"),
        ]),
    ];
    with(&image_with(&layers), |image, _| {
        let tree = image.tree(&TreeLimits::default(), &mut on).unwrap();
        for piece in [0, 1, 7, usize::MAX] {
            let mut watch = on;
            let mut contents = tree.contents(&mut watch);
            let mut got = Vec::new();
            while let Some(mut file) = contents.next().unwrap() {
                let wanted = file.left().min(piece as u64);
                let mut some = String::new();
                (&mut file).take(wanted).read_to_string(&mut some).unwrap();
                assert_eq!(some.len() as u64, wanted);
                got.push(some);
            }
            let cut = |text: &str| text[..text.len().min(piece)].to_owned();
            let wanted = [&large, "b", "new", "z"].map(cut);
            assert!(got == wanted, "in pieces of {piece}");
        }
    });
}

/// A file can't be read past its end, however somebody asks.
#[test]
fn a_file_ends_where_it_ends() {
    let layer = tar(&[file("a", "aaa"), file("b", "bbb")]);
    with(&image_with(&[layer]), |image, _| {
        let tree = image.tree(&TreeLimits::default(), &mut on).unwrap();
        let mut watch = on;
        let mut contents = tree.contents(&mut watch);
        let mut a = contents.next().unwrap().unwrap();
        assert_eq!(a.fill_buf().unwrap(), b"aaa");
        a.consume(1000);
        assert_eq!((a.left(), a.fill_buf().unwrap()), (0, &b""[..]));
        let mut b = String::new();
        contents
            .next()
            .unwrap()
            .unwrap()
            .read_to_string(&mut b)
            .unwrap();
        assert_eq!(b, "bbb");
        assert!(contents.next().unwrap().is_none());
    });
}

/// A gzip file may have several members, and a head with more in it than anybody needs.
#[test]
fn a_layer_is_packed_in_pieces() {
    let text = "a long file ".repeat(30_000);
    let layer = tar(&[file("f", &text), file("g", "g")]);
    let (first, second) = layer.split_at(100_001);
    let mut named = vec![0x1f, 0x8b, 8, 0b11110, 0, 0, 0, 0, 0, 255, 3, 0, 1, 2, 3];
    named.extend(b"a name\0a comment\0\x12\x34");
    named.extend(&gzip(second)[10..]);
    for (how, packed) in [
        (Packed::Gzip, [gzip(first), named.clone()].concat()),
        (Packed::Gzip, [gzip(b""), gzip(&layer), gzip(b"")].concat()),
    ] {
        let made = image_of(&[(how, packed, &layer)]);
        let got = try_list(&made, &TreeLimits::default()).unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(got.len(), 2);
        assert!(
            got[0].contains(Digest::of(text.as_bytes()).hex()),
            "{got:?}"
        );
    }
}

/// Each of these is an error that says what is wrong, and with which layer.
#[test]
fn a_damaged_file_is_refused() {
    let layer = tar(&[file("f", &"text ".repeat(50_000))]);
    let half = |bytes: Vec<u8>| bytes[..bytes.len() / 2].to_vec();
    let gz = gzip(&layer);
    let changed = |bytes: &[u8], at: usize| {
        let mut bytes = bytes.to_vec();
        bytes[at] ^= 0xff;
        bytes
    };
    for (how, packed, says) in [
        (Packed::Gzip, vec![], "ends too early"),
        (Packed::Gzip, half(gz.clone()), "ends too early"),
        (Packed::Gzip, gz[..gz.len() - 3].to_vec(), "ends too early"),
        (
            Packed::Plain,
            half(layer.clone()),
            "the tar ends in the middle of a file",
        ),
        (
            Packed::Plain,
            layer[..300].to_vec(),
            "the tar ends in the middle of a head",
        ),
        (Packed::Gzip, layer.clone(), "this isn't gzip"),
        (Packed::Gzip, changed(&gz, 3), "this isn't gzip"),
        (
            Packed::Gzip,
            [gz.clone(), b"garbage-garbage".to_vec()].concat(),
            "this isn't gzip",
        ),
        (
            Packed::Gzip,
            [&gz[..10], &[0xff; 40]].concat(),
            "its gzip is damaged",
        ),
    ] {
        let made = image_of(&[(how, packed.clone(), &layer)]);
        let why = try_list(&made, &TreeLimits::default()).expect_err("it should have been refused");
        assert!(why.contains(says), "{how:?}, {says}: {why}");
        assert!(why.contains(Digest::of(&packed).hex()), "{why}");
    }
}

/// Then it isn't the image's fault. A folder opens like a file, and nobody can read it like one.
#[test]
fn a_disk_that_fails_says_so() {
    let layer = tar(&[file("f", "x")]);
    for how in [Packed::Plain, Packed::Gzip] {
        let packed = pack(how, &layer);
        let blob = Digest::of(&packed);
        with(&image_of(&[(how, packed, &layer)]), |image, folder| {
            let blob = folder.path().join("blobs").join(blob.hex());
            fs::remove_file(&blob).unwrap();
            fs::create_dir(&blob).unwrap();
            let why = image.tree(&TreeLimits::default(), &mut on).map(|_| ());
            let why = why.expect_err("nobody can read it").to_string();
            assert!(why.contains(blob.to_str().unwrap()), "{why}");
        });
    }
}

/// Every one of these fits its digest, so this is what somebody made.
#[test]
fn a_damaged_archive_is_refused() {
    let good = tar(&[file("f", "x")]);
    let with_head = |change: &dyn Fn(&mut [u8])| {
        let mut bytes = good.clone();
        change(&mut bytes[..512]);
        summed(&mut bytes[..512]);
        bytes
    };
    let field = |at: usize, text: &'static [u8]| with_head(&move |head| put(head, at, text));
    let mut sum = good.clone();
    sum[0] = b'g';
    let posix = |lines: &[u8]| {
        let head = whole(&head(b"x", b'x', lines.len() as u64), lines);
        [head, good.clone()].concat()
    };
    let key = |key: &str, value: &[u8]| posix(&line(key, value));
    let large = |kind| {
        let text = vec![b'x'; (1 << 20) + 1];
        [
            whole(&head(b"x", kind, text.len() as u64), &text),
            good.clone(),
        ]
        .concat()
    };
    let mut hole = good.clone();
    hole.splice(1024..1024, [vec![0; 512], good.clone()].concat());
    let number = "a number that is none";
    let lines = "an extended head that nobody can read";
    for (tar, says) in [
        (sum, "a damaged head"),
        (hole, "an empty block in the middle"),
        (large(b'x'), "an extended head of more than 1048576 bytes"),
        (large(b'L'), "an extended head of more than 1048576 bytes"),
        (large(b'g'), "an extended head of more than 1048576 bytes"),
        (field(124, b"0000000000x\0"), number),
        (field(124, b"00000000008\0"), number),
        (field(124, b"-0000000001\0"), number),
        (field(124, b"0000 000001\0"), number),
        (
            field(100, b"\xff\xff\xff\xff\xff\xff\xff\xff"),
            "a number below zero",
        ),
        (
            field(124, b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"),
            "a number below zero",
        ),
        (
            field(124, b"\x80\0\0\x01\0\0\0\0\0\0\0\0"),
            "a number that is too large",
        ),
        (
            field(124, b"\x80\0\0\0\xff\xff\xff\xff\xff\xff\xff\xff"),
            "it's too long",
        ),
        (
            field(124, b"\x80\0\0\0\x7f\xff\xff\xff\xff\xff\xff\xff"),
            "in the middle of a file",
        ),
        (field(124, b"77777777777\0"), "in the middle of a file"),
        (key("size", b"1x"), "a number that is none"),
        (key("size", b"-1"), "a number that is none"),
        (
            key("size", b"99999999999999999999"),
            "a number that is none",
        ),
        (key("uid", b"-1"), "a number that is none"),
        (key("mtime", b"1.5x"), "a number that is none"),
        (key("mtime", b"."), "a number that is none"),
        (key("path", b"a\0b"), "its name has a zero in it"),
        (key("GNU.sparse.major", b"1"), "a sparse file"),
        (
            key("SCHILY.xattr.", b"v"),
            "an extended attribute that Linux doesn't take",
        ),
        (
            key("SCHILY.xattr.user.k", &[b'v'; 65537]),
            "an extended attribute that Linux doesn't take",
        ),
        (posix(b"9 a=b\n"), lines),
        (posix(b"6 a=bc"), lines),
        (posix(b"5 ab\n"), lines),
        (posix(b"5 =b\n"), lines),
        (posix(b"x a=b\n"), lines),
        (posix(b" a=b\n"), lines),
        (posix(b"99999999999999999999 a=b\n"), lines),
        (posix(b"0 a=b\n"), lines),
        (key("a\0", b"b"), lines),
    ] {
        let why = refused(&tar);
        assert!(why.contains(says), "{says}: {why}");
    }
    let mut device = one("d", b'3', "");
    device.device = (4096, 0);
    let why = refused(&tar(&[device]));
    assert!(why.contains("a number that Linux doesn't have"), "{why}");
}

/// A number that is too large for its field is there in binary, and it's right.
#[test]
fn a_binary_number_is_a_number() {
    let mut layer = tar(&[file("f", "x")]);
    put(&mut layer[..512], 108, b"\x80\0\0\0\x00\x9f\xbf\x1c");
    put(&mut layer[..512], 124, b"\x80\0\0\0\0\0\0\0\0\0\0\x01");
    put(
        &mut layer[..512],
        136,
        b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfb",
    );
    summed(&mut layer[..512]);
    let got = try_list(&image_with(&[layer]), &TreeLimits::default()).unwrap();
    let digest = Digest::of(b"x");
    assert_eq!(got, [format!("f 644 10469148:0 0 1,{} - f", digest.hex())]);
}

#[test]
fn a_name_with_dots_is_refused() {
    for name in ["..", "../f", "a/../f", "a/..", "/../f", "./.."] {
        let why = refused(&tar(&[file(name, "x")]));
        let named = format!("\"{name}\": its name has `..` in it");
        assert!(why.contains(&named), "{why}");
        assert!(why.contains("sha256:"), "{why}");
    }
    // These are names like any other.
    let odd = tar(&[file("...", "x"), file("..a", "x"), file("a..", "x")]);
    assert_eq!(
        try_list(&image_with(&[odd]), &TreeLimits::default())
            .unwrap()
            .len(),
        3
    );
}

/// An error goes to a terminal, and the name in it is somebody else's.
#[test]
fn an_error_shows_a_name_as_plain_text() {
    let why = refused(&tar(&[one(b"\x1b[2J\xff/..", b'0', "x")]));
    assert!(why.contains("\"\\u{1b}[2J\u{fffd}/..\""), "{why}");
}

#[test]
fn a_tar_with_another_digest_is_refused() {
    let (named, comes) = (tar(&[file("f", "x")]), tar(&[file("f", "y")]));
    for how in [Packed::Plain, Packed::Gzip] {
        let made = image_of(&[(how, pack(how, &comes), &named)]);
        let why = try_list(&made, &TreeLimits::default()).expect_err("it should have been refused");
        let says = format!(
            "unpacked it is {}, and the image's settings say {}",
            Digest::of(&comes),
            Digest::of(&named)
        );
        assert!(why.contains(&says), "{why}");
    }
    // What is behind the end of the tar belongs to it too.
    let longer = [named.clone(), vec![0; 100_000]].concat();
    let made = image_of(&[(Packed::Gzip, gzip(&longer), &named)]);
    let why = try_list(&made, &TreeLimits::default()).expect_err("it should have been refused");
    assert!(why.contains("unpacked it is"), "{why}");
}

/// Somebody changes a layer between the look at its names and the look at its bytes.
#[test]
fn a_layer_that_changes_is_noticed() {
    let (before, after) = (tar(&[file("f", "before")]), tar(&[file("f", "after!")]));
    let made = image_of(&[(Packed::Plain, before.clone(), &before)]);
    with(&made, |image, folder| {
        let tree = image.tree(&TreeLimits::default(), &mut on).unwrap();
        fs::write(
            folder.path().join("blobs").join(Digest::of(&before).hex()),
            &after,
        )
        .unwrap();
        let mut watch = on;
        let mut contents = tree.contents(&mut watch);
        contents.next().unwrap().unwrap();
        let why = contents
            .next()
            .map(|_| ())
            .expect_err("nobody noticed")
            .to_string();
        assert!(why.contains("unpacked it is"), "{why}");
        // And it doesn't say later that all is well.
        assert!(matches!(contents.next(), Err(Error::Stopped)));
    });
}

/// 16 MiB of zeros in a few kilobytes, half of them in each of two layers.
#[test]
fn a_bomb_is_stopped() {
    let large = tar(&[file("large", &"\0".repeat(8 << 20))]);
    let limits = |unpacked| TreeLimits {
        unpacked,
        ..TreeLimits::default()
    };
    let packed = gzip(&large);
    assert!(packed.len() < large.len() / 500, "{}", packed.len());
    let layer = (Packed::Gzip, packed, &*large);
    let made = image_of(&[layer.clone(), layer]);
    let all = 2 * large.len() as u64;
    // All layers together count, and every byte does.
    assert_eq!(try_list(&made, &limits(all)).unwrap().len(), 1);
    let why = try_list(&made, &limits(all - 1)).expect_err("it should have been stopped");
    let says = format!(
        "the unpacked image is too big: we take {} bytes at most",
        all - 1
    );
    assert_eq!(why, says);
}

/// In the middle of a layer, and at any piece of it. Then nobody hears of another one.
#[test]
fn whoever_reads_can_be_stopped() {
    let large = "0123456789abcdef".repeat(1 << 16);
    let layers = [
        tar(&[file("a", "a"), file("gone", &large), file("z", "z")]),
        tar(&[file(".wh.gone", ""), file("large", &large)]),
    ];
    let pieces: usize = layers.iter().map(|it| it.len().div_ceil(128 << 10)).sum();
    with(&image_with(&layers), |image, _| {
        let limits = TreeLimits::default();
        let mut all = 0;
        let mut counts = |_: Step<'_>| {
            all += 1;
            ControlFlow::Continue(())
        };
        let tree = image.tree(&limits, &mut counts).unwrap();
        // Each piece is one when it comes out of its packing, and one when it comes from the disk. That is fewer in gzip.
        assert!(all > pieces && all < 3 * pieces, "{all} of {pieces}");
        // It stops when it has been asked so many times.
        for stop in 1..=all {
            let (mut names, mut contents) = (0, 0);
            let stops = |heard: &mut usize, step: Step<'_>| {
                assert!(matches!(step, Step::Unpacks { .. }), "{step:?}");
                *heard += 1;
                match *heard == stop {
                    true => ControlFlow::Break(()),
                    false => ControlFlow::Continue(()),
                }
            };
            let done = image.tree(&limits, &mut |step| stops(&mut names, step));
            assert!(matches!(done, Err(Error::Stopped)), "nobody could stop it");
            let mut watch = |step: Step<'_>| stops(&mut contents, step);
            let mut all = tree.contents(&mut watch);
            let done = loop {
                match all.next() {
                    Ok(Some(mut file)) => match std::io::copy(&mut file, &mut std::io::sink()) {
                        Ok(_) => {}
                        Err(why) => break why.downcast::<Error>().unwrap(),
                    },
                    Ok(None) => panic!("nobody could stop it"),
                    Err(why) => break why,
                }
            };
            assert!(matches!(done, Error::Stopped), "{done}");
            assert!(
                matches!(all.next(), Err(Error::Stopped)),
                "it goes on after an error"
            );
            assert_eq!((names, contents), (stop, stop));
        }
    });
}

/// A gzip file can be long and have nothing in it. Whoever waits for its first byte can stop too.
#[test]
fn a_long_file_with_nothing_in_it_can_be_stopped() {
    let tar = tar(&[file("a", "a")]);
    let member = gzip(b"");
    let empty = member.repeat((1 << 20) / member.len());
    // A name in the head is one more place where nothing comes out.
    let mut named = member.clone();
    named[3] = 1 << 3;
    let name = [&vec![b'n'; 1 << 20][..], b"\0"].concat();
    named.splice(10..10, name);
    for nothing in [empty, named] {
        let packed = [nothing, gzip(&tar)].concat();
        with(&image_of(&[(Packed::Gzip, packed, &*tar)]), |image, _| {
            let mut heard = 0;
            let mut watch = |step: Step<'_>| {
                heard += usize::from(matches!(step, Step::Unpacks { bytes: 0, .. }));
                ControlFlow::Continue(())
            };
            let limits = TreeLimits::default();
            assert_eq!(image.tree(&limits, &mut watch).unwrap().walk().count(), 2);
            assert!(heard >= 8, "a mebibyte, and nobody was asked: {heard}");

            let mut left = 5;
            let mut watch = |_: Step<'_>| {
                left -= 1;
                match left {
                    0 => ControlFlow::Break(()),
                    _ => ControlFlow::Continue(()),
                }
            };
            let done = image.tree(&limits, &mut watch);
            assert!(matches!(done, Err(Error::Stopped)), "nobody could stop it");
        });
    }
}

/// All of these names are in one piece, and each stands for many folders.
#[test]
fn whoever_waits_is_asked_between_names() {
    let deep: Vec<_> = (0..10)
        .map(|n| folder(&format!("{n}/{}", "a/".repeat(2000))))
        .collect();
    let tar = tar(&deep);
    assert!(tar.len() <= 128 << 10, "{}", tar.len());
    with(&image_with(&[tar]), |image, _| {
        let limits = TreeLimits::default();
        let mut heard = 0;
        let mut counts = |_: Step<'_>| {
            heard += 1;
            ControlFlow::Continue(())
        };
        let tree = image.tree(&limits, &mut counts).unwrap();
        assert_eq!(tree.walk().count(), 1 + 10 * 2001);
        assert!(heard >= 10, "nobody was asked: {heard}");
        // Each of these questions can end it.
        for stop in 1..=heard {
            let mut left = stop;
            let mut watch = |_: Step<'_>| {
                left -= 1;
                match left {
                    0 => ControlFlow::Break(()),
                    _ => ControlFlow::Continue(()),
                }
            };
            let done = image.tree(&limits, &mut watch);
            assert!(matches!(done, Err(Error::Stopped)), "nobody could stop it");
        }

        // No file here has any contents. So all that anybody waits for is the list of them.
        let mut heard = 0;
        let mut counts = |_: Step<'_>| {
            heard += 1;
            ControlFlow::Continue(())
        };
        assert!(tree.contents(&mut counts).next().unwrap().is_none());
        assert!(heard >= 4, "nobody was asked for the list: {heard}");
        let mut stops = |_: Step<'_>| ControlFlow::Break(());
        let mut contents = tree.contents(&mut stops);
        for _ in 0..2 {
            assert!(matches!(contents.next(), Err(Error::Stopped)));
        }
    });
}

/// The layer is short, and each of its folders is in the place of a link with a long way behind it. The way may lead to a
/// folder, or nowhere.
#[test]
fn whoever_waits_is_asked_between_links() {
    asks_between_links_to("d");
    asks_between_links_to("nope");
}
fn asks_between_links_to(end: &str) {
    let many = 100;
    let first = link("l0", &format!("{}{end}", "./".repeat(2000)));
    let mut below = vec![folder("d"), first];
    below.extend((1..40).map(|n| {
        link(
            &format!("l{n}"),
            &format!("{}l{}", "./".repeat(2000), n - 1),
        )
    }));
    below.extend((0..many).map(|n| link(&format!("m{n}"), "l38")));
    let above: Vec<_> = (0..many).map(|n| file(&format!("m{n}/x"), "")).collect();
    let above = tar(&above);
    assert!(above.len() <= 128 << 10, "{}", above.len());
    let alone = image_with(&[tar(&below), tar(&[])]);
    let both = image_with(&[tar(&below), above]);
    let heard = |made: &Made| {
        with(made, |image, _| {
            let mut heard = 0;
            let mut counts = |_: Step<'_>| {
                heard += 1;
                ControlFlow::Continue(())
            };
            image.tree(&TreeLimits::default(), &mut counts).unwrap();
            heard
        })
    };
    // Each way costs 39 links with four kilobytes of text, so each hundred of them are 17 MiB of work.
    let more = heard(&both) - heard(&alone);
    assert!(more >= 15, "nobody was asked on the way to {end}: {more}");
}

/// The store keeps such a layer, and nobody can read its files yet.
#[test]
fn a_layer_in_zstd_is_refused() {
    let made = image_of(&[(Packed::Zstd, b"any bytes".to_vec(), b"")]);
    let why = try_list(&made, &TreeLimits::default()).expect_err("it should have been refused");
    let layer = Digest::of(b"any bytes");
    let says = "it's packed with zstd, and carrick can't unpack that yet";
    assert_eq!(why, format!("nobody can unpack the layer {layer}: {says}"));
}

#[test]
fn too_many_names_are_refused() {
    let names = |n: usize| {
        let files: Vec<_> = (0..n).map(|n| file(&format!("f{n}"), "")).collect();
        image_with(&[tar(&files)])
    };
    let limits = TreeLimits {
        names: 100 * 1024,
        ..TreeLimits::default()
    };
    assert_eq!(try_list(&names(80), &limits).unwrap().len(), 80);
    // A single long name can stand for many folders, and a link and an attribute for many bytes.
    let folders = image_with(&[tar(&[file(&"a/".repeat(200), "")])]);
    let texts: Vec<_> = (0..40)
        .map(|n| link(&format!("l{n}"), &"t".repeat(4000)))
        .collect();
    let extended: Vec<_> = (0..40)
        .map(|n| file(&format!("f{n}"), "").more("SCHILY.xattr.user.k", &[b'v'; 4000]))
        .collect();
    // Nobody keeps what a layer removes, but it was in memory.
    let marks: Vec<_> = (0..200).map(|n| file(&format!(".wh.f{n}"), "")).collect();
    // These take no memory, and still nobody wants to read them for ever.
    let again: Vec<_> = (0..200).map(|_| folder("d")).collect();
    let roots: Vec<_> = (0..201).map(|_| folder("./")).collect();
    // Many small attributes are in one extended head, and that alone would fit.
    let mut much = folder("d");
    much.more = (0..300)
        .map(|n| (&*format!("SCHILY.xattr.{n}").leak(), b"v".to_vec()))
        .collect();
    let said_again = [folder("d"), much];
    // Without their length, or that of the way, these would fit. None is so long that it needs an extended head.
    let long: Vec<_> = (10..105)
        .map(|n| file(&format!("{}{n}", "n".repeat(96)), ""))
        .collect();
    let far: Vec<_> = (0..94)
        .map(|n| file(&format!("{}/{n}", "n".repeat(90)), ""))
        .collect();
    let behind = (0..85).map(|n| file(&format!("l/{n}"), ""));
    let behind: Vec<_> = [folder("d"), link("l", "d")]
        .into_iter()
        .chain(behind)
        .collect();
    // Heads for a file that never comes, and heads for all files.
    let only_heads = |kind| {
        let line = line("comment", b"");
        whole(&head(b"more", kind, line.len() as u64), &line).repeat(200)
    };
    for made in [
        names(200),
        image_with(&[tar(&again)]),
        image_with(&[tar(&roots)]),
        image_with(&[tar(&said_again)]),
        image_with(&[tar(&long)]),
        image_with(&[tar(&far)]),
        image_with(&[tar(&behind)]),
        image_with(&[only_heads(b'x')]),
        image_with(&[only_heads(b'g')]),
        folders,
        image_with(&[tar(&texts)]),
        image_with(&[tar(&extended)]),
        image_with(&[tar(&marks)]),
    ] {
        let why = try_list(&made, &limits).expect_err("it should have been refused");
        assert_eq!(
            why,
            "the list of the image's files is too big: we take 102400 bytes at most"
        );
    }
}

/// A link may lead to another one, and each has room for 2,000 folders. Whoever follows them takes 4,096 steps at most.
#[test]
fn a_way_through_links_has_an_end() {
    let way = |n| "d/".repeat(n);
    let first = [
        folder(&way(2000)),
        link("l", way(2000).trim_end_matches('/')),
    ];
    let deep = [&first[..], &[file(&format!("l/{}f", way(2000)), "x")]].concat();
    // Two layers, so that both are laid over each other to the last folder.
    with(&image_with(&[tar(&deep), tar(&deep)]), |image, _| {
        let tree = image.tree(&TreeLimits::default(), &mut on).unwrap();
        assert_eq!(tree.walk().count(), 1 + 4000 + 1 + 1);
        assert_eq!(tree.walk().filter(|it| it.name() == b"f").count(), 1);
    });
    // One that grows whenever somebody follows it.
    let grows = [link("l", &format!("l/{}", way(2000))), file("l/f", "x")];
    let why = refused(&tar(&grows));
    let says = "the way there leads through more than 40 links";
    assert!(why.contains(says), "{why}");
}

/// A link says where it leads, and what isn't there is made. So its text is looked at like a name.
#[test]
fn a_links_text_is_no_way_around_the_rules() {
    let through = |text: &str| refused(&tar(&[link("l", text), file("l/f", "x")]));
    let why = through(&"n".repeat(256));
    assert!(
        why.contains("a part of its name has more than 255 bytes"),
        "{why}"
    );
    let mark = "it's in a folder that has the name of a mark";
    for text in [".wh.a", "d/.wh.a/e", ".wh..wh..opq"] {
        let why = through(text);
        assert!(why.contains(mark), "{text}: {why}");
    }
    let why = refused(&tar(&[file(".wh.a/f", "x")]));
    assert!(why.contains(mark), "{why}");
}

/// Whatever the names say, the store has the same files as before, and nobody else has any.
#[test]
fn nothing_is_written_to_the_host() {
    let names = ["f", "/tmp/carrick-was-here", "a/b/c", "blobs/x", "names/x"];
    let mut files: Vec<_> = names.iter().map(|name| file(name, "x")).collect();
    files.push(link("up", "../../../../../../tmp"));
    files.push(file("up/carrick-was-here", "x"));
    with(&image_with(&[tar(&files)]), |image, folder| {
        let all = || ["", "blobs", "names", "partial"].map(|dir| folder.files(dir));
        let before = all();
        let tree = image.tree(&TreeLimits::default(), &mut on).unwrap();
        assert_eq!(list(&tree).len(), 11);
        assert_eq!(all(), before);
        assert!(!Path::new("/tmp/carrick-was-here").exists());
    });
}
