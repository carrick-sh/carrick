//! Small layers, and what becomes of them. `docker/rules.txt` has what Docker makes of the same bytes.
use super::archive::*;
use carrick_oci::Digest;

/// What we make of these layers.
pub enum Ours {
    /// The same as Docker.
    AsDocker,
    /// We refuse them, and Docker does too. This is a part of what we say.
    BothRefuse(&'static str),
    /// We refuse them, and Docker doesn't. `docs/linux.md` says why.
    Refused(&'static str),
    /// Something else than Docker, on purpose. `docs/linux.md` says why.
    Instead(Vec<String>),
}
use Ours::{AsDocker, BothRefuse, Instead, Refused};

pub struct Rule {
    pub name: &'static str,
    pub tars: Vec<Vec<u8>>,
    pub ours: Ours,
}

/// The line of an ordinary file, as in `docker/list.py`.
fn f(name: &str, text: &str) -> String {
    let digest = Digest::of(text.as_bytes());
    format!("f 644 0:0 1000 {},{} - {name}", text.len(), digest.hex())
}
fn d(name: &str) -> String {
    format!("d 755 0:0 1000 - - {name}")
}
/// A folder that no layer names. It has no time of its own.
fn made_up(name: &str) -> String {
    format!("d 755 0:0 0 - - {name}")
}
fn lines(all: &[String]) -> Ours {
    Instead(all.to_vec())
}

/// What is in most lowest layers here.
fn below() -> Vec<One> {
    vec![
        folder("usr"),
        folder("usr/lib"),
        file("usr/lib/old", "old"),
        link("lib", "usr/lib"),
        folder("a"),
        file("a/f", "one"),
        file("a/g", "two"),
    ]
}
/// Its part beside `a`.
fn rest() -> [String; 4] {
    let lib = "l 777 0:0 1000 usr/lib - lib".to_owned();
    [lib, d("usr"), d("usr/lib"), f("usr/lib/old", "old")]
}
fn with_rest(a: &[String]) -> Ours {
    Instead([a, &rest()].concat())
}
/// The link `lib` is gone, and a folder has its name, with one new file in it.
fn with_a_new_lib() -> Ours {
    let a = [d("a"), f("a/f", "one"), f("a/g", "two")];
    let lib = [made_up("lib"), f("lib/new", "new")];
    lines(&[&a[..], &lib, &rest()[1..]].concat())
}

/// One layer on top of [`below`].
fn over(name: &'static str, ours: Ours, layer: Vec<One>) -> Rule {
    rule(name, ours, &[below(), layer])
}
/// A layer alone.
fn alone(name: &'static str, ours: Ours, layer: Vec<One>) -> Rule {
    rule(name, ours, &[layer])
}
fn rule(name: &'static str, ours: Ours, layers: &[Vec<One>]) -> Rule {
    let tars = layers.iter().map(|layer| tar(layer)).collect();
    Rule { name, tars, ours }
}
fn raw(name: &'static str, ours: Ours, tar: Vec<u8>) -> Rule {
    let tars = vec![tar];
    Rule { name, tars, ours }
}

/// A file with a hole at its beginning, as GNU's tar writes it: 512 of its 1,024 bytes are there.
fn sparse() -> Vec<u8> {
    let mut head = head(b"s", b'S', 512);
    put(&mut head, 257, b"ustar  \0");
    put(&mut head, 386, b"00000001000\x0000000001000\0");
    put(&mut head, 483, b"00000002000\0");
    summed(&mut head);
    whole(&head, &[b'x'; 512])
}

/// An empty file, with these two bytes behind `ustar`, and the first part of its name in the place for that.
fn two_parts(name: &str, version: &[u8; 2], first: &[u8]) -> Vec<u8> {
    let mut head = head(name.as_bytes(), b'0', 0);
    put(&mut head, 263, version);
    put(&mut head, 345, first);
    summed(&mut head);
    head
}
/// A head of GNU's tar, with this where others have the first part of the name. There it has two times itself, of twelve
/// bytes each.
fn of_gnu(name: &str, kind: u8, there: &[u8]) -> Vec<u8> {
    let mut head = head(name.as_bytes(), kind, 0);
    put(&mut head, 257, b"ustar  \0");
    put(&mut head, 345, there);
    summed(&mut head);
    head
}
/// A name that GNU's tar puts before the head that it's for.
fn gnu(kind: u8, text: &str) -> Vec<u8> {
    let head = head(b"././@LongLink", kind, text.len() as u64);
    whole(&head, text.as_bytes())
}
/// A folder, and so many links that lead to each other and then to the folder.
fn links(number: usize) -> Vec<One> {
    let mut all = vec![folder("d"), link("l0", "d")];
    all.extend((1..number).map(|n| link(&format!("l{n}"), &format!("l{}", n - 1))));
    all
}
/// The same, and a file behind the last one.
fn chain(number: usize) -> Vec<One> {
    let mut all = links(number);
    all.push(file(&format!("l{}/x", number - 1), "x"));
    all
}

pub fn rules() -> Vec<Rule> {
    let long = |n: usize| "n".repeat(n);
    let deep = |parts: usize| format!("{}f", format!("{}/", long(200)).repeat(parts));
    let private = |name: &str| folder(name).mode(0o700).owner(5, 6);
    vec![
        // What is over what.
        over(
            "file-over-a-file",
            AsDocker,
            vec![folder("a"), file("a/f", "new")],
        ),
        over("file-over-a-folder", AsDocker, vec![file("a", "file")]),
        over(
            "folder-over-a-file",
            AsDocker,
            vec![folder("a"), folder("a/f")],
        ),
        over("folder-over-a-folder", AsDocker, vec![private("a")]),
        over("folder-over-a-link", AsDocker, vec![private("lib")]),
        over(
            "file-in-a-lower-file",
            AsDocker,
            vec![folder("a"), file("a/f/x", "x")],
        ),
        alone(
            "file-in-its-own-file",
            BothRefuse("\"f/x\": what it's in is no folder"),
            vec![file("f", "f"), file("f/x", "x")],
        ),
        alone(
            "one-name-twice",
            AsDocker,
            vec![file("f", "one"), file("f", "two")],
        ),
        alone(
            "folders-that-nobody-names",
            AsDocker,
            vec![file("p/q/r", "r")],
        ),
        rule(
            "folder-that-is-only-passed",
            lines(&["d 700 5:6 1000 - - a".into(), f("a/f", "f"), f("a/g", "g")]),
            &[vec![private("a"), file("a/f", "f")], vec![file("a/g", "g")]],
        ),
        // Marks.
        over("whiteout", AsDocker, vec![folder("a"), file("a/.wh.f", "")]),
        over("whiteout-of-a-folder", AsDocker, vec![file(".wh.a", "")]),
        over(
            "whiteout-before-its-own",
            AsDocker,
            vec![folder("a"), file("a/.wh.f", ""), file("a/f", "new")],
        ),
        over(
            "whiteout-after-its-own",
            with_rest(&[d("a"), f("a/f", "new"), f("a/g", "two")]),
            vec![folder("a"), file("a/f", "new"), file("a/.wh.f", "")],
        ),
        over(
            "whiteout-and-the-same-folder-again",
            with_rest(&[d("a"), f("a/n", "n")]),
            vec![file(".wh.a", ""), folder("a"), file("a/n", "n")],
        ),
        over(
            "whiteout-of-nothing",
            AsDocker,
            vec![folder("a"), file("a/.wh.z", ""), file("q/.wh.z", "")],
        ),
        over(
            "whiteout-that-is-a-link",
            AsDocker,
            vec![folder("a"), link("a/.wh.f", "g")],
        ),
        over(
            "opaque-before-its-own",
            AsDocker,
            vec![folder("a"), file("a/.wh..wh..opq", ""), file("a/n", "n")],
        ),
        over(
            "opaque-after-its-own",
            AsDocker,
            vec![folder("a"), file("a/n", "n"), file("a/.wh..wh..opq", "")],
        ),
        // The specification's own example.
        rule(
            "opaque-with-the-same-folders-again",
            AsDocker,
            &[
                vec![
                    folder("a"),
                    folder("a/b"),
                    folder("a/b/c"),
                    file("a/b/c/bar", "bar"),
                ],
                vec![
                    folder("a"),
                    folder("a/b"),
                    folder("a/b/c"),
                    file("a/b/c/foo", "foo"),
                    file("a/.wh..wh..opq", ""),
                ],
            ],
        ),
        over(
            "opaque-root",
            lines(&[f("n", "n")]),
            vec![file(".wh..wh..opq", ""), file("n", "n")],
        ),
        rule(
            "a-removed-name-comes-back",
            AsDocker,
            &[
                below(),
                vec![folder("a"), file("a/.wh.f", "")],
                vec![folder("a"), file("a/f", "three")],
            ],
        ),
        rule(
            "a-removed-name-becomes-a-folder",
            AsDocker,
            &[
                below(),
                vec![folder("a"), file("a/.wh.f", "")],
                vec![folder("a"), folder("a/f"), file("a/f/x", "x")],
            ],
        ),
        over(
            "marks-of-an-old-docker",
            AsDocker,
            vec![folder(".wh..wh.plnk"), file(".wh..wh.aufs", "")],
        ),
        over(
            "folder-with-the-name-of-a-mark",
            Refused("\".wh.q/x\": it's in a folder that has the name of a mark"),
            vec![folder(".wh.q"), file(".wh.q/x", "x")],
        ),
        over(
            "whiteout-without-a-name",
            BothRefuse("\".wh.\": it's a mark for a name that can't be"),
            vec![file(".wh.", "")],
        ),
        over(
            "whiteout-of-the-folder-itself",
            BothRefuse("\"a/.wh..\": it's a mark for a name that can't be"),
            vec![file("a/.wh..", "")],
        ),
        over(
            "whiteout-of-the-folder-above",
            BothRefuse("\"a/.wh...\": it's a mark for a name that can't be"),
            vec![file("a/.wh...", "")],
        ),
        over(
            "device-that-docker-uses-as-a-mark",
            with_rest(&[d("a"), "c 644 0:0 1000 0,0 - a/f".into(), f("a/g", "two")]),
            vec![folder("a"), one("a/f", b'3', "")],
        ),
        // Folders that are links.
        over("in-a-lower-link", AsDocker, vec![file("lib/new", "new")]),
        alone(
            "in-its-own-link",
            AsDocker,
            [below(), vec![file("lib/new", "new")]].concat(),
        ),
        alone(
            "in-its-own-link-to-the-root",
            AsDocker,
            vec![folder("d"), link("l", "/d"), file("l/x", "x")],
        ),
        alone(
            "in-its-own-link-to-the-root-from-further-down",
            AsDocker,
            vec![
                folder("d"),
                folder("e"),
                link("d/l", "/e"),
                file("d/l/x", "x"),
            ],
        ),
        alone(
            "in-its-own-link-far-upwards",
            AsDocker,
            vec![
                folder("d"),
                folder("e"),
                link("d/l", "../../../e"),
                file("d/l/x", "x"),
            ],
        ),
        rule(
            "in-its-own-link-to-a-lower-folder",
            lines(&[
                "l 777 0:0 1000 usr/lib - lib".into(),
                d("usr"),
                d("usr/lib"),
                f("usr/lib/x", "x"),
            ]),
            &[
                vec![folder("usr"), folder("usr/lib")],
                vec![link("lib", "usr/lib"), file("lib/x", "x")],
            ],
        ),
        alone(
            "in-a-circle-of-links",
            BothRefuse("\"l/x\": the way there leads through more than 40 links"),
            vec![link("l", "m"), link("m", "l"), file("l/x", "x")],
        ),
        alone("behind-40-links", AsDocker, chain(40)),
        alone(
            "behind-41-links",
            Refused("\"l40/x\": the way there leads through more than 40 links"),
            chain(41),
        ),
        alone(
            "link-over-its-own-folder",
            AsDocker,
            vec![folder("d"), file("lib/x", "x"), link("lib", "d")],
        ),
        // The same, but the link is of a lower layer.
        over(
            "mark-behind-a-lower-link",
            AsDocker,
            vec![file("lib/.wh.old", "")],
        ),
        over(
            "mark-for-all-behind-a-lower-link",
            AsDocker,
            vec![file("lib/.wh..wh..opq", ""), file("lib/n", "n")],
        ),
        over(
            "file-over-a-file-behind-a-lower-link",
            AsDocker,
            vec![file("lib/old", "new")],
        ),
        over(
            "folder-behind-a-lower-link",
            AsDocker,
            vec![folder("lib/sub"), file("lib/sub/f", "f")],
        ),
        rule(
            "in-a-lower-link-to-a-link",
            AsDocker,
            &[
                vec![
                    folder("d"),
                    file("d/old", "old"),
                    link("l", "d"),
                    link("m", "l"),
                ],
                vec![file("m/x", "x")],
            ],
        ),
        rule(
            "in-a-lower-link-behind-another-one",
            AsDocker,
            &[
                vec![
                    folder("d"),
                    folder("e"),
                    link("d/l", "../e"),
                    link("m", "d"),
                ],
                vec![file("m/l/x", "x")],
            ],
        ),
        rule(
            "in-a-link-of-a-layer-between",
            AsDocker,
            &[
                vec![folder("d"), file("d/old", "old")],
                vec![link("l", "d")],
                vec![file("l/x", "x")],
            ],
        ),
        rule(
            "in-a-lower-circle-of-links",
            lines(&[made_up("l"), f("l/x", "x"), "l 777 0:0 1000 l - m".into()]),
            &[vec![link("l", "m"), link("m", "l")], vec![file("l/x", "x")]],
        ),
        rule(
            "mark-behind-a-lower-circle-of-links",
            lines(&[made_up("l"), "l 777 0:0 1000 l - m".into()]),
            &[
                vec![link("l", "m"), link("m", "l")],
                vec![file("l/.wh.x", "")],
            ],
        ),
        rule(
            "behind-40-lower-links",
            AsDocker,
            &[links(40), vec![file("l39/x", "x")]],
        ),
        rule(
            "behind-41-lower-links",
            AsDocker,
            &[links(41), vec![file("l40/x", "x")]],
        ),
        rule(
            "in-a-lower-link-from-the-root",
            // Docker says that somebody has changed `d` just now.
            lines(&[d("d"), made_up("d/l"), f("d/l/x", "x"), d("e")]),
            &[
                vec![folder("d"), folder("e"), link("d/l", "/e")],
                vec![file("d/l/x", "x")],
            ],
        ),
        rule(
            "in-a-lower-link-far-upwards",
            // Docker says that somebody has changed `d` just now.
            lines(&[d("d"), made_up("d/l"), f("d/l/x", "x"), d("e")]),
            &[
                vec![folder("d"), folder("e"), link("d/l", "../../../e")],
                vec![file("d/l/x", "x")],
            ],
        ),
        rule(
            "in-a-lower-link-to-above-the-root",
            AsDocker,
            &[vec![link("l", "..")], vec![file("l/x", "x")]],
        ),
        rule(
            "in-a-lower-link-to-nothing",
            AsDocker,
            &[vec![link("l", "nope")], vec![file("l/x", "x")]],
        ),
        rule(
            "mark-behind-a-lower-link-to-nothing",
            AsDocker,
            &[vec![link("l", "nope")], vec![file("l/.wh.x", "")]],
        ),
        rule(
            "in-a-lower-link-to-a-file",
            AsDocker,
            &[vec![file("f", "f"), link("l", "f")], vec![file("l/x", "x")]],
        ),
        rule(
            "mark-behind-a-lower-link-to-a-file",
            AsDocker,
            &[
                vec![file("f", "f"), link("l", "f")],
                vec![file("l/.wh.x", "")],
            ],
        ),
        rule(
            "in-a-lower-link-through-a-file",
            AsDocker,
            &[
                vec![folder("d"), file("f", "f"), link("l", "f/../d")],
                vec![file("l/x", "x")],
            ],
        ),
        rule(
            "in-a-lower-link-through-nothing",
            AsDocker,
            &[
                vec![folder("d"), link("l", "nope/../d")],
                vec![file("l/x", "x")],
            ],
        ),
        rule(
            "in-a-lower-link-to-a-private-folder",
            AsDocker,
            &[vec![private("d"), link("l", "d")], vec![file("l/x", "x")]],
        ),
        over(
            "in-a-lower-link-that-is-named-as-a-folder",
            AsDocker,
            vec![folder("lib"), file("lib/new", "new")],
        ),
        over(
            "in-a-lower-link-that-is-later-named-as-a-folder",
            AsDocker,
            vec![file("lib/new", "new"), folder("lib")],
        ),
        over(
            "in-a-lower-link-that-is-removed",
            with_a_new_lib(),
            vec![file(".wh.lib", ""), file("lib/new", "new")],
        ),
        over(
            "in-a-lower-link-that-is-removed-later",
            with_a_new_lib(),
            vec![file("lib/new", "new"), file(".wh.lib", "")],
        ),
        over(
            "in-a-lower-link-when-all-is-removed",
            lines(&[made_up("lib"), f("lib/new", "new")]),
            vec![file(".wh..wh..opq", ""), file("lib/new", "new")],
        ),
        over(
            "in-a-lower-link-whose-folder-is-removed",
            AsDocker,
            vec![file(".wh.usr", ""), file("lib/new", "new")],
        ),
        over(
            "in-a-lower-link-whose-folder-is-removed-later",
            AsDocker,
            vec![file("lib/new", "new"), file(".wh.usr", "")],
        ),
        over(
            "in-its-own-link-to-a-lower-link",
            AsDocker,
            vec![link("m", "lib"), file("m/new", "new")],
        ),
        over(
            "hard-link-through-a-lower-link",
            lines(&[
                d("a"),
                f("a/f", "one"),
                f("a/g", "two"),
                f("h", "old"),
                "l 777 0:0 1000 usr/lib - lib".into(),
                d("usr"),
                d("usr/lib"),
                "= 644 0:0 1000 h - usr/lib/old".into(),
            ]),
            vec![same("h", "lib/old")],
        ),
        over(
            "hard-link-behind-a-lower-link",
            AsDocker,
            vec![file("n", "n"), same("lib/h", "n")],
        ),
        over(
            "hard-link-to-its-own-file-behind-a-lower-link",
            AsDocker,
            vec![file("lib/new", "new"), same("h", "lib/new")],
        ),
        over(
            "hard-link-through-its-own-link-to-a-lower-file",
            BothRefuse("\"h\": it's another name for a file that isn't there"),
            vec![link("m", "usr/lib"), same("h", "m/old")],
        ),
        // More names for one file.
        alone(
            "hard-link",
            AsDocker,
            [below(), vec![same("h", "a/f")]].concat(),
        ),
        alone(
            "hard-link-from-the-root",
            AsDocker,
            vec![file("f", "f"), same("h", "/f")],
        ),
        alone(
            "hard-link-through-a-link",
            AsDocker,
            vec![
                folder("d"),
                file("d/f", "f"),
                link("l", "d"),
                same("h", "l/f"),
            ],
        ),
        alone(
            "hard-link-to-a-link",
            AsDocker,
            vec![link("s", "z"), same("h", "s")],
        ),
        alone(
            "hard-link-says-whose-it-is",
            AsDocker,
            vec![file("f", "f"), same("h", "f").mode(0o640).owner(2, 3)],
        ),
        raw("length-in-an-extended-head", AsDocker, {
            // The head itself has no room for the length of a very large file.
            let mut small = file("f", "0123456789").more("size", "10").bytes();
            put(&mut small[1024..], 124, b"00000000000\0");
            summed(&mut small[1024..1536]);
            small
        }),
        alone(
            "hard-link-with-a-length",
            AsDocker,
            vec![
                file("f", "f"),
                same("h", "f").more("size", "5"),
                file("i", "i"),
            ],
        ),
        rule(
            "hard-link-stays-when-the-other-name-is-replaced",
            AsDocker,
            &[
                [below(), vec![same("h", "a/f")]].concat(),
                vec![folder("a"), file("a/f", "new")],
            ],
        ),
        over(
            "hard-link-into-a-lower-layer",
            with_rest(&[
                d("a"),
                f("a/f", "one"),
                f("a/g", "two"),
                "= 644 0:0 1000 a/f - h".into(),
            ]),
            vec![same("h", "a/f")],
        ),
        over(
            "hard-link-to-what-the-layer-removes",
            with_rest(&[d("a"), f("a/g", "two"), f("h", "one")]),
            vec![folder("a"), file("a/.wh.f", ""), same("h", "a/f")],
        ),
        over(
            "hard-link-into-a-lower-folder-that-is-a-file-now",
            lines(&[&[f("a", "file"), f("h", "one")][..], &rest()].concat()),
            vec![file("a", "file"), same("h", "a/f")],
        ),
        alone(
            "hard-link-to-a-folder",
            BothRefuse("\"h\": it's another name for a folder"),
            vec![folder("d"), same("h", "d")],
        ),
        alone(
            "hard-link-to-nothing",
            BothRefuse("\"h\": it's another name for a file that isn't there"),
            vec![same("h", "nope")],
        ),
        alone(
            "hard-link-with-dots",
            Refused("\"h\": its name has `..` in it"),
            vec![file("f", "f"), same("h", "../f")],
        ),
        // Names.
        over(
            "names-from-the-root",
            AsDocker,
            vec![file("/b", "b"), file("./c", "c")],
        ),
        alone(
            "names-with-more-slashes",
            AsDocker,
            vec![folder("a//b/./c/"), file("a/b/c/f", "f")],
        ),
        over(
            "dots-in-a-name",
            Refused("\"a/../b\": its name has `..` in it"),
            vec![file("a/../b", "b")],
        ),
        over(
            "dots-that-lead-out",
            Refused("\"../b\": its name has `..` in it"),
            vec![file("../b", "b")],
        ),
        alone("name-of-255-bytes", AsDocker, vec![file(&long(255), "x")]),
        alone(
            "name-of-256-bytes",
            BothRefuse("a part of its name has more than 255 bytes"),
            vec![file(&long(256), "x")],
        ),
        alone("way-that-is-long", AsDocker, vec![file(&deep(19), "x")]),
        alone(
            "way-that-is-too-long",
            BothRefuse("its name is longer than Linux takes"),
            vec![file(&deep(21), "x")],
        ),
        alone(
            "name-that-is-no-text",
            AsDocker,
            vec![one(b"caf\xe9 \\\n", b'0', "x")],
        ),
        alone(
            "the-root-is-a-file",
            Refused("\"./\": the root has to be a folder"),
            vec![file("./", "x")],
        ),
        // What stands in the head.
        alone(
            "modes-and-owners",
            AsDocker,
            vec![
                file("f", "x").mode(0o6755).owner(70000, 3_000_000),
                folder("d").mode(0o1777),
                file("old", "x").mode(0o100_600),
            ],
        ),
        alone(
            "owner-that-is-nobody",
            Refused("\"f\": its owner has a number that Linux doesn't have"),
            vec![file("f", "x").owner(u32::MAX.into(), 0)],
        ),
        alone(
            "owner-with-too-large-a-number",
            Refused("\"f\": its owner has a number that Linux doesn't have"),
            vec![file("f", "x").owner(0, 1 << 32)],
        ),
        alone(
            "times",
            AsDocker,
            vec![
                file("below-zero", "x").more("mtime", "-5.5"),
                file("fraction", "x").more("mtime", "5.75"),
                file("last", "x").more("mtime", "9223372036"),
                file("too-late", "x").more("mtime", "9223372037"),
            ],
        ),
        alone("devices-and-pipes", AsDocker, {
            let mut all = vec![one("c", b'3', ""), one("b", b'4', ""), one("p", b'6', "")];
            (all[0].device, all[1].device) = ((1, 3), (8, 17));
            all
        }),
        alone(
            "link-that-leads-nowhere",
            BothRefuse("\"s\": it's a link that leads nowhere"),
            vec![link("s", "")],
        ),
        alone(
            "link-of-4095-bytes",
            AsDocker,
            vec![link("s", &"t".repeat(4095))],
        ),
        alone(
            "link-of-4096-bytes",
            BothRefuse("\"s\": it's a link with more text than Linux takes"),
            vec![link("s", &"t".repeat(4096))],
        ),
        alone(
            "extended-attribute",
            AsDocker,
            vec![file("f", "x").more(
                "SCHILY.xattr.security.capability",
                b"\x01\0\0\x02\0\x20\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            )],
        ),
        alone(
            "folder-from-before-posix",
            AsDocker,
            vec![one("d/", 0, ""), one("f", 0, "x")],
        ),
        raw("head-for-all-files", AsDocker, {
            let line = line("uid", b"42");
            let head = whole(&head(b"all", b'g', line.len() as u64), &line);
            [head, tar(&[file("f", "x")])].concat()
        }),
        raw("long-names-of-gnu", AsDocker, {
            let names = [
                gnu(b'L', &format!("{}\0", long(150))),
                gnu(b'K', &format!("{}\0", long(200))),
            ];
            [names.concat(), tar(&[link("short", "short")])].concat()
        }),
        // Then the head itself has the name.
        raw("long-names-of-gnu-that-are-empty", AsDocker, {
            let names = [gnu(b'L', ""), gnu(b'K', "\0")].concat();
            let two = [folder("d").bytes(), names.clone(), link("l", "d").bytes()];
            [two.concat(), names, tar(&[file("f", "x")])].concat()
        }),
        raw("name-in-two-parts", AsDocker, two_parts("f", b"00", b"p/q")),
        // The two bytes behind `ustar` say which version it is, and nobody else looks at them.
        raw(
            "name-in-two-parts-of-another-version",
            AsDocker,
            [
                two_parts("a", b"\0\0", b"p/q"),
                two_parts("b", b"  ", b"p/q"),
                two_parts("c", b"0\0", b"p/q"),
                two_parts("d", b"01", b"p/q"),
            ]
            .concat(),
        ),
        raw("name-in-two-parts-in-a-head-of-gnu", AsDocker, {
            // Go's reader takes it for the first part of the name if it can't be two times, and Docker reads with that.
            let first = |there: &[u8]| of_gnu("f", b'0', there);
            [first(b"p/q"), first(long(150).as_bytes())].concat()
        }),
        raw("times-in-a-head-of-gnu", AsDocker, {
            let binary =
                b"\x80\0\0\0\0\0\0\0\0\0\0\x05\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe";
            [
                of_gnu("two", b'0', b"14000000000\x0014000000000\0"),
                of_gnu("spaces", b'0', b" 14000000000 14000000000"),
                of_gnu("binary", b'0', binary),
                of_gnu(
                    "only-the-second",
                    b'0',
                    b"\0\0\0\0\0\0\0\0\0\0\0\x0014000000000\0",
                ),
                of_gnu("short", b'0', b"755"),
            ]
            .concat()
        }),
        raw("half-a-time-in-a-head-of-gnu", AsDocker, {
            [
                of_gnu("first", b'0', b"14000000000\0x"),
                of_gnu("second", b'0', b"\0\0\0\0\0\0\0\0\0\0\0\0x"),
                of_gnu("nine", b'0', b"9"),
            ]
            .concat()
        }),
        raw(
            "no-text-in-a-head-of-gnu",
            AsDocker,
            of_gnu("f", b'0', b"caf\xe9"),
        ),
        raw("long-name-and-a-first-part-of-gnu", AsDocker, {
            let name = gnu(b'L', &format!("{}\0", long(150)));
            [name, of_gnu("short", b'0', b"p/q")].concat()
        }),
        raw(
            "name-in-an-extended-head-and-a-first-part-of-gnu",
            AsDocker,
            {
                let name = line("path", b"n");
                let name = whole(&head(b"more", b'x', name.len() as u64), &name);
                [name, of_gnu("short", b'0', b"p/q")].concat()
            },
        ),
        raw("devices-in-a-head-of-gnu", AsDocker, {
            let device = |name, kind, numbers: [&[u8]; 2]| {
                let mut head = of_gnu(name, kind, b"");
                put(&mut head, 329, numbers[0]);
                put(&mut head, 337, numbers[1]);
                summed(&mut head);
                head
            };
            [
                device("c", b'3', [b"0000001\0", b"0000003\0"]),
                device("b", b'4', [b"0000010\0", b"0000021\0"]),
                device("large", b'3', [b"0000001\0", b"\x80\0\0\0\0\x0f\xff\xff"]),
                device("p", b'6', [b"0000001\0", b"0000003\0"]),
            ]
            .concat()
        }),
        raw(
            "device-from-before-posix",
            Refused("\"c\": it's a device without a number"),
            {
                let mut head = head(b"c", b'3', 0);
                put(&mut head, 257, &[0; 8]);
                put(&mut head, 329, b"0000001\x000000003\0");
                summed(&mut head);
                head
            },
        ),
        // It has two times in the last bytes of the prefix, and says so at the end of the head.
        raw("name-in-two-parts-of-star", AsDocker, {
            let mut head = two_parts("f", b"00", long(131).as_bytes());
            put(&mut head, 476, b"14000000000 14000000000 ");
            put(&mut head, 508, b"tar\0");
            summed(&mut head[..512]);
            head
        }),
        raw(
            "file-with-holes",
            BothRefuse("\"s\": it's a sparse file, and we can't read those"),
            [sparse(), vec![0; 1024]].concat(),
        ),
        alone(
            "kind-that-nobody-knows",
            BothRefuse("\"f\": it's of a kind that we don't know"),
            vec![one("f", b'Z', "")],
        ),
        // Where a tar ends.
        raw("an-end-without-zeros", AsDocker, file("f", "x").bytes()),
        raw(
            "something-behind-the-end",
            AsDocker,
            [tar(&[file("f", "x")]), vec![b'x'; 700]].concat(),
        ),
        raw("nothing-at-all", AsDocker, vec![0; 1024]),
    ]
}
