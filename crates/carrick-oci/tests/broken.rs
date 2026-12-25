//! Archives that are broken in every way that chance finds. None may stop the process, and none may take more memory
//! than it's allowed. Every allocation is counted, so nothing else runs here.
#[path = "oci/archive.rs"]
mod archive;
mod counts;
#[expect(dead_code, reason = "the other tests use the rest of it")]
mod registry;
#[path = "oci/rules.rs"]
#[expect(dead_code, reason = "nobody here asks what should become of them")]
mod rules;

use archive::*;
use carrick_oci::{Digest, Image, Limits, Packed, Platform, Store, TreeLimits};
use registry::{Folder, Registry};
use std::{collections::BTreeMap, fs, ops::ControlFlow, path::PathBuf};

const CPU: Platform = Platform::Amd64;
/// What the documentation of [`TreeLimits::names`] says that a layer takes beside the names.
const BESIDE: u64 = 16 << 20;
/// What it takes unless it has an extended head that is as long as it may be.
const USUALLY: u64 = 2 << 20;
const LIMITS: TreeLimits = TreeLimits {
    unpacked: 4 << 20,
    names: 1 << 20,
    packed: 1 << 30,
};

struct Dice(u64);
impl Dice {
    fn roll(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 16) % n as u64) as usize
    }
}

/// An image with one layer that somebody can write anything into.
struct Layer {
    file: PathBuf,
}
impl Layer {
    /// Unpacks these bytes, and says what went wrong and how much memory that took.
    fn try_with(
        &self,
        image: &Image<'_>,
        bytes: &[u8],
        limits: &TreeLimits,
    ) -> (Option<String>, u64) {
        fs::write(&self.file, bytes).unwrap();
        let (done, most) = counts::most(|| {
            image
                .tree(limits, &mut on)
                .map(|_| ())
                .map_err(|why| why.to_string())
        });
        assert!(
            most <= limits.names + BESIDE,
            "it took {most} bytes: {done:?}"
        );
        (done.err(), most)
    }
}
fn on(_: carrick_oci::Step<'_>) -> ControlFlow<()> {
    ControlFlow::Continue(())
}
fn with_layer(how: Packed, tar: &[u8], look: impl FnOnce(&Image<'_>, &Layer)) {
    let (registry, folder) = (Registry::new(), Folder::new());
    let packed = pack(how, tar);
    registry.add("a", "1", &image_of(&[(how, packed.clone(), tar)]));
    let store = Store::open(folder.path()).unwrap();
    let name = registry.name("a:1").parse().unwrap();
    let image = store.pull(&name, CPU, &Limits::default(), &mut on).unwrap();
    let file = folder.path().join("blobs").join(Digest::of(&packed).hex());
    look(&image, &Layer { file });
}

fn change(dice: &mut Dice, bytes: &mut Vec<u8>, other: &[u8]) {
    let at = dice.roll(bytes.len().max(1));
    let block = |at: usize| at / 512 * 512;
    match dice.roll(8) {
        0 => bytes.truncate(at),
        1 => {
            // Whole blocks, so that what comes behind them is still a head.
            let end = at + 512 * dice.roll(4);
            bytes.drain(at.min(bytes.len())..end.min(bytes.len()));
        }
        // A whole block comes twice, or one from another archive.
        2 | 3 => {
            let from = if dice.roll(2) == 0 {
                bytes.clone()
            } else {
                other.to_vec()
            };
            let start = block(dice.roll(from.len().max(1)));
            let piece = from[start.min(from.len())..(start + 512).min(from.len())].to_vec();
            let to = block(at);
            bytes.splice(to..to, piece);
        }
        // A number that is as large as its field takes, in digits or in binary, or below zero, or none. And perhaps the
        // file is of another kind now.
        4 => {
            let fields = [
                (100, 8),
                (108, 8),
                (124, 12),
                (124, 12),
                (136, 12),
                (329, 8),
            ];
            let (from, len) = fields[dice.roll(fields.len())];
            if let Some(field) = bytes.get_mut(block(at) + from..block(at) + from + len) {
                field.fill([b'7', 0xff, 0, b'9'][dice.roll(4)]);
                field[0] = [b'0', b'7', 0x80, 0xff][dice.roll(4)];
            }
            if let Some(kind) = bytes.get_mut(block(at) + 156)
                && dice.roll(2) == 0
            {
                *kind = b"\x000123456xgLKSZ"[dice.roll(14)];
            }
        }
        // What a number or a letter in a head can become.
        _ => {
            for _ in 0..1 + dice.roll(4) {
                let near = if dice.roll(3) == 0 {
                    dice.roll(bytes.len().max(1))
                } else {
                    block(at) + dice.roll(512)
                };
                if let Some(byte) = bytes.get_mut(near) {
                    let any = dice.roll(256) as u8;
                    *byte = [any, 0, 0xff, 0x80, b'/', b'.', b'7', b'x', b'L', b'1'][dice.roll(10)];
                }
            }
        }
    }
}

/// `CARRICK_ROUNDS=1000000` makes more than usual.
#[test]
fn no_archive_stops_us_or_takes_too_much() {
    let _alone = counts::alone();
    let rounds = std::env::var("CARRICK_ROUNDS").map_or(6000, |it| it.parse().unwrap());
    let mut tars: Vec<_> = rules::rules().into_iter().flat_map(|it| it.tars).collect();
    // Extended heads that are too long, one of each kind.
    tars.extend([b'x', b'g', b'L', b'K'].map(|kind| head(b"more", kind, (1 << 20) + 1)));
    let mut dice = Dice(0x4806);
    let mut said = BTreeMap::<String, usize>::new();
    for how in [Packed::Plain, Packed::Gzip] {
        with_layer(how, &tar(&[]), |image, layer| {
            let mut look = |packed: &[u8]| {
                let (why, _) = layer.try_with(image, packed, &LIMITS);
                // It's for a digest that none of them has, but some change nothing and are the empty one again.
                let why = why.unwrap_or("nothing".into());
                let words = why.rsplit(": ").next().unwrap();
                let kind = words.split("sha256").next().unwrap();
                *said.entry(kind.to_owned()).or_default() += 1;
            };
            // First each as it is. What these reach is no matter of chance.
            tars.iter().for_each(|tar| look(&pack(how, tar)));
            for _ in 0..rounds / 2 {
                let mut bytes = tars[dice.roll(tars.len())].clone();
                let other = &tars[dice.roll(tars.len())];
                for _ in 0..1 + dice.roll(3) {
                    change(&mut dice, &mut bytes, other);
                }
                // Most of them get right sums again, or nobody would look at what is behind those.
                if dice.roll(8) > 0 {
                    for head in bytes
                        .chunks_exact_mut(512)
                        .filter(|it| it[257..].starts_with(b"ustar"))
                    {
                        summed(head);
                    }
                }
                let mut packed = pack(how, &bytes);
                if how == Packed::Gzip && dice.roll(3) == 0 {
                    change(&mut dice, &mut packed, &bytes);
                }
                look(&packed);
            }
        });
    }
    println!("{said:#?}");
    // They got far enough to fail in many ways, and many got to the end.
    assert!(said.len() > 25, "{said:#?}");
    assert!(said["unpacked it is "] > rounds / 20, "{said:#?}");
    // And some wanted more than they may have.
    let much = "the tar has an extended head of more than 1048576 bytes";
    assert!(said.contains_key(much), "no head was too long: {said:#?}");
}

/// The worst that we know of each kind. They fill what they may, or nearly.
#[test]
fn the_worst_archives_take_what_they_may() {
    let _alone = counts::alone();
    let limits = TreeLimits {
        unpacked: 1 << 30,
        names: 8 << 20,
        packed: 1 << 30,
    };
    let n = 10_000;
    let short = |n: usize| format!("{n:x}");
    let chains: Vec<_> = (0..40)
        .map(|n| folder(&format!("{n:x}/{}", "a/".repeat(2000))))
        .collect();
    let files: Vec<_> = (0..n).map(|n| file(&short(n), "")).collect();
    let single: Vec<_> = (0..n)
        .map(|n| file(&format!("{}/a", short(n)), ""))
        .collect();
    let links: Vec<_> = (0..8000)
        .map(|n| link(&short(n), &"t".repeat(4095)))
        .collect();
    let names: Vec<_> = (0..n).map(|n| same(&short(n), "f")).collect();
    let marks: Vec<_> = (0..n).map(|n| file(&format!(".wh.{n:x}"), "")).collect();
    let folders: Vec<_> = (0..n)
        .map(|n| file(&format!("{}/.wh..wh..opq", short(n)), ""))
        .collect();
    let again: Vec<_> = (0..2 * n).map(|_| file("f", "")).collect();
    let lines = |most: usize| {
        let mut all = Vec::new();
        for n in 0.. {
            let new = archive::line(&short(n), b"");
            if all.len() + new.len() > most {
                break;
            }
            all.extend(new);
        }
        let head = whole(&head(b"x", b'x', all.len() as u64), &all);
        [head, file("f", "").bytes()].concat()
    };
    // The names may take that much, but no single head may.
    let longer = lines(4 << 20);
    let lines = lines(1 << 20);
    // The first one is of no use any more once the second begins.
    let twice = [&lines[..lines.len() - 512], &lines].concat();
    let mut attributes = file("f", "");
    attributes.more = (0..15)
        .map(|_| ("SCHILY.xattr.user.k", vec![b'v'; 65_000]))
        .collect();
    let grows = [
        link("l", &format!("l/{}", "a/".repeat(2040))),
        file("l/f", "x"),
    ];
    let same_file = [vec![file("f", "")], names].concat();
    let all: [(&str, Vec<u8>, bool); 13] = [
        ("folders in folders", tar(&chains), true),
        ("files", tar(&files), true),
        ("folders with one file", tar(&single), true),
        ("links", tar(&links), true),
        ("names for one file", tar(&same_file), false),
        ("marks", tar(&marks), false),
        ("folders with a mark", tar(&folders), true),
        ("one name again and again", tar(&again), true),
        ("lines in an extended head", lines, false),
        ("two extended heads", twice, false),
        ("an extended head that is too long", longer, false),
        ("extended attributes", tar(&[attributes]), false),
        ("a link that grows", tar(&grows), false),
    ];
    for (what, bytes, too_many) in all {
        with_layer(Packed::Plain, &bytes, |image, layer| {
            let (why, most) = layer.try_with(image, &bytes, &limits);
            println!("{what}: {most} bytes, {why:?}");
            let stopped =
                why.is_some_and(|it| it.contains("the list of the image's files is too big"));
            assert_eq!(stopped, too_many, "{what}");
            let beside = if what.contains("extended") {
                BESIDE
            } else {
                USUALLY
            };
            assert!(
                most <= limits.names + beside,
                "{what}: it took {most} bytes"
            );
        });
    }
    // Whoever packs an image has the tree, and all paths beside it. The folders alone have 5 MB of these.
    let deep = "a/".repeat(2040);
    let behind = |n: usize| {
        let files = (0..n).map(|n| file(&format!("l/{}", short(n)), "x"));
        let all: Vec<_> = [folder(&deep), link("l", &deep)]
            .into_iter()
            .chain(files)
            .collect();
        tar(&all)
    };
    // The long name is the first, so the packer goes along that for each of the others.
    let short_for = |n: usize| {
        let first = format!("{deep}f");
        let more = (0..n).map(|n| same(&format!("z{n}"), "z"));
        let all = [folder(&deep), file(&first, "x"), same("z", &first)];
        tar(&all.into_iter().chain(more).collect::<Vec<_>>())
    };
    let all: [(&str, Vec<u8>, bool); 8] = [
        ("many files", tar(&files[..7000]), false),
        ("many folders with one file", tar(&single[..3500]), false),
        ("many links", tar(&links[..700]), false),
        ("many names for one file", tar(&same_file), false),
        ("some files with a long path", behind(500), false),
        ("many files with a long path", behind(1000), true),
        ("some names for a long path", short_for(400), false),
        ("many names for a long path", short_for(1000), true),
    ];
    for (what, bytes, too_many) in all {
        with_layer(Packed::Plain, &bytes, |image, _| {
            image
                .tree(&limits, &mut on)
                .expect("the tree is small enough");
            let (done, most) = counts::most(|| image.packed(&limits, &mut on).map(drop));
            println!("{what}, packed: {most} bytes, {done:?}");
            assert_eq!(done.is_err(), too_many, "{what}: {done:?}");
            let most_allowed = 2 * limits.names + USUALLY;
            assert!(most <= most_allowed, "{what}: it took {most} bytes to pack");
        });
    }
    // The bytes of a file are never in memory.
    let large = tar(&[file("large", &"x".repeat(16 << 20))]);
    with_layer(Packed::Gzip, &large, |image, _| {
        let ((), most) = counts::most(|| {
            let tree = image.tree(&limits, &mut on).unwrap();
            let mut watch = on;
            let mut contents = tree.contents(&mut watch);
            let mut file = contents.next().unwrap().unwrap();
            assert_eq!(
                std::io::copy(&mut file, &mut std::io::sink()).unwrap(),
                16 << 20
            );
            assert!(contents.next().unwrap().is_none());
        });
        assert!(most < 1 << 20, "it took {most} bytes for a file of 16 MiB");
    });
}
