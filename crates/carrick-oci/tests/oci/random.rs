//! Random layers, against a second way to say what becomes of them.
//!
//! The model here has no tree: each layer is a list of whole paths, and a path from below stays unless a rule says why
//! it goes. The same seeds give the same layers, so a failure can be repeated.
use super::{archive::*, on, tree::*};
use carrick_oci::{Digest, TreeLimits};
use std::collections::{BTreeMap, BTreeSet};

pub struct Dice(u64);
impl Dice {
    pub fn new(seed: u64) -> Dice {
        Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }
    /// Below `n`.
    pub fn roll(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 16) % n as u64) as usize
    }
}

type Way = Vec<String>;

#[derive(Clone, Debug, PartialEq)]
enum Thing {
    /// Whether the layer itself says who may do what with it.
    Folder(bool),
    /// Which file. Two names may have the same one.
    File(usize),
    /// The same, and where it leads.
    Link(usize, String),
}
#[derive(Clone, Default)]
struct Layer {
    things: BTreeMap<Way, (Thing, u32)>,
    /// What each file's mode has become. A second name can change it, also of a file from below.
    modes: BTreeMap<usize, u32>,
    /// Names that go, and folders of which all goes.
    gone: BTreeSet<Way>,
    emptied: BTreeSet<Way>,
}

/// Where a path leads once no folder on it is a link. `None` if there is something on it that is neither.
fn real(layer: &Layer, way: &[String]) -> Option<Way> {
    let mut way = way.to_vec();
    'again: for _ in 0..200 {
        for n in 1..way.len() {
            match layer.things.get(&way[..n]) {
                Some((Thing::File(_), _)) => return None,
                Some((Thing::Link(_, to), _)) => {
                    let mut new = way[..n - 1].to_vec();
                    for part in to.split('/') {
                        match part {
                            ".." => drop(new.pop()),
                            _ => new.push(part.to_owned()),
                        }
                    }
                    new.extend_from_slice(&way[n..]);
                    way = new;
                    continue 'again;
                }
                Some((Thing::Folder(_), _)) | None => {}
            }
        }
        return Some(way);
    }
    None
}

/// What a layer has after one more file. `None` if nobody can unpack it.
fn put(layer: &Layer, below: &Layer, one: &One, number: usize) -> Option<Layer> {
    let mut layer = layer.clone();
    let split = |name: &[u8]| -> Way {
        str::from_utf8(name)
            .unwrap()
            .split('/')
            .map(str::to_owned)
            .collect()
    };
    let way = real(&layer, &split(&one.name))?;
    let (last, above) = way.split_last().unwrap();
    let made = |layer: &mut Layer| {
        for n in 1..=above.len() {
            let folder = (Thing::Folder(false), 0o755);
            layer.things.entry(above[..n].to_vec()).or_insert(folder);
        }
    };
    if last == ".wh..wh..opq" {
        made(&mut layer);
        layer.emptied.insert(above.to_vec());
        return Some(layer);
    }
    if let Some(name) = last.strip_prefix(".wh.") {
        made(&mut layer);
        layer.gone.insert([above, &[name.to_owned()]].concat());
        return Some(layer);
    }
    let thing = match one.kind {
        b'5' => Thing::Folder(true),
        b'0' => Thing::File(number),
        b'2' => Thing::Link(number, String::from_utf8(one.text.clone()).unwrap()),
        _ => {
            made(&mut layer);
            let other = split(&one.text);
            let found = [&layer, below].into_iter().find_map(|all| {
                let at = real(all, &other)?;
                all.things.get(&at).cloned()
            });
            let (thing, _) = found?;
            if let Thing::Folder(_) = thing {
                return None;
            }
            thing
        }
    };
    made(&mut layer);
    let both = matches!(
        (&thing, layer.things.get(&way)),
        (Thing::Folder(_), Some((Thing::Folder(_), _)))
    );
    if !both {
        layer.things.retain(|at, _| !at.starts_with(&way));
        // Marks in a folder that is replaced go with it.
        layer
            .gone
            .retain(|at| !(at.starts_with(&way) && *at != way));
        layer.emptied.retain(|at| !at.starts_with(&way));
    }
    if let Thing::File(n) = thing {
        layer.modes.insert(n, one.mode);
    }
    layer.things.insert(way, (thing, one.mode));
    Some(layer)
}

fn is_folder(thing: Option<&(Thing, u32)>) -> bool {
    matches!(thing, Some((Thing::Folder(_), _)))
}
/// Who may do what in the folder that this way has led to until now, if the layer doesn't remove anything on it.
fn rights(below: &Layer, layer: &Layer, way: &[String]) -> Option<u32> {
    let removed = (1..=way.len())
        .any(|n| layer.gone.contains(&way[..n]) || layer.emptied.contains(&way[..n - 1]));
    // A way to something in it follows the last link too.
    let mut inside = real(below, &[way, &["x".to_owned()]].concat())?;
    inside.pop();
    match below.things.get(&inside)? {
        (Thing::Folder(_), mode) if !removed => Some(*mode),
        _ => None,
    }
}
/// What stays of `below` under this layer, and then the layer's own.
fn over(below: &Layer, layer: &Layer) -> Layer {
    let goes = |way: &Way| {
        (1..=way.len()).any(|n| {
            let (part, above) = (&way[..n], &way[..n - 1]);
            let own = layer.things.get(part);
            let replaced = own.is_some() && !(is_folder(own) && is_folder(below.things.get(part)));
            layer.gone.contains(part) || layer.emptied.contains(above) || replaced
        })
    };
    let mut all = Layer::default();
    for (way, thing) in below.things.iter().filter(|(way, _)| !goes(way)) {
        all.things.insert(way.clone(), thing.clone());
    }
    for (way, (thing, mode)) in &layer.things {
        if *thing != Thing::Folder(false) {
            all.things.insert(way.clone(), (thing.clone(), *mode));
        } else if !all.things.contains_key(way) {
            let mode = rights(below, layer, way).unwrap_or(*mode);
            all.things.insert(way.clone(), (thing.clone(), mode));
        }
    }
    all.modes = below.modes.clone();
    all.modes.extend(&layer.modes);
    all
}

fn lines(all: &Layer) -> Vec<String> {
    let mut first = BTreeMap::new();
    let line = |(way, (thing, mode)): (&Way, &(Thing, u32))| {
        let name = way.join("/");
        let time = if *thing == Thing::Folder(false) {
            0
        } else {
            1000
        };
        match thing {
            Thing::Folder(_) => format!("d {mode:o} 0:0 {time} - - {name}"),
            Thing::Link(n, to) => match first.get(n) {
                Some(first) => format!("= 777 0:0 1000 {first} - {name}"),
                None => {
                    first.insert(*n, name.clone());
                    format!("l 777 0:0 1000 {to} - {name}")
                }
            },
            Thing::File(n) => match (first.get(n), all.modes[n]) {
                (Some(first), mode) => format!("= {mode:o} 0:0 1000 {first} - {name}"),
                (None, mode) => {
                    first.insert(*n, name.clone());
                    let text = n.to_string();
                    let digest = Digest::of(text.as_bytes());
                    format!(
                        "f {mode:o} 0:0 1000 {},{} - {name}",
                        text.len(),
                        digest.hex()
                    )
                }
            },
        }
    };
    all.things.iter().map(line).collect()
}

/// How often something has happened that can go wrong.
#[derive(Debug, Default, PartialEq)]
struct Seen {
    refused: usize,
    removed: usize,
    own_name_and_mark: usize,
    names_from_below: usize,
}

fn random(dice: &mut Dice, number: usize) -> One {
    let mut way = String::new();
    for _ in 0..dice.roll(3) {
        way.push(['a', 'b', 'c'][dice.roll(3)]);
        way.push('/');
    }
    let name = format!("{way}{}", ['a', 'b', 'c', 'd'][dice.roll(4)]);
    let other = ["a", "b", "a/b", "b/c", "c/a/b", "a/a", "d"][dice.roll(7)];
    let mode = [0o600, 0o640, 0o755, 0o4711][dice.roll(4)];
    match dice.roll(12) {
        0..=2 => folder(&name).mode(mode),
        3..=6 => file(&name, &number.to_string()).mode(mode),
        7 => link(&name, [other, "../b", "../../a"][dice.roll(3)]),
        8 | 9 => same(&name, other).mode(mode),
        10 => file(
            &format!("{way}.wh.{}", ['a', 'b', 'c', 'd'][dice.roll(4)]),
            "",
        ),
        _ => file(&format!("{way}.wh..wh..opq"), ""),
    }
}

fn round(seed: u64, seen: &mut Seen) {
    let mut dice = Dice::new(seed);
    let (mut below, mut tars, mut number) = (Layer::default(), Vec::new(), 0);
    let mut bad = false;
    for _ in 0..1 + dice.roll(4) {
        let (mut layer, mut files) = (Layer::default(), Vec::new());
        for _ in 0..1 + dice.roll(12) {
            number += 1;
            let one = random(&mut dice, number);
            match put(&layer, &below, &one, number) {
                Some(new) => {
                    seen.names_from_below += usize::from(
                        one.kind == b'1' && put(&layer, &Layer::default(), &one, number).is_none(),
                    );
                    layer = new;
                    files.push(one);
                }
                // Now and then one that nobody can unpack.
                None if dice.roll(40) == 0 => {
                    files.push(one);
                    bad = true;
                    break;
                }
                None => {}
            }
        }
        seen.own_name_and_mark += layer
            .gone
            .iter()
            .filter(|it| layer.things.contains_key(*it))
            .count();
        tars.push(tar(&files));
        if bad {
            break;
        }
        let new = over(&below, &layer);
        seen.removed += below
            .things
            .keys()
            .filter(|it| !new.things.contains_key(*it))
            .count();
        below = new;
    }
    let made = image_with(&tars);
    with(&made, |image, _| {
        match image.tree(&TreeLimits::default(), &mut on) {
            Ok(tree) => {
                assert!(!bad, "round {seed}: it should have been refused");
                let (ours, wanted) = (list(&tree), lines(&below));
                let only = |a: &[String], b: &[String]| -> Vec<_> {
                    a.iter().filter(|it| !b.contains(it)).cloned().collect()
                };
                assert!(
                    ours == wanted,
                    "round {seed}: we alone have {:#?}, and the model alone {:#?}",
                    only(&ours, &wanted),
                    only(&wanted, &ours)
                );
            }
            Err(why) => {
                assert!(bad, "round {seed}: {why}");
                seen.refused += 1;
            }
        }
    });
}

/// `CARRICK_ROUNDS=20000` makes more than usual.
#[test]
fn random_layers_are_as_the_model_says() {
    let rounds = std::env::var("CARRICK_ROUNDS").map_or(200, |it| it.parse().unwrap());
    let first = std::env::var("CARRICK_FIRST_ROUND").map_or(0, |it| it.parse().unwrap());
    // They mostly wait for the disk.
    let threads = 16;
    let seen = std::thread::scope(|scope| {
        let one = |thread| {
            move || {
                let mut seen = Seen::default();
                (first..first + rounds)
                    .filter(|n| n % threads == thread)
                    .for_each(|n| round(n, &mut seen));
                seen
            }
        };
        let all: Vec<_> = (0..threads).map(|n| scope.spawn(one(n))).collect();
        all.into_iter()
            .map(|it| it.join().unwrap())
            .collect::<Vec<_>>()
    });
    let sum = |what: fn(&Seen) -> usize| seen.iter().map(what).sum::<usize>();
    // Else nothing could have gone wrong.
    let seen = [
        sum(|it| it.refused),
        sum(|it| it.removed),
        sum(|it| it.own_name_and_mark),
        sum(|it| it.names_from_below),
    ];
    println!("refused, removed, own name with a mark, names from below: {seen:?}");
    assert!(seen.iter().all(|&n| n >= 5), "{seen:?}");
}
