//! How long the lock of a tree in memory is held at most, counted in steps (plan of slice 6 on #5439, section 2). It's the kernel's own tree, on the fake
//! CPU.
use carrick_files::{
    Asker, AttributeName, Change, IfThere, Letter, Limits, Made, Mark, MemoryTrees, Name, New,
    NewAttribute, NewKind, NewTimes, NewTree, Node, OwnerBytes, PutIf, SameNames, Seen, Stamps,
    Target, TreeId, Whose,
};
use carrick_kernel::{Secret, finishes};
use carrick_ladder::{
    alone::alone,
    fake_cpu::{Fake, Setup},
    one_each::own_errands,
};
use carrick_mem::{Bytes, STEPS_IN_ONE_HOLD, Tally};
use carrick_sync::{At, Top, Until};
use std::ops::ControlFlow;

static TREES: MemoryTrees<Fake> = MemoryTrees::new();
/// So many folders are in each of the two folders.
const MANY: u32 = 50_000;
/// A map with this many levels has more than 2^32 entries: it's never higher than 1.44 times the logarithm.
const HIGHEST: u64 = 47;
/// And no map with [`MANY`] entries or more has fewer levels than this.
const AT_LEAST: u64 = 16;
const OFTEN: u32 = 500;

/// 255 bytes that differ from the others only at their end.
fn long(n: u32) -> String {
    format!("{n:0>255}")
}
/// The longest hold of each, and what it would be with the highest maps that there can be.
fn short<R>(at: &mut At<'_, Top>, what: &str, mut does: impl FnMut(&mut At<'_, Top>, u32) -> R) {
    // Many of them, so that some go to the lowest level of each map.
    let steps = (0..OFTEN).map(|n| {
        let (_, steps) = Fake::longest_hold(|| {
            let done = does(at, n);
            own_errands(&mut at.lend());
            done
        });
        steps
    });
    let steps = steps.max().expect("it was done");
    let at_most = (steps * HIGHEST).div_ceil(AT_LEAST);
    println!("{what:45} {steps:5} steps, and never more than {at_most:5}");
    assert!(
        at_most <= STEPS_IN_ONE_HOLD.into(),
        "too many steps in one hold: {what}, {at_most}"
    )
}

#[test]
fn no_change_of_a_name_is_a_long_hold() {
    alone("no_change_of_a_name_is_a_long_hold", || {
        holds_are_short(SameNames::Bytes)
    })
}
/// Where `a` and `A` are one name, each letter of it is looked at by itself.
#[test]
fn no_change_of_a_name_with_letters_is_a_long_hold() {
    alone("no_change_of_a_name_with_letters_is_a_long_hold", || {
        holds_are_short(SameNames::Letters(|rest| Letter {
            is: rest.first().map_or(0, u8::to_ascii_uppercase).into(),
            long: 1,
        }))
    })
}
fn holds_are_short(same: SameNames) {
    {
        let setup = Setup {
            cpus: 1,
            ram: 1 << 30,
            drain: own_errands,
        };
        Fake::run(setup, |_, at, me| {
            let (by, until) = (&Asker::nobody(me), Until::default());
            let new = NewTree {
                id: TreeId::new(9300),
                limits: Limits {
                    files: None,
                    bytes: None,
                },
                by: Tally::new(at).expect("there is memory"),
                secret: Secret::new([3, 4]),
                same,
                owner: (Whose::First, OwnerBytes::ZERO),
                times: NewTimes::default(),
            };
            let root = TREES.grow(at, new).expect("there is memory");
            let makes_called = |at: &mut At<'_, Top>, folder: &Node<Fake>, name: &str| {
                let new = New {
                    name: Name::new(name.as_bytes()).expect("a name"),
                    kind: NewKind::Folder,
                    runnable: false,
                    owner: OwnerBytes::ZERO,
                    stamps: Stamps::default(),
                };
                match folder.make(at, by, new, until, &mut |_, _| Ok(())) {
                    Ok(Made::New(node)) => node,
                    Ok(Made::There(_)) => panic!("{name} is there already"),
                    Err(why) => panic!("{name}: {why:?}"),
                }
            };
            let makes =
                |at: &mut At<'_, Top>, folder: &Node<Fake>, n| makes_called(at, folder, &long(n));
            // Each of these is alone in its folder, so nothing but its length makes a difference.
            let [one, all] = ["1", &long(1)].map(|name| {
                let folder = makes_called(at, &root, &format!("for {}", name.len()));
                makes_called(at, &folder, name);
                let name = Name::new(name.as_bytes()).expect("a name");
                let (found, steps) =
                    Fake::longest_hold(|| folder.lookup(at, by, name, until).expect("it's there"));
                assert!(found.is_some(), "it's there");
                steps
            });
            let more = match same {
                SameNames::Bytes => 255_u64.div_ceil(8) - 1,
                SameNames::Letters(_) => 255 - 1,
            };
            assert!(
                all >= one + more,
                "a long name counts as long as it takes: {all}, and a short one {one}"
            );
            let [from, to] = [0, 1].map(|name| makes(at, &root, name));
            for n in 0..MANY {
                makes(at, &from, n);
                makes(at, &to, n);
            }
            // As deep as one hold climbs, and a little more.
            let deep = (0..70).fold(to.clone(), |above, n| makes(at, &above, MANY + n));
            let renames =
                |at: &mut At<'_, Top>, from: (&Node<Fake>, u32), to: (&Node<Fake>, u32)| {
                    let names = [from.1, to.1].map(long);
                    let [old, new] = names.each_ref().map(|name| Name::new(name.as_bytes()));
                    let target = Target {
                        folder: to.0,
                        name: new.expect("a name"),
                        there: IfThere::Replace,
                        stamps: Stamps::default(),
                    };
                    let old = Some(old.expect("a name"));
                    let done = (from.0).rename(at, by, old, target, until, &mut |_, _| Ok(()));
                    done.unwrap_or_else(|why| panic!("a rename: {why:?}"))
                };
            let far = |n: u32| n * (MANY / OFTEN);
            short(at, "a folder replaces one in another folder", |at, n| {
                renames(at, (&from, far(n)), (&to, far(n) + 1))
            });
            short(at, "a folder gets a new name in another folder", |at, n| {
                renames(at, (&from, far(n) + 2), (&to, 2 * MANY + n))
            });
            short(at, "a folder gets a new name in its own", |at, n| {
                renames(at, (&from, far(n) + 3), (&from, 2 * MANY + n))
            });
            short(at, "a folder moves far down", |at, n| {
                renames(at, (&from, far(n) + 4), (&deep, n))
            });
            short(at, "a new folder", |at, n| {
                makes(at, &from, 3 * MANY + n);
            });
            let file = match from.make(
                at,
                by,
                New {
                    name: Name::new(b"file").expect("a name"),
                    kind: NewKind::File,
                    runnable: false,
                    owner: OwnerBytes::ZERO,
                    stamps: Stamps::default(),
                },
                until,
                &mut |_, _| Ok(()),
            ) {
                Ok(Made::New(node)) => node,
                Ok(Made::There(_)) => panic!("the file is there already"),
                Err(why) => panic!("the file: {why:?}"),
            };
            short(at, "a file gets one more name", |at, n| {
                let name = long(4 * MANY + n);
                let target = Target {
                    folder: &to,
                    name: Name::new(name.as_bytes()).expect("a name"),
                    there: IfThere::Refuse,
                    stamps: Stamps::default(),
                };
                let done = file.link(at, by, target, until, &mut |_, _| Ok(()));
                done.expect("the name is free")
            });
            drop(file);
            let one = makes_called(at, &from, "with attributes");
            let puts = |at: &mut At<'_, Top>, n| {
                let name = long(n);
                let new = NewAttribute {
                    name: AttributeName::new(name.as_bytes()).expect("a name"),
                    value: &mut Some(Bytes::new(at, b"1").expect("there is memory")),
                    when: PutIf::Always,
                };
                let looks = &mut |_: &mut At<'_, _>, _: Seen<'_>| Ok(Change::default());
                let done = one.put_attribute(at, by, new, until, looks);
                done.expect("there is room")
            };
            (0..MANY).for_each(|n| puts(at, n));
            short(at, "a new attribute", |at, n| puts(at, MANY + n));
            short(at, "another value", |at, n| puts(at, far(n)));
            short(at, "a look at an attribute", |at, n| {
                let name = long(far(n));
                let name = AttributeName::new(name.as_bytes()).expect("a name");
                let found = one.attribute(at, by, name, until, &mut |_, _| Ok(()));
                assert!(found.expect("it may").is_some(), "it's there")
            });
            short(at, "a part of a list of attributes", |at, _| {
                let mut heard = 0;
                let end = one.attributes(at, by, None, until, &mut |_, _| {
                    heard += 1;
                    match heard {
                        100 => ControlFlow::Break(()),
                        _ => ControlFlow::Continue(()),
                    }
                });
                end.expect("it's there");
            });
            short(at, "an attribute goes", |at, n| {
                let name = long(far(n) + 1);
                let name = AttributeName::new(name.as_bytes()).expect("a name");
                let looks = &mut |_: &mut At<'_, _>, _: Seen<'_>| Ok(Change::default());
                let gone = one.take_attribute(at, by, name, until, looks);
                gone.expect("it's there")
            });
            let what = (Name::new(b"with attributes").ok(), Stamps::default());
            let gone = from.remove(at, by, what, until, &mut |_, _| Ok(()));
            gone.expect("it's there");
            own_errands(&mut at.lend());
            drop(one);
            let (_, steps) = Fake::longest_hold(|| {
                own_errands(&mut at.lend());
                finishes::<Fake>(&mut at.lend());
                own_errands(&mut at.lend())
            });
            println!("the longest hold of the end of all attributes: {steps} steps");
            assert!(steps > 0, "they have gone");
            assert!(
                steps <= STEPS_IN_ONE_HOLD.into(),
                "too many steps in one hold: {steps}"
            );
            short(at, "a folder goes", |at, n| {
                let name = long(far(n) + 5);
                let what = (Name::new(name.as_bytes()).ok(), Stamps::default());
                let done = from.remove(at, by, what, until, &mut |_, _| Ok(()));
                done.expect("it's there and empty")
            });
            let mut after = Mark::default();
            short(at, "a part of a list", |at, _| {
                let end = to.list(at, by, after, until, |_, one| {
                    after = one.mark;
                    ControlFlow::Break(())
                });
                end.expect("it's there");
            });
            drop((from, to, deep, root));
            short(at, "a part of its end", |at, _| {
                own_errands(&mut at.lend());
                finishes::<Fake>(&mut at.lend())
            })
        });
    }
}
