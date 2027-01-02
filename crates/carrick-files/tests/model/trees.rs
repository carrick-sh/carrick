//! Names of one tree in memory, and what several CPUs do with them at once. A hold goes over one entry or one folder here. So something can come between
//! any two of them.
use super::attributes::Counts;
use super::names::{
    Aim, Another, Begins, Called, Few, File, Files, Full, Gets, Inside, Left, Moves, Names, Opened,
    Shares, Was,
};
use super::wrong;
use carrick_files::{
    AttributeName, Change, ChangeEnd, FileEnd, FileNr, IfThere, Kind, Mark, MayGetAName, NewTimes,
    Note, OwnerBytes, PutIf, Refused, Seen, Stamps, TreeId, WallTime, WasRead, Whose,
};
use carrick_kernel::model::{
    machine::{beside, join_all, nothing_is_left, start},
    platform::{Loom, World, top, whole},
};
use carrick_mem::{Bytes, Pool, Pooled, Purse, Ref, Tally, as_dyn};
use carrick_sync::{At, Drain, Ended, TreeL};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

carrick_kernel::scenarios! {
    two_folders_move_into_each_other = two_folders_move_into_each_other::<SHIPS>, None, None;
    whoever_waits_to_move_a_folder_is_killed = whoever_waits_to_move_a_folder_is_killed::<SHIPS>, Some(2), Some(2);
    whoever_climbs_is_killed = whoever_climbs_is_killed::<SHIPS>, None, None;
    the_name_is_another_folder_by_then = the_name_is_another_folder_by_then::<SHIPS>, None, Some(3);
    a_move_beside_whoever_looks = a_move_beside_whoever_looks::<SHIPS>, None, None;
    a_list_beside_a_replaced_name = a_list_beside_a_replaced_name::<SHIPS>, None, None;
    a_list_that_renames_what_it_gets = a_list_that_renames_what_it_gets::<SHIPS>, None, None;
    a_file_moves_into_a_folder_that_goes = a_file_moves_into_a_folder_that_goes::<SHIPS>, None, None;
    a_folder_moves_into_one_that_goes = a_folder_moves_into_one_that_goes::<SHIPS>, None, Some(3);
    one_more_name_beside_a_remove = one_more_name_beside_a_remove::<SHIPS>, None, None;
    two_first_names_at_once = two_first_names_at_once::<SHIPS>, Some(3), Some(3);
    an_open_beside_a_remove = an_open_beside_a_remove::<SHIPS>, None, None;
    open_it_or_make_it = open_it_or_make_it::<SHIPS>, None, Some(3);
    an_open_file_goes_wherever_it_is = an_open_file_goes_wherever_it_is::<SHIPS>, None, None;
    a_tree_ends_in_parts = a_tree_ends_in_parts::<SHIPS>, None, None;
    a_read_beside_a_write = a_read_beside_a_write::<SHIPS>, None, None;
    a_read_beside_a_time_by_hand = a_read_beside_a_time_by_hand::<SHIPS>, None, None;
    two_set_the_same_attribute = two_set_the_same_attribute::<SHIPS>, Some(3), Some(3);
    two_set_the_first_attribute = two_set_the_first_attribute::<SHIPS>, Some(3), Some(3);
    a_reader_beside_another_value = a_reader_beside_another_value::<SHIPS>, None, None;
}

/// Each hold is as short as can be, so that others come in between.
const ONE: Few = Few {
    climbs: 1,
    lists: 1,
    ends: 1,
};
/// A name of one letter.
type Name = char;
impl Called for Name {
    type Asked<'a> = Name;
    fn asked(&self) -> Name {
        *self
    }
    fn against(&self, asked: Name) -> std::cmp::Ordering {
        asked.cmp(self)
    }
}
type Place = (FileNr, Name);
/// Why something hasn't happened. Any other reason is an error here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum No {
    NotThere,
    FolderHasGone,
    HasNames,
    IntoItself,
    Refused,
    Killed,
}
impl From<ChangeEnd> for No {
    fn from(why: ChangeEnd) -> No {
        match why {
            ChangeEnd::Missing => No::NotThere,
            ChangeEnd::FolderGone => No::FolderHasGone,
            ChangeEnd::NotEmpty => No::HasNames,
            ChangeEnd::IntoItself => No::IntoItself,
            ChangeEnd::Refused(Refused) => No::Refused,
            ChangeEnd::File(FileEnd::Ended(Ended::Killed(_))) => No::Killed,
            ChangeEnd::File(_)
            | ChangeEnd::ReadOnly
            | ChangeEnd::Taken
            | ChangeEnd::NoFolder
            | ChangeEnd::OtherTree
            | ChangeEnd::NotThisKind
            | ChangeEnd::TooLarge
            | ChangeEnd::NoRoom => panic!("nobody expects this: {why:?}"),
        }
    }
}
type Did = Result<(), No>;
type Node<const SHIPS: bool> = Opened<Loom<SHIPS>>;
const NEW: Begins = Begins {
    kind: Kind::Folder,
    runnable: false,
    owner: OwnerBytes::ZERO,
    stamps: STAMPS,
};
const STAMPS: Stamps = {
    const NONE: carrick_files::NewTimes = carrick_files::NewTimes {
        made: None,
        read: None,
        written: None,
        changed: None,
    };
    Stamps {
        folder: NONE,
        node: NONE,
    }
};
const WE: Whose = Whose::First;
/// Nobody counts anything here.
fn no_shares<const SHIPS: bool>() -> Result<Shares<Loom<SHIPS>>, Full> {
    Ok(Shares {
        file: None,
        name: None,
    })
}
/// What this thread has let go ends, also what ends in parts.
fn drains<const SHIPS: bool>() {
    carrick_kernel::finishes::<Loom<SHIPS>>(&mut top().lend())
}
fn may(_: &mut At<'_, TreeL>, _: Seen<'_>) -> Result<(), Refused> {
    Ok(())
}
/// That somebody has a file open.
struct IsOpen;
impl Note for IsOpen {}
impl Pooled for IsOpen {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// A tree, and a thread for each CPU that has to wait for a turn.
struct Tree<const SHIPS: bool> {
    names: &'static Names<Name, Loom<SHIPS>>,
    root: FileNr,
    world: Arc<World<SHIPS>>,
}
impl<const SHIPS: bool> Clone for Tree<SHIPS> {
    fn clone(&self) -> Self {
        let world = self.world.clone();
        Tree { world, ..*self }
    }
}
impl<const SHIPS: bool> Tree<SHIPS> {
    /// When all CPUs have stopped, it is as a tree should be. `does` says how many names there are then. After its end nothing is left.
    fn with(does: impl FnOnce(&Self) -> usize) {
        let tree = Self::starts();
        let names = does(&tree);
        join_all::<SHIPS>();
        assert_eq!(tree.names.check(&mut top()), Ok(names));
        tree.goes();
        nothing_is_left::<SHIPS>()
    }
    fn starts() -> Self {
        let world = World::new();
        start::<SHIPS>(|_, _| Ok(()));
        let files: &'static Files<Loom<SHIPS>> = Box::leak(Box::new(Files::new()));
        let new = Names::new(&mut top(), TreeId::new(9000), files, ONE, (NEW, WE));
        let (names, root) = new.expect("there is memory");
        let root = root.nr;
        let names = Box::leak(Box::new(names));
        Tree { names, root, world }
    }
    /// It ends. The number is that of the folders which the largest part of that has taken.
    fn goes(&self) -> usize {
        let mut most = 0;
        loop {
            let (left, folders) = self.names.ends_a_little(&mut top());
            drains::<SHIPS>();
            most = most.max(folders);
            if left == Left::Nothing {
                return most;
            }
        }
    }
    fn makes(&self, place: Place, kind: Kind) -> Result<(Was, Node<SHIPS>), No> {
        let new = (Begins { kind, ..NEW }, WE, Inside::Nothing);
        let made = self
            .names
            .make(&mut top(), place, new, &no_shares, &mut may);
        drains::<SHIPS>();
        Ok(made?)
    }
    /// Before the others begin.
    fn has(&self, folder: FileNr, name: Name, kind: Kind) -> FileNr {
        let (was, node) = self.makes((folder, name), kind).expect("there is room");
        assert_eq!(was, Was::Made);
        node.file.nr
    }
    fn has_a_folder(&self, folder: FileNr, name: Name) -> FileNr {
        self.has(folder, name, Kind::Folder)
    }
    fn has_a_file(&self, folder: FileNr, name: Name) -> FileNr {
        self.has(folder, name, Kind::File)
    }
    fn finds(&self, folder: FileNr, name: Name) -> Option<FileNr> {
        let node = self.names.open(&mut top(), folder, name);
        let nr = node.map(|node| node.file.nr);
        drains::<SHIPS>();
        nr
    }
    fn renames(&self, who: usize, (folder, name): Place, to: Place) -> Did {
        let me = self.world.me(who);
        let what = Moves {
            from: Aim::Name(folder, name),
            folder: to.0,
            name: to.1,
            there: IfThere::Replace,
            stamps: STAMPS,
            whose: WE,
        };
        let until = Default::default();
        let done =
            (self.names).rename(&mut top(), &me, (&what, &|_| Ok(())), until, &mut |_, _| {
                Ok(())
            });
        drains::<SHIPS>();
        Ok(done?)
    }
    fn removes(&self, (folder, name): Place) -> Did {
        let what = Aim::Name(folder, name);
        let done = (self.names).remove(&mut top(), what, (STAMPS, WE), &mut may);
        drains::<SHIPS>();
        Ok(done?)
    }
    /// One more name in the root.
    fn links(&self, file: &Ref<File<Loom<SHIPS>>>, name: Name) -> Result<(), ChangeEnd> {
        let what = Another {
            file: file.clone(),
            folder: self.root,
            name,
            stamps: STAMPS,
            whose: WE,
        };
        let room = &|gets| match gets {
            Gets::ItsFirst | Gets::OneMore => Ok(None),
        };
        let done = (self.names).link(&mut top(), what, room, &mut |_, _| Ok(()));
        drains::<SHIPS>();
        done
    }
    /// The next name behind a mark.
    fn next(&self, folder: FileNr, behind: Mark) -> Option<(Name, Mark)> {
        let mut next = None;
        let each = &mut |_: &mut At<'_, TreeL>, one: super::names::Lists<'_, _, _>| {
            next = Some((*one.name, one.mark))
        };
        let end = self.names.list(&mut top(), folder, behind, each);
        assert!(end.is_ok(), "the folder is there");
        next
    }
    /// All names that a list of this folder has, one hold for each.
    fn lists(&self, folder: FileNr) -> Vec<(Name, FileNr)> {
        let (mut all, mut behind) = (Vec::new(), Mark::FIRST);
        loop {
            let each = &mut |_: &mut At<'_, TreeL>, one: super::names::Lists<'_, _, _>| {
                all.push((*one.name, one.file.nr))
            };
            match self.names.list(&mut top(), folder, behind, each) {
                Ok(Some(next)) => behind = next,
                Ok(None) => return all,
                Err(why) => panic!("the folder is there: {why:?}"),
            }
        }
    }
}
/// What another CPU has said, once it has stopped.
fn on_another_cpu<const SHIPS: bool, T: 'static>(
    tree: &Tree<SHIPS>,
    does: impl FnOnce(&Tree<SHIPS>) -> T + 'static,
) -> Arc<Mutex<Option<T>>> {
    let said = Arc::new(Mutex::new(None));
    let (tree, says) = (tree.clone(), said.clone());
    beside::<SHIPS>(move || {
        let what = does(&tree);
        *says.lock().unwrap() = Some(what)
    });
    said
}

/// `a` moves into `b`, and `b` into `a`. One of them does, and the other one hears that it would be below itself.
fn two_folders_move_into_each_other<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let top = tree.root;
        let [a, b] = ['a', 'b'].map(|name| tree.has_a_folder(top, name));
        let other = on_another_cpu(tree, move |tree| tree.renames(1, (top, 'b'), (a, 'b')));
        let one = tree.renames(0, (top, 'a'), (b, 'a'));
        join_all::<SHIPS>();
        let other = other.lock().unwrap().take();
        // First of all, because it says more than what they have heard.
        assert_eq!(
            tree.names
                .check(&mut carrick_kernel::model::platform::top()),
            Ok(2)
        );
        let both = (one, other.expect("it has stopped"));
        let one_does = matches!(
            both,
            (Ok(()), Err(No::IntoItself)) | (Err(No::IntoItself), Ok(()))
        );
        assert!(one_does, "what both hear: {both:?}");
        2
    })
}
/// `a` moves into `b`, and `b` into `a`, as above. Whoever moves `b` is killed, perhaps as they wait for the turn. Then `b` stays, or it has moved before that.
/// Nobody keeps the turn: the next one gets it.
fn whoever_waits_to_move_a_folder_is_killed<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let top = tree.root;
        let [a, b, _] = ['a', 'b', 'c'].map(|name| tree.has_a_folder(top, name));
        let second = on_another_cpu(tree, move |tree| tree.renames(1, (top, 'b'), (a, 'b')));
        let _third = on_another_cpu(tree, move |tree| {
            tree.world.word[1].kill(&mut carrick_kernel::model::platform::top())
        });
        let first = tree.renames(0, (top, 'a'), (b, 'a'));
        join_all::<SHIPS>();
        // First of all, because it says more than what they have heard.
        assert_eq!(
            tree.names
                .check(&mut carrick_kernel::model::platform::top()),
            Ok(3)
        );
        let third = tree.renames(2, (top, 'c'), (top, 'x'));
        assert_eq!(third, Ok(()), "the next one gets the turn");
        let second = second.lock().unwrap().take();
        let both = (first, second.expect("it has stopped"));
        let is_right = matches!(
            both,
            (Ok(()), Err(No::IntoItself | No::Killed)) | (Err(No::IntoItself), Ok(()))
        );
        assert!(is_right, "what both hear: {both:?}");
        let moved = [tree.finds(b, 'a'), tree.finds(a, 'b')].map(|it| it.is_some());
        assert_eq!(
            moved,
            [both.0.is_ok(), both.1.is_ok()],
            "what has moved is not what they hear"
        );
        3
    })
}
/// `g` moves into `d/e`, which takes a hold for each folder up to the top. Whoever does that is killed meanwhile. `g` is in one place, and they hear in which.
/// The one who kills wants the turn too, and gets it.
fn whoever_climbs_is_killed<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let top = tree.root;
        let d = tree.has_a_folder(top, 'd');
        let e = tree.has_a_folder(d, 'e');
        let g = tree.has_a_folder(top, 'g');
        let other = on_another_cpu(tree, move |tree| {
            tree.world.word[0].kill(&mut carrick_kernel::model::platform::top());
            tree.renames(1, (top, 'd'), (top, 'x'))
        });
        let moved = tree.renames(0, (top, 'g'), (e, 'g'));
        join_all::<SHIPS>();
        let other = other.lock().unwrap().take();
        assert_eq!(other, Some(Ok(())), "the next one gets the turn");
        let now = [tree.finds(top, 'g'), tree.finds(e, 'g')];
        let right = match moved {
            Ok(()) => [None, Some(g)],
            Err(No::Killed) => [Some(g), None],
            Err(_) => panic!("what they hear: {moved:?}"),
        };
        assert_eq!(now, right, "what has moved is not what they hear");
        3
    })
}
/// `x` moves into `z/i`. Before that, or in between, `z` gets the name `x`, in the place of the empty folder that had it. That is a rename inside of one
/// folder, and nothing but the turn keeps `z` out of itself.
fn the_name_is_another_folder_by_then<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let top = tree.root;
        let [_, z] = ['x', 'z'].map(|name| tree.has_a_folder(top, name));
        let inside = tree.has_a_folder(z, 'i');
        let _other = on_another_cpu(tree, move |tree| {
            assert_eq!(tree.renames(1, (top, 'z'), (top, 'x')), Ok(()))
        });
        match tree.renames(0, (top, 'x'), (inside, 'x')) {
            Ok(()) if wrong!(ARenameInsideTakesNoTurn) => 0,
            Ok(()) => 3,
            Err(No::IntoItself) => 2,
            other => panic!("what the first one hears: {other:?}"),
        }
    })
}
/// A file goes from `a` to `b`. Somebody looks for it in `a`, and then in `b`. Somebody else lists both, in the same order. Each finds it.
fn a_move_beside_whoever_looks<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let top = tree.root;
        let [a, b] = ['a', 'b'].map(|name| tree.has_a_folder(top, name));
        let file = tree.has_a_file(a, 'f');
        let _one = on_another_cpu(tree, move |tree| {
            let found = tree.finds(a, 'f').or_else(|| tree.finds(b, 'f'));
            assert_eq!(found, Some(file), "it is in neither folder")
        });
        let _two = on_another_cpu(tree, move |tree| {
            let mut found = tree.lists(a);
            found.append(&mut tree.lists(b));
            assert!(found.contains(&('f', file)), "it is in neither folder")
        });
        assert_eq!(tree.renames(0, (a, 'f'), (b, 'f')), Ok(()));
        3
    })
}
/// Three files are there. Somebody lists them, and meanwhile the first one gets the second one's name, as a program does that writes a file anew. That name and
/// the third one are there all the time, so each comes once.
fn a_list_beside_a_replaced_name<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let top = tree.root;
        let [first, second, _] = ['1', '2', '3'].map(|name| tree.has_a_file(top, name));
        let _other = on_another_cpu(tree, move |tree| {
            let all = tree.lists(top);
            let often = |name| all.iter().filter(|(its, _)| *its == name).count();
            assert_eq!(
                [often('2'), often('3')],
                [1, 1],
                "how often a name comes: {all:?}"
            );
            assert!(often('1') <= 1, "an old name comes twice: {all:?}");
            let its =
                |&(name, file): &(Name, FileNr)| name != '2' || [first, second].contains(&file);
            assert!(all.iter().all(its), "whose name it is: {all:?}")
        });
        assert_eq!(tree.renames(0, (top, '1'), (top, '2')), Ok(()));
        2
    })
}
/// Somebody lists a folder with two files, and gives each one that comes another name. Meanwhile a third one is made. The list has the two, perhaps the third
/// one, and never a name that it has given itself.
fn a_list_that_renames_what_it_gets<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let top = tree.root;
        for name in ['1', '2'] {
            tree.has_a_file(top, name);
        }
        let _other = on_another_cpu(tree, move |tree| {
            let last = (tree.names).last_mark(&mut carrick_kernel::model::platform::top(), top);
            let last = last.expect("the folder is there");
            let (mut got, mut behind) = (Vec::new(), Mark::FIRST);
            while let Some((name, mark)) = tree.next(top, behind).filter(|(_, mark)| *mark <= last)
            {
                let new = match name {
                    '1' => 'a',
                    '2' => 'b',
                    '3' => 'c',
                    _ => panic!("a list has a name that it has given itself: {name}"),
                };
                assert_eq!(tree.renames(1, (top, name), (top, new)), Ok(()));
                got.push(name);
                behind = mark
            }
            assert!(got.starts_with(&['1', '2']), "what was there: {got:?}")
        });
        tree.has_a_file(top, '3');
        3
    })
}
/// A file moves into `d`, and somebody removes `d`. Only one of them can.
fn a_file_moves_into_a_folder_that_goes<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let top = tree.root;
        let d = tree.has_a_folder(top, 'd');
        tree.has_a_file(top, 'f');
        let other = on_another_cpu(tree, move |tree| tree.removes((top, 'd')));
        let moved = tree.renames(0, (top, 'f'), (d, 'f'));
        join_all::<SHIPS>();
        let removed = other.lock().unwrap().take().expect("it has stopped");
        let names = match (moved, removed) {
            (Ok(()), Err(No::HasNames)) => 2,
            (Err(No::FolderHasGone), Ok(())) => 1,
            _ => 0,
        };
        assert!(
            names > 0 || is_planted(),
            "what both hear: {moved:?}, {removed:?}"
        );
        names
    })
}
/// `g` moves into `d/e`. That takes the turn, and a hold for each folder up to the top. Meanwhile somebody removes `e`, and then `d`.
fn a_folder_moves_into_one_that_goes<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let top = tree.root;
        let d = tree.has_a_folder(top, 'd');
        let e = tree.has_a_folder(d, 'e');
        tree.has_a_folder(top, 'g');
        let other = on_another_cpu(tree, move |tree| {
            [(d, 'e'), (top, 'd')].map(|place| tree.removes(place))
        });
        let moved = tree.renames(0, (top, 'g'), (e, 'g'));
        join_all::<SHIPS>();
        let removed = other.lock().unwrap().take().expect("it has stopped");
        let names = match (moved, removed) {
            (Ok(()), [Err(No::HasNames), Err(No::HasNames)]) => 3,
            (Err(No::FolderHasGone), [Ok(()), Ok(())]) => 1,
            _ => 0,
        };
        assert!(
            names > 0 || is_planted(),
            "what both hear: {moved:?}, {removed:?}"
        );
        names
    })
}
/// A file gets one more name, and somebody removes its only one. Either it had two meanwhile, or it has gone and gets none.
fn one_more_name_beside_a_remove<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let (top, old) = (tree.root, (tree.root, 'f'));
        let (_, node) = tree.makes(old, Kind::File).expect("there is room");
        let its = node.file.clone();
        let other = on_another_cpu(tree, move |tree| {
            assert_eq!(tree.removes(old), Ok(()));
            let links = its.attr(
                &mut carrick_kernel::model::platform::top(),
                tree.names.id,
                WE,
            );
            drop(its);
            drains::<SHIPS>();
            links.links
        });
        let linked = tree.links(&node.file, 'g');
        let at = &mut carrick_kernel::model::platform::top();
        join_all::<SHIPS>();
        let without_it = other.lock().unwrap().take().expect("it has stopped");
        let links = node.file.attr(at, tree.names.id, WE).links;
        drop(node);
        drains::<SHIPS>();
        let names = tree.lists(top).len();
        let is_right = matches!(
            (&linked, without_it, links, names),
            (Ok(()), 1, 1, 1) | (Err(ChangeEnd::Missing), 0, 0, 0)
        );
        assert!(
            is_right,
            "a file without a name gets one: {linked:?}, {without_it} and then {links} links, {names} names"
        );
        names
    })
}
/// Two give a file without a name its first one, and one of them removes theirs again. Each lets go of the file at its end. Either it still has the other
/// name, or its last one has gone, and then it never gets one more.
fn two_first_names_at_once<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let at = &mut carrick_kernel::model::platform::top();
        // The folder is only for the look.
        let folder = tree.makes((tree.root, 'd'), Kind::Folder);
        let (_, folder) = folder.expect("there is room");
        let new = Begins {
            kind: Kind::File,
            ..NEW
        };
        let new = ((new, MayGetAName::Yes), WE, Inside::Nothing);
        let node = (tree.names).make_nameless(at, &folder.file, new, &no_shares, &mut may);
        let node = node.expect("there is room");
        drop(folder);
        assert_eq!(tree.removes((tree.root, 'd')), Ok(()));
        let its = node.file.clone();
        let other = on_another_cpu(tree, move |tree| {
            let first = tree.links(&its, 'g');
            if first.is_ok() {
                assert_eq!(tree.removes((tree.root, 'g')), Ok(()));
            }
            let at = &mut carrick_kernel::model::platform::top();
            let links = its.attr(at, tree.names.id, WE).links;
            drop(its);
            drains::<SHIPS>();
            (first, links)
        });
        let linked = tree.links(&node.file, 'h');
        drop(node);
        drains::<SHIPS>();
        join_all::<SHIPS>();
        let (first, then) = other.lock().unwrap().take().expect("it has stopped");
        assert!(first.is_ok(), "nobody takes its names away: {first:?}");
        let names = tree.lists(tree.root).len();
        let is_right = matches!(
            (&linked, then, names),
            (Ok(()), 1, 1) | (Err(ChangeEnd::Missing), 0, 0)
        );
        assert!(
            is_right,
            "its last name has gone, and it gets one more: {linked:?}, {then} links and then {names} names"
        );
        names
    })
}
/// The tree's own check says more than what they have heard.
fn is_planted() -> bool {
    wrong!(ARemovedFolderTakesAName)
}
/// A personality lets nobody remove a file that is open, and notes in the hold of an open that it is. So a file either goes before somebody opens it, or it
/// stays.
fn an_open_beside_a_remove<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let place = Aim::Name(tree.root, 'f');
        tree.has_a_file(tree.root, 'f');
        let notes: &'static Pool<IsOpen> = Box::leak(Box::new(Pool::new::<Loom<SHIPS>>()));
        let note = Ref::new(&mut top(), notes, IsOpen).expect("there is memory");
        let other = on_another_cpu(tree, move |tree| {
            let mut note = Some(as_dyn!(note, dyn Note));
            let opens = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                *seen
                    .node
                    .expect("it's there")
                    .notes
                    .expect("it takes them")
                    .of(WE) = note.take();
                Ok(())
            };
            // The root is only for a question about the root.
            let root = tree.names.open(&mut top(), tree.root, 'f');
            let Some(any) = root else {
                return Err(No::NotThere);
            };
            let is_open = tree.names.ask(&mut top(), (place, &any.file), WE, opens);
            let is_open = is_open.map(drop);
            drop((note, any));
            drains::<SHIPS>();
            Ok(is_open?)
        });
        let looks = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
            let notes = seen.node.expect("it's there").notes;
            if notes.expect("it takes them").of(WE).is_some() {
                Err(Refused)
            } else {
                Ok(())
            }
        };
        let removed = tree.names.remove(&mut top(), place, (STAMPS, WE), looks);
        let removed = removed.map_err(No::from);
        drains::<SHIPS>();
        join_all::<SHIPS>();
        let opened = other.lock().unwrap().take().expect("it has stopped");
        match (opened, removed) {
            (Ok(()), Err(No::Refused)) => 1,
            (Err(No::NotThere), Ok(())) => 0,
            (Ok(()), Ok(())) => panic!("a file goes that somebody has opened"),
            both => panic!("what both hear: {both:?}"),
        }
    })
}
/// Somebody opens a file or makes it, and somebody else removes it. The first one always has a file.
fn open_it_or_make_it<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let place = (tree.root, 'f');
        let old = tree.has_a_file(tree.root, 'f');
        let _other = on_another_cpu(tree, move |tree| {
            assert_eq!(tree.removes(place), Ok(()), "somebody has it all the time")
        });
        let got = tree.makes(place, Kind::File);
        let (was, node) = got.unwrap_or_else(|why| panic!("it's neither opened nor made: {why:?}"));
        assert_eq!(was == Was::There, node.file.nr == old, "which file it is");
        drop(node);
        drains::<SHIPS>();
        join_all::<SHIPS>();
        // It may have been made before the other one came, or after that.
        usize::from(tree.finds(tree.root, 'f').is_some())
    })
}
/// Somebody has opened `a/f`, and removes it by that. Meanwhile it gets another name in another folder. It goes, wherever it is.
fn an_open_file_goes_wherever_it_is<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let top = tree.root;
        let [a, b] = ['a', 'b'].map(|name| tree.has_a_folder(top, name));
        let (_, node) = tree.makes((a, 'f'), Kind::File).expect("there is room");
        let _other = on_another_cpu(tree, move |tree| {
            let moved = tree.renames(1, (a, 'f'), (b, 'g'));
            assert!(matches!(moved, Ok(()) | Err(No::NotThere)), "{moved:?}")
        });
        let goes = || {
            let what = Aim::Entry(node.entry);
            let gone = (tree.names).remove(
                &mut carrick_kernel::model::platform::top(),
                what,
                (STAMPS, WE),
                &mut may,
            );
            drains::<SHIPS>();
            gone.map_err(No::from)
        };
        let (gone, again) = (goes(), goes());
        join_all::<SHIPS>();
        let left = [tree.finds(a, 'f'), tree.finds(b, 'g')];
        assert_eq!(left, [None, None], "it's still there: {gone:?}");
        assert_eq!((gone, again), (Ok(()), Err(No::NotThere)), "it goes once");
        drop(node);
        drains::<SHIPS>();
        2
    })
}
/// A tree of folders in each other ends, and each part of that takes one folder. A file of it is open meanwhile, and goes with its last user.
fn a_tree_ends_in_parts<const SHIPS: bool>() {
    let tree = Tree::<SHIPS>::starts();
    let a = tree.has_a_folder(tree.root, 'a');
    let b = tree.has_a_folder(a, 'b');
    let c = tree.has_a_folder(b, 'c');
    let (_, node) = tree.makes((c, 'f'), Kind::File).expect("there is room");
    beside::<SHIPS>(move || {
        drop(node);
        drains::<SHIPS>()
    });
    assert_eq!(tree.goes(), 1, "how many folders go in one part");
    join_all::<SHIPS>();
    nothing_is_left::<SHIPS>()
}

/// A file that was read and written then, and what somebody does with it on another CPU meanwhile.
fn read_beside<const SHIPS: bool>(
    (read, written): (i64, i64),
    reads_at: i64,
    does: impl FnOnce(&File<Loom<SHIPS>>),
    then: impl FnOnce(&File<Loom<SHIPS>>),
) {
    Tree::<SHIPS>::with(|tree| {
        let (_, node) = tree
            .makes((tree.root, 'f'), Kind::File)
            .expect("there is room");
        node.file.stamps(&mut top(), both_at(Some(read), written));
        let file = node.file.clone();
        beside::<SHIPS>(move || {
            reads(&file, reads_at);
            drop(file);
            drains::<SHIPS>()
        });
        does(&node.file);
        join_all::<SHIPS>();
        then(&node.file);
        drop(node);
        drains::<SHIPS>();
        1
    })
}
fn both_at(read: Option<i64>, written: i64) -> NewTimes {
    NewTimes {
        read: read.map(WallTime),
        written: Some(WallTime(written)),
        ..NewTimes::default()
    }
}
/// A time of reading holds for five nanoseconds.
fn reads<const SHIPS: bool>(file: &File<Loom<SHIPS>>, at: i64) {
    let (now, holds) = (&|| WallTime(at), Duration::from_nanos(5));
    file.was_read(&mut top(), &WasRead { now, holds })
}
fn last_read<const SHIPS: bool>(file: &File<Loom<SHIPS>>) -> i64 {
    let attr = file.attr(&mut top(), TreeId::new(9000), WE);
    attr.times.read.0
}
/// Somebody reads a file while it is written to. Whoever reads it once both are done moves the time, because the last read was before the write.
fn a_read_beside_a_write<const SHIPS: bool>() {
    let writes = |file: &File<Loom<SHIPS>>| file.stamps(&mut top(), both_at(None, 10));
    read_beside::<SHIPS>((2, 1), 9, writes, |file| {
        reads(file, 11);
        assert_eq!(last_read(file), 11, "a read after the write")
    })
}
/// Somebody reads a file while somebody else sets that time by hand, to one in the future. That one stays.
fn a_read_beside_a_time_by_hand<const SHIPS: bool>() {
    let sets = |file: &File<Loom<SHIPS>>| file.stamps(&mut top(), both_at(Some(100), 2));
    read_beside::<SHIPS>((1, 2), 9, sets, |file| {
        assert_eq!(last_read(file), 100, "the time that was set by hand")
    })
}
/// A file and whose memory its attributes count for.
struct WithAttributes<const SHIPS: bool> {
    file: Ref<super::names::File<Loom<SHIPS>>>,
    purse: Ref<Purse<Loom<SHIPS>>>,
}
impl<const SHIPS: bool> Clone for WithAttributes<SHIPS> {
    fn clone(&self) -> Self {
        WithAttributes {
            file: self.file.clone(),
            purse: self.purse.clone(),
        }
    }
}
fn called(name: &[u8]) -> AttributeName<'_> {
    AttributeName::new(name).expect("a name")
}
impl<const SHIPS: bool> WithAttributes<SHIPS> {
    fn new(tree: &Tree<SHIPS>) -> Self {
        let (_, node) = tree
            .makes((tree.root, 'f'), Kind::File)
            .expect("there is room");
        let file = node.file.clone();
        drop(node);
        let pool: &'static Pool<Purse<Loom<SHIPS>>> =
            Box::leak(Box::new(Pool::new::<Loom<SHIPS>>()));
        let by = Tally::new(&mut top()).expect("there is memory");
        let purse = Ref::new(&mut top(), pool, Purse::new(by)).expect("there is memory");
        WithAttributes { file, purse }
    }
    /// True if it did, and false if the name was taken.
    fn sets(&self, tree: &Tree<SHIPS>, name: &[u8], value: &[u8], when: PutIf) -> bool {
        let value = Bytes::new(&mut top(), value).expect("there is memory");
        let counts = Counts {
            purse: &self.purse,
            most: usize::MAX,
        };
        let (of, new) = (
            ((super::names::NO_ENTRY, &*self.file), WE),
            (called(name), value, when),
        );
        let look = &mut |_: &mut At<'_, TreeL>, _: Seen<'_>| Ok(Change::default());
        let done = (tree.names).puts_attribute(&mut top(), of, new, &counts, look);
        drains::<SHIPS>();
        match done {
            Ok(()) => true,
            Err(ChangeEnd::Taken) => false,
            Err(why) => panic!("nobody expects this: {why:?}"),
        }
    }
    fn gets(&self, tree: &Tree<SHIPS>, name: &[u8]) -> Option<Vec<u8>> {
        let of = ((super::names::NO_ENTRY, &*self.file), WE);
        let found = tree
            .names
            .attribute(&mut top(), of, called(name), &mut may)
            .expect("it may");
        // Somebody may take it away here, and what this one has stays as it is.
        let is = found.as_ref().map(|it| it.bytes.to_vec());
        drop(found);
        drains::<SHIPS>();
        is
    }
}
/// Both want to be the first to set it. One of them is, and the other one hears that it's there. Nothing of the other one's stays.
fn two_set_the_same_attribute<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let its = WithAttributes::new(tree);
        let other = {
            let its = its.clone();
            on_another_cpu(tree, move |tree| its.sets(tree, b"a", b"2", PutIf::Free))
        };
        let one = its.sets(tree, b"a", b"1", PutIf::Free);
        join_all::<SHIPS>();
        let other = other.lock().unwrap().take().expect("it has stopped");
        assert!(one != other, "both have set it, or nobody: {one} {other}");
        let wins: &[u8] = if one { b"1" } else { b"2" };
        let is = its.gets(tree, b"a");
        assert_eq!(is.as_deref(), Some(wins), "whose value it is");
        drop(its);
        1
    })
}
/// A file has none yet, and two set one each. Both make the file's record of them, and neither takes the place of the other.
fn two_set_the_first_attribute<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let its = WithAttributes::new(tree);
        let _other = {
            let its = its.clone();
            on_another_cpu(tree, move |tree| its.sets(tree, b"b", b"2", PutIf::Always))
        };
        its.sets(tree, b"a", b"1", PutIf::Always);
        join_all::<SHIPS>();
        let both = [&b"a"[..], b"b"].map(|name| its.gets(tree, name));
        let both = both.map(|it| it.is_some());
        assert_eq!(both, [true; 2], "both have set one");
        drop(its);
        1
    })
}
/// Somebody reads a value while it gets another one, and then goes. They have all of one value, or none.
fn a_reader_beside_another_value<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let its = WithAttributes::new(tree);
        its.sets(tree, b"a", b"11", PutIf::Always);
        let _other = {
            let its = its.clone();
            on_another_cpu(tree, move |tree| {
                its.sets(tree, b"a", b"222", PutIf::Always);
                let of = ((super::names::NO_ENTRY, &*its.file), WE);
                let look = &mut |_: &mut At<'_, TreeL>, _: Seen<'_>| Ok(Change::default());
                let gone = (tree.names).takes_attribute(&mut top(), of, called(b"a"), look);
                gone.expect("it's there");
                drains::<SHIPS>()
            })
        };
        let read = its.gets(tree, b"a");
        let is_one = [None, Some(&b"11"[..]), Some(b"222")].contains(&read.as_deref());
        assert!(is_one, "a reader has {read:?}");
        join_all::<SHIPS>();
        assert_eq!(its.gets(tree, b"a"), None, "it has gone");
        drop(its);
        1
    })
}
