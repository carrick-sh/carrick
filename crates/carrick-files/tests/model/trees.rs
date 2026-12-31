//! Names of one tree in memory, and what several CPUs do with them at once. A hold goes over one entry or one folder here. So something can come between
//! any two of them.
use super::names::{Few, File, FileNr, Kind, Mark, More, Names, No, Node, Place, Refused, Was};
use carrick_kernel::model::{
    machine::{beside, join_all, nothing_is_left, start},
    platform::{Loom, World, drain, top, whole},
};
use carrick_mem::Pool;
use std::sync::{Arc, Mutex};

carrick_kernel::scenarios! {
    two_folders_move_into_each_other = two_folders_move_into_each_other::<SHIPS>, None, None;
    the_name_is_another_folder_by_then = the_name_is_another_folder_by_then::<SHIPS>, None, Some(3);
    a_move_beside_whoever_looks = a_move_beside_whoever_looks::<SHIPS>, None, None;
    a_list_beside_a_replaced_name = a_list_beside_a_replaced_name::<SHIPS>, None, None;
    a_file_moves_into_a_folder_that_goes = a_file_moves_into_a_folder_that_goes::<SHIPS>, None, None;
    a_folder_moves_into_one_that_goes = a_folder_moves_into_one_that_goes::<SHIPS>, None, Some(3);
    an_open_beside_a_remove = an_open_beside_a_remove::<SHIPS>, None, None;
    open_it_or_make_it = open_it_or_make_it::<SHIPS>, None, Some(3);
    an_open_file_goes_wherever_it_is = an_open_file_goes_wherever_it_is::<SHIPS>, None, None;
    a_tree_ends_in_parts = a_tree_ends_in_parts::<SHIPS>, None, None;
}

/// Each hold is as short as can be, so that others come in between.
const ONE: Few = Few {
    climbs: 1,
    lists: 1,
    ends: 1,
};
/// A name of one letter.
type Name = char;
type At = Place<Name>;
type Did = Result<(), No>;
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
        assert_eq!(tree.names.check(&mut top(), tree.root), Ok(names));
        tree.goes();
        nothing_is_left::<SHIPS>()
    }
    fn starts() -> Self {
        let world = World::new();
        start::<SHIPS>(|_, _| Ok(()));
        let files: &'static Pool<File<_>> = Box::leak(Box::new(Pool::new::<Loom<SHIPS>>()));
        let (names, root) = Names::new(&mut top(), files, ONE).expect("there is memory");
        let names = Box::leak(Box::new(names));
        Tree { names, root, world }
    }
    /// It ends. The number is that of the folders which the largest part of that has taken.
    fn goes(&self) -> usize {
        let mut most = 0;
        loop {
            let (more, folders) = self.names.ends_a_little(&mut top());
            drain();
            most = most.max(folders);
            if more == More::No {
                return most;
            }
        }
    }
    fn makes(&self, place: At, kind: Kind) -> Result<(Was, Node<Loom<SHIPS>>), No> {
        let made = self.names.make(&mut top(), place, kind, |_, _| Ok(()));
        drain();
        made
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
        let node = self.names.open(&mut top(), (folder, name), |_, _| Ok(()));
        let nr = node.ok().map(|node| node.file.nr);
        drain();
        nr
    }
    fn renames(&self, who: usize, from: At, to: At) -> Did {
        let me = self.world.me(who);
        let done = (self.names).rename(&mut top(), &me, (from, to), |_, _, _| Ok(()));
        drain();
        done
    }
    fn removes(&self, place: At) -> Did {
        let done = self.names.remove(&mut top(), place, |_, _| Ok(()));
        drain();
        done
    }
    /// All names that a list of this folder has, one hold for each.
    fn lists(&self, folder: FileNr) -> Vec<(Name, FileNr)> {
        let (mut all, mut behind) = (Vec::new(), Mark::START);
        loop {
            let each = &mut |name, file| all.push((name, file));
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
                .check(&mut carrick_kernel::model::platform::top(), top),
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
/// The tree's own check says more than what they have heard.
fn is_planted() -> bool {
    wrong!(ARemovedFolderTakesAName)
}
/// A personality lets nobody remove a file that is open, and notes in the hold of an open that it is. So a file either goes before somebody opens it, or it
/// stays.
fn an_open_beside_a_remove<const SHIPS: bool>() {
    Tree::<SHIPS>::with(|tree| {
        let place = (tree.root, 'f');
        tree.has_a_file(tree.root, 'f');
        let other = on_another_cpu(tree, move |tree| {
            let opened = tree.names.open(&mut top(), place, |at, seen| {
                seen.file.open.with(at, |open, _| open.0 += 1);
                Ok(())
            });
            let is_open = opened.map(drop);
            drain();
            is_open
        });
        let removed = tree.names.remove(&mut top(), place, |at, seen| {
            let is_open = seen.file.open.with(at, |open, _| open.0 > 0);
            if is_open { Err(Refused) } else { Ok(()) }
        });
        drain();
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
        drain();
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
        let gone = tree.names.remove_node(
            &mut carrick_kernel::model::platform::top(),
            &node,
            |_, _| Ok(()),
        );
        drain();
        let again = tree.names.remove_node(
            &mut carrick_kernel::model::platform::top(),
            &node,
            |_, _| Ok(()),
        );
        join_all::<SHIPS>();
        let left = [tree.finds(a, 'f'), tree.finds(b, 'g')];
        assert_eq!(left, [None, None], "it's still there: {gone:?}");
        assert_eq!((gone, again), (Ok(()), Err(No::NotThere)), "it goes once");
        drop(node);
        drain();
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
        drain()
    });
    assert_eq!(tree.goes(), 1, "how many folders go in one part");
    join_all::<SHIPS>();
    nothing_is_left::<SHIPS>()
}
