//! What gives a file or a folder another name: rename(2).
//!
//! The walk finds the folder of each name, and the tree does the rest in one hold. In there it asks the [look](may_move) whether the move may be. **That
//! alone knows what fits onto what,** for the tree would put a file over an empty folder. It's Linux's order *(record: `moves_names`)*, but for what
//! [`why_not`] finds out only once the answer is a no.
use crate::{
    Text, arguments,
    linux::{Early, LinuxThread},
    load::{Loader, Steps},
    names::{is_there, may_change, written_at},
    node::{Mounts, NodeStays, Place},
    paths::{LastName, ToAName, WalkEnd, Wants, Who, find_name, may, no_name, path_of, walk_end},
};
use carrick_files::{
    ChangeEnd, FileEnd, IfThere, Kind, Name, NewTimes, Refused, SeenMove, SeenThere, Stamps,
    Writable,
};
use carrick_kernel::Cx;
use carrick_linux_abi::{Errno, MayReplace, RelativeTo, Wanted};
use carrick_mem::Sys;
use carrick_sync::{At, TreeL};
use carrick_wire::wrong;

arguments! {
    pub(crate) struct RenameArgs { old: Text, new: Text }
    pub(crate) struct RenameatArgs {
        old_folder: RelativeTo,
        old: Text,
        new_folder: RelativeTo,
        new: Text,
    }
    pub(crate) struct Renameat2Args {
        old_folder: RelativeTo,
        old: Text,
        new_folder: RelativeTo,
        new: Text,
        flags: MayReplace | EINVAL,
    }
}
/// rename(2). Only x86-64 has it.
pub(crate) fn rename<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RenameArgs,
) -> Result<(), Early> {
    let here = RelativeTo::WorkingFolder;
    let (old, new) = ((here, args.old.read()), (here, args.new.read()));
    gets_another_name(cx, me, old, new, MayReplace::Yes)
}
pub(crate) fn renameat<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RenameatArgs,
) -> Result<(), Early> {
    let old = (args.old_folder.read(), args.old.read());
    let new = (args.new_folder.read(), args.new.read());
    gets_another_name(cx, me, old, new, MayReplace::Yes)
}
/// The same with flags. They come before both paths.
pub(crate) fn renameat2<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: Renameat2Args,
) -> Result<(), Early> {
    let replaces = args.flags.read()?;
    let old = (args.old_folder.read(), args.old.read());
    let new = (args.new_folder.read(), args.new.read());
    gets_another_name(cx, me, old, new, replaces)
}
/// The old path comes before all that can be wrong with the new one, also before where that is.
fn gets_another_name<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (from, old): (RelativeTo, Text),
    (to, new): (RelativeTo, Text),
    replaces: MayReplace,
) -> Result<(), Early> {
    let old = path_of(cx, old)?.ok_or(Errno::ENOENT)?;
    let old = find_name(cx, me, from, &old)?;
    onto(cx, me, &old, (to, new), replaces)
}
#[inline(never)]
fn onto<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    old: &ToAName<'_, S>,
    (to, new): (RelativeTo, Text),
    replaces: MayReplace,
) -> Result<(), Early> {
    let new = path_of(cx, new)?.ok_or(Errno::ENOENT)?;
    let new = find_name(cx, me, to, &new)?;
    moves(cx, me, (old, &new), replaces)
}
/// Both folders are known.
#[inline(never)]
fn moves<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (old, new): (&ToAName<'_, S>, &ToAName<'_, S>),
    replaces: MayReplace,
) -> Result<(), Early> {
    if !old.folder.in_one_mount(&new.folder) {
        return Err(Errno::EXDEV.into());
    }
    let LastName::Name(old_name) = old.name else {
        return Err(Errno::EBUSY.into());
    };
    let LastName::Name(new_name) = new.name else {
        return Err(match replaces {
            MayReplace::Yes => Errno::EBUSY,
            MayReplace::No => Errno::EEXIST,
        }
        .into());
    };
    let mounts = me.process.paths.mounts(&mut cx.at);
    if mounts.writable(&old.folder) == Writable::No {
        return Err(Errno::EROFS.into());
    }
    let from = Name::new(old_name).map_err(no_name)?;
    let to = match Name::new(new_name) {
        Ok(to) => to,
        // What isn't there is said before a new name that can't be one.
        Err(_) if !is_there(cx, me, (&old.folder, from))? => return Err(Errno::ENOENT.into()),
        Err(why) => return Err(no_name(why).into()),
    };
    let is_mounted =
        mounts.is_mounted_on(&old.folder, from) || mounts.is_mounted_on(&new.folder, to);
    let asked = Asked {
        wants: old.wants.or(new.wants),
        goes_elsewhere: !old.folder.same(&new.folder),
        is_mounted: is_mounted && !wrong!(AMountsNameMoves),
    };
    let (from, to) = ((&old.folder, from), (&new.folder, to));
    match goes(cx, me, (from, to), (asked, replaces)) {
        Ok(()) => Ok(()),
        Err((stays, refused)) => why_not(cx, me, (from, to), replaces, (stays, refused)),
    }
}
/// What the walk knows of a move.
#[derive(Clone, Copy)]
struct Asked {
    /// A slash stands behind one of the names.
    wants: Wants,
    /// Into another folder than the one that it's in.
    goes_elsewhere: bool,
    /// Something is mounted on one of the names.
    is_mounted: bool,
}
/// Why the look has said no. Both are the same to the tree: nothing changes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum No {
    /// The two names are of one file, and both stay. That is no mistake.
    Need,
    Way(Errno),
}
impl From<Errno> for No {
    fn from(why: Errno) -> No {
        No::Way(why)
    }
}
type FromTo<'a, S> = ((&'a Place<S>, Name<'a>), (&'a Place<S>, Name<'a>));
/// The tree does it, if the look finds nothing against it.
#[inline(never)]
fn goes<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    ((from, old), (to, new)): FromTo<'_, S>,
    (asked, replaces): (Asked, MayReplace),
) -> Result<(), (NodeStays, Option<No>)> {
    let now = cx.kernel().now().wall;
    let stamps = Stamps {
        folder: written_at(now),
        node: NewTimes {
            changed: Some(now).filter(|_| !wrong!(WhatMovesKeepsItsTime)),
            ..NewTimes::default()
        },
    };
    let there = match replaces {
        MayReplace::No if !wrong!(NeverOverAnythingIsForgotten) => IfThere::Refuse,
        MayReplace::Yes if wrong!(NothingIsEverReplaced) => IfThere::Refuse,
        MayReplace::Yes | MayReplace::No => IfThere::Replace,
    };
    let mut why = None;
    let done = {
        let look = &mut |_: &mut At<'_, TreeL>, seen: SeenMove<'_>| {
            may_move(seen, asked).map_err(|no| {
                why = Some(no);
                Refused
            })
        };
        from.rename(cx, me, old, (to, new, there, stamps), look)
    };
    done.map_err(|stays| (stays, why))
}
/// Whoever builds a layer over an image asks this look too: two names of one file can both come from the image there, and then both stay as here.
///
/// In this order *(records: `moves_names` and `renames`)*. What has no such name, and a new one that may not be replaced, the tree has said before.
fn may_move(seen: SeenMove<'_>, asked: Asked) -> Result<(), No> {
    let SeenMove {
        from,
        to,
        node,
        there,
    } = seen;
    let is_a_folder = node.attr.kind == Kind::Folder;
    if asked.wants == Wants::AFolder && !is_a_folder && !wrong!(ASlashMeansNothingToAMove) {
        return Err(Errno::ENOTDIR.into());
    }
    let onto = match there {
        Some(SeenThere::ItIsTheSame(_)) if !wrong!(TwoNamesAreTwoFiles) => return Err(No::Need),
        Some(SeenThere::ItIsTheSame(_)) | None => None,
        Some(SeenThere::Another(there)) => Some(there.attr.kind == Kind::Folder),
    };
    may_change(from)?;
    may_change(Some(to))?;
    if !wrong!(AnythingFitsOntoAnything) {
        match onto {
            Some(false) if is_a_folder => return Err(Errno::ENOTDIR.into()),
            Some(true) if !is_a_folder => return Err(Errno::EISDIR.into()),
            Some(_) | None => {}
        }
    }
    // Its `..` changes.
    if is_a_folder && asked.goes_elsewhere {
        let writes = Wanted {
            read: false,
            write: true,
            run: false,
        };
        may(Who::Root, node.attr, writes)?;
    }
    if asked.is_mounted {
        return Err(Errno::EBUSY.into());
    }
    Ok(())
}
/// Nothing has changed, and this is what the program hears. Twice Linux knows better than the tree and the look, and only the answer is another one:
///
/// - A folder into itself, where the name is taken, and nothing may be replaced: that it's taken comes first.
/// - A file onto a folder that it's in, however far below: that one isn't empty, and that comes before its kind and before a slash behind it *(7.0. In
///   6.12 the slash comes first: `moves_names`)*.
///
/// Both are looked up after the hold. So somebody may have changed something meanwhile, and then it's the other no.
#[inline(never)]
fn why_not<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    ((from, old), (to, new)): FromTo<'_, S>,
    replaces: MayReplace,
    (stays, refused): (NodeStays, Option<No>),
) -> Result<(), Early> {
    let why = match (stays, refused) {
        (NodeStays::Because(ChangeEnd::Refused(_)), Some(No::Need)) => return Ok(()),
        (NodeStays::Because(ChangeEnd::ReadOnly), _) => {
            return nobody_moves(cx, me, ((from, old), (to, new)), replaces);
        }
        (NodeStays::Because(ChangeEnd::IntoItself), _)
            if replaces == MayReplace::No && is_there(cx, me, (to, new))? =>
        {
            return Err(Errno::EEXIST.into());
        }
        (stays, Some(No::Way(why))) => stays.into_early(Some(why)),
        (stays, Some(No::Need) | None) => stays.into_early(None),
    };
    if matches!(why, Early::Refused(Errno::EISDIR | Errno::ENOTDIR))
        && is_above(cx, me, (to, new), from)?
    {
        return Err(Errno::ENOTEMPTY.into());
    }
    Err(why)
}
#[inline(never)]
fn is_above<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    to: (&Place<S>, Name<'_>),
    from: &Place<S>,
) -> Result<bool, Early> {
    let mounts = me.process.paths.mounts(&mut cx.at);
    let found = leads_to(&mut Steps::new(cx, me), &mounts, to, from);
    found.map_err(|why| walk_end(cx, me, why))
}
/// Whether `below` is in what has this name, or in a folder of that, and so on. It's a way like any other: it gives way now and then, and a kill ends it.
///
/// **A folder on the way that somebody has removed meanwhile is in nothing any more.** That's no mistake of its own, so it's a no.
fn leads_to<S: Sys>(
    by: &mut impl Loader<S>,
    mounts: &Mounts<S>,
    (folder, name): (&Place<S>, Name<'_>),
    below: &Place<S>,
) -> Result<bool, WalkEnd> {
    let or_gone = |why| {
        if matches!(why, FileEnd::Gone) {
            Ok(None)
        } else {
            Err(why)
        }
    };
    let Some(top) = mounts.lookup_by(by, folder, name).or_else(or_gone)? else {
        return Ok(false);
    };
    let mut here = below.clone();
    while !here.same(&top) {
        let above = mounts.parent_by(by, &here).map(Some).or_else(or_gone)?;
        let Some(above) = above.filter(|above| !above.same(&here)) else {
            return Ok(false);
        };
        here = above;
        if !wrong!(TheWayUpIsOneStretch) {
            by.step()?
        }
    }
    Ok(true)
}
/// In a tree whose names nobody gives, such as `/proc`: ENOENT for what isn't there on either side, and EPERM if both are.
#[inline(never)]
fn nobody_moves<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    (from, to): FromTo<'_, S>,
    replaces: MayReplace,
) -> Result<(), Early> {
    let mounts = me.process.paths.mounts(&mut cx.at);
    let mut finds = |(folder, name): (&Place<S>, Name<'_>)| {
        let found = mounts.lookup_by(&mut Steps::new(cx, me), folder, name);
        found.map_err(|why| walk_end(cx, me, why.into()))
    };
    let (Some(from), Some(to)) = (finds(from)?, finds(to)?) else {
        return Err(Errno::ENOENT.into());
    };
    match replaces {
        MayReplace::No => Err(Errno::EEXIST.into()),
        MayReplace::Yes if from.same(&to) => Ok(()),
        MayReplace::Yes => Err(Errno::EPERM.into()),
    }
}

#[cfg(test)]
mod tests;
