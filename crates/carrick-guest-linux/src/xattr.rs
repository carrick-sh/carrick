//! Extended attributes: xattr(7), and setxattr(2), getxattr(2), listxattr(2), removexattr(2), each in three forms. One follows a link, one takes the link
//! itself, and one takes a descriptor.
//!
//! The file's tree keeps them, and doesn't know what a name means. Here stands who may have which, and every program is root of its container, without the
//! rights of the machine's own root. So `user.` is for files and folders, `security.capability` is for all that have a name, and `trusted.` and the rest of
//! `security.` are for nobody. There are no lists of rights (acl(5)) yet: nobody can put one, and no file has any.
//!
//! **The order of mistakes** is that of Linux 7.0 *(record: `file_attributes`)*: the flags (EINVAL), the name (EFAULT, ERANGE), how long the value is
//! (E2BIG), the value (EFAULT), the file, whether anybody may write there (EROFS), and then the name's space.
use crate::{
    RoomForAttributes, Text, ValueOfAnAttribute,
    args::not_copied,
    arguments,
    attributes::kind_of,
    descriptors::What,
    linux::{Early, LinuxThread},
    node::{ItsAttribute, NodeStays, Place},
    paths::{Last, find_there, path_of, place_of},
    signal,
};
use carrick_files::{
    Attr, AttributeName, AttributeText, Change, ChangeEnd, HasAttributes, NewAttribute, NewTimes,
    PutIf, Writable,
};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    AttributeSpace, ByteCount, Called, Errno, Fd, FileCapabilities, FileKind, KeptCapabilities,
    PutAttribute, RelativeTo,
};
use carrick_mem::{Bytes, NotTaken, Ref, Sys, Transfer, Unfilled, UserRange};
use carrick_wire::{bytes_of, must, wrong};
use core::ops::ControlFlow::{Break, Continue};

/// So many names go to the program before others get a turn, as in a [folder's list](crate::folders). The fake CPU's program is a page long, so its test
/// has room for a few names only.
const IN_ONE_STRETCH: usize = if cfg!(test) { 16 } else { 256 };

/// The name that a program gave.
struct ItsName {
    /// Bare: it ends at its zero.
    bytes: [u8; AttributeName::LONGEST + 1],
    /// Bare: a count of bytes, without the zero.
    len: usize,
}
impl ItsName {
    /// Nothing has come yet.
    const NOT_YET: ItsName = ItsName {
        bytes: [0; AttributeName::LONGEST + 1],
        len: 0,
    };
    /// It comes to where it stays, so nobody has it on the stack twice. An empty one is ERANGE, and so is one that is too long.
    fn comes<S: Sys>(&mut self, cx: &mut Cx<'_, S>, mut from: Text) -> Result<(), Early> {
        while let Some(left) = self.bytes.get_mut(self.len..)
            && !left.is_empty()
        {
            let come = from.piece(&cx.space, &mut cx.at, &cx.me, left);
            let come = come.map_err(|why| not_copied(cx, why))?;
            if let Some(end) = come.iter().position(|byte| *byte == 0) {
                self.len = self.len.saturating_add(end);
                self.get()?;
                return Ok(());
            }
            self.len = self.len.saturating_add(come.len())
        }
        Err(Errno::ERANGE.into())
    }
    fn get(&self) -> Result<AttributeName<'_>, Errno> {
        let its = self.bytes.get(..self.len).and_then(AttributeName::new);
        its.ok_or(Errno::ERANGE)
    }
    fn space(&self) -> Result<AttributeSpace, Errno> {
        Ok(AttributeSpace::of(self.get()?.bytes()))
    }
}

/// Whose attributes a call is about.
struct File<S: Sys> {
    /// Where it is, and what it is there. `None` is nothing of a tree: a pipe, a socket, or an `epoll`.
    in_a_tree: Option<(Place<S>, FileKind)>,
}
impl<S: Sys> File<S> {
    fn at(
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        path: Text,
        last: Last,
    ) -> Result<File<S>, Early> {
        let path = path_of(cx, path)?.ok_or(Errno::ENOENT)?;
        let there = find_there(cx, me, RelativeTo::WorkingFolder, &path, last)?;
        File::in_a_tree(there.place, &there.attr)
    }
    /// Only a place in the tree is EBADF. Whether it was opened for reading or for writing doesn't matter.
    fn open(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, fd: Fd) -> Result<File<S>, Early> {
        let file = me.process.files.open.get(&mut cx.at, fd)?;
        if let What::Place(_) = file.what()
            && !wrong!(APlaceHasAttributes)
        {
            return Err(Errno::EBADF.into());
        }
        let place = if let What::Device(_, Some(place)) = file.what() {
            Some(place.clone())
        } else {
            place_of(&file)
        };
        let Some(place) = place else {
            return Ok(File { in_a_tree: None });
        };
        let attr = place.attr(cx, me);
        let attr = attr.map_err(|why| why.into_early(Errno::ENOTDIR))?;
        File::in_a_tree(place, &attr)
    }
    fn in_a_tree(place: Place<S>, attr: &Attr) -> Result<File<S>, Early> {
        let kind = kind_of(attr.kind, &attr.owner).ok_or(Errno::EIO)?;
        let in_a_tree = Some((place, kind));
        Ok(File { in_a_tree })
    }
    /// Where its attributes are, if its tree has any. One that is made up has none, such as `/proc`.
    fn keeps(&self) -> Result<(&Place<S>, FileKind), Errno> {
        let there = self.in_a_tree.as_ref().map(|(place, kind)| (place, *kind));
        there
            .filter(|(place, _)| place.can().attributes == HasAttributes::Yes)
            .ok_or(Errno::EOPNOTSUPP)
    }
    /// A file and a folder have those of `user.`. For anything else everybody may read and write, and Linux wants nobody to fill it: xattr(7).
    fn has_those_of_users(&self) -> bool {
        matches!(self.in_a_tree, Some((_, FileKind::File | FileKind::Folder)))
            || wrong!(APipeHasAttributesOfUsers)
    }
    /// Whether anybody may read one of these here at all.
    fn may_give(&self, space: AttributeSpace) -> Result<&Place<S>, Errno> {
        match space {
            AttributeSpace::Trusted => Err(Errno::ENODATA),
            AttributeSpace::User(_) if !self.has_those_of_users() => Err(Errno::ENODATA),
            AttributeSpace::User(called) => match (self.keeps()?, called) {
                ((place, _), Called::Something) => Ok(place),
                (_, Called::Nothing) => Err(Errno::EINVAL),
            },
            AttributeSpace::Security(called) => match (self.keeps()?, called) {
                (_, Called::Something) => Err(Errno::ENODATA),
                (_, Called::Nothing) => Err(Errno::EINVAL),
            },
            AttributeSpace::Capability => self.keeps().map(|(place, _)| place),
            AttributeSpace::Acl => match self.keeps()? {
                (_, FileKind::Link) => Err(Errno::EOPNOTSUPP),
                _ => Err(Errno::ENODATA),
            },
            AttributeSpace::Unknown => Err(Errno::EOPNOTSUPP),
        }
    }
    /// Where nobody may write, nobody changes an attribute either: EROFS.
    fn may_be_written(&self, cx: &mut Cx<'_, S>, me: &LinuxThread<S>) -> Result<(), Errno> {
        if let Some((place, _)) = &self.in_a_tree
            && me.process.paths.mounts(&mut cx.at).writable(place) == Writable::No
            && !wrong!(AReadOnlyFileGetsAttributes)
        {
            return Err(Errno::EROFS);
        }
        Ok(())
    }
    /// Whether anybody may put or remove one of these here at all.
    fn may_change(&self, space: AttributeSpace) -> Result<&Place<S>, Errno> {
        match space {
            AttributeSpace::Trusted | AttributeSpace::Security(_) => Err(Errno::EPERM),
            AttributeSpace::User(_) if !self.has_those_of_users() => Err(Errno::EPERM),
            AttributeSpace::User(called) => match (self.keeps()?, called) {
                ((place, _), Called::Something) => Ok(place),
                (_, Called::Nothing) => Err(Errno::EINVAL),
            },
            AttributeSpace::Capability => self.keeps().map(|(place, _)| place),
            AttributeSpace::Acl | AttributeSpace::Unknown => Err(Errno::EOPNOTSUPP),
        }
    }
}
/// Only the time of the file's last change moves with its attributes, also if the value is the same *(record: `file_attributes`)*.
fn changed<S: Sys>(cx: &Cx<'_, S>) -> Change {
    Change {
        times: NewTimes {
            changed: Some(cx.kernel().now().wall).filter(|_| !wrong!(AnAttributeMovesNoTime)),
            ..NewTimes::default()
        },
        ..Change::default()
    }
}
/// What it is for a program that a change hasn't come about.
fn stays(why: NodeStays) -> Early {
    match why {
        // No tree with attributes says so. One that only reads is behind a mount that says EROFS.
        NodeStays::Because(ChangeEnd::ReadOnly) => Errno::EOPNOTSUPP.into(),
        why @ (NodeStays::Early(_) | NodeStays::Because(_)) => why.into_early(None),
    }
}

arguments! {
    pub(crate) struct SetArgs {
        path: Text,
        name: Text,
        value(at, len): ValueOfAnAttribute,
        how: PutAttribute | EINVAL,
    }
    pub(crate) struct FsetxattrArgs {
        fd: Fd | EBADF,
        name: Text,
        value(at, len): ValueOfAnAttribute,
        how: PutAttribute | EINVAL,
    }
}
/// setxattr(2) and lsetxattr(2).
pub(crate) fn sets<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: SetArgs,
    last: Last,
) -> Result<(), Early> {
    let how = args.how.read()?;
    let mut name = ItsName::NOT_YET;
    name.comes(cx, args.name.read())?;
    let value = its_value(cx, args.value.read())?;
    let file = File::at(cx, me, args.path.read(), last)?;
    puts(cx, me, &file, (&name, value, how))
}
pub(crate) fn fsetxattr<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FsetxattrArgs,
) -> Result<(), Early> {
    let how = args.how.read()?;
    let mut name = ItsName::NOT_YET;
    name.comes(cx, args.name.read())?;
    let value = its_value(cx, args.value.read())?;
    let file = File::open(cx, me, args.fd.read()?)?;
    puts(cx, me, &file, (&name, value, how))
}
/// Copied from the program, before anybody looks at the file.
#[inline(never)]
fn its_value<S: Sys>(cx: &mut Cx<'_, S>, value: ValueOfAnAttribute) -> Result<Bytes<S>, Early> {
    let from = value.all()?;
    let room = Unfilled::new(&mut cx.at, from.len());
    let mut value = room.map_err(|why| no_copy(cx, why))?;
    let done = value.take(&mut cx.at, &cx.me, &cx.space, from);
    done.map_err(|why| not_copied(cx, why))?;
    Ok(must(value.filled(), "all of it has come"))
}
fn no_copy<S: Sys>(cx: &mut Cx<'_, S>, why: NotTaken) -> Early {
    match why {
        NotTaken::TooLong => Errno::E2BIG.into(),
        NotTaken::NoRoom => Errno::ENOMEM.into(),
        NotTaken::Access(why) => not_copied(cx, why).into(),
    }
}
fn puts<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &File<S>,
    (name, mut value, how): (&ItsName, Bytes<S>, PutAttribute),
) -> Result<(), Early> {
    let (space, name) = (name.space()?, name.get()?);
    file.may_be_written(cx, me)?;
    if space == AttributeSpace::Capability {
        match FileCapabilities::kept(&value).ok_or(Errno::EINVAL)? {
            KeptCapabilities::AsTheyAre => {}
            KeptCapabilities::AsTheSecondVersion(its) => {
                value = Bytes::new(&mut cx.at, bytes_of(&its))?
            }
        }
    }
    let place = file.may_change(space)?;
    let (is_there, is_missing) = (Errno::EEXIST, Errno::ENODATA);
    let when = match (how.only_a_new_one, how.only_one_that_is_there) {
        (false, false) => PutIf::Always,
        (true, false) => PutIf::Free,
        (false, true) => PutIf::There,
        // Whatever is there, nothing changes.
        (true, true) => {
            let found = place.attribute(cx, me, name).map_err(stays)?;
            return Err(found.map_or(is_missing, |_| is_there).into());
        }
    };
    let now = changed(cx);
    let value = &mut Some(value);
    let new = NewAttribute { name, value, when };
    match place.put_attribute(cx, me, new, now).map_err(stays)? {
        ItsAttribute::Changed => Ok(()),
        ItsAttribute::IsThere => Err(is_there.into()),
        ItsAttribute::Missing => Err(is_missing.into()),
    }
}

arguments! {
    pub(crate) struct RemoveArgs { path: Text, name: Text }
    pub(crate) struct FremovexattrArgs { fd: Fd | EBADF, name: Text }
}
/// removexattr(2) and lremovexattr(2).
pub(crate) fn removes<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: RemoveArgs,
    last: Last,
) -> Result<(), Early> {
    let mut name = ItsName::NOT_YET;
    name.comes(cx, args.name.read())?;
    let file = File::at(cx, me, args.path.read(), last)?;
    takes(cx, me, &file, &name)
}
pub(crate) fn fremovexattr<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FremovexattrArgs,
) -> Result<(), Early> {
    let mut name = ItsName::NOT_YET;
    name.comes(cx, args.name.read())?;
    let file = File::open(cx, me, args.fd.read()?)?;
    takes(cx, me, &file, &name)
}
fn takes<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &File<S>,
    name: &ItsName,
) -> Result<(), Early> {
    let (space, name) = (name.space()?, name.get()?);
    file.may_be_written(cx, me)?;
    if space == AttributeSpace::Acl && file.may_give(space).err() == Some(Errno::ENODATA) {
        // No file has such a list, and that is all that was wanted.
        return Ok(());
    }
    let place = file.may_change(space)?;
    let now = changed(cx);
    match place.take_attribute(cx, me, name, now).map_err(stays)? {
        ItsAttribute::Changed => Ok(()),
        ItsAttribute::IsThere | ItsAttribute::Missing => Err(Errno::ENODATA.into()),
    }
}

arguments! {
    pub(crate) struct GetArgs { path: Text, name: Text, to(at, len): RoomForAttributes }
    pub(crate) struct FgetxattrArgs {
        fd: Fd | EBADF,
        name: Text,
        to(at, len): RoomForAttributes,
    }
}
/// getxattr(2) and lgetxattr(2).
pub(crate) fn gets<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: GetArgs,
    last: Last,
) -> Result<ByteCount, Early> {
    let mut name = ItsName::NOT_YET;
    name.comes(cx, args.name.read())?;
    let file = File::at(cx, me, args.path.read(), last)?;
    gives(cx, me, &file, &name, &args.to.read())
}
pub(crate) fn fgetxattr<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FgetxattrArgs,
) -> Result<ByteCount, Early> {
    let mut name = ItsName::NOT_YET;
    name.comes(cx, args.name.read())?;
    let file = File::open(cx, me, args.fd.read()?)?;
    gives(cx, me, &file, &name, &args.to.read())
}
/// Without any room the answer is how long it is.
fn gives<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &File<S>,
    name: &ItsName,
    to: &RoomForAttributes,
) -> Result<ByteCount, Early> {
    let (space, name) = (name.space()?, name.get()?);
    let place = file.may_give(space)?;
    let value = place.attribute(cx, me, name).map_err(stays)?;
    let value = value.ok_or(Errno::ENODATA)?;
    if space == AttributeSpace::Capability && value.bytes.is_empty() {
        // Somebody could put it, and nobody can read it.
        return Err(Errno::EINVAL.into());
    }
    let all = ByteCount::capped(value.bytes.len());
    if let Some(to) = to.for_a_value(value.bytes.len())? {
        put(cx, to, &value.bytes)?
    }
    Ok(all)
}
/// Bare: bytes that mean something only to the program.
fn put<S: Sys>(cx: &mut Cx<'_, S>, to: UserRange, bytes: &[u8]) -> Result<(), Early> {
    let done = Transfer::new(&cx.space, to).put_bytes(&mut cx.at, &cx.me, bytes);
    Ok(done.map_err(|why| not_copied(cx, why))?)
}

arguments! {
    pub(crate) struct ListArgs { path: Text, to(at, len): RoomForAttributes }
    pub(crate) struct FlistxattrArgs { fd: Fd | EBADF, to(at, len): RoomForAttributes }
}
/// listxattr(2) and llistxattr(2).
pub(crate) fn lists<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: ListArgs,
    last: Last,
) -> Result<ByteCount, Early> {
    let file = File::at(cx, me, args.path.read(), last)?;
    names(cx, me, &file, &args.to.read())
}
pub(crate) fn flistxattr<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: FlistxattrArgs,
) -> Result<ByteCount, Early> {
    let file = File::open(cx, me, args.fd.read()?)?;
    names(cx, me, &file, &args.to.read())
}
/// All names, each with its zero. If there is no name, nobody looks where they would go *(asked: a null pointer, and room for 100,000 bytes)*.
///
/// Somebody else may change them meanwhile. The list still has each name that stays exactly once, and never goes past its room.
///
/// Every name is for everybody here, because nobody can put one that begins with `trusted.`: that is EPERM. Linux leaves those out for whoever isn't
/// `CAP_SYS_ADMIN` (xattr(7)). Whoever brings that right has to leave them out of the sum too, or it says more than the list has.
fn names<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    file: &File<S>,
    to: &RoomForAttributes,
) -> Result<ByteCount, Early> {
    let Ok((place, _)) = file.keeps() else {
        return Ok(ByteCount::capped(0));
    };
    let all = place.attribute_names(cx, me);
    let all = all.map_err(|why| why.into_early(Errno::EOPNOTSUPP))?;
    let all = all.many.saturating_add(all.bytes);
    if to.for_names(all)?.is_none() {
        return Ok(ByteCount::capped(all));
    }
    let (mut done, mut last) = (0usize, None);
    loop {
        let (mut many, mut why) = (0usize, None);
        let after = last.take();
        let (process, thread) = (cx.process(), cx.thread());
        let space = &*cx.space;
        let end = place.attributes(
            &mut (&mut cx.at, &cx.me, &**process, &**thread),
            me,
            after.as_ref(),
            |at, current, name: &Ref<AttributeText<S>>| {
                let len = name.bytes.len().saturating_add(1);
                let place = match to.part(done, len) {
                    Ok(place) => place,
                    Err(refused) => {
                        why = Some(Ok(refused));
                        return Break(());
                    }
                };
                let mut copy = Transfer::new(space, place);
                let copied = copy.put_bytes(at, current, &name.bytes);
                let copied = copied.and_then(|()| copy.put_bytes(at, current, b"\0"));
                if let Err(no) = copied {
                    why = Some(Err(no));
                    return Break(());
                }
                (done, many) = (done.saturating_add(len), many.saturating_add(1));
                if many == IN_ONE_STRETCH {
                    last = Some(name.clone());
                    return Break(());
                }
                Continue(())
            },
        );
        end.map_err(|why| why.into_early(Errno::EOPNOTSUPP))?;
        match why {
            Some(Ok(refused)) => return Err(refused.into()),
            Some(Err(no)) => return Err(not_copied(cx, no).into()),
            None if last.is_some() && !wrong!(AListOfAttributesEndsEarly) => {
                signal::breathe(cx, me)?
            }
            None => return Ok(ByteCount::capped(done)),
        }
    }
}

#[cfg(test)]
mod tests;
