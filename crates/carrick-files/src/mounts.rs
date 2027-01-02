//! Places and mount points: crossing between trees in both directions.
//!
//! A [`Place`] pairs a [`MountNr`] with a [`Node`]. Only [`Mounts`] constructs a [`Place`],
//! ensuring every place carries the mount it was reached through. Mounts are matched by parent
//! folder and entry name (never by `FileId`), so mounting on one hard link never covers another.
use crate::{
    Asker, Called, ChangeEnd, FileEnd, FileId, Keeps, Lasts, Look, Made, Name, New, NewNameless,
    Node, Seen,
};
use carrick_mem::{Array, Bytes, Pooled, Sys, TakeError};
use carrick_sync::{At, Drain, Killed, MayAllocate, MayWaitForever, Until};
use carrick_wire::{check, must, wrong};

/// Unique sequence number of a mount in a [`Mounts`] table, never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountNr(
    /// Bare: mount sequence number.
    u64,
);
impl MountNr {
    /// The root mount's number.
    pub const ROOT: MountNr = MountNr(1);
    /// Bare: mount sequence number.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Whether a mount permits writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Writable {
    No,
    Yes,
}

/// What a personality calls a mounted tree, such as the kind of file system that its programs see. Only that personality reads it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MountWord(
    /// Bare: whoever mounts says it, and gets it back.
    pub u32,
);
/// How a tree is mounted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountAs {
    pub writable: Writable,
    pub word: MountWord,
}
impl From<Writable> for MountAs {
    fn from(writable: Writable) -> MountAs {
        MountAs {
            writable,
            word: MountWord::default(),
        }
    }
}

/// A node together with the mount it was reached through.
///
/// Only [`Mounts`] constructs a `Place`. Two mounts of the same tree share [`FileId`]s but have
/// distinct [`MountNr`]s so `..` and upward path reconstruction return to each mount's own parent.
pub struct Place<S: Sys> {
    mount: MountNr,
    node: Node<S>,
}
impl<S: Sys> Clone for Place<S> {
    fn clone(&self) -> Self {
        Place {
            mount: self.mount,
            node: self.node.clone(),
        }
    }
}
impl<S: Sys> Place<S> {
    pub fn mount(&self) -> MountNr {
        self.mount
    }
    pub fn node(&self) -> &Node<S> {
        &self.node
    }
    pub fn into_node(self) -> Node<S> {
        self.node
    }
    pub fn id(&self) -> FileId {
        self.node.id()
    }
    /// [`Node::make`] in this folder. What is there then was reached through the same mount. Whoever calls this has looked first whether
    /// [something is mounted](Mounts::is_mounted_on) on that name.
    pub fn make<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        new: New<'_>,
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Made<Place<S>>, ChangeEnd> {
        let made = self.node.make(at, by, new, until, look)?;
        let mount = self.mount;
        Ok(made.map(|node| Place { mount, node }))
    }
    /// [`Node::make_nameless`] for this folder. Its first name has to be in the same mount, as for any other file.
    pub fn make_nameless<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        new: NewNameless,
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Place<S>, ChangeEnd> {
        let node = self.node.make_nameless(at, by, new, until, look)?;
        let mount = self.mount;
        Ok(Place { mount, node })
    }
    /// The same place, [kept](crate::Tree::ask): the file can't end as long as somebody has it.
    pub fn keeps<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<Place<S>, ChangeEnd> {
        let sees_nothing = &mut |_: &mut At<'_, _>, _: Seen<'_>| Ok(());
        let node = (self.node).ask(at, by, None, Keeps::File, until, sees_nothing)?;
        let mount = self.mount;
        Ok(Place { mount, node })
    }
    /// Whether two places refer to the same node in the same mount.
    pub fn same(&self, other: &Place<S>) -> bool {
        if wrong!(PlaceSameIgnoresMount) {
            return self.node.same(&other.node);
        }
        self.node.same(&other.node) && self.mount == other.mount
    }
}

/// A folder's parent place and its own name there (crossing mount boundaries upward).
pub struct PlaceCalled<S: Sys> {
    pub above: Place<S>,
    pub name: Bytes<S>,
}

struct MountPoint<S: Sys> {
    parent: Place<S>,
    name: Bytes<S>,
}

struct Mount<S: Sys> {
    nr: MountNr,
    on: Option<MountPoint<S>>,
    root: Node<S>,
    how: MountAs,
}

/// One of the mounts in a table.
pub struct Mounted<S: Sys> {
    pub root: Place<S>,
    /// The mount that it's mounted in. `/` is in none.
    pub on: Option<MountNr>,
}
/// Why [`Mounts::mount`] could not attach another tree.
#[derive(Debug, PartialEq, Eq)]
pub enum MountError {
    NoMemory,
    /// The mount table already holds [`Mounts::MAX_MOUNTS`] entries.
    TooMany,
    /// The parent folder, or what would be covered, [may go by itself](Lasts::MayGo).
    HasBirth,
    /// Somebody ended the thread while it waited for memory.
    Killed(Killed),
}
impl From<TakeError> for MountError {
    fn from(why: TakeError) -> MountError {
        match why {
            TakeError::NoMemory => MountError::NoMemory,
            TakeError::Killed(why) => MountError::Killed(why),
        }
    }
}

/// A container's mount table. Immutable once set up, so it needs no lock.
///
/// The root mount is stored inline so a container with only `/` allocates no extra array.
/// Bounded to [`MAX_MOUNTS`](Self::MAX_MOUNTS) entries so every lookup and reverse lookup
/// scans at most 64 mounts in one step.
pub struct Mounts<S: Sys> {
    root: Mount<S>,
    others: Array<Mount<S>, S>,
    /// Bare: next mount sequence number (starts at 2).
    next: u64,
}
impl<S: Sys> Pooled for Mounts<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}

impl<S: Sys> Mounts<S> {
    /// Maximum number of mounts in one table (including `/`). Bounds `mounted_on` and
    /// `find_mount` to at most 64 comparisons per step.
    pub const MAX_MOUNTS: usize = 64;

    /// Creates a mount table with only `/` mounted. Performs no heap allocation.
    pub fn new(root: Node<S>, how: impl Into<MountAs>) -> Self {
        Mounts {
            root: Mount {
                nr: MountNr::ROOT,
                on: None,
                root,
                how: how.into(),
            },
            others: Array::new(),
            next: 2,
        }
    }

    /// Returns the root [`Place`] (`/`).
    pub fn root(&self) -> Place<S> {
        Place {
            mount: self.root.nr,
            node: self.root.root.clone(),
        }
    }

    /// Number of mounts in the table (including `/`), without the tree that is [kept apart](Self::keeps_apart).
    ///
    /// Bare: count of mounts.
    pub fn count(&self) -> usize {
        1usize.saturating_add(
            self.others
                .iter()
                .filter(|mount| mount.on.is_some())
                .count(),
        )
    }

    /// Mounts `root` on entry `name` inside folder `parent`, covering `covered`. Whoever mounts in a tree where
    /// [something may go](crate::Can::nodes) has to say what that is.
    ///
    /// If another mount already covers `(parent, name)`, the newer mount stacks on top of it
    /// and is returned by [`lookup`](Self::lookup). Refuses with [`MountError::HasBirth`] when
    /// `parent` or `covered` may go by itself (or when nobody has said what is covered), and with [`MountError::TooMany`] once [`MAX_MOUNTS`](Self::MAX_MOUNTS)
    /// are present.
    pub fn mount<H: MayAllocate>(
        &mut self,
        at: &mut At<'_, H>,
        parent: Place<S>,
        name: Name<'_>,
        covered: Option<&Node<S>>,
        root: Node<S>,
        how: impl Into<MountAs>,
    ) -> Result<MountNr, MountError> {
        if parent.node.lasts() == Lasts::MayGo {
            return Err(MountError::HasBirth);
        }
        if !wrong!(MountIgnoresCoveredBirth)
            && match covered {
                Some(covered) => covered.lasts() == Lasts::MayGo,
                None => parent.node.can().nodes == Lasts::MayGo,
            }
        {
            return Err(MountError::HasBirth);
        }
        if self.count() >= Self::MAX_MOUNTS {
            return Err(MountError::TooMany);
        }
        let name = Bytes::new(at, name.bytes())?;
        self.comes(at, Some(MountPoint { parent, name }), root, how.into())
    }

    /// Keeps this tree with the others, and no path leads there. So [`all`](Self::all) doesn't have it, and nobody mounts anything on it. It has a number of
    /// its own: a file never gets a name from there in another mount. There is one at most, and [`MAX_MOUNTS`](Self::MAX_MOUNTS) doesn't
    /// count it.
    pub fn keeps_apart<H: MayAllocate>(
        &mut self,
        at: &mut At<'_, H>,
        root: Node<S>,
        how: impl Into<MountAs>,
    ) -> Result<(), MountError> {
        check(self.apart().is_none(), "a table keeps one tree apart");
        self.comes(at, None, root, how.into()).map(drop)
    }
    /// The root of that tree.
    pub fn apart(&self) -> Option<Place<S>> {
        let apart = self.others.iter().find(|mount| mount.on.is_none());
        apart.map(|apart| Place {
            mount: apart.nr,
            node: apart.root.clone(),
        })
    }
    fn comes<H: MayAllocate>(
        &mut self,
        at: &mut At<'_, H>,
        on: Option<MountPoint<S>>,
        root: Node<S>,
        how: MountAs,
    ) -> Result<MountNr, MountError> {
        self.others.reserve(at, 1)?;
        let nr = MountNr(self.next);
        self.next = self.next.saturating_add(1);
        let mount = Mount { nr, on, root, how };
        must(self.others.push(mount).ok(), "reserved room for mount");
        Ok(nr)
    }
    /// All of them, in the order in which they were mounted. `/` is the first.
    pub fn all(&self) -> impl Iterator<Item = Mounted<S>> {
        let others = (self.others.iter())
            .filter(|mount| mount.on.is_some() || wrong!(ATreeKeptApartIsListed));
        let all = core::iter::once(&self.root).chain(others);
        all.map(|mount| Mounted {
            root: Place {
                mount: mount.nr,
                node: mount.root.clone(),
            },
            on: mount.on.as_ref().map(|on| on.parent.mount),
        })
    }
    /// Whether the mount of `place` permits writes.
    pub fn writable(&self, place: &Place<S>) -> Writable {
        self.find_mount(place.mount)
            .map_or(Writable::No, |m| m.how.writable)
    }
    /// What its mount [is called](MountWord).
    pub fn word(&self, place: &Place<S>) -> MountWord {
        self.find_mount(place.mount)
            .map_or(MountWord::default(), |m| m.how.word)
    }

    /// Looks up `name` inside `folder`, crossing downward into any mount attached to
    /// `(folder, name)`. When mounts are stacked on the same `(folder, name)`, the topmost
    /// (most recently mounted) wins.
    pub fn lookup<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        folder: &Place<S>,
        name: Name<'_>,
        until: Until,
    ) -> Result<Option<Place<S>>, FileEnd> {
        if !self.others.is_empty()
            && let Some(mounted) = self.mounted_on(folder, name)
        {
            return Ok(Some(Place {
                mount: mounted.nr,
                node: mounted.root.clone(),
            }));
        }
        let Some(node) = folder.node.lookup(at, by, name, until)? else {
            return Ok(None);
        };
        Ok(Some(Place {
            mount: folder.mount,
            node,
        }))
    }

    /// Returns the parent of `folder`, crossing upward out of a mount root to the folder it is
    /// mounted on. At `/`, returns `/` itself.
    pub fn parent<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        folder: &Place<S>,
        until: Until,
    ) -> Result<Place<S>, FileEnd> {
        if let Some(m) = self.find_mount(folder.mount)
            && folder.node.same(&m.root)
        {
            if let Some(on) = &m.on
                && !wrong!(DotsStayInTheMount)
            {
                return Ok(on.parent.clone());
            }
            return Ok(folder.clone());
        }
        let node = folder.node.parent(at, by, until)?;
        Ok(Place {
            mount: folder.mount,
            node,
        })
    }

    /// Returns the parent place and entry name of `folder`, crossing upward out of a mount root.
    /// Returns `Ok(None)` at `/`.
    pub fn called<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        folder: &Place<S>,
        until: Until,
    ) -> Result<Option<PlaceCalled<S>>, FileEnd> {
        if let Some(m) = self.find_mount(folder.mount)
            && folder.node.same(&m.root)
        {
            return Self::called_mount_root(at, m);
        }
        Self::called_inside(at, by, folder, until)
    }
    #[inline(never)]
    fn called_mount_root<H: MayWaitForever>(
        at: &mut At<'_, H>,
        m: &Mount<S>,
    ) -> Result<Option<PlaceCalled<S>>, FileEnd> {
        if let Some(on) = &m.on
            && !wrong!(DotsStayInTheMount)
        {
            let name = Bytes::new(at, &on.name)?;
            return Ok(Some(PlaceCalled {
                above: on.parent.clone(),
                name,
            }));
        }
        Ok(None)
    }
    #[inline(never)]
    fn called_inside<H: MayWaitForever>(
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        folder: &Place<S>,
        until: Until,
    ) -> Result<Option<PlaceCalled<S>>, FileEnd> {
        let Some(Called { above, name }) = folder.node.called(at, by, until)? else {
            return Ok(None);
        };
        Ok(Some(PlaceCalled {
            above: Place {
                mount: folder.mount,
                node: above,
            },
            name,
        }))
    }

    /// Whether something is mounted on this name. A table never changes, so the answer stays true. Whoever wants to take the name away, or to give it
    /// away, has to ask.
    pub fn is_mounted_on(&self, folder: &Place<S>, name: Name<'_>) -> bool {
        self.mounted_on(folder, name).is_some()
    }

    fn find_mount(&self, nr: MountNr) -> Option<&Mount<S>> {
        if nr == self.root.nr {
            return Some(&self.root);
        }
        self.others.iter().find(|m| m.nr == nr)
    }

    fn mounted_on(&self, folder: &Place<S>, name: Name<'_>) -> Option<&Mount<S>> {
        let want = name.bytes();
        self.others.iter().rev().find(|m| {
            let Some(on) = &m.on else {
                return false;
            };
            if wrong!(AMountMatchesByNameAlone) {
                return &*on.name == want;
            }
            on.parent.same(folder) && &*on.name == want
        })
    }
}
