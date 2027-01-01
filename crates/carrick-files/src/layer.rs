//! A layer over a tree that nobody changes (plan of 6.6 on #5819). Each container has its own, and together they have one tree below. This one is still
//! empty, and nobody can change anything in it yet: each change is [`ChangeEnd::ReadOnly`]. So there is nothing that it says otherwise than the tree
//! below, but for its own number.
//!
//! **A look-up gives the number that the tree below has for a file.** It takes no memory and no lock, and leaves nothing. Names of its own are the
//! first thing that it will have to take its lock for.
//!
//! **Whoever keeps a file has it as [`Which::Held`],** and only then does the layer have a record of it, with the personalities' notes: `kept.rs`.
use crate::{
    Asker, Asks, Attr, Can, ChangeEnd, Custody, Each, FileEnd, FileId, FileNr, Held, Keeps, Key,
    Lasts, ListedEnd, Look, Mark, MayWrite, Name, Node, Notes, ReadEnd, Refused, Seen, SeenNode,
    Takes, TakesNotes, Tree, TreeId, TreeSize, What, Which,
    kept::{Keeper, Kept},
    names::NO_ENTRY,
    wrong,
};
use carrick_mem::{Bytes, MemObject, Pool, Pooled, Purse, Ref, Sys, TakeError, Tally, as_dyn};
use carrick_sync::{At, Current, Drain, MayAllocate, PositionL, Top, TreeL, Until};
use carrick_wire::must;
use core::any::Any;

impl<S: Sys> Held for Keeper<S> {}

/// What a layer begins with.
pub struct NewLayer<S: Sys> {
    /// No other tree of this machine has it. Files of two containers are never the same, also over one image.
    pub id: TreeId,
    /// Who pays for each file that somebody keeps. The layer itself counts for nobody: it has a few hundred bytes, as each container does.
    pub by: Ref<Tally<S>>,
}
/// Why there is no layer.
#[derive(Debug)]
pub enum NoLayer {
    /// What should lie below [can change](Custody), or [can do](Can) something that a layer doesn't pass on.
    NotFrozen,
    Memory(TakeError),
}
impl From<TakeError> for NoLayer {
    fn from(why: TakeError) -> NoLayer {
        NoLayer::Memory(why)
    }
}
/// Where layers and all that belongs to them come from. A kernel has one.
pub struct Layers<S: Sys> {
    layers: Pool<Layer<S>>,
    kept: Pool<Kept<S>>,
    keepers: Pool<Keeper<S>>,
    purses: Pool<Purse<S>>,
}
impl<S: Sys> Layers<S> {
    /// What counts for each file that somebody keeps.
    ///
    /// Bare: bytes, of theirs and of the file's record.
    pub const AN_OPEN_FILE: [usize; 2] = Keeper::<S>::SIZES;
    #[expect(clippy::new_without_default, reason = "it's made once, in a `static`")]
    pub const fn new() -> Self {
        Layers {
            layers: Pool::new::<S>(),
            kept: Pool::new::<S>(),
            keepers: Pool::new::<S>(),
            purses: Pool::new::<S>(),
        }
    }
    /// A new layer over the tree with this root. This is its own root.
    pub fn over<H: MayAllocate>(
        &'static self,
        at: &mut At<'_, H>,
        below: &Node<S>,
        new: NewLayer<S>,
    ) -> Result<Node<S>, NoLayer> {
        let stays = (below.custody(), below.can()) == (Custody::Frozen, Can::READ);
        if !stays && !wrong!(ALayerLiesOverAnything) {
            return Err(NoLayer::NotFrozen);
        }
        let purse = Ref::new(at, &self.purses, Purse::new(new.by))?;
        let kept = Ref::new(at, &self.kept, Kept::new(&self.keepers, purse))?;
        let root = below.its_tree().1;
        let layer = Layer {
            id: new.id,
            below: below.clone(),
            kept,
        };
        let layer = Ref::new(at, &self.layers, layer)?;
        Ok(Node::of(as_dyn!(layer, dyn Tree<S>), root))
    }
}

/// It ends with its last mount and its last open file.
struct Layer<S: Sys> {
    id: TreeId,
    /// The root of the tree below. Only that tree is asked for.
    below: Node<S>,
    kept: Ref<Kept<S>>,
}
impl<S: Sys> Pooled for Layer<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// What somebody has who keeps a file. `None` for what has only been looked up.
fn keeper<S: Sys>(of: &Which) -> Option<&Keeper<S>> {
    match of {
        Which::Key(_) => None,
        Which::Held(_, held) => {
            let held: &dyn Any = &**held;
            Some(must(held.downcast_ref(), "a file of this layer"))
        }
    }
}
/// What the tree below calls it. **A layer's own file number is the one from below,** so this is no more than that.
fn below<S: Sys>(of: &Which) -> Which {
    match keeper::<S>(of) {
        Some(keeper) => Which::Key(keeper.key),
        None => of.clone(),
    }
}
impl<S: Sys> Layer<S> {
    fn tree(&self) -> &dyn Tree<S> {
        self.below.its_tree().0
    }
    /// It's the same file, and in another tree.
    fn ours(&self, id: FileId) -> FileId {
        if wrong!(ALayerHasItsImagesNumber) {
            return id;
        }
        FileId {
            tree: self.id,
            ..id
        }
    }
    fn nr(&self, key: Key) -> FileNr {
        if wrong!(AllFilesHaveOneRecord) {
            return FileNr(7);
        }
        FileNr(self.tree().id(&Which::Key(key)).nr)
    }
    /// All that the tree below has to say comes before the hold.
    #[inline(never)]
    fn looks(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (folder, which): (Option<&Attr>, &Which),
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        let attr = self.attr(at, by, which, until)?;
        let look = |at: &mut At<'_, TreeL>, notes: &mut Notes| -> Result<(), Refused> {
            let node = Some(SeenNode::that_stays(&attr, Some(notes)));
            look(
                at,
                Seen {
                    folder,
                    node,
                    new: None,
                },
            )
        };
        if let Some(keeper) = keeper::<S>(which) {
            if wrong!(AnOpenFileShowsNoNotes) {
                let alone = Kept::keeps(&self.kept, at, (FileNr(0), keeper.key), look)?;
                alone.1?;
                return Ok(which.clone());
            }
            self.kept.looks(at, keeper.file, look)?;
            if wrong!(AnOpenFileComesBackAsANumber) {
                return Ok(below::<S>(which));
            }
            return Ok(which.clone());
        }
        let key = which.key();
        let (keeper, said) = Kept::keeps(&self.kept, at, (self.nr(key), key), look)?;
        said?;
        Ok(Which::Held(NO_ENTRY, as_dyn!(keeper, dyn Held)))
    }
}
impl<S: Sys> Tree<S> for Layer<S> {
    fn can(&self) -> Can {
        Can {
            notes: TakesNotes::Yes,
            ..Can::READ
        }
    }
    /// As long as nothing can be changed.
    fn custody(&self) -> Custody {
        Custody::Frozen
    }
    fn id(&self, of: &Which) -> FileId {
        self.ours(self.tree().id(&below::<S>(of)))
    }
    fn lasts(&self, of: &Which) -> Lasts {
        self.tree().lasts(&below::<S>(of))
    }
    fn space(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        until: Until,
    ) -> Result<TreeSize, FileEnd> {
        self.tree().space(at, by, until)
    }
    fn attr(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Attr, FileEnd> {
        let mut attr = self.tree().attr(at, by, &below::<S>(of), until)?;
        attr.id = self.ours(attr.id);
        Ok(attr)
    }
    fn alive(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        asks: Asks,
    ) -> Result<(), FileEnd> {
        self.tree().alive(at, by, &below::<S>(of), asks)
    }
    fn find(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        folder: &Which,
        name: Name<'_>,
        until: Until,
    ) -> Result<Option<Which>, FileEnd> {
        let found = self.tree().find(at, by, &below::<S>(folder), name, until)?;
        #[cfg(carrick_planted)]
        if let Some(found) = &found
            && wrong!(ALookUpLeavesARecord)
        {
            self.kept.leaves_a_record(at, self.nr(found.key()))?
        }
        Ok(found)
    }
    fn parent(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Which, FileEnd> {
        self.tree().parent(at, by, &below::<S>(of), until)
    }
    fn above(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Option<(Which, Bytes<S>)>, FileEnd> {
        self.tree().above(at, by, &below::<S>(of), until)
    }
    fn list(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        folder: &Which,
        after: Mark,
        until: Until,
        each: &mut Each<'_>,
    ) -> Result<ListedEnd<()>, FileEnd> {
        (self.tree()).list(at, by, &below::<S>(folder), after, until, each)
    }
    fn last_mark(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        folder: &Which,
        until: Until,
    ) -> Result<Mark, FileEnd> {
        self.tree().last_mark(at, by, &below::<S>(folder), until)
    }
    fn target(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        until: Until,
    ) -> Result<Bytes<S>, FileEnd> {
        self.tree().target(at, by, &below::<S>(of), until)
    }
    fn read(
        &self,
        at: &mut At<'_, Top>,
        me: &Current<'_, S>,
        of: &Which,
        from: u64,
        to: &mut dyn Takes<S>,
        until: Until,
    ) -> Result<usize, ReadEnd> {
        (self.tree()).read(at, me, &below::<S>(of), from, to, until)
    }
    /// The pages are those of the tree below. So all containers over one image share them.
    fn object(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        writes: MayWrite,
        until: Until,
    ) -> Result<Ref<MemObject<S>>, ChangeEnd> {
        (self.tree()).object(at, by, &below::<S>(of), writes, until)
    }
    /// The name can't go meanwhile. So it's enough to look for it before the hold.
    fn ask(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (what, _): (What<'_>, Keeps),
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        let (folder, name) = match what {
            What::Name(folder, name) => (folder, name),
            What::Opened(which) => return self.looks(at, by, (None, which), until, look),
        };
        let found = self.tree().find(at, by, &below::<S>(folder), name, until)?;
        let missing = if wrong!(AMissingNameIsReadOnly) {
            ChangeEnd::ReadOnly
        } else {
            ChangeEnd::Missing
        };
        let found = found.ok_or(missing)?;
        let mut folder = self.attr(at, by, folder, until)?;
        if wrong!(ALookSeesTheImagesFolder) {
            folder.id.tree = self.tree().id(&found).tree
        }
        let folder = (!wrong!(ALookSeesNoFolder)).then_some(&folder);
        self.looks(at, by, (folder, &found), until, look)
    }
}
