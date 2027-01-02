//! A tree for under a layer, whose only file breaks off behind its first page. No image that the packer makes does that.
use super::{Cx, Node};
use carrick_arch::PAGE;
use carrick_files::{
    Asker, Asks, Attr, Can, ChangeEnd, Custody, Each, EntryNr, FileEnd, FileId, FileNr, Found,
    Frozen, Keeps, Key, Kind, Lasts, ListedEnd, Look, Mark, MayWrite, Name, OwnerBytes, ReadEnd,
    RowNr, SaysTimes, Takes, Times, Tree, TreeId, TreeSize, WallTime, What, Which,
};
use carrick_ladder::fake_cpu::Fake;
use carrick_mem::{Bytes, MemObject, Pool, Pooled, Ref, as_dyn};
use carrick_sync::{At, Current, Drain, PositionL, StreamL, Top, Until};

/// What comes behind the first page.
#[derive(Clone, Copy)]
pub enum Breaks {
    /// So many bytes and no more, though the file says that it's longer.
    Ends(usize),
    /// A refusal, as no other tree here says it for a read.
    Denies,
    /// The bytes that belong there. Something else happens as well.
    Meets(fn(&mut At<'_, StreamL>)),
}
struct BreaksOff {
    /// How long its file says that it is.
    len: u64,
    breaks: Breaks,
}
impl Pooled for BreaksOff {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
static TREES: Pool<BreaksOff> = Pool::new::<Fake>();
const ROOT: FileNr = FileNr(1);
const FILE: FileNr = FileNr(2);
const ITS_ENTRY: EntryNr = EntryNr(3);

pub fn breaks_off(cx: &mut Cx<'_, '_, '_>, len: u64, breaks: Breaks) -> Node {
    let tree = BreaksOff { len, breaks };
    let tree = Ref::new(cx.at, &TREES, tree).expect("there is memory");
    Node::of(as_dyn!(tree, dyn Tree<Fake>), key(ROOT))
}
fn key(file: FileNr) -> Key {
    Key::row(RowNr::new(file.0 as u32))
}
fn is_the_root(of: &Which) -> bool {
    matches!(of, Which::Key(it) if *it == key(ROOT))
}
impl Tree<Fake> for BreaksOff {
    fn can(&self) -> Can {
        Can::READ
    }
    fn custody(&self) -> Custody {
        Custody::Frozen
    }
    fn frozen(&self) -> Option<&dyn Frozen<Fake>> {
        Some(self)
    }
    fn id(&self, of: &Which) -> FileId {
        let nr = if is_the_root(of) { ROOT } else { FILE };
        FileId {
            tree: TreeId::new(9300),
            nr: nr.0,
        }
    }
    fn lasts(&self, _: &Which) -> Lasts {
        Lasts::AsLongAsItsTree
    }
    fn space(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: Until,
    ) -> Result<TreeSize, FileEnd> {
        Ok(TreeSize {
            bytes: self.len,
            files: 2,
            free: 0,
        })
    }
    fn attr(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        of: &Which,
        _: Until,
    ) -> Result<Attr, FileEnd> {
        let (kind, size, links) = match is_the_root(of) {
            true => (Kind::Folder, 0, 2),
            false => (Kind::File, self.len, 1),
        };
        Ok(Attr {
            id: self.id(of),
            kind,
            size,
            links,
            times: Times::all(WallTime(0)),
            runnable: false,
            owner: OwnerBytes::ZERO,
        })
    }
    fn alive(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: Asks,
    ) -> Result<(), FileEnd> {
        Ok(())
    }
    fn find(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        folder: &Which,
        name: Name<'_>,
        _: Until,
    ) -> Result<Option<Which>, FileEnd> {
        assert!(is_the_root(folder), "it's the only folder");
        let found = self.entry(ROOT, name)?;
        Ok(found.map(|found| self.which(found.file)))
    }
    fn parent(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: Until,
    ) -> Result<Which, FileEnd> {
        Ok(self.which(ROOT))
    }
    fn above(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: Until,
    ) -> Result<Option<(Which, Bytes<Fake>)>, FileEnd> {
        unreachable!("no test here asks")
    }
    fn list(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: Mark,
        _: Until,
        _: &mut Each<'_>,
    ) -> Result<ListedEnd<()>, FileEnd> {
        unreachable!("no test here asks")
    }
    fn target(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: Until,
    ) -> Result<Bytes<Fake>, FileEnd> {
        Err(FileEnd::OtherKind)
    }
    fn wanted_soon(&self, _: &mut At<'_, Top>, _: &Which, _: u64, _: usize) {}
    /// A page at most, as it may be asked for more.
    fn read(
        &self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, Fake>,
        _: &Which,
        from: u64,
        to: &mut dyn Takes<Fake>,
        _: Until,
    ) -> Result<usize, ReadEnd> {
        let mut end = self.len;
        if from >= PAGE as u64 {
            match self.breaks {
                Breaks::Ends(more) => end = (PAGE + more) as u64,
                Breaks::Denies => return Err(FileEnd::Denied.into()),
                Breaks::Meets(what) => what(at),
            }
        }
        let some = to.left().min((end - from) as usize).min(PAGE);
        to.takes(at, me, &[b'b'; PAGE][..some])
            .map_err(ReadEnd::Memory)?;
        Ok(some)
    }
    fn object(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: MayWrite,
        _: Until,
    ) -> Result<Ref<MemObject<Fake>>, ChangeEnd> {
        unreachable!("no test here asks")
    }
    fn ask(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: (What<'_>, Keeps),
        _: Until,
        _: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        unreachable!("a layer keeps its files itself")
    }
    fn for_writing(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, Fake>,
        _: &Which,
        _: &SaysTimes<'_>,
        _: Until,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
}
impl Frozen<Fake> for BreaksOff {
    fn which(&self, file: FileNr) -> Which {
        key(file).into()
    }
    fn free_numbers(&self) -> Found {
        Found {
            entry: EntryNr(4),
            file: FileNr(3),
        }
    }
    fn entry(&self, _: FileNr, name: Name<'_>) -> Result<Option<Found>, FileEnd> {
        let its = Found {
            entry: ITS_ENTRY,
            file: FILE,
        };
        Ok((name.bytes() == b"file").then_some(its))
    }
    fn called(&self, _: EntryNr) -> Result<Name<'_>, FileEnd> {
        Ok(Name::new(b"file").expect("a name"))
    }
    fn folder_above(&self, _: FileNr) -> Result<FileNr, FileEnd> {
        Ok(ROOT)
    }
    fn count(&self, _: FileNr) -> Result<u64, FileEnd> {
        Ok(1)
    }
}
