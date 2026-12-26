//! A packed image's tables, one record at a time.
use crate::TreeSize;
use carrick_mem::ImageBytes;
use carrick_wire::{
    Cursor, Record,
    image::{
        BadImage, Folder, Name, NameNr, NodeNr, PackedHead, PackedName, PackedNode, Piece, Tables,
        What,
    },
    must, wrong,
};
use core::cmp::Ordering;

/// Something in the image makes no sense, or leads outside.
pub(crate) struct Damaged;

/// Nobody else looks into an image: `clippy.toml` says so.
///
/// Bare: what they mean, the format says.
#[expect(clippy::disallowed_methods, reason = "it's for this file")]
fn piece(image: &ImageBytes, at: Piece) -> Option<&'static [u8]> {
    image.piece(at)
}
/// An image, for as long as one question to it takes.
///
/// [`Tables`] sees whether a record makes sense by itself. What shows only to whoever goes from one to the next is seen here:
/// names that are out of order, and a name that leads to a folder which is somewhere else.
#[derive(Clone, Copy)]
pub(crate) struct Reader {
    image: ImageBytes,
    tables: Tables,
}
impl Reader {
    /// It looks at the head each time, so that a [`Node`](crate::Node) is four words and no more.
    pub fn new(image: ImageBytes) -> Result<Reader, BadImage> {
        let head = piece(&image, Piece::HEAD);
        let head = head.and_then(|head| Cursor::new(head).take::<PackedHead>());
        let head = head.ok_or(BadImage("the length"))?;
        let tables = head.tables(image.file_len())?;
        Ok(Reader { image, tables })
    }
    pub fn size(&self) -> TreeSize {
        TreeSize {
            bytes: self.image.file_len(),
            files: self
                .tables
                .nodes()
                .saturating_sub(wrong!(NobodyCountsTheRoot).into()),
        }
    }
    /// Bare: a file's, or a name's that nobody has looked at yet.
    pub fn bytes(&self, at: Option<Piece>) -> Result<&'static [u8], Damaged> {
        let bytes = at.and_then(|at| piece(&self.image, at));
        if wrong!(ANumberIsTrusted) {
            return Ok(must(bytes, "an image has what it says"));
        }
        bytes.ok_or(Damaged)
    }
    fn record<T: Record>(&self, at: Option<Piece>) -> Result<T, Damaged> {
        Cursor::new(self.bytes(at)?).take().ok_or(Damaged)
    }
    pub fn node(&self, nr: NodeNr) -> Result<(PackedNode, What), Damaged> {
        let node = self.record(self.tables.node(nr))?;
        let what = self.tables.what(nr, &node).ok_or(Damaged)?;
        Ok((node, what))
    }
    /// A name, and whose it is.
    pub fn name(&self, nr: NameNr) -> Result<(Name<'static>, NodeNr), Damaged> {
        let name: PackedName = self.record(self.tables.name(nr))?;
        let text = Name::new(self.bytes(self.tables.text(&name))?);
        Ok((text.map_err(|_| Damaged)?, name.node()))
    }

    /// By halves, because names are sorted. If they aren't, it ends as always, and may miss one.
    pub fn find(
        &self,
        folder: Folder,
        wanted: Name<'_>,
    ) -> Result<Option<(NameNr, NodeNr)>, Damaged> {
        let (mut from, mut to) = (0, folder.len());
        if wrong!(ASearchMissesTheLastName) {
            to = to.saturating_sub(1)
        }
        while from < to {
            let middle = from.midpoint(to);
            let nr = folder.name(middle).ok_or(Damaged)?;
            let (name, node) = self.name(nr)?;
            match wanted.cmp(&name) {
                Ordering::Less => to = middle,
                Ordering::Equal => return Ok(Some((nr, node))),
                Ordering::Greater => from = middle.saturating_add(1),
            }
        }
        // Behind a folder's last name is the first one of another folder.
        if wrong!(ASearchGoesNextDoor) {
            let last = folder.name(folder.len().saturating_sub(1));
            if let Some(next) = last.and_then(NameNr::next) {
                let (name, node) = self.name(next)?;
                return Ok((name == wanted).then_some((next, node)));
            }
        }
        Ok(None)
    }
    /// What name number `name` in folder `above` leads to. A folder says itself where it is and what it's called. If that is
    /// something else, it isn't here, or it would be in two places, or even below itself.
    pub fn follow(
        &self,
        above: NodeNr,
        name: NameNr,
        to: NodeNr,
    ) -> Result<(PackedNode, What), Damaged> {
        let (node, what) = self.node(to)?;
        let here = match what {
            What::Folder(folder) => (folder.parent(), folder.own_name()) == (above, Some(name)),
            What::File(_) | What::Link(_) | What::Special => true,
        };
        if here || wrong!(AnyWayIsRight) {
            Ok((node, what))
        } else {
            Err(Damaged)
        }
    }
    /// The folder that `folder` is in, and what it's called there. `None` for the root. Whoever has a folder came through that
    /// one, by that name, and [`follow`](Reader::follow) compared them.
    pub fn above(&self, folder: Folder) -> Result<Option<(NodeNr, Name<'static>)>, Damaged> {
        let Some(name) = folder.own_name() else {
            return Ok(None);
        };
        Ok(Some((folder.parent(), self.name(name)?.0)))
    }
}
