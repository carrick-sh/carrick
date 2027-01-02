//! Generated ("made-up") trees and per-open text buffers.
//!
//! A [`MadeUp`] tree produces its nodes, listings, and file/link texts on demand without backing
//! image bytes. Each node is identified by a small [`Key`] whose meaning belongs to the tree.
//! [`Shown`] holds a generated file's text for one open file descriptor, building a refreshed
//! copy beside the previous one so a mid-way failure never leaves a half-built text behind.
use crate::{
    Attr, Can, ChangeEnd, Custody, Data, Each, FileEnd, FileId, Finds, HasAttributes, Keeps,
    KeptRoom, Kind, Lasts, Listed, ListedEnd, Look, Makes, Mark, MayWrite, Name, OwnerBytes,
    ReadEnd, Removes, SaysTimes, Sought, Takes, TakesNotes, Tree, TreeSize, WasRead, Which, Whose,
    tree::{self, ask_where_nobody_writes},
};
use carrick_arch::Pages;
use carrick_mem::{Array, Bytes, MemObject, Pooled, Ref, Sys};
use carrick_sync::{At, ChangeL, Current, Drain, PositionL, StreamL, Top, Until};
use carrick_wire::{image::LONGEST_TARGET, must, wrong};
use core::{
    any::Any,
    num::NonZeroU64,
    ops::{ControlFlow, Deref},
};

/// Identifies a row or template within a [`MadeUp`] tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RowNr(
    /// Bare: tree-defined row index.
    u32,
);
impl RowNr {
    /// Bare: tree-defined row index.
    pub const fn new(nr: u32) -> RowNr {
        RowNr(nr)
    }
    /// Bare: tree-defined row index.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// Maximum total byte length of a generated file's text or link target from [`MadeUp::text`], if its tree says nothing else.
pub const MAX_TEXT_LEN: usize = 4096;

/// A tree-defined number paired with the monotonic birth that distinguishes a reused number
/// from an earlier entity. Only a tree makes one, once it has resolved a number under its own lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Named {
    /// Bare: tree-defined entity number (never interpreted by the core).
    nr: u32,
    /// Monotonic birth sequence number never given out twice.
    birth: NonZeroU64,
}
impl Named {
    /// Pairs a tree-defined number with its monotonic birth.
    ///
    /// Bare: tree-defined entity number.
    pub const fn new(nr: u32, birth: NonZeroU64) -> Named {
        Named { nr, birth }
    }
    /// Bare: tree-defined entity number.
    pub const fn nr(self) -> u32 {
        self.nr
    }
    pub const fn birth(self) -> NonZeroU64 {
        self.birth
    }
}

/// Identifies one node inside a [`MadeUp`] tree.
///
/// The core never interprets `row`, `of`, or `inside`: their meaning is the tree's own.
/// Every reusable entity number carried in a key is paired with its birth inside [`Named`],
/// so a number without a birth cannot be written down here. A path component whose number has
/// no birth of its own (for example, a descriptor number looked up anew on each access) would
/// belong in a separate field of its own, never as a `Named` with an invented birth.
///
/// Layout: `of_birth` (8 bytes, `Option<NonZeroU64>`), `inside_birth` (8 bytes,
/// `Option<NonZeroU64>`), `row` (4 bytes, `RowNr(u32)`), `of_nr` (4 bytes, `u32`), `inside_nr`
/// (4 bytes, `u32`), `spare` (1 byte), plus 3 bytes of tail padding = 32 bytes total. No number or birth is
/// truncated; storing the births and numbers in separate fields only removes the internal
/// padding that two `Option<Named>` fields would otherwise carry. `Key::new` always sets
/// `of_nr = 0` when `of` is `None` and `inside_nr = 0` when `inside` is `None`, so derived
/// `PartialEq`/`Eq` is canonical.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    pub row: RowNr,
    of_birth: Option<NonZeroU64>,
    inside_birth: Option<NonZeroU64>,
    /// Bare: full 32-bit entity number for `of` (0 when `of_birth` is `None`).
    of_nr: u32,
    /// Bare: full 32-bit entity number for `inside` (0 when `inside_birth` is `None`).
    inside_nr: u32,
    /// Always false. A `bool` has room for other numbers, so [`Which`](crate::Which) needs none of its own to say that it has a key.
    spare: bool,
}
// Every field keeps the full width of its type (`RowNr` = 32 bits, `nr` = 32 bits,
// `birth` = 64 bits) with zero truncation, fitting in 32 bytes (4 words).
const _: [(); 4] = [(); size_of::<RowNr>()];
const _: [(); 8] = [(); size_of::<Option<NonZeroU64>>()];
const _: [(); 32] = [(); size_of::<Key>()];
impl Key {
    /// Builds a key from a row and optional named entities.
    pub const fn new(row: RowNr, of: Option<Named>, inside: Option<Named>) -> Key {
        let (of_nr, of_birth) = match of {
            Some(named) => (named.nr, Some(named.birth)),
            None => (0, None),
        };
        let (inside_nr, inside_birth) = match inside {
            Some(named) => (named.nr, Some(named.birth)),
            None => (0, None),
        };
        Key {
            row,
            of_birth,
            inside_birth,
            of_nr,
            inside_nr,
            spare: false,
        }
    }
    /// A key for a fixed row with no named entities.
    pub const fn row(row: RowNr) -> Key {
        Key::new(row, None, None)
    }
    /// Same named entities on a different row.
    pub const fn with_row(self, row: RowNr) -> Key {
        Key { row, ..self }
    }
    /// The outer named entity, if any.
    pub const fn of(self) -> Option<Named> {
        match self.of_birth {
            Some(birth) => Some(Named {
                nr: self.of_nr,
                birth,
            }),
            None => None,
        }
    }
    /// The inner named entity, if any.
    pub const fn inside(self) -> Option<Named> {
        match self.inside_birth {
            Some(birth) => Some(Named {
                nr: self.inside_nr,
                birth,
            }),
            None => None,
        }
    }
    /// Whether this key names any transient entity with a birth.
    pub(crate) const fn has_birth(self) -> bool {
        self.of_birth.is_some() || self.inside_birth.is_some()
    }
}

/// What a caller is asking about a made-up node's liveness.
///
/// A tree may distinguish whether a node still stands as a folder to stand in
/// (`Stands`), whether its path may still be named (`Named`), and whether its
/// contents are still present (`Used`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asks {
    /// Does the node still stand as a folder to stand in?
    Stands,
    /// May its path still be named?
    Named,
    /// Are its contents still present?
    Used,
}

/// Who is asking a tree a question: the kernel thread token and the personality's own thread.
///
/// A tree that doesn't recognize `who`'s concrete type refuses identity-dependent lookups with
/// [`FileEnd::Gone`].
pub struct Asker<'a, S: Sys> {
    pub me: &'a Current<'a, S>,
    pub who: &'a dyn Any,
    /// Whose bytes and [notes](crate::Notes) they mean.
    pub whose: Whose,
}
impl<'a, S: Sys> Asker<'a, S> {
    pub fn new(me: &'a Current<'a, S>, who: &'a dyn Any) -> Self {
        Asker::of(Whose::First, me, who)
    }
    pub fn of(whose: Whose, me: &'a Current<'a, S>, who: &'a dyn Any) -> Self {
        Asker { me, who, whose }
    }
    /// An asker without a personality thread (for image-only callers and unit tests).
    pub fn nobody(me: &'a Current<'a, S>) -> Self {
        static NOBODY: () = ();
        Asker::new(me, &NOBODY)
    }
}

/// Whether a portioned [`MadeUp::list`] or [`MadeUp::text`] has more after this portion.
///
/// An empty [`Portion`] paired with `More::Yes(next)` is **not** the end of a listing: the
/// caller breathes and continues from `next`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum More {
    No,
    Yes(Mark),
}

/// Stack buffer for a single entry name (up to 255 bytes, matching [`Name::LONGEST`]) returned by
/// [`MadeUp::above`].
pub struct NameBuf {
    /// Bare: UTF-8/byte name without a NUL terminator.
    bytes: [u8; 255],
    /// Bare: number of valid bytes in `bytes`.
    len: u8,
}
impl NameBuf {
    pub const fn new() -> Self {
        NameBuf {
            bytes: [0; 255],
            len: 0,
        }
    }
    /// Replaces the buffered name. Returns `false` if `bytes` exceeds 255 bytes.
    ///
    /// Bare: entry name bytes without NUL or `/`.
    pub fn set(&mut self, bytes: &[u8]) -> bool {
        let Ok(len) = u8::try_from(bytes.len()) else {
            return false;
        };
        if let Some(dst) = self.bytes.get_mut(..bytes.len()) {
            dst.copy_from_slice(bytes);
            self.len = len;
            true
        } else {
            false
        }
    }
    /// Bare: entry name bytes.
    pub fn as_bytes(&self) -> &[u8] {
        let len = usize::from(self.len);
        self.bytes.get(..len).unwrap_or(&[])
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}
impl Default for NameBuf {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
struct EntryMeta {
    /// Bare: start offset in `Portion::buf`.
    start: u16,
    /// Bare: byte length in `Portion::buf`.
    len: u16,
    kind: Kind,
    owner: OwnerBytes,
    /// Bare: file number in the tree.
    nr: u64,
    mark: Mark,
}

impl EntryMeta {
    const EMPTY: EntryMeta = EntryMeta {
        start: 0,
        len: 0,
        kind: Kind::File,
        owner: OwnerBytes::ZERO,
        nr: 0,
        mark: Mark::FIRST,
    };
}

/// Stack-allocated batch of directory entries filled by [`MadeUp::list`].
///
/// Holds up to 12 entries and 256 bytes of names (fitting any valid [`Name`] up to 255 bytes)
/// with no heap allocation.
pub struct Portion {
    /// Bare: packed name bytes for `entries[..count]`.
    buf: [u8; Self::BUF_LEN],
    entries: [EntryMeta; Self::MAX_ENTRIES],
    /// Bare: bytes used in `buf`.
    used: u16,
    /// Bare: entries populated in `entries`.
    count: u8,
}
impl Portion {
    /// Maximum number of entries in one portion.
    pub const MAX_ENTRIES: usize = 12;
    /// Maximum packed name bytes in one portion (large enough for any single [`Name::LONGEST`]).
    pub const BUF_LEN: usize = 256;

    pub const fn new() -> Self {
        Portion {
            buf: [0; Self::BUF_LEN],
            entries: [EntryMeta::EMPTY; Self::MAX_ENTRIES],
            used: 0,
            count: 0,
        }
    }
    pub fn clear(&mut self) {
        self.used = 0;
        self.count = 0;
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// Appends one entry. Returns `false` if the portion is full (entry limit or byte limit).
    ///
    /// Bare: `nr` is the entry's file number in its tree.
    pub fn push(
        &mut self,
        name: Name<'_>,
        nr: u64,
        kind: Kind,
        owner: OwnerBytes,
        mark: Mark,
    ) -> bool {
        let count = usize::from(self.count);
        if count >= Self::MAX_ENTRIES {
            return false;
        }
        let bytes = name.bytes();
        let Ok(len) = u16::try_from(bytes.len()) else {
            return false;
        };
        let Some(end) = self.used.checked_add(len) else {
            return false;
        };
        let start_usize = usize::from(self.used);
        let end_usize = usize::from(end);
        let Some(dst) = self.buf.get_mut(start_usize..end_usize) else {
            return false;
        };
        dst.copy_from_slice(bytes);
        let Some(slot) = self.entries.get_mut(count) else {
            return false;
        };
        *slot = EntryMeta {
            start: self.used,
            len,
            kind,
            owner,
            nr,
            mark,
        };
        self.used = end;
        self.count = self.count.saturating_add(1);
        true
    }
    /// Iterates the entries stored in this portion.
    pub fn iter(&self) -> impl Iterator<Item = Listed<'_>> {
        let count = usize::from(self.count);
        let slice = self.entries.get(..count).unwrap_or(&[]);
        slice.iter().map(|meta| {
            let start = usize::from(meta.start);
            let end = start.saturating_add(usize::from(meta.len));
            let bytes = must(self.buf.get(start..end), "portion entry bounds");
            let name = must(Name::new(bytes).ok(), "portion entry was a valid Name");
            Listed {
                name,
                nr: meta.nr,
                kind: meta.kind,
                owner: meta.owner,
                mark: meta.mark,
            }
        })
    }
}
impl Default for Portion {
    fn default() -> Self {
        Self::new()
    }
}

/// A generated tree of files, folders, and links (such as a virtual tree or a test tree).
///
/// All metadata and traversal methods take `At<'_, Drain>` (spinlocks allowed, no allocation,
/// no sleeping). [`text`](Self::text) takes `At<'_, ChangeL>` (allocation and prompt locks
/// allowed, never an endless wait for a program or the host) and produces at most
/// [`text_limit`](Self::text_limit) bytes.
pub trait MadeUp<S: Sys>: Any + Send + Sync {
    /// Stable file identifier for `key`.
    fn id(&self, key: Key) -> FileId;
    /// Attributes of `key` (may still succeed for an open handle whose entity has exited, as for
    /// `fstat` on a vanished folder; use [`alive`](Self::alive) to check liveness at path lookup).
    fn attr(&self, at: &mut At<'_, Drain>, by: &Asker<'_, S>, key: Key) -> Result<Attr, FileEnd>;
    /// Whether `key` still exists for the question `asks` (`Ok(())` or [`FileEnd::Gone`]).
    fn alive(
        &self,
        _at: &mut At<'_, Drain>,
        _by: &Asker<'_, S>,
        _key: Key,
        _asks: Asks,
    ) -> Result<(), FileEnd> {
        Ok(())
    }
    /// Parent key of `key` and its own name inside that parent (written to `name`).
    /// Returns `Ok(None)` for the root of this tree.
    fn above(
        &self,
        at: &mut At<'_, Drain>,
        by: &Asker<'_, S>,
        key: Key,
        name: &mut NameBuf,
    ) -> Result<Option<Key>, FileEnd>;
    /// Looks up `name` inside folder `key`.
    fn find(
        &self,
        at: &mut At<'_, Drain>,
        by: &Asker<'_, S>,
        key: Key,
        name: Name<'_>,
    ) -> Result<Option<Key>, FileEnd>;
    /// Lists entries in folder `key` after `after` into stack buffer `to`.
    /// Returning an empty `to` with [`More::Yes`] asks the caller to continue from the new mark.
    fn list(
        &self,
        at: &mut At<'_, Drain>,
        by: &Asker<'_, S>,
        key: Key,
        after: Mark,
        to: &mut Portion,
    ) -> Result<More, FileEnd>;
    /// Generates a file's text or a symbolic link's target into `to`.
    fn text(
        &self,
        at: &mut At<'_, ChangeL>,
        by: &Asker<'_, S>,
        key: Key,
        after: Mark,
        to: &mut Array<u8, S>,
    ) -> Result<More, FileEnd>;
    /// How long the text of `key` may become.
    ///
    /// Bare: a count of bytes.
    fn text_limit(&self, _key: Key) -> usize {
        MAX_TEXT_LEN
    }
    /// Maximum number of bytes a single [`write`](Self::write) to `key` reads from the caller's
    /// buffer, or `None` if `key` is read-only.
    ///
    /// Bare: byte count.
    fn write_limit(&self, _key: Key) -> Option<usize> {
        None
    }
    /// Writes `bytes` to a writable made-up file. Read-only rows return [`FileEnd::OtherKind`].
    ///
    /// Bare: raw bytes written by the caller.
    fn write(
        &self,
        _at: &mut At<'_, Drain>,
        _by: &Asker<'_, S>,
        _key: Key,
        _bytes: &[u8],
    ) -> Result<(), FileEnd> {
        Err(FileEnd::OtherKind)
    }
}

/// Any [`MadeUp`] tree as a [`Tree`]. Whoever has one puts it into its pool like this.
pub struct AsTree<T>(pub T);
impl<T> Deref for AsTree<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}
impl<T: Pooled> Pooled for AsTree<T> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        self.0.last(at)
    }
}
impl<T> AsTree<T> {
    /// All portions of a text, one behind the other.
    ///
    /// Bare: a count of bytes, and a text's.
    #[inline(never)]
    fn portions<S: Sys>(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        key: Key,
        limit: usize,
        to: &mut Array<u8, S>,
    ) -> Result<(), FileEnd>
    where
        T: MadeUp<S>,
    {
        const MAX_PORTIONS: usize = 64;
        let mut mark = Mark::default();
        for _ in 0..MAX_PORTIONS {
            let more = self.0.text(&mut at.lend::<ChangeL>(), by, key, mark, to)?;
            if to.len() > limit {
                return Err(FileEnd::Damaged);
            }
            match more {
                More::No => return Ok(()),
                More::Yes(next) => {
                    if next == mark {
                        return Err(FileEnd::Damaged);
                    }
                    mark = next;
                }
            }
        }
        Err(FileEnd::Damaged)
    }
}
impl<S: Sys, T: MadeUp<S>> Tree<S> for AsTree<T> {
    fn can(&self) -> Can {
        Can {
            data: Data::AsAText,
            nodes: Lasts::MayGo,
            notes: TakesNotes::No,
            makes: Makes::NOTHING,
            removes_now: Removes::No,
            finds: Finds::TheExactName,
            attributes: HasAttributes::No,
        }
    }
    /// It says something else whenever a program does something.
    fn custody(&self) -> Custody {
        Custody::Shared
    }
    fn id(&self, of: &Which) -> FileId {
        self.0.id(of.key())
    }
    fn lasts(&self, of: &Which) -> Lasts {
        if of.key().has_birth() {
            Lasts::MayGo
        } else {
            Lasts::AsLongAsItsTree
        }
    }
    /// It's nowhere, so it takes no room.
    fn space(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: Until,
    ) -> Result<TreeSize, FileEnd> {
        Ok(TreeSize {
            files: 0,
            bytes: 0,
            free: 0,
        })
    }
    fn attr(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Attr, FileEnd> {
        self.0.attr(&mut at.lend(), by, of.key())
    }
    fn pages(&self, _: &mut At<'_, PositionL>, _: &Which) -> Option<Pages> {
        None
    }
    fn alive(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        asks: Asks,
    ) -> Result<(), FileEnd> {
        self.0.alive(&mut at.lend(), by, of.key(), asks)
    }
    fn find(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        folder: &Which,
        name: Name<'_>,
        _: Until,
    ) -> Result<Option<Which>, FileEnd> {
        let found = self.0.find(&mut at.lend(), by, folder.key(), name)?;
        Ok(found.map(Which::Key))
    }
    #[inline(never)]
    fn parent(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Which, FileEnd> {
        let mut name = NameBuf::new();
        let above = self.0.above(&mut at.lend(), by, of.key(), &mut name)?;
        Ok(Which::Key(above.unwrap_or(of.key())))
    }
    #[inline(never)]
    fn above(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Option<(Which, Bytes<S>)>, FileEnd> {
        let mut name = NameBuf::new();
        let Some(above) = self.0.above(&mut at.lend(), by, of.key(), &mut name)? else {
            return Ok(None);
        };
        if name.is_empty() || Name::new(name.as_bytes()).is_err() {
            return Err(FileEnd::Damaged);
        }
        let name = Bytes::new(at, name.as_bytes())?;
        Ok(Some((Which::Key(above), name)))
    }
    #[inline(never)]
    fn list(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        folder: &Which,
        after: Mark,
        _: Until,
        each: &mut Each<'_>,
    ) -> Result<ListedEnd<()>, FileEnd> {
        const MAX_PORTIONS: usize = 8;
        let mut mark = after;
        let mut portion = Portion::new();
        for _ in 0..MAX_PORTIONS {
            portion.clear();
            let more = self.0.list(
                &mut at.lend::<Drain>(),
                by,
                folder.key(),
                mark,
                &mut portion,
            )?;
            if portion.is_empty() {
                if wrong!(AnEmptyPortionIsTheEnd) {
                    return Ok(ListedEnd::Done);
                }
                return Ok(match more {
                    More::No => ListedEnd::Done,
                    More::Yes(next) => ListedEnd::More(next),
                });
            }
            for one in portion.iter() {
                if let ControlFlow::Break(()) = each(at, one) {
                    return Ok(ListedEnd::Break(()));
                }
            }
            match more {
                More::No => return Ok(ListedEnd::Done),
                More::Yes(next) => mark = next,
            }
        }
        Ok(ListedEnd::More(mark))
    }
    #[inline(never)]
    fn target(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        _: Until,
    ) -> Result<Bytes<S>, FileEnd> {
        if self.0.attr(&mut at.lend(), by, of.key())?.kind != Kind::Link {
            return Err(FileEnd::OtherKind);
        }
        let mut to = Array::new();
        self.portions(at, by, of.key(), LONGEST_TARGET, &mut to)?;
        if to.is_empty() || to.contains(&0) && !wrong!(AZeroIsALetter) {
            return Err(FileEnd::Damaged);
        }
        Ok(Bytes::from_array(to))
    }
    fn was_read(&self, _: &mut At<'_, PositionL>, _: &Which, _: &WasRead<'_>) {}
    /// The host has none of it.
    fn wanted_soon(&self, _: &mut At<'_, Top>, _: &Which, _: u64, _: usize) {}
    /// Its texts belong to whoever has them open.
    fn read(
        &self,
        _: &mut At<'_, StreamL>,
        _: &Current<'_, S>,
        _: &Which,
        _: u64,
        _: &mut dyn Takes<S>,
        _: Until,
    ) -> Result<usize, ReadEnd> {
        Err(FileEnd::OtherKind.into())
    }
    fn finds(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: &Which,
        _: u64,
        _: Sought,
        _: Until,
    ) -> Result<Option<u64>, FileEnd> {
        Err(FileEnd::OtherKind)
    }
    /// Its texts belong to whoever has them open.
    fn for_writing(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: &Which,
        _: &SaysTimes<'_>,
        _: Until,
    ) -> Result<(), ChangeEnd> {
        Ok(())
    }
    fn keeps_room(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: &Which,
        _: (KeptRoom, &SaysTimes<'_>),
        _: Until,
    ) -> Result<(), ChangeEnd> {
        Err(ChangeEnd::ReadOnly)
    }
    fn object(
        &self,
        _: &mut At<'_, PositionL>,
        _: &Asker<'_, S>,
        _: &Which,
        _: MayWrite,
        _: Until,
    ) -> Result<Ref<MemObject<S>>, ChangeEnd> {
        Err(FileEnd::OtherKind.into())
    }
    #[inline(never)]
    fn ask(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        (what, _): (tree::What<'_>, Keeps),
        until: Until,
        look: &mut Look<'_>,
    ) -> Result<Which, ChangeEnd> {
        ask_where_nobody_writes(self, at, by, what, until, look)
    }
    fn text(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        to: &mut Array<u8, S>,
    ) -> Result<(), FileEnd> {
        self.portions(at, by, of.key(), self.0.text_limit(of.key()), to)
    }
    fn write_limit(&self, of: &Which) -> Option<usize> {
        self.0.write_limit(of.key())
    }
    fn write_text(
        &self,
        at: &mut At<'_, PositionL>,
        by: &Asker<'_, S>,
        of: &Which,
        text: &[u8],
    ) -> Result<(), FileEnd> {
        self.0.write(&mut at.lend(), by, of.key(), text)
    }
}

/// A generated file's text kept for one open file descriptor.
///
/// [`anew`](Self::anew) builds a new text beside any existing one and swaps it in only when
/// complete, so a mid-way error (such as running out of memory) leaves the previous text intact.
pub struct Shown<S: Sys>(Option<Array<u8, S>>);
impl<S: Sys> Shown<S> {
    pub const fn new() -> Self {
        Shown(None)
    }
    /// The last complete text built, if any.
    ///
    /// Bare: generated file bytes.
    pub fn bytes(&self) -> Option<&[u8]> {
        self.0.as_deref()
    }
    /// Builds a new text beside the previous one and replaces it only if `fill` succeeds.
    pub fn anew<E>(
        &mut self,
        fill: impl FnOnce(&mut Array<u8, S>) -> Result<(), E>,
    ) -> Result<(), E> {
        if wrong!(HalfATextIsAText) {
            let buf = self.0.insert(Array::new());
            return fill(buf);
        }
        let mut fresh = Array::new();
        fill(&mut fresh)?;
        self.0 = Some(fresh);
        Ok(())
    }
    /// Fills this buffer from all portions of a made-up `node`, enforcing [`MAX_TEXT_LEN`] and
    /// preserving any previous text if generation fails.
    pub fn fill<H: carrick_sync::MayWaitForever>(
        &mut self,
        node: &crate::Node<S>,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
    ) -> Result<(), FileEnd> {
        self.anew(|buf| node.read_all_text(at, by, buf))
    }
}
impl<S: Sys> Default for Shown<S> {
    fn default() -> Self {
        Self::new()
    }
}
