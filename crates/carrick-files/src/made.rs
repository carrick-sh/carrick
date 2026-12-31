//! Generated ("made-up") trees and per-open text buffers.
//!
//! A [`MadeUp`] tree produces its nodes, listings, and file/link texts on demand without backing
//! image bytes. Each node is identified by a small [`Key`] whose meaning belongs to the tree.
//! [`Shown`] holds a generated file's text for one open file descriptor, building a refreshed
//! copy beside the previous one so a mid-way failure never leaves a half-built text behind.
use crate::{Attr, FileEnd, FileId, Kind, Listed, Mark, Name, OwnerBytes};
use carrick_mem::{Array, Sys};
use carrick_sync::{At, ChangeL, Current, Drain};
use carrick_wire::{must, wrong};
use core::{any::Any, num::NonZeroU64};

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

/// Maximum total byte length of a generated file's text or link target from [`MadeUp::text`].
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
/// (4 bytes, `u32`), plus 4 bytes of tail padding = 32 bytes total. No number or birth is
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
    pub const fn has_birth(self) -> bool {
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
}
impl<'a, S: Sys> Asker<'a, S> {
    pub fn new(me: &'a Current<'a, S>, who: &'a dyn Any) -> Self {
        Asker { me, who }
    }
    /// An asker without a personality thread (for image-only callers and unit tests).
    pub fn nobody(me: &'a Current<'a, S>) -> Self {
        static NOBODY: () = ();
        Asker { me, who: &NOBODY }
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
        mark: Mark(0),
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
/// [`MAX_TEXT_LEN`] bytes.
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
