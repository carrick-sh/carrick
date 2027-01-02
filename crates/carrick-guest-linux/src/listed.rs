//! What is mounted, as a program reads it in `/proc/self/mounts` and `/proc/self/mountinfo`: proc_pid_mounts(5) and proc_pid_mountinfo(5). `df` and `mount`
//! go by it.
//!
//! A container's mounts never change after its launch, so its first thread writes both texts once. A folder on the way to a mount may get another name
//! later, and the texts don't say so: docs/linux.md, "Different for now". They are only text:
//! `/proc` is itself mounted, and if it kept the table, each would keep the other for ever.
use crate::{
    attributes::device_of,
    launch::no_file,
    load::{Loader, Steps},
    node::{Mounts, Place},
    paths::{Location, way_to},
    proc::{format_u32, format_u64},
};
use carrick_files::{MountNr, Writable};
use carrick_mem::{Array, Bytes, Ref, Sys, TakeError};
use carrick_sync::{At, Law, Level, Top};
use carrick_wire::{StartError, must, wrong};

/// Both are texts.
pub(crate) struct Listed<S: Sys> {
    pub(crate) mounts: Ref<Bytes<S>>,
    pub(crate) info: Ref<Bytes<S>>,
}
impl<S: Sys> Clone for Listed<S> {
    fn clone(&self) -> Self {
        Listed {
            mounts: self.mounts.clone(),
            info: self.info.clone(),
        }
    }
}
/// `None` until the first thread has written them.
pub(crate) struct Known<S: Sys>(pub(crate) Option<Listed<S>>);
impl<S: Sys> Law for Known<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Listed<S> {
    #[inline(never)]
    pub(crate) fn of(by: &mut Steps<'_, '_, S>, all: &Mounts<S>) -> Result<Listed<S>, StartError> {
        let (mut mounts, mut info) = (Array::new(), Array::new());
        for (root, on) in all.all() {
            let way = way_of(by, all, &root)?;
            let way = way.split_last().map_or(&[][..], |(_, way)| way);
            let kind = all.kind_of(&root);
            let one = One {
                nr: root.mount(),
                on,
                device: device_of(root.id()).numbers(),
                name: kind.is.name().to_bytes(),
                can_write: all.writable(&root) == Writable::Yes,
            };
            let words = || kind.is.words(kind.programs).map(|word| word.to_bytes());
            by.with(|at, _| {
                one.writes_info(&mut To(at, &mut info), way, words())?;
                one.writes_mount(&mut To(at, &mut mounts), way, words())
            })?;
        }
        Ok(Listed {
            mounts: Bytes::from_array(mounts).share(&mut by.cx.at)?,
            info: Bytes::from_array(info).share(&mut by.cx.at)?,
        })
    }
}
/// Where it is mounted, with a zero at the end.
///
/// Bare: a path.
#[inline(never)]
fn way_of<S: Sys>(
    by: &mut Steps<'_, '_, S>,
    all: &Mounts<S>,
    root: &Place<S>,
) -> Result<Array<u8, S>, StartError> {
    let place = Location {
        root: all.root(),
        folder: root.clone(),
    };
    way_to(by, all, place).map_err(no_file)
}
/// What both lists say of a mount.
struct One<'a> {
    nr: MountNr,
    on: Option<MountNr>,
    /// Bare: the two numbers of a device, for a list.
    device: [u32; 2],
    /// Bare: a part of the text. It's the kind of its file system, and nothing else is behind it.
    name: &'a [u8],
    can_write: bool,
}
impl One<'_> {
    /// Bare: a part of the text.
    fn may(&self) -> &'static [u8] {
        if self.can_write || wrong!(EveryMountIsReadWrite) {
            b"rw"
        } else {
            b"ro"
        }
    }
    /// Bare: a path, and parts of the text.
    fn writes_info<'w, S: Sys>(
        &self,
        to: &mut To<'_, '_, S>,
        way: &[u8],
        words: impl Iterator<Item = &'w [u8]>,
    ) -> Result<(), TakeError> {
        let (mut nr, mut small) = ([0; 24], [0; 16]);
        to.puts(format_u64(self.nr.get(), &mut nr))?;
        to.puts(b" ")?;
        // The root is in a mount that this container can't see. On Linux it has a number, and that isn't in the list either.
        to.puts(format_u64(self.on.map_or(0, MountNr::get), &mut nr))?;
        to.puts(b" ")?;
        let [major, minor] = self.device;
        to.puts(format_u32(major, &mut small))?;
        to.puts(b":")?;
        to.puts(format_u32(minor, &mut small))?;
        // Each mount shows all of its tree, from the root of that on.
        to.puts(b" / ")?;
        to.puts_path(way)?;
        to.puts(b" ")?;
        self.puts_words(to, words)?;
        for part in [b" - ", self.name, b" ", self.name, b" ", self.may(), b"\n"] {
            to.puts(part)?
        }
        Ok(())
    }
    /// Bare: a path, and parts of the text.
    fn writes_mount<'w, S: Sys>(
        &self,
        to: &mut To<'_, '_, S>,
        way: &[u8],
        words: impl Iterator<Item = &'w [u8]>,
    ) -> Result<(), TakeError> {
        to.puts(self.name)?;
        to.puts(b" ")?;
        to.puts_path(way)?;
        for part in [b" ", self.name, b" "] {
            to.puts(part)?
        }
        self.puts_words(to, words)?;
        // Nobody dumps it, and nobody checks it at the start: fstab(5).
        to.puts(b" 0 0\n")
    }
    /// Bare: parts of the text.
    fn puts_words<'w, S: Sys>(
        &self,
        to: &mut To<'_, '_, S>,
        words: impl Iterator<Item = &'w [u8]>,
    ) -> Result<(), TakeError> {
        to.puts(self.may())?;
        for word in words {
            to.puts(b",")?;
            to.puts(word)?
        }
        Ok(())
    }
}
struct To<'a, 't, S: Sys>(
    &'a mut At<'t, Top>,
    /// Bare: a text.
    &'a mut Array<u8, S>,
);
impl<S: Sys> To<'_, '_, S> {
    /// Bare: a part of the text.
    fn puts(&mut self, part: &[u8]) -> Result<(), TakeError> {
        let To(at, text) = self;
        text.reserve(at, part.len())?;
        for byte in part {
            must(text.push(*byte).ok(), "there is room for it")
        }
        Ok(())
    }
    /// A blank ends a field, and a line its mount. So these four have their number instead *(asked: Linux 6.12)*.
    ///
    /// Bare: a path.
    fn puts_path(&mut self, way: &[u8]) -> Result<(), TakeError> {
        for byte in way {
            match byte {
                b' ' if !wrong!(ABlankEndsAMountsName) => self.puts(b"\\040"),
                b'\t' => self.puts(b"\\011"),
                b'\n' => self.puts(b"\\012"),
                b'\\' => self.puts(b"\\134"),
                other => self.puts(&[*other]),
            }?
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
