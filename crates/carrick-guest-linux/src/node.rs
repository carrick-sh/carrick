//! Linux's handle on a `carrick-files` node: every wait passes through [`signal::wait_until_fatal`].
//!
//! Hiding `carrick_files::Node` behind this wrapper removes `Until` from every file operation in
//! `carrick-guest-linux`, so no caller can pass `Until::default()` and miss a fatal signal while
//! waiting on the host.
use crate::{
    linux::{Early, LinuxThread},
    load::Loader,
    signal::{self, AtWait},
};
use carrick_files::{Attr, BadImage, FileEnd, FileId, Listed, Mark, Name, ReadEnd, TreeSize};
use carrick_linux_abi::Errno;
use carrick_mem::{AccessError, Bytes, ImageBytes, MemObject, Ref, Sys, Transfer, UserRange};
use carrick_sync::{At, Current, Top, Until};
use carrick_wire::{must, stop, wrong};
use core::ops::ControlFlow;

/// A node in an image or filesystem whose waiting operations always honor fatal signals.
#[repr(transparent)]
pub(crate) struct Node<S: Sys>(carrick_files::Node<S>);
impl<S: Sys> Clone for Node<S> {
    fn clone(&self) -> Self {
        Node(self.0.clone())
    }
}

/// A folder's parent and its own name there.
pub(crate) struct Called<S: Sys> {
    pub(crate) above: Node<S>,
    pub(crate) name: Bytes<S>,
}

/// Why a file operation failed after running through [`signal::wait_until_fatal`].
pub(crate) enum NodeEnd {
    Early(Early),
    File(FileEnd),
}
impl NodeEnd {
    pub(crate) fn into_early(self, other_kind: Errno) -> Early {
        match self {
            NodeEnd::Early(early) => early,
            NodeEnd::File(FileEnd::NoMemory) => Errno::ENOMEM.into(),
            NodeEnd::File(FileEnd::Damaged) => Errno::EIO.into(),
            NodeEnd::File(FileEnd::OtherKind) => other_kind.into(),
            NodeEnd::File(FileEnd::Ended(_)) => stop("wait_until_fatal handles Ended"),
        }
    }
}

/// Why reading a file into user memory failed.
pub(crate) enum NodeReadEnd {
    Memory(AccessError),
    Node(NodeEnd),
}

fn until_for_file(until: Until) -> Until {
    if wrong!(AFileWaitIsDeafToSignals) {
        Until::default()
    } else {
        until
    }
}

fn wait_file<S: Sys, W: AtWait<S>, T>(
    at: &mut W,
    me: &LinuxThread<S>,
    mut op: impl FnMut(&mut At<'_, W::Level>, &Current<'_, S>, Until) -> Result<T, FileEnd>,
) -> Result<T, NodeEnd> {
    let mut non_wait = None;
    let got = signal::wait_until_fatal(at, me, |at, fatal| {
        at.with_wait(
            |tok, current, _, _| match op(tok, current, until_for_file(fatal.until())) {
                Ok(val) => Ok(Some(val)),
                Err(FileEnd::Ended(why)) => Err(why),
                Err(other) => {
                    non_wait = Some(other);
                    Ok(None)
                }
            },
        )
    });
    match got {
        Ok(Some(val)) => Ok(val),
        Ok(None) => Err(NodeEnd::File(must(non_wait, "non-wait error recorded"))),
        Err(early) => Err(NodeEnd::Early(early)),
    }
}

impl<S: Sys> Node<S> {
    pub(crate) fn root_of(image: ImageBytes) -> Result<Node<S>, BadImage> {
        carrick_files::Node::root_of(image).map(Node)
    }
    /// Only for the public `Opened::read` entry point used by standalone loader tests.
    pub(crate) fn from_raw(inner: carrick_files::Node<S>) -> Node<S> {
        Node(inner)
    }
    pub(crate) fn id(&self) -> FileId {
        self.0.id()
    }
    pub(crate) fn object(&self, at: &mut At<'_, Top>) -> Result<Ref<MemObject<S>>, FileEnd> {
        self.0.object(at)
    }

    pub(crate) fn attr<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Attr, NodeEnd> {
        wait_file(at, me, |tok, current, until| {
            self.0.attr(tok, current, until)
        })
    }
    pub(crate) fn whole_tree<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<TreeSize, NodeEnd> {
        wait_file(at, me, |tok, current, until| {
            self.0.whole_tree(tok, current, until)
        })
    }
    pub(crate) fn parent<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Node<S>, NodeEnd> {
        wait_file(at, me, |tok, current, until| {
            self.0.parent(tok, current, until).map(Node)
        })
    }
    pub(crate) fn target<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Bytes<S>, NodeEnd> {
        wait_file(at, me, |tok, current, until| {
            self.0.target(tok, current, until)
        })
    }
    /// `Ended` only comes before anything has been handed out, so retrying from `after` after a
    /// caught signal never yields a name twice.
    pub(crate) fn list<W: AtWait<S>, B>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        after: Mark,
        mut each: impl FnMut(&mut At<'_, W::Level>, &Current<'_, S>, Listed<'_>) -> ControlFlow<B>,
    ) -> Result<ControlFlow<B>, NodeEnd> {
        wait_file(at, me, |tok, current, until| {
            self.0.list(tok, current, after, until, |tok, one| {
                each(tok, current, one)
            })
        })
    }
    /// `Ended` only comes before anything has been handed out, so retrying from `from` after a
    /// caught signal never copies bytes into the wrong place.
    ///
    /// Bare: byte offset into the file, and count of bytes read.
    pub(crate) fn read<W: AtWait<S, Level = Top>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        from: u64,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
    ) -> Result<usize, NodeReadEnd> {
        let mut non_wait = None;
        let got = signal::wait_until_fatal(at, me, |at, fatal| {
            let until = until_for_file(fatal.until());
            at.with_wait(
                |tok, current, _, _| match self.0.read(tok, current, from, to, until) {
                    Ok(n) => Ok(Some(n)),
                    Err(ReadEnd::File(FileEnd::Ended(why))) => Err(why),
                    Err(ReadEnd::File(other)) => {
                        non_wait = Some(NodeReadEnd::Node(NodeEnd::File(other)));
                        Ok(None)
                    }
                    Err(ReadEnd::Memory(why)) => {
                        non_wait = Some(NodeReadEnd::Memory(why));
                        Ok(None)
                    }
                },
            )
        });
        match got {
            Ok(Some(n)) => Ok(n),
            Ok(None) => Err(must(non_wait, "non-wait read error recorded")),
            Err(early) => Err(NodeReadEnd::Node(NodeEnd::Early(early))),
        }
    }

    pub(crate) fn attr_by(&self, by: &mut impl Loader<S>) -> Result<Attr, FileEnd> {
        by.file_wait(|at, me, until| self.0.attr(at, me, until_for_file(until)))
    }
    pub(crate) fn lookup_by(
        &self,
        by: &mut impl Loader<S>,
        name: Name<'_>,
    ) -> Result<Option<Node<S>>, FileEnd> {
        by.file_wait(|at, me, until| {
            self.0
                .lookup(at, me, name, until_for_file(until))
                .map(|found| found.map(Node))
        })
    }
    pub(crate) fn called_by(&self, by: &mut impl Loader<S>) -> Result<Option<Called<S>>, FileEnd> {
        by.file_wait(|at, me, until| {
            self.0.called(at, me, until_for_file(until)).map(|called| {
                called.map(|carrick_files::Called { above, name }| Called {
                    above: Node(above),
                    name,
                })
            })
        })
    }
    pub(crate) fn parent_by(&self, by: &mut impl Loader<S>) -> Result<Node<S>, FileEnd> {
        by.file_wait(|at, me, until| self.0.parent(at, me, until_for_file(until)).map(Node))
    }
    pub(crate) fn target_by(&self, by: &mut impl Loader<S>) -> Result<Bytes<S>, FileEnd> {
        by.file_wait(|at, me, until| self.0.target(at, me, until_for_file(until)))
    }
    /// Bare: byte offset into the file, destination slice, and count of bytes read.
    pub(crate) fn look_at_by(
        &self,
        by: &mut impl Loader<S>,
        from: u64,
        into: &mut [u8],
    ) -> Result<usize, FileEnd> {
        by.file_wait(|at, me, until| self.0.look_at(at, me, from, into, until_for_file(until)))
    }
}
