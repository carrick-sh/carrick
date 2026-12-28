//! Linux's handle on a `carrick-files` node: every wait passes through [`signal::wait_until_fatal`].
//!
//! Hiding `carrick_files::Node` behind this wrapper removes `Until` from every file operation in
//! `carrick-guest-linux`, so no caller can pass `Until::default()` and miss a fatal signal while
//! waiting on the host.
use crate::{
    linux::{Early, LinuxThread},
    load::{Loader, WalkLoader},
    proc::ProcNode,
    signal::{self, AtWait},
};
use carrick_files::{Attr, BadImage, FileEnd, FileId, Listed, Mark, Name, ReadEnd, TreeSize};
use carrick_linux_abi::Errno;
use carrick_mem::{AccessError, Bytes, ImageBytes, MemObject, Ref, Sys, Transfer, UserRange};
use carrick_sync::{At, Current, Top, Until};
use carrick_wire::{must, stop, wrong};
use core::ops::ControlFlow;

/// A node in an image or `/proc` whose waiting operations always honor fatal signals.
pub(crate) enum Node<S: Sys> {
    Image(carrick_files::Node<S>),
    /// Virtual `/proc` entry (lives directly under the container's root).
    Proc(ProcNode),
}
impl<S: Sys> Clone for Node<S> {
    fn clone(&self) -> Self {
        match self {
            Node::Image(inner) => Node::Image(inner.clone()),
            Node::Proc(proc) => Node::Proc(*proc),
        }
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
        carrick_files::Node::root_of(image).map(Node::Image)
    }
    /// Only for the public `Opened::read` entry point used by standalone loader tests.
    pub(crate) fn from_raw(inner: carrick_files::Node<S>) -> Node<S> {
        Node::Image(inner)
    }
    /// Enters the virtual `/proc` root beneath the container's root.
    pub(crate) fn proc_root() -> Node<S> {
        Node::Proc(ProcNode::Root)
    }
    pub(crate) fn as_proc(&self) -> Option<ProcNode> {
        match self {
            Node::Image(_) => None,
            Node::Proc(proc) => Some(*proc),
        }
    }
    pub(crate) fn id(&self) -> FileId {
        match self {
            Node::Image(inner) => inner.id(),
            Node::Proc(proc) => proc.file_id(),
        }
    }
    pub(crate) fn object(&self, at: &mut At<'_, Top>) -> Result<Ref<MemObject<S>>, FileEnd> {
        match self {
            Node::Image(inner) => inner.object(at),
            Node::Proc(_) => Err(FileEnd::OtherKind),
        }
    }

    pub(crate) fn attr<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Attr, NodeEnd> {
        match self {
            Node::Image(inner) => wait_file(at, me, |tok, current, until| {
                inner.attr(tok, current, until)
            }),
            Node::Proc(proc) => Ok(proc.attr()),
        }
    }
    pub(crate) fn whole_tree<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<TreeSize, NodeEnd> {
        match self {
            Node::Image(inner) => wait_file(at, me, |tok, current, until| {
                inner.whole_tree(tok, current, until)
            }),
            Node::Proc(_) => Ok(TreeSize { bytes: 0, files: 0 }),
        }
    }
    pub(crate) fn parent<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Node<S>, NodeEnd> {
        match self {
            Node::Image(inner) => wait_file(at, me, |tok, current, until| {
                inner.parent(tok, current, until).map(Node::Image)
            }),
            Node::Proc(proc) => Ok(match proc.parent() {
                Some(parent) => Node::Proc(parent),
                None => Node::Proc(ProcNode::Root),
            }),
        }
    }
    pub(crate) fn target<W: AtWait<S, Level = Top>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Bytes<S>, NodeEnd> {
        match self {
            Node::Image(inner) => wait_file(at, me, |tok, current, until| {
                inner.target(tok, current, until)
            }),
            Node::Proc(proc) => {
                let got = at.with_wait(|tok, _, _, _| proc.target(tok, me));
                match got {
                    Ok(Some(bytes)) => Ok(bytes),
                    Ok(None) => Err(NodeEnd::File(FileEnd::OtherKind)),
                    Err(_) => Err(NodeEnd::File(FileEnd::NoMemory)),
                }
            }
        }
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
        match self {
            Node::Image(inner) => wait_file(at, me, |tok, current, until| {
                inner.list(tok, current, after, until, |tok, one| {
                    each(tok, current, one)
                })
            }),
            Node::Proc(_) => Ok(ControlFlow::Continue(())),
        }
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
        let Node::Image(inner) = self else {
            return Err(NodeReadEnd::Node(NodeEnd::File(FileEnd::OtherKind)));
        };
        let mut non_wait = None;
        let got = signal::wait_until_fatal(at, me, |at, fatal| {
            let until = until_for_file(fatal.until());
            at.with_wait(
                |tok, current, _, _| match inner.read(tok, current, from, to, until) {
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
        match self {
            Node::Image(inner) => {
                by.file_wait(|at, me, until| inner.attr(at, me, until_for_file(until)))
            }
            Node::Proc(proc) => Ok(proc.attr()),
        }
    }
    pub(crate) fn lookup_by(
        &self,
        by: &mut impl WalkLoader<S>,
        name: Name<'_>,
    ) -> Result<Option<Node<S>>, FileEnd> {
        match self {
            Node::Image(inner) => by.file_wait(|at, me, until| {
                inner
                    .lookup(at, me, name, until_for_file(until))
                    .map(|found| found.map(Node::Image))
            }),
            Node::Proc(proc) => Ok(by
                .with_thread(|at, me| proc.lookup(at, me, name.bytes()))
                .flatten()
                .map(Node::Proc)),
        }
    }
    pub(crate) fn called_by(
        &self,
        by: &mut impl Loader<S>,
        root: &Node<S>,
    ) -> Result<Option<Called<S>>, FileEnd> {
        match self {
            Node::Image(inner) => by.file_wait(|at, me, until| {
                inner.called(at, me, until_for_file(until)).map(|called| {
                    called.map(|carrick_files::Called { above, name }| Called {
                        above: Node::Image(above),
                        name,
                    })
                })
            }),
            Node::Proc(proc) => {
                let (above, label): (Node<S>, &[u8]) = match *proc {
                    ProcNode::Root => (root.clone(), b"proc"),
                    ProcNode::TaskDir(pid) => (
                        Node::Proc(ProcNode::Process {
                            process: pid,
                            thread: carrick_linux_abi::Tid::first_of(pid),
                        }),
                        b"task",
                    ),
                    ProcNode::Process { .. }
                    | ProcNode::TaskEntry { .. }
                    | ProcNode::SelfLink
                    | ProcNode::Stat { .. } => return Ok(None),
                };
                let name = by
                    .with(|at, _| Bytes::new(at, label))
                    .or(Err(FileEnd::NoMemory))?;
                Ok(Some(Called { above, name }))
            }
        }
    }
    pub(crate) fn parent_by(
        &self,
        by: &mut impl Loader<S>,
        root: &Node<S>,
    ) -> Result<Node<S>, FileEnd> {
        match self {
            Node::Image(inner) => by.file_wait(|at, me, until| {
                inner.parent(at, me, until_for_file(until)).map(Node::Image)
            }),
            Node::Proc(proc) => Ok(match proc.parent() {
                Some(parent) => Node::Proc(parent),
                None => root.clone(),
            }),
        }
    }
    pub(crate) fn target_by(&self, by: &mut impl WalkLoader<S>) -> Result<Bytes<S>, FileEnd> {
        match self {
            Node::Image(inner) => {
                by.file_wait(|at, me, until| inner.target(at, me, until_for_file(until)))
            }
            Node::Proc(proc) => match by.with_thread(|at, me| proc.target(at, me)) {
                Some(Ok(Some(bytes))) => Ok(bytes),
                Some(Ok(None)) | None => Err(FileEnd::OtherKind),
                Some(Err(_)) => Err(FileEnd::NoMemory),
            },
        }
    }
    /// Bare: byte offset into the file, destination slice, and count of bytes read.
    pub(crate) fn look_at_by(
        &self,
        by: &mut impl Loader<S>,
        from: u64,
        into: &mut [u8],
    ) -> Result<usize, FileEnd> {
        match self {
            Node::Image(inner) => by.file_wait(|at, me, until| {
                inner.look_at(at, me, from, into, until_for_file(until))
            }),
            Node::Proc(_) => Err(FileEnd::OtherKind),
        }
    }
}
