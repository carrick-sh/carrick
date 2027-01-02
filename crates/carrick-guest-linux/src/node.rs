//! Linux's handle on a `carrick-files` node: every wait passes through [`signal::wait_until_fatal`].
//!
//! Hiding `carrick_files::Node` behind this wrapper removes `Until` from every file operation in
//! `carrick-guest-linux`, so no caller can pass `Until::default()` and miss a fatal signal while
//! waiting on the host.
use crate::{
    at_file::{AtAFile, AtFiles, Running, Writes, at_a_file},
    fifo::Fifo,
    launch::no_file,
    linux::{Early, Linux, LinuxThread},
    load::{Loader, Steps},
    paths::WalkEnd,
    signal::{self, AtWait},
    write_file::Unwritten,
};
use carrick_files::{
    Asker, Attr, BadImage, Can, ChangeEnd, CopyEnd, Data, FileEnd, FileId, Gives, IfThere, Keeps,
    Listed, ListedEnd, Look, LookAtChange, LookAtCut, LookAtMove, Made, Mark, MayWrite, MountAs,
    MountWord, Name, New, NewTimes, Origin, Part, PlaceCalled, ReadEnd, Refused, SaysTimes, Seen,
    Stamps, SyncLevel, TakesNotes, Target, TreeSize, Waits, Writable, WriteAt, WriteEnd, WriteTo,
    Written,
};
pub(crate) use carrick_files::{Piped, Shown};
use carrick_kernel::{
    Cx, WaitingIn,
    pipe::{Reader, Writer},
};
use carrick_linux_abi::{Errno, FileSystemKind, Pid, Position, Programs, Tid};
use carrick_mem::{
    AccessError, Bytes, ImageBytes, MemObject, NoMemory, Pool, Pooled, Ref, Sys, Transfer,
    UserRange,
};
use carrick_sync::{At, Current, Drain, MayWaitForever, PositionL, StreamL, Top, TreeL, Until};
use carrick_wire::{Racy, StartError, must, stop, wrong};
use core::ops::ControlFlow;

/// Context passed through [`Asker::who`] when generating a made-up file's text.
///
/// Carries the calling thread's PID/TID and its own active call registers so self-reads of
/// `/proc/self/syscall` report the real `read`/`pread64`/`readv` call without inventing numbers.
#[derive(Clone, Copy)]
pub(crate) struct TextAsker {
    pub(crate) pid: Pid,
    pub(crate) tid: Tid,
    pub(crate) call: WaitingIn,
}

/// A node in an image or filesystem whose waiting operations always honor fatal signals.
#[repr(transparent)]
pub(crate) struct Node<S: Sys>(carrick_files::Node<S>);
impl<S: Sys> Clone for Node<S> {
    fn clone(&self) -> Self {
        Node(self.0.clone())
    }
}
/// The pipe of one with a name, and its file.
type PipeAt<S> = (Ref<Fifo<S>>, Node<S>);
impl<S: Sys> Node<S> {
    /// Makes what a mount needs there: a folder, or a device in `/dev`. Only the launch does that, and nobody else can be in the tree yet.
    pub(crate) fn make_for_a_mount(
        &self,
        by: &mut Steps<'_, '_, S>,
        new: New<'_>,
    ) -> Result<(), StartError> {
        let mut refused = None;
        let made = by.file_wait(|at, asker, until| {
            match self.0.make(at, asker, new, until, &mut |_, _| Ok(())) {
                Ok(_) => Ok(()),
                Err(ChangeEnd::File(why)) => Err(why),
                Err(why) => {
                    refused = Some(why);
                    Ok(())
                }
            }
        });
        made.map_err(|why| no_file(WalkEnd::File(why)))?;
        refused.map_or(Ok(()), |_| Err(StartError::BadMount))
    }
}

/// A folder's parent place and its own name there (crossing mount boundaries upward).
pub(crate) struct Called<S: Sys> {
    pub(crate) above: Place<S>,
    pub(crate) name: Bytes<S>,
}

/// Bytes of a file or a device, for another file or for a pipe.
pub(crate) struct Piece<'a, S: Sys> {
    pub(crate) of: Origin<'a, S>,
    pub(crate) at: Position,
    /// Bare: a count of bytes. A file may have fewer.
    pub(crate) len: usize,
}
impl<S: Sys> Piece<'_, S> {
    fn part(&self) -> Part<'_, S> {
        Part {
            of: self.of,
            at: self.at.get(),
            len: self.len,
        }
    }
    /// [`carrick_files::Node::goes_into`]. With `None` it mustn't wait for room. One try of a [wait](signal::waits).
    pub(crate) fn goes_into(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        pipe: &Writer<S>,
        room: Option<Until>,
    ) -> Piped {
        let by = &Asker::new(&cx.me, me);
        let waits = Waits {
            pipe: room,
            file: until_for_file(signal::until_a_signal()),
        };
        carrick_files::Node::goes_into(self.part(), &mut cx.at, by, pipe, waits)
    }
}
/// Why nothing of one file has come into another one.
pub(crate) enum Uncopied {
    Source(NodeEnd),
    Target(Unwritten),
}

/// A node paired with the mount it was reached through, honoring fatal signals on every wait.
#[repr(transparent)]
pub(crate) struct Place<S: Sys>(carrick_files::Place<S>);
impl<S: Sys> Clone for Place<S> {
    fn clone(&self) -> Self {
        Place(self.0.clone())
    }
}
impl<S: Sys> Place<S> {
    /// Which mount it is in.
    pub(crate) fn mount(&self) -> carrick_files::MountNr {
        self.0.mount()
    }
    pub(crate) fn id(&self) -> FileId {
        self.0.id()
    }
    pub(crate) fn same(&self, other: &Place<S>) -> bool {
        self.0.same(&other.0)
    }
    /// Whether one tree has both, whatever mount leads there.
    pub(crate) fn is_beside(&self, other: &Place<S>) -> bool {
        self.0.node().is_beside(other.0.node())
    }
    /// For a [`Piece`] of it.
    pub(crate) fn origin(&self) -> Origin<'_, S> {
        Origin::File(self.0.node())
    }
    /// [`carrick_files::Node::copies`]: where to, how long the file may get by it, and its new times.
    ///
    /// Bare: a file's length in bytes.
    pub(crate) fn copies(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        (to, most, times): (WriteAt, u64, &SaysTimes<'_>),
        from: &Piece<'_, S>,
    ) -> Result<Written, Uncopied> {
        let mut stays = None;
        let at = to;
        let done = wait_to_change(cx, me, |tok, asker, until| {
            let to = WriteTo { at, most, times };
            let why = match self.0.node().copies(tok, asker, to, from.part(), until) {
                Ok(done) => return Ok(Some(done)),
                Err(CopyEnd::Target(WriteEnd::Change(why))) => return Err(why),
                Err(CopyEnd::Source(why @ FileEnd::Ended(_))) => return Err(why.into()),
                Err(CopyEnd::Source(why)) => Uncopied::Source(NodeEnd::File(why)),
                Err(CopyEnd::Target(WriteEnd::Memory(why))) => {
                    Uncopied::Target(Unwritten::Memory(why))
                }
            };
            stays = Some(why);
            Ok(None)
        });
        match done {
            Ok(Some(done)) => Ok(done),
            Ok(None) => Err(must(stays, "it has said why")),
            Err(why) => Err(Uncopied::Target(Unwritten::Stays(why))),
        }
    }
    /// [`carrick_files::Node::takes_from`]: at most so many bytes. With `None` it mustn't wait for the first one. One try of a [wait](signal::waits).
    ///
    /// Bare: a file's length in bytes, and a count of bytes.
    pub(crate) fn takes_from(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        (at, most, times): (WriteAt, u64, &SaysTimes<'_>),
        (pipe, bytes): (&Reader<S>, usize),
        first: Option<Until>,
    ) -> Piped {
        let by = &Asker::new(&cx.me, me);
        let waits = Waits {
            pipe: first,
            file: until_for_file(signal::until_a_signal()),
        };
        let to = WriteTo { at, most, times };
        let node = self.0.node();
        node.takes_from(&mut cx.at, by, to, (pipe, bytes), waits)
    }
    pub(crate) fn node(&self) -> Node<S> {
        Node(self.0.node().clone())
    }
    /// Whether something there may go by itself, as what is told of a process.
    pub(crate) fn may_go(&self) -> bool {
        self.can().nodes == carrick_files::Lasts::MayGo
    }
    /// What its tree can do.
    pub(crate) fn can(&self) -> Can {
        self.0.node().can()
    }
    /// Makes something in this folder, or finds what has the name by now.
    ///
    /// Bare: `look` is the caller's own code, and nothing in it is a number.
    pub(crate) fn make<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        new: New<'_>,
        look: &mut Look<'_>,
    ) -> Result<Made<Place<S>>, NodeStays> {
        wait_to_change(at, me, |tok, asker, until| {
            let made = self.0.make(tok, asker, new, until, look)?;
            Ok(made.map(Place))
        })
    }
    /// Takes a name out of this folder.
    ///
    /// Bare: `look` is the caller's own code, and nothing in it is a number.
    pub(crate) fn remove<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        (name, stamps): (Name<'_>, Stamps),
        look: &mut Look<'_>,
    ) -> Result<(), NodeStays> {
        let what = (Some(name), stamps);
        wait_to_change(at, me, |tok, asker, until| {
            self.0.node().remove(tok, asker, what, until, look)
        })
    }
    /// Whether both were found in the same mount. A file never gets a name in another one, also if that has the same tree: link(2).
    pub(crate) fn in_one_mount(&self, other: &Place<S>) -> bool {
        self.0.mount() == other.0.mount()
    }
    /// What a walk gives out may be only a number, and only what is kept can be changed.
    fn kept<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<carrick_files::Node<S>, NodeStays> {
        wait_to_change(at, me, |tok, asker, until| {
            let sees_nothing = &mut |_: &mut At<'_, _>, _: Seen<'_>| Ok(());
            (self.0.node()).ask(tok, asker, None, Keeps::File, until, sees_nothing)
        })
    }
    /// One more name for this file, in `folder`.
    ///
    /// Bare: `look` is the caller's own code, and nothing in it is a number.
    pub(crate) fn link<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        (folder, name, stamps): (&Place<S>, Name<'_>, Stamps),
        look: &mut LookAtMove<'_>,
    ) -> Result<(), NodeStays> {
        let kept = self.kept(at, me)?;
        wait_to_change(at, me, |tok, asker, until| {
            let to = Target {
                folder: folder.0.node(),
                name,
                there: IfThere::Refuse,
                stamps,
            };
            kept.link(tok, asker, to, until, look)
        })
    }
    /// What has this name in this folder gets another one, there or in another folder of the same tree.
    ///
    /// Bare: `look` is the caller's own code, and nothing in it is a number.
    pub(crate) fn rename<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        old: Name<'_>,
        (folder, name, there, stamps): (&Place<S>, Name<'_>, IfThere, Stamps),
        look: &mut LookAtMove<'_>,
    ) -> Result<(), NodeStays> {
        wait_to_change(at, me, |tok, asker, until| {
            let to = Target {
                folder: folder.0.node(),
                name,
                there,
                stamps,
            };
            (self.0.node()).rename(tok, asker, Some(old), to, until, look)
        })
    }
    /// Changes what is known of this file, whatever names it has by now.
    ///
    /// Bare: `look` is the caller's own code, and nothing in it is a number.
    pub(crate) fn change<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        look: &mut LookAtChange<'_>,
    ) -> Result<(), NodeStays> {
        let kept = self.kept(at, me)?;
        wait_to_change(at, me, |tok, asker, until| {
            kept.change(tok, asker, until, look)
        })
    }
    /// What a walk gives out may be only a number. This is the file itself, where it was found, and it can't end as long as somebody has it, whatever becomes of its
    /// names.
    pub(crate) fn is_kept<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Place<S>, NodeStays> {
        wait_to_change(at, me, |tok, asker, until| {
            self.0.keeps(tok, asker, until).map(Place)
        })
    }
    /// For somebody who keeps it and opens it for writing. The file has bytes then that may change. `times` are only for the first time.
    pub(crate) fn for_writing<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        times: &dyn Fn() -> NewTimes,
    ) -> Result<(), NodeStays> {
        wait_to_change(at, me, |tok, asker, until| {
            self.0.node().for_writing(tok, asker, times, until)
        })
    }
    /// The same for whoever changes more than one thing of it.
    pub(crate) fn keeps<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Node<S>, NodeStays> {
        self.kept(at, me).map(Node)
    }
    /// How its bytes are read.
    pub(crate) fn data(&self) -> Data {
        self.0.node().can().data
    }
    /// Checks whether a made-up node still exists for `asks`.
    pub(crate) fn alive<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        asks: carrick_files::Asks,
    ) -> Result<(), NodeEnd> {
        wait_file(at, me, |tok, asker, _until| {
            self.0.node().alive(tok, asker, asks)
        })
    }
    /// Maximum number of bytes a single [`write`](Self::write) reads from the caller's buffer,
    /// or `None` if this node is read-only.
    ///
    /// Bare: byte count.
    pub(crate) fn write_limit(&self) -> Option<usize> {
        self.0.node().write_limit()
    }
    /// Writes bytes to a writable made-up node.
    ///
    /// Bare: raw bytes written by the caller.
    pub(crate) fn write<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        bytes: &[u8],
    ) -> Result<(), NodeEnd> {
        wait_file(at, me, |tok, asker, _until| {
            self.0.node().write_text(tok, asker, bytes)
        })
    }
    /// Generates the full text of a made-up file into `shown`, swapping atomically on success.
    pub(crate) fn fill<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        call: WaitingIn,
        shown: &mut Shown<S>,
    ) -> Result<(), NodeEnd> {
        let who = TextAsker {
            pid: me.process.family.member.pid(),
            tid: me.family.called.tid(),
            call,
        };
        let mut non_wait = None;
        let got = signal::wait_until_fatal(at, me, |at, _fatal| {
            at.with_wait(|tok, current, _, _| {
                let asker = Asker::new(current, &who);
                match shown.fill(self.0.node(), tok, &asker) {
                    Ok(()) => Ok(Some(())),
                    Err(FileEnd::Ended(why)) => Err(why),
                    Err(other) => {
                        non_wait = Some(other);
                        Ok(None)
                    }
                }
            })
        });
        match got {
            Ok(Some(())) => Ok(()),
            Ok(None) => Err(NodeEnd::File(must(non_wait, "non-wait error recorded"))),
            Err(early) => Err(NodeEnd::Early(early)),
        }
    }
    pub(crate) fn into_node(self) -> Node<S> {
        Node(self.0.into_node())
    }
    pub(crate) fn attr_by(&self, by: &mut impl Loader<S>) -> Result<Attr, FileEnd> {
        self.node().attr_by(by)
    }
    pub(crate) fn alive_by(
        &self,
        by: &mut impl Loader<S>,
        asks: carrick_files::Asks,
    ) -> Result<(), FileEnd> {
        by.file_wait(|at, asker, _| self.0.node().alive(at, asker, asks))
    }
    pub(crate) fn target_by(&self, by: &mut impl Loader<S>) -> Result<Bytes<S>, FileEnd> {
        self.node().target_by(by)
    }
    pub(crate) fn attr<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Attr, NodeEnd> {
        self.node().attr(at, me)
    }
    pub(crate) fn whole_tree<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<TreeSize, NodeEnd> {
        self.node().whole_tree(at, me)
    }
    pub(crate) fn target<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Bytes<S>, NodeEnd> {
        self.node().target(at, me)
    }
    pub(crate) fn object<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        writes: MayWrite,
    ) -> Result<Ref<MemObject<S>>, NodeEnd> {
        self.node().object(at, me, writes)
    }
    pub(crate) fn parent_in_tree<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Node<S>, NodeEnd> {
        wait_file(at, me, |tok, asker, until| {
            self.0.node().parent(tok, asker, until).map(Node)
        })
    }
    pub(crate) fn list<W: AtWait<S>, B>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        after: Mark,
        each: impl FnMut(&mut At<'_, PositionL>, &Current<'_, S>, Listed<'_>) -> ControlFlow<B>,
    ) -> Result<ListedEnd<B>, NodeEnd> {
        self.node().list(at, me, after, each)
    }
    /// [`carrick_files::Node::last_mark`].
    pub(crate) fn last_mark<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Mark, NodeEnd> {
        let node = &self.node().0;
        wait_file(at, me, |tok, asker, until| {
            node.last_mark(tok, asker, until)
        })
    }
    /// Bare: byte offset into the file, and count of bytes read.
    pub(crate) fn read<W: AtWait<S, Level = Top>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        from: u64,
        to: &mut Transfer<'_, S, impl Iterator<Item = UserRange>>,
    ) -> Result<usize, NodeReadEnd> {
        self.node().read(at, me, from, to)
    }
}

/// What Linux mounts.
const MOUNTED: [FileSystemKind; 4] = [
    FileSystemKind::Image,
    FileSystemKind::Proc,
    FileSystemKind::Memory,
    FileSystemKind::Devices,
];
/// This bit is above all kinds.
const NO_PROGRAMS: u32 = 1 << 8;
/// What Linux knows of a mount, and the core doesn't.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MountKind {
    /// Which file system a program sees there.
    pub(crate) is: FileSystemKind,
    pub(crate) programs: Programs,
}
impl From<FileSystemKind> for MountKind {
    fn from(is: FileSystemKind) -> MountKind {
        let programs = Programs::MayRun;
        MountKind { is, programs }
    }
}
/// [`Mounts::kind_of`] is the other way.
fn word_of(MountKind { is, programs }: MountKind) -> MountWord {
    let programs = match programs {
        Programs::MayRun => 0,
        Programs::NeverRun => NO_PROGRAMS,
    };
    MountWord(is as u32 | programs)
}

/// Linux's handle on a container's mount table.
#[repr(transparent)]
pub(crate) struct Mounts<S: Sys>(carrick_files::Mounts<S>);
impl<S: Sys> Pooled for Mounts<S> {
    fn last(&mut self, at: &mut At<'_, Drain>) {
        self.0.last(at)
    }
}
impl<S: Sys> Mounts<S> {
    pub(crate) fn new(root: Node<S>, writable: Writable) -> Self {
        let word = word_of(FileSystemKind::Image.into());
        Mounts(carrick_files::Mounts::new(
            root.0,
            MountAs { writable, word },
        ))
    }
    /// The root of a table that has nothing else. A table with the same root has the same place.
    #[inline(never)]
    pub(crate) fn only_root(root: Node<S>) -> Place<S> {
        Mounts::new(root, Writable::No).root()
    }
    pub(crate) fn mount(
        &mut self,
        at: &mut At<'_, impl carrick_sync::MayAllocate>,
        parent: Place<S>,
        name: Name<'_>,
        covered: Option<&Node<S>>,
        root: Node<S>,
        (writable, kind): (Writable, impl Into<MountKind>),
    ) -> Result<carrick_files::MountNr, carrick_files::MountError> {
        let how = MountAs {
            writable,
            word: word_of(kind.into()),
        };
        self.0
            .mount(at, parent.0, name, covered.map(|n| &n.0), root.0, how)
    }
    /// The root of each mount, and in which one it is: the first of all in none.
    pub(crate) fn all(&self) -> impl Iterator<Item = (Place<S>, Option<carrick_files::MountNr>)> {
        self.0
            .all()
            .map(|carrick_files::Mounted { root, on }| (Place(root), on))
    }
    /// Whether anybody may run a file of this mount. Nobody else decides that: `execve`, `access` and `mmap` ask here.
    pub(crate) fn programs(&self, place: &Place<S>) -> Programs {
        self.kind_of(place).programs
    }
    /// Whoever has mounted it has said so.
    pub(crate) fn kind_of(&self, place: &Place<S>) -> MountKind {
        let MountWord(word) = self.0.word(&place.0);
        if wrong!(EachMountIsAnImage) {
            return FileSystemKind::Image.into();
        }
        let mut kinds = MOUNTED.into_iter();
        let is = kinds.find(|kind| *kind as u32 == word & !NO_PROGRAMS);
        MountKind {
            is: must(is, "each word is one that we gave out"),
            programs: if word & NO_PROGRAMS == 0 {
                Programs::MayRun
            } else {
                Programs::NeverRun
            },
        }
    }
    pub(crate) fn root(&self) -> Place<S> {
        Place(self.0.root())
    }
    pub(crate) fn writable(&self, place: &Place<S>) -> Writable {
        self.0.writable(&place.0)
    }
    /// Whether something is mounted on this name. Nobody can take such a name away.
    pub(crate) fn is_mounted_on(&self, folder: &Place<S>, name: Name<'_>) -> bool {
        self.0.is_mounted_on(&folder.0, name)
    }
    pub(crate) fn lookup_by(
        &self,
        by: &mut impl Loader<S>,
        folder: &Place<S>,
        name: Name<'_>,
    ) -> Result<Option<Place<S>>, FileEnd> {
        by.file_wait(|at, me, until| {
            self.0
                .lookup(at, me, &folder.0, name, until_for_file(until))
                .map(|found| found.map(Place))
        })
    }
    pub(crate) fn parent_by(
        &self,
        by: &mut impl Loader<S>,
        folder: &Place<S>,
    ) -> Result<Place<S>, FileEnd> {
        by.file_wait(|at, me, until| {
            self.0
                .parent(at, me, &folder.0, until_for_file(until))
                .map(Place)
        })
    }
    pub(crate) fn called_by(
        &self,
        by: &mut impl Loader<S>,
        folder: &Place<S>,
    ) -> Result<Option<Called<S>>, FileEnd> {
        by.file_wait(|at, me, until| {
            self.0
                .called(at, me, &folder.0, until_for_file(until))
                .map(|called| {
                    called.map(|PlaceCalled { above, name }| Called {
                        above: Place(above),
                        name,
                    })
                })
        })
    }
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
            NodeEnd::File(FileEnd::Gone) => Errno::ESRCH.into(),
            NodeEnd::File(FileEnd::Perm) => Errno::EPERM.into(),
            NodeEnd::File(FileEnd::Denied) => Errno::EACCES.into(),
            NodeEnd::File(FileEnd::TooLong) => Errno::ENAMETOOLONG.into(),
            NodeEnd::File(FileEnd::Ended(_)) => stop("wait_until_fatal handles Ended"),
        }
    }
}

/// Why nothing has changed.
pub(crate) enum NodeStays {
    Early(Early),
    Because(ChangeEnd),
}
impl NodeStays {
    /// What that is for a program. `refused` is what [the look](crate::names::looks) has kept for itself.
    pub(crate) fn into_early(self, refused: Option<Errno>) -> Early {
        let why = match self {
            NodeStays::Early(early) => return early,
            NodeStays::Because(why) => why,
        };
        let why = match why {
            ChangeEnd::File(why) => return NodeEnd::File(why).into_early(Errno::ENOTDIR),
            ChangeEnd::Refused(_) => must(refused, "a look that refuses says why"),
            // Such as a file of `/proc`.
            ChangeEnd::ReadOnly | ChangeEnd::NotThisKind => Errno::EPERM,
            ChangeEnd::Missing | ChangeEnd::FolderGone => Errno::ENOENT,
            ChangeEnd::Taken => Errno::EEXIST,
            ChangeEnd::NoFolder => Errno::ENOTDIR,
            ChangeEnd::NotEmpty => Errno::ENOTEMPTY,
            ChangeEnd::IntoItself => Errno::EINVAL,
            ChangeEnd::OtherTree => Errno::EXDEV,
            ChangeEnd::NoRoom => Errno::ENOSPC,
            ChangeEnd::TooLarge => Errno::EFBIG,
        };
        why.into()
    }
}
/// As [`wait_file`].
fn wait_to_change<S: Sys, W: AtWait<S>, T>(
    at: &mut W,
    me: &LinuxThread<S>,
    mut op: impl FnMut(&mut At<'_, W::Level>, &Asker<'_, S>, Until) -> Result<T, ChangeEnd>,
) -> Result<T, NodeStays> {
    let mut stays = None;
    let done = wait_file(at, me, |tok, asker, until| match op(tok, asker, until) {
        Ok(done) => Ok(Some(done)),
        Err(ChangeEnd::File(why)) => Err(why),
        Err(why) => {
            stays = Some(why);
            Ok(None)
        }
    });
    match done {
        Ok(Some(done)) => Ok(done),
        Ok(None) => Err(NodeStays::Because(must(stays, "it has said why"))),
        Err(NodeEnd::Early(early)) => Err(NodeStays::Early(early)),
        Err(NodeEnd::File(why)) => Err(NodeStays::Because(why.into())),
    }
}

/// Why reading a file into user memory failed.
pub(crate) enum NodeReadEnd {
    Memory(AccessError),
    Node(NodeEnd),
}

/// A program's bytes on their way into a file, and whether a page of the program had no memory.
struct Notes<F> {
    from: F,
    lacks: Option<NoMemory>,
}
impl<S: Sys, F: Gives<S>> Gives<S> for Notes<F> {
    fn left(&self) -> usize {
        self.from.left()
    }
    fn gives(
        &mut self,
        at: &mut At<'_, StreamL>,
        me: &Current<'_, S>,
        to: &Racy<'_>,
    ) -> Result<(), AccessError> {
        let done = self.from.gives(at, me, to);
        if matches!(done, Err(AccessError::NoMemory)) && !wrong!(AWriteForgetsWhyItEnded) {
            self.lacks = Some(NoMemory);
        }
        done
    }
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
    mut op: impl FnMut(&mut At<'_, W::Level>, &Asker<'_, S>, Until) -> Result<T, FileEnd>,
) -> Result<T, NodeEnd> {
    let mut non_wait = None;
    let got = signal::wait_until_fatal(at, me, |at, fatal| {
        at.with_wait(|tok, current, _, _| {
            let asker = Asker::new(current, me);
            match op(tok, &asker, until_for_file(fatal.until())) {
                Ok(val) => Ok(Some(val)),
                Err(FileEnd::Ended(why)) => Err(why),
                Err(other) => {
                    non_wait = Some(other);
                    Ok(None)
                }
            }
        })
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
    pub(crate) fn id(&self) -> FileId {
        self.0.id()
    }
    /// Only for the public `Opened::read` entry point used by standalone loader tests.
    pub(crate) fn from_raw(inner: carrick_files::Node<S>) -> Node<S> {
        Node(inner)
    }
    /// For a mapping. `writes` says whether its open file is open for that, and then the file has pages of its own already.
    pub(crate) fn object<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        writes: MayWrite,
    ) -> Result<Ref<MemObject<S>>, NodeEnd> {
        wait_file(at, me, |tok, asker, until| {
            self.object_once(tok, asker, writes, until)
        })
    }
    /// The same for a program that is being loaded.
    pub(crate) fn object_by(&self, by: &mut impl Loader<S>) -> Result<Ref<MemObject<S>>, FileEnd> {
        by.file_wait(|at, me, until| self.object_once(at, me, MayWrite::No, until_for_file(until)))
    }
    fn object_once<H: MayWaitForever>(
        &self,
        at: &mut At<'_, H>,
        by: &Asker<'_, S>,
        writes: MayWrite,
        until: Until,
    ) -> Result<Ref<MemObject<S>>, FileEnd> {
        let object = self.0.object(at, by, writes, until);
        object.map_err(|why| match why {
            ChangeEnd::File(why) => why,
            ChangeEnd::ReadOnly
            | ChangeEnd::Missing
            | ChangeEnd::Taken
            | ChangeEnd::FolderGone
            | ChangeEnd::NoFolder
            | ChangeEnd::NotEmpty
            | ChangeEnd::IntoItself
            | ChangeEnd::OtherTree
            | ChangeEnd::NotThisKind
            | ChangeEnd::NoRoom
            | ChangeEnd::TooLarge
            | ChangeEnd::Refused(_) => stop("whoever has the file open to write could change it, and nobody else maps it to write"),
        })
    }

    /// Somebody has it open to write from now on. ETXTBSY if it runs. `None` where nobody can leave a note, and there nobody writes.
    pub(crate) fn is_written(
        &self,
        by: &mut impl Loader<S>,
        notes: &'static Pool<AtAFile<S>>,
    ) -> Result<Option<Writes<S>>, WalkEnd> {
        let used = self.is_used(by, notes, AtAFile::is_written)?;
        Ok(used.map(|(writes, _)| writes))
    }
    /// Somebody runs it from now on. ETXTBSY if it's open to write. `None` where nobody can leave a note, and there nobody writes.
    pub(crate) fn is_run(
        &self,
        by: &mut impl Loader<S>,
        at_files: &'static AtFiles<S>,
    ) -> Result<Option<Ref<Running<S>>>, WalkEnd> {
        let Some((runs, file)) = self.is_used(by, &at_files.notes, AtAFile::is_run)? else {
            return Ok(None);
        };
        let running = Running::new(runs, file);
        Ok(Some(
            by.with(|at, _| Ref::new(at, &at_files.running, running))?,
        ))
    }
    /// Where a pipe with a name keeps its pipe, and the file, which whoever has it open keeps too. `None` where nobody can leave a note.
    pub(crate) fn pipe(
        &self,
        by: &mut impl Loader<S>,
        linux: &'static Linux<S>,
    ) -> Result<Option<PipeAt<S>>, WalkEnd> {
        let note = self.is_used(by, &linux.at_files.notes, |note| Ok(note.clone()))?;
        let Some((note, file)) = note else {
            return Ok(None);
        };
        let pipe = by.with(|at, _| note.pipe(at, &linux.fifos))?;
        Ok(Some((pipe, Node(file))))
    }
    /// It's counted in the hold in which the tree shows the file, and whoever counts has the file that the tree keeps for them.
    #[inline(never)]
    fn is_used<R>(
        &self,
        by: &mut impl Loader<S>,
        notes: &'static Pool<AtAFile<S>>,
        counts: fn(&Ref<AtAFile<S>>) -> Result<R, Errno>,
    ) -> Result<Option<(R, carrick_files::Node<S>)>, WalkEnd> {
        if self.0.can().notes == TakesNotes::No {
            return Ok(None);
        }
        let new = by.with(|at, _| Ref::new(at, notes, AtAFile::new()))?;
        let mut said = None;
        let kept = by.file_wait(|at, asker, until| {
            let look = &mut |_: &mut At<'_, TreeL>, seen: Seen<'_>| {
                let note = seen.node.and_then(|mut node| at_a_file(&mut node, &new));
                let got = counts(&must(note, "the tree has said that it takes notes"));
                let may = got.is_ok().then_some(()).ok_or(Refused);
                said = Some(got);
                may
            };
            match self.0.ask(at, asker, None, Keeps::File, until, look) {
                Ok(file) => Ok(Some(file)),
                Err(ChangeEnd::File(why)) => Err(why),
                Err(ChangeEnd::Refused(_)) => Ok(None),
                Err(
                    ChangeEnd::ReadOnly
                    | ChangeEnd::Missing
                    | ChangeEnd::Taken
                    | ChangeEnd::FolderGone
                    | ChangeEnd::NoFolder
                    | ChangeEnd::NotEmpty
                    | ChangeEnd::IntoItself
                    | ChangeEnd::OtherTree
                    | ChangeEnd::NotThisKind
                    | ChangeEnd::NoRoom
                    | ChangeEnd::TooLarge,
                ) => stop("whoever only asks about a file changes nothing"),
            }
        })?;
        let used = must(said, "the tree has asked the look")?;
        Ok(kept.map(|file| (used, file)))
    }

    pub(crate) fn attr<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Attr, NodeEnd> {
        wait_file(at, me, |tok, asker, until| self.0.attr(tok, asker, until))
    }
    pub(crate) fn whole_tree<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<TreeSize, NodeEnd> {
        wait_file(at, me, |tok, asker, until| {
            self.0.whole_tree(tok, asker, until)
        })
    }
    pub(crate) fn target<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
    ) -> Result<Bytes<S>, NodeEnd> {
        wait_file(at, me, |tok, asker, until| self.0.target(tok, asker, until))
    }
    /// `Ended` only comes before anything has been handed out, so retrying from `after` after a
    /// caught signal never yields a name twice.
    pub(crate) fn list<W: AtWait<S>, B>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        after: Mark,
        mut each: impl FnMut(&mut At<'_, PositionL>, &Current<'_, S>, Listed<'_>) -> ControlFlow<B>,
    ) -> Result<ListedEnd<B>, NodeEnd> {
        wait_file(at, me, |tok, asker, until| {
            self.0.list(tok, asker, after, until, |tok, one| {
                each(tok, asker.me, one)
            })
        })
    }
    /// [`carrick_files::Node::write`]: where to, how long the file may get by it, and its new times. `from` gives all of the bytes each time: if a wait
    /// has ended before the first one was in, it begins again.
    ///
    /// Beside what is in, it says whether a page of the program had no memory. That ends the program, also if some bytes are in.
    ///
    /// Bare: a file's length in bytes.
    pub(crate) fn write<'s, W: AtWait<S>, L: Iterator<Item = UserRange>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        (to, most, times): (WriteAt, u64, &SaysTimes<'_>),
        from: &mut dyn FnMut() -> Transfer<'s, S, L>,
    ) -> Result<(Written, Option<NoMemory>), Unwritten>
    where
        S: 's,
    {
        let mut memory = None;
        let done = wait_to_change(at, me, |tok, asker, until| {
            let to = WriteTo {
                at: to,
                most,
                times,
            };
            let mut from = Notes {
                from: from(),
                lacks: None,
            };
            let done = self.0.write(tok, asker, to, &mut from, until);
            match done {
                Ok(done) => Ok(Some((done, from.lacks))),
                Err(WriteEnd::Change(why)) => Err(why),
                Err(WriteEnd::Memory(why)) => {
                    memory = Some(why);
                    Ok(None)
                }
            }
        });
        match done {
            Ok(Some(done)) => Ok(done),
            Ok(None) => Err(Unwritten::Memory(must(memory, "it has said why"))),
            Err(why) => Err(Unwritten::Stays(why)),
        }
    }
    /// [`carrick_files::Node::cut`].
    ///
    /// Bare: a file's length in bytes.
    pub(crate) fn cut<W: AtWait<S>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        to: (u64, &SaysTimes<'_>),
        look: &mut LookAtCut<'_>,
    ) -> Result<(), NodeStays> {
        wait_to_change(at, me, |tok, asker, until| {
            self.0.cut(tok, asker, to, until, look)
        })
    }
    /// [`carrick_files::Node::sync`].
    pub(crate) fn sync<W: AtWait<S, Level = Top>>(
        &self,
        at: &mut W,
        me: &LinuxThread<S>,
        level: SyncLevel,
    ) -> Result<(), NodeStays> {
        wait_to_change(at, me, |tok, asker, until| {
            self.0.sync(tok, asker, level, until)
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
        by.file_wait(|at, asker, until| {
            self.0
                .look_at(at, asker.me, from, into, until_for_file(until))
        })
    }
}
