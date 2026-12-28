//! The files under `/proc` that slice 5's programs open: `/proc/<pid>/stat`,
//! `/proc/<pid>/task/<tid>/stat`, `/proc/<pid>/task`, and `/proc/self`.
//!
//! Each read of `stat` takes a single read-only snapshot under `FamilyL -> SignalsL` (or `FamilyL`
//! alone for a zombie) and formats all 52 fields of proc_pid_stat(5) after releasing spinlocks.
//! Listings of `task` advance strictly by `Tid` in bounded portions (64 entries per `FamilyL` hold)
//! so no thread that lives across the listing is skipped or duplicated.
use crate::{
    RoomForNames,
    family::{Member, ProcIdentity, ProcStat, TaskBatch},
    folders::in_turn,
    linux::{Early, LinuxThread},
    write::behind,
};
use carrick_files::{Attr, FileId, Kind, OwnerBytes, TreeId, WallTime};
use carrick_kernel::Cx;
use carrick_linux_abi::{
    Blocks, ByteCount, Device, EntryHead, Errno, FileInfo, FileKind, FileSystem, FileSystemKind,
    Gid, Inode, Links, Mode, Offset, Owner, Pid, Position, Tid, TimeSpec, Uid, Whence,
};
use carrick_mem::{AccessError, Bytes, NoMemory, Sys, Transfer, UserRange};
use carrick_sync::{At, Law, Level, MayAllocate, Mutex, PositionL, Top};
use carrick_wire::{must, sent, wrong};

/// Maximum length of a formatted 52-field `/proc/.../stat` line (with trailing `\n`).
pub(crate) const STAT_BUF_LEN: usize = 256;

/// Synthetic tree id for `/proc` nodes (distinct from packed image trees).
const PROC_TREE: TreeId = TreeId::virtual_tree(0xffff_ffff);
/// `st_dev` for `/proc` entries.
pub(crate) const PROC_DEVICE: Device = Device::unnamed(0xfe);

/// A virtual node under `/proc` resolved during path walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProcNode {
    Root,
    SelfLink,
    Process {
        /// Thread-group leader PID of the resolved target.
        process: Pid,
        /// The thread ID named in `/proc/<n>` (equals `process` for a leader, or a sibling TID).
        thread: Tid,
    },
    TaskDir(Pid),
    TaskEntry {
        process: Pid,
        thread: Tid,
    },
    Stat {
        process: Pid,
        thread: Tid,
    },
}

impl ProcNode {
    /// Synthetic `FileId` unique within `/proc`.
    pub(crate) fn file_id(self) -> FileId {
        let nr = match self {
            ProcNode::Root => 1,
            ProcNode::SelfLink => 2,
            ProcNode::Process { thread, .. } => 0x1_0000_0000u64 | u64::from(thread.get()),
            ProcNode::TaskDir(pid) => 0x2_0000_0000u64 | u64::from(pid.get()),
            ProcNode::TaskEntry { thread, .. } => 0x3_0000_0000u64 | u64::from(thread.get()),
            ProcNode::Stat { thread, .. } => 0x4_0000_0000u64 | u64::from(thread.get()),
        };
        FileId {
            tree: PROC_TREE,
            nr,
        }
    }
    /// Attributes as `carrick_files::Attr` so `paths::Walk` and `open` can inspect kind and mode.
    pub(crate) fn attr(self) -> Attr {
        let (kind, mode, links) = match self {
            ProcNode::Root
            | ProcNode::Process { .. }
            | ProcNode::TaskDir(_)
            | ProcNode::TaskEntry { .. } => (Kind::Folder, Mode(0o040_555), 2),
            ProcNode::SelfLink => (Kind::Link, Mode(0o120_777), 1),
            ProcNode::Stat { .. } => (Kind::File, Mode(0o100_444), 1),
        };
        let owner = Owner::new(Device::NONE, Uid(0), Gid(0), mode);
        Attr {
            id: self.file_id(),
            kind,
            size: 0,
            links,
            modified: WallTime(0),
            runnable: kind == Kind::Folder,
            owner: OwnerBytes::of(&owner),
        }
    }
    /// Parent within `/proc`, or `None` for `/proc` itself (whose parent is the image root).
    pub(crate) fn parent(self) -> Option<ProcNode> {
        match self {
            ProcNode::Root => None,
            ProcNode::SelfLink | ProcNode::Process { .. } => Some(ProcNode::Root),
            ProcNode::TaskDir(pid) => Some(ProcNode::Process {
                process: pid,
                thread: Tid::first_of(pid),
            }),
            ProcNode::TaskEntry { process, .. } => Some(ProcNode::TaskDir(process)),
            ProcNode::Stat { process, thread } => Some(ProcNode::TaskEntry { process, thread }),
        }
    }
    /// Looks up one path component inside this `/proc` folder in the caller's PID namespace.
    ///
    /// Bare: `name` is a single path component without slashes or NULs.
    pub(crate) fn lookup<S: Sys>(
        self,
        at: &mut At<'_, Top>,
        me: &LinuxThread<S>,
        name: &[u8],
    ) -> Option<ProcNode> {
        let member = &me.process.family.member;
        match self {
            ProcNode::Root => {
                if name == b"self" {
                    return Some(ProcNode::SelfLink);
                }
                let pid = parse_pid(name)?;
                let (process, thread) = member.proc_resolve(at, pid)?;
                Some(ProcNode::Process { process, thread })
            }
            ProcNode::Process { process, thread } => match name {
                b"stat" => {
                    if member.proc_task_exists(at, process, thread) {
                        Some(ProcNode::Stat { process, thread })
                    } else {
                        None
                    }
                }
                b"task" => {
                    if member.proc_resolve(at, process).is_some() {
                        Some(ProcNode::TaskDir(process))
                    } else {
                        None
                    }
                }
                _ => None,
            },
            ProcNode::TaskDir(process) => {
                let tid = parse_tid(name)?;
                if member.proc_task_exists(at, process, tid) {
                    Some(ProcNode::TaskEntry {
                        process,
                        thread: tid,
                    })
                } else {
                    None
                }
            }
            ProcNode::TaskEntry { process, thread } => {
                if name == b"stat" && member.proc_task_exists(at, process, thread) {
                    Some(ProcNode::Stat { process, thread })
                } else {
                    None
                }
            }
            ProcNode::SelfLink | ProcNode::Stat { .. } => None,
        }
    }
    /// Symlink target for `/proc/self` (the caller's PID in its own PID namespace).
    pub(crate) fn target<S: Sys>(
        self,
        at: &mut At<'_, Top>,
        me: &LinuxThread<S>,
    ) -> Result<Option<Bytes<S>>, NoMemory> {
        match self {
            ProcNode::SelfLink => {
                let pid = me.process.family.member.pid();
                let mut digits = [0u8; 16];
                let slice = format_u64(u64::from(pid.get()), &mut digits);
                Ok(Some(Bytes::new(at, slice)?))
            }
            ProcNode::Root
            | ProcNode::Process { .. }
            | ProcNode::TaskDir(_)
            | ProcNode::TaskEntry { .. }
            | ProcNode::Stat { .. } => Ok(None),
        }
    }
}

/// `fstat` attributes for a `/proc` node.
pub(crate) fn file_info(node: ProcNode) -> FileInfo {
    let attr = node.attr();
    let mode = match attr.kind {
        Kind::Folder => Mode(0o040_555),
        Kind::Link => Mode(0o120_777),
        Kind::File | Kind::Special => Mode(0o100_444),
    };
    FileInfo {
        device: PROC_DEVICE,
        inode: Inode(attr.id.nr),
        mode,
        links: Links(attr.links),
        user: Uid(0),
        group: Gid(0),
        is: Device::NONE,
        size: 0,
        at_once: 4096,
        blocks: Blocks(0),
        accessed: TimeSpec::from(WallTime(0)),
        modified: TimeSpec::from(WallTime(0)),
        changed: TimeSpec::from(WallTime(0)),
    }
}

/// `statfs` / `fstatfs` answer for `/proc`.
pub(crate) fn file_system() -> FileSystem {
    FileSystem {
        kind: FileSystemKind::Proc,
        device: PROC_DEVICE,
        bytes: 0,
        files: 0,
    }
}

/// An open `/proc/<pid>/stat` or `/proc/<pid>/task/<tid>/stat` descriptor.
pub(crate) struct OpenStat<S: Sys> {
    identity: ProcIdentity<S>,
    state: Mutex<StatState, PositionL, S>,
}
struct StatState {
    pos: Position,
    /// Bare: formatted `/proc/.../stat` line bytes.
    buf: [u8; STAT_BUF_LEN],
    /// Bare: valid byte length of `buf`.
    len: usize,
}
impl Law for StatState {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

impl<S: Sys> OpenStat<S> {
    pub(crate) fn open(
        at: &mut At<'_, Top>,
        me: &LinuxThread<S>,
        process: Pid,
        thread: Tid,
    ) -> Result<Self, Errno> {
        let identity = me
            .process
            .family
            .member
            .proc_identity(at, process, thread)
            .ok_or(Errno::ENOENT)?;
        Ok(OpenStat {
            identity,
            state: Mutex::new(StatState {
                pos: Position::START,
                buf: [0; STAT_BUF_LEN],
                len: 0,
            }),
        })
    }
    pub(crate) fn info(&self) -> FileInfo {
        file_info(ProcNode::Stat {
            process: self.identity.process,
            thread: self.identity.thread,
        })
    }
    /// Sequential `read` / `readv`. Generates the 52-field snapshot when at offset 0 (first read
    /// or after `lseek(0)`), returning `ESRCH` if the target has exited/been reaped.
    ///
    /// Bare: `len` is the requested byte count.
    pub(crate) fn read(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        len: usize,
        buffers: impl Iterator<Item = UserRange> + Clone,
    ) -> Result<ByteCount, Early> {
        in_turn(cx, me, &self.state, |state, mut turn| {
            if state.pos == Position::START {
                state.len = read_stat_into(
                    turn.at(),
                    &me.process.family.member,
                    &self.identity,
                    &mut state.buf,
                )?;
            }
            let slice = state.buf.get(..state.len).unwrap_or(&[]);
            let copied = copy_slice(&mut turn, slice, state.pos, len, buffers)?;
            state.pos = state.pos.behind(copied as u64).unwrap_or(state.pos);
            Ok(ByteCount::capped(copied))
        })?
    }
    /// Positional `pread64` without moving the open file's position.
    ///
    /// Bare: `len` is the requested byte count.
    pub(crate) fn pread(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        from: Position,
        len: usize,
        buffer: UserRange,
    ) -> Result<ByteCount, Early> {
        in_turn(cx, me, &self.state, |state, mut turn| {
            if state.len == 0 {
                state.len = read_stat_into(
                    turn.at(),
                    &me.process.family.member,
                    &self.identity,
                    &mut state.buf,
                )?;
            }
            let slice = state.buf.get(..state.len).unwrap_or(&[]);
            let copied = copy_slice(&mut turn, slice, from, len, core::iter::once(buffer))?;
            Ok(ByteCount::capped(copied))
        })?
    }
    /// `lseek` on `/proc/.../stat`. Seeking back to 0 causes the next `read` to regenerate.
    pub(crate) fn lseek(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        whence: Whence,
        by: Offset,
    ) -> Result<Position, Early> {
        in_turn(cx, me, &self.state, |state, _| {
            let end = Position::new(state.len as u64);
            let to = match whence {
                Whence::Start => by.as_a_place(),
                Whence::Here => state.pos.moved(by),
                Whence::End => end.and_then(|end| end.moved(by)),
                Whence::Data | Whence::Hole => return Err(Errno::EINVAL),
            };
            let to = to.ok_or(Errno::EINVAL)?;
            state.pos = to;
            Ok(to)
        })?
        .map_err(Early::from)
    }
}

/// Copies `buf[from..]` (at most `len` bytes) into `buffers`.
///
/// Bare: byte counts.
fn copy_slice<S: Sys>(
    turn: &mut crate::folders::Turn<'_, '_, S>,
    buf: &[u8],
    from: Position,
    len: usize,
    buffers: impl Iterator<Item = UserRange> + Clone,
) -> Result<usize, Early> {
    let Ok(start) = usize::try_from(from.get()) else {
        return Ok(0);
    };
    let Some(rest) = buf.get(start..) else {
        return Ok(0);
    };
    let take = rest.len().min(len);
    let Some(slice) = rest.get(..take) else {
        return Ok(0);
    };
    if slice.is_empty() {
        return Ok(0);
    }
    let mut to = Transfer::of_pieces(turn.space(), behind(buffers, 0), slice.len());
    let (at, current) = turn.at_and_me();
    match to.put_bytes(at, current, slice) {
        Ok(()) => Ok(slice.len()),
        Err(AccessError::Fault { done }) if done > 0 => Ok(done),
        Err(AccessError::Fault { .. }) => Err(Errno::EFAULT.into()),
        Err(AccessError::NoMemory) => Err(Errno::ENOMEM.into()),
        Err(AccessError::Killed(_)) => Err(Early::Dying),
    }
}

/// An open `/proc/<pid>/task` directory descriptor.
pub(crate) struct OpenTask<S: Sys> {
    identity: ProcIdentity<S>,
    state: Mutex<TaskPos, PositionL, S>,
}
#[derive(Clone, Copy)]
enum TaskPos {
    Dot,
    DotDot,
    From(Tid),
    Done,
}
impl Law for TaskPos {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

impl<S: Sys> OpenTask<S> {
    pub(crate) fn open(
        at: &mut At<'_, Top>,
        me: &LinuxThread<S>,
        process: Pid,
    ) -> Result<Self, Errno> {
        let identity = me
            .process
            .family
            .member
            .proc_identity(at, process, Tid::first_of(process))
            .ok_or(Errno::ENOENT)?;
        Ok(OpenTask {
            identity,
            state: Mutex::new(TaskPos::Dot),
        })
    }
    pub(crate) fn info(&self) -> FileInfo {
        file_info(ProcNode::TaskDir(self.identity.process))
    }
    pub(crate) fn lseek(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        whence: Whence,
        by: Offset,
    ) -> Result<Position, Early> {
        in_turn(cx, me, &self.state, |pos, _| {
            let cur = pos.as_position();
            let to = match whence {
                Whence::Start => by.as_a_place(),
                Whence::Here => cur.moved(by),
                Whence::End | Whence::Data | Whence::Hole => return Err(Errno::EINVAL),
            }
            .ok_or(Errno::EINVAL)?;
            *pos = TaskPos::from_position(to);
            Ok(to)
        })?
        .map_err(Early::from)
    }
    /// Lists `.`, `..`, and each living thread ID of `self.identity.process` in ascending `Tid` order.
    /// Returns `ENOENT` if the target process has been reaped.
    pub(crate) fn getdents64(
        &self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        to: &RoomForNames,
    ) -> Result<ByteCount, Early> {
        in_turn(cx, me, &self.state, |pos, mut turn| {
            let mut done = 0usize;
            let mut batch = TaskBatch::new();
            // Verify the target process still exists before emitting anything; if reaped, ENOENT.
            let probe = list_tasks_from(
                turn.at(),
                &me.process.family.member,
                &self.identity,
                Tid::first_of(Pid::FIRST),
                &mut batch,
            );
            if probe.is_none() {
                return Err(Errno::ENOENT.into());
            }
            loop {
                match *pos {
                    TaskPos::Dot => {
                        let ino = Inode(ProcNode::TaskDir(self.identity.process).file_id().nr);
                        match put_dirent(
                            &mut turn,
                            to,
                            done,
                            ino,
                            Position::new(1).unwrap_or(Position::START),
                            b".",
                        ) {
                            PutDir::Ok(len) => {
                                done = done.saturating_add(len.get());
                                *pos = TaskPos::DotDot;
                            }
                            PutDir::NoRoom => return finish_dir(done, Err(Errno::EINVAL.into())),
                            PutDir::Err(why) => return finish_dir(done, Err(why)),
                        }
                    }
                    TaskPos::DotDot => {
                        let ino = Inode(
                            ProcNode::Process {
                                process: self.identity.process,
                                thread: Tid::first_of(self.identity.process),
                            }
                            .file_id()
                            .nr,
                        );
                        match put_dirent(
                            &mut turn,
                            to,
                            done,
                            ino,
                            Position::new(2).unwrap_or(Position::START),
                            b"..",
                        ) {
                            PutDir::Ok(len) => {
                                done = done.saturating_add(len.get());
                                *pos = TaskPos::From(Tid::first_of(Pid::FIRST));
                            }
                            PutDir::NoRoom => return finish_dir(done, Err(Errno::EINVAL.into())),
                            PutDir::Err(why) => return finish_dir(done, Err(why)),
                        }
                    }
                    TaskPos::From(from) => {
                        let more = list_tasks_from(
                            turn.at(),
                            &me.process.family.member,
                            &self.identity,
                            from,
                            &mut batch,
                        );
                        let Some(next_after_batch) = more else {
                            return finish_dir(done, Err(Errno::ENOENT.into()));
                        };
                        for &tid in batch.as_slice() {
                            let mut digits = [0u8; 16];
                            let name = format_u64(u64::from(tid.get()), &mut digits);
                            let ino = Inode(
                                ProcNode::TaskEntry {
                                    process: self.identity.process,
                                    thread: tid,
                                }
                                .file_id()
                                .nr,
                            );
                            let next_off = u64::from(tid.get()).saturating_add(3);
                            let off = Position::new(next_off).unwrap_or(Position::START);
                            match put_dirent(&mut turn, to, done, ino, off, name) {
                                PutDir::Ok(len) => {
                                    done = done.saturating_add(len.get());
                                    *pos = next_tid(tid).map_or(TaskPos::Done, TaskPos::From);
                                }
                                PutDir::NoRoom => {
                                    *pos = TaskPos::From(tid);
                                    return finish_dir(done, Err(Errno::EINVAL.into()));
                                }
                                PutDir::Err(why) => return finish_dir(done, Err(why)),
                            }
                        }
                        *pos = match next_after_batch {
                            Some(next) => TaskPos::From(next),
                            None => TaskPos::Done,
                        };
                    }
                    TaskPos::Done => return Ok(ByteCount::capped(done)),
                }
            }
        })?
    }
}

impl TaskPos {
    fn as_position(self) -> Position {
        let raw = match self {
            TaskPos::Dot => 0,
            TaskPos::DotDot => 1,
            TaskPos::From(tid) => u64::from(tid.get()).saturating_add(2),
            TaskPos::Done => i64::MAX as u64,
        };
        Position::new(raw).unwrap_or(Position::START)
    }
    fn from_position(pos: Position) -> TaskPos {
        match pos.get() {
            0 => TaskPos::Dot,
            1 => TaskPos::DotDot,
            n => {
                let raw = n.saturating_sub(2);
                match u32::try_from(raw).ok().and_then(Pid::new) {
                    Some(pid) => TaskPos::From(Tid::first_of(pid)),
                    None => TaskPos::Done,
                }
            }
        }
    }
}

fn next_tid(tid: Tid) -> Option<Tid> {
    tid.get()
        .checked_add(1)
        .and_then(Pid::new)
        .map(Tid::first_of)
}

enum PutDir {
    Ok(ByteCount),
    NoRoom,
    Err(Early),
}

/// Bare: `done` is bytes already written, `name` is the entry name without NUL.
fn put_dirent<S: Sys>(
    turn: &mut crate::folders::Turn<'_, '_, S>,
    to: &RoomForNames,
    done: usize,
    inode: Inode,
    behind: Position,
    name: &[u8],
) -> PutDir {
    let len = EntryHead::whole(name.len());
    let room = to.len().saturating_sub(done);
    if len > room {
        return PutDir::NoRoom;
    }
    let Ok(place) = to.part(done, len) else {
        return PutDir::Err(Errno::EFAULT.into());
    };
    let head = must(
        EntryHead::new(inode, behind, name.len(), FileKind::Folder),
        "proc dirent head fits",
    );
    let mut transfer = Transfer::new(turn.space(), place);
    let (at, current) = turn.at_and_me();
    let copied = sent(head, |head| transfer.put(at, current, head))
        .and_then(|()| transfer.put_bytes(at, current, name))
        .and_then(|()| transfer.put_bytes(at, current, b"\0"));
    match copied {
        Ok(()) => PutDir::Ok(ByteCount::capped(len)),
        Err(AccessError::Fault { .. }) => PutDir::Err(Errno::EFAULT.into()),
        Err(AccessError::NoMemory) => PutDir::Err(Errno::ENOMEM.into()),
        Err(AccessError::Killed(_)) => PutDir::Err(Early::Dying),
    }
}

/// Bare: `done` is bytes already written.
fn finish_dir(done: usize, err: Result<(), Early>) -> Result<ByteCount, Early> {
    match err {
        Err(Early::Refused(_)) if done > 0 => Ok(ByteCount::capped(done)),
        Ok(()) | Err(_) => err.map(|()| ByteCount::capped(done)),
    }
}

/// Takes a single-hold snapshot for `id` in `member`'s PID namespace and formats all 52 fields of
/// `proc_pid_stat(5)` into `out`, returning the byte length (or `ESRCH` if the target has gone).
///
/// Bare: byte count written into `out`.
pub(crate) fn read_stat_into<H: MayAllocate, S: Sys>(
    at: &mut At<'_, H>,
    member: &Member<S>,
    id: &ProcIdentity<S>,
    out: &mut [u8; STAT_BUF_LEN],
) -> Result<usize, Errno> {
    let snap = member.proc_stat(at, id).ok_or(Errno::ESRCH)?;
    Ok(write_stat(&snap, out))
}

/// Lists one bounded portion of threads of `id` in `member`'s PID namespace starting at `from`.
/// Returns `None` if the process has been reaped, `Some(Some(next))` when more portions remain,
/// or `Some(None)` at the end of the listing.
pub(crate) fn list_tasks_from<H: MayAllocate, S: Sys>(
    at: &mut At<'_, H>,
    member: &Member<S>,
    id: &ProcIdentity<S>,
    from: Tid,
    out: &mut TaskBatch,
) -> Option<Option<Tid>> {
    member.proc_task_batch(at, id, from, out)
}

/// Formats all 52 fields of `proc_pid_stat(5)` into `out` (with trailing `\n`), returning the
/// number of bytes written. Unknown fields are formatted as `0` and documented in `docs/linux.md`.
///
/// Bare: byte count written into `out`.
pub(crate) fn write_stat(snap: &ProcStat, out: &mut [u8; STAT_BUF_LEN]) -> usize {
    let mut len = 0usize;
    let mut digits = [0u8; 24];
    // 1: pid (tid)
    push_bytes(
        out,
        &mut len,
        format_u64(u64::from(snap.tid.get()), &mut digits),
    );
    // 2: (comm)
    push_bytes(out, &mut len, b" (");
    let raw_comm = snap.name.bytes();
    let comm = if wrong!(TheNameEndsTheField) {
        let cut = raw_comm
            .iter()
            .position(|&b| b == b')' || b == b' ')
            .unwrap_or(raw_comm.len());
        raw_comm.get(..cut).unwrap_or(raw_comm)
    } else {
        raw_comm
    };
    push_bytes(out, &mut len, comm);
    push_bytes(out, &mut len, b") ");
    // 3: state
    push_bytes(out, &mut len, &[snap.state.letter()]);
    // 4: ppid
    push_field_u64(
        out,
        &mut len,
        u64::from(snap.ppid.map_or(0, Pid::get)),
        &mut digits,
    );
    // 5: pgrp
    push_field_u64(
        out,
        &mut len,
        u64::from(snap.belongs.group.maker().get()),
        &mut digits,
    );
    // 6: session
    push_field_u64(
        out,
        &mut len,
        u64::from(snap.belongs.session.maker().get()),
        &mut digits,
    );
    // 7..=19: tty_nr, tpgid, flags, minflt, cminflt, majflt, cmajflt, utime, stime, cutime, cstime, priority, nice
    for _ in 7..=19 {
        push_bytes(out, &mut len, b" 0");
    }
    // 20: num_threads
    push_field_u64(out, &mut len, u64::from(snap.threads), &mut digits);
    // 21..=52: itrealvalue through exit_code (32 fields)
    for _ in 21..=52 {
        push_bytes(out, &mut len, b" 0");
    }
    push_bytes(out, &mut len, b"\n");
    len
}

/// Bare: appends raw bytes into `out[len..]`.
fn push_bytes(out: &mut [u8; STAT_BUF_LEN], len: &mut usize, bytes: &[u8]) {
    let Some(dst) = out.get_mut(*len..len.saturating_add(bytes.len())) else {
        return;
    };
    dst.copy_from_slice(bytes);
    *len = len.saturating_add(bytes.len());
}

/// Bare: appends `" <n>"` into `out[len..]`.
fn push_field_u64(out: &mut [u8; STAT_BUF_LEN], len: &mut usize, n: u64, digits: &mut [u8; 24]) {
    push_bytes(out, len, b" ");
    push_bytes(out, len, format_u64(n, digits));
}

/// Formats `n` in base 10 at the tail of `buf` and returns the formatted slice.
///
/// Bare: decimal formatting buffer.
fn format_u64(mut n: u64, buf: &mut [u8]) -> &[u8] {
    let mut at = buf.len();
    loop {
        at = at.saturating_sub(1);
        let digit = b'0'.saturating_add((n % 10) as u8);
        if let Some(slot) = buf.get_mut(at) {
            *slot = digit;
        }
        n /= 10;
        if n == 0 {
            break;
        }
    }
    buf.get(at..).unwrap_or(&[])
}

/// Parses a strictly positive decimal integer without leading zeros (matching Linux procfs).
///
/// Bare: path component bytes.
fn parse_positive_u32(bytes: &[u8]) -> Option<u32> {
    let (&first, _) = bytes.split_first()?;
    if !(b'1'..=b'9').contains(&first) {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc
            .checked_mul(10)?
            .checked_add(u32::from(b.saturating_sub(b'0')))?;
    }
    Some(acc)
}

/// Bare: path component bytes.
fn parse_pid(bytes: &[u8]) -> Option<Pid> {
    parse_positive_u32(bytes).and_then(Pid::new)
}

/// Bare: path component bytes.
fn parse_tid(bytes: &[u8]) -> Option<Tid> {
    parse_positive_u32(bytes)
        .and_then(Pid::new)
        .map(Tid::first_of)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::family::Belongs;
    use crate::family::ProcState;
    use carrick_linux_abi::{Group, Session, ThreadName};

    /// Formatting `/proc/.../stat` keeps brackets and spaces inside `comm`, emits 52 fields,
    /// and formats zombie state `'Z'` (catches `TheNameEndsTheField`).
    #[test]
    fn stat_formats_name_with_bracket_and_space() {
        let pid = Pid::new(42).expect("pid");
        let ppid = Pid::new(7).expect("ppid");
        let pgrp = Group::made_by(Pid::new(10).expect("pgrp"));
        let session = Session::made_by(Pid::new(5).expect("sid"));
        let snap = ProcStat {
            tid: Tid::first_of(pid),
            name: ThreadName::new(b"a) b"),
            state: ProcState::Zombie,
            ppid: Some(ppid),
            belongs: Belongs {
                group: pgrp,
                session,
            },
            threads: 3,
        };
        let mut buf = [0u8; STAT_BUF_LEN];
        let len = write_stat(&snap, &mut buf);
        let line = &buf[..len];
        assert!(line.ends_with(b"\n"), "stat line must end with newline");
        let body = &line[..len - 1];
        let open = body.iter().position(|&b| b == b'(').expect("open paren");
        let close = body.iter().rposition(|&b| b == b')').expect("close paren");
        assert_eq!(&body[..open - 1], b"42");
        assert_eq!(
            &body[open + 1..close],
            b"a) b",
            "comm with bracket and space must stay intact"
        );
        let mut fields = body[close + 2..].split(|&b| b == b' ');
        assert_eq!(fields.next(), Some(&b"Z"[..]));
        assert_eq!(fields.next(), Some(&b"7"[..]));
        assert_eq!(fields.next(), Some(&b"10"[..]));
        assert_eq!(fields.next(), Some(&b"5"[..]));
        let mut count = 4usize;
        let mut num_threads = None;
        for f in fields {
            count += 1;
            if count == 18 {
                num_threads = Some(f);
            }
        }
        assert_eq!(count, 50, "50 fields after (comm) for 52 total");
        assert_eq!(num_threads, Some(&b"3"[..]));
    }
}
