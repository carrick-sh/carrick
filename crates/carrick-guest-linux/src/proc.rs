//! The `/proc` tree expressed as a table of rows over [`carrick_files::MadeUp`].
//!
//! Each file under `/proc` is one [`Row`] in [`ROWS`]: name, parent row, rights, and kind.
//! No system call outside `read.rs` and `file_systems.rs` knows that a node comes from `/proc`.
//!
//! - `stat` takes a single read-only snapshot under `FamilyL -> SignalsL` (or `FamilyL` alone
//!   for a zombie) and formats all 52 fields of proc_pid_stat(5) after releasing spinlocks.
//! - `task` and `/proc` listings advance strictly by number in bounded portions (at most 16
//!   entries / 64 numbers scanned per `FamilyL` hold) with zero heap allocation.
//! - Births belong to the process's number and outlive `execve` (including sibling `execve`),
//!   so an open `/proc/<pid>/...` fd never silently speaks of a stranger if the PID is reused.
use crate::{
    family::{Family, ProcStat},
    linux::LinuxThread,
};
use carrick_files::{
    Asker, Attr, FileEnd, FileId, Key, Kind, MadeUp, Mark, More, Name, NameBuf, Node, OwnerBytes,
    Portion, RowNr, TreeId, WallTime,
};
use carrick_linux_abi::{Device, FileSystem, FileSystemKind, Gid, Mode, Owner, Pid, Tid, Uid};
use carrick_mem::{Array, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{At, ChangeL, Drain};
use carrick_wire::{must, wrong};
use core::ffi::CStr;

/// Synthetic tree id for `/proc` nodes (distinct from packed image trees `1..=8192`).
const PROC_TREE: TreeId = TreeId::new(0x1_0000);
/// `st_dev` for `/proc` entries.
pub(crate) const PROC_DEVICE: Device = Device::unnamed(0xfe);
/// Non-zero timestamp shown for `/proc` entries (`proc_walk` checks `atime/mtime/ctime > 0`).
const PROC_TIME: WallTime = WallTime(1_000_000_000);

const ROW_ROOT: RowNr = RowNr::new(0);
const ROW_SELF: RowNr = RowNr::new(1);
const ROW_PID: RowNr = RowNr::new(2);
const ROW_STAT: RowNr = RowNr::new(3);
const ROW_TASK: RowNr = RowNr::new(4);
const ROW_TID: RowNr = RowNr::new(5);
const ROW_TID_STAT: RowNr = RowNr::new(6);

type TextFn<S> = fn(
    &Proc<S>,
    &mut At<'_, ChangeL>,
    &Asker<'_, S>,
    Key,
    &mut Array<u8, S>,
) -> Result<(), FileEnd>;

enum Is<S: Sys> {
    File(
        /// Bare: generated text bytes.
        TextFn<S>,
    ),
    Link(
        /// Bare: generated link target bytes.
        TextFn<S>,
    ),
    Folder,
    Threads,
    Processes,
}

struct Row<S: Sys> {
    name: &'static CStr,
    #[expect(dead_code, reason = "documents the tree structure for every row")]
    above: RowNr,
    rights: Mode,
    is: Is<S>,
}

fn rows<S: Sys>() -> &'static [Row<S>] {
    &[
        Row {
            name: c"",
            above: ROW_ROOT,
            rights: Mode(0o040_555),
            is: Is::Processes,
        },
        Row {
            name: c"self",
            above: ROW_ROOT,
            rights: Mode(0o120_777),
            is: Is::Link(write_self_link),
        },
        Row {
            name: c"",
            above: ROW_ROOT,
            rights: Mode(0o040_555),
            is: Is::Folder,
        },
        Row {
            name: c"stat",
            above: ROW_PID,
            rights: Mode(0o100_444),
            is: Is::File(write_pid_stat),
        },
        Row {
            name: c"task",
            above: ROW_PID,
            rights: Mode(0o040_555),
            is: Is::Threads,
        },
        Row {
            name: c"",
            above: ROW_TASK,
            rights: Mode(0o040_555),
            is: Is::Folder,
        },
        Row {
            name: c"stat",
            above: ROW_TID,
            rights: Mode(0o100_444),
            is: Is::File(write_tid_stat),
        },
    ]
}

/// One `/proc` tree per container (bound to its PID namespace [`Family`]).
pub(crate) struct Proc<S: Sys> {
    tree: TreeId,
    family: Ref<Family<S>>,
}
impl<S: Sys> Pooled for Proc<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Proc<S> {
    pub(crate) fn new(family: Ref<Family<S>>) -> Self {
        Proc {
            tree: PROC_TREE,
            family,
        }
    }
    /// Root node of this `/proc` mount.
    pub(crate) fn root_node(this: Ref<Proc<S>>) -> Node<S> {
        Node::made(as_dyn!(this, dyn MadeUp<S>), Key::row(ROW_ROOT))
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
    /// Single access check for every `/proc` operation.
    fn may_look(&self, _by: &Asker<'_, S>, key: Key) -> Result<&'static Row<S>, FileEnd> {
        rows::<S>().get(key.row.get() as usize).ok_or(FileEnd::Gone)
    }
    fn pid_of(key: Key) -> Result<Pid, FileEnd> {
        Pid::new(key.of).ok_or(FileEnd::Gone)
    }
    fn tid_of(key: Key) -> Result<Tid, FileEnd> {
        let nr = if key.inside != 0 { key.inside } else { key.of };
        Pid::new(nr).map(Tid::first_of).ok_or(FileEnd::Gone)
    }
}

fn owner_bytes(mode: Mode) -> OwnerBytes {
    let owner = Owner::new(Device::NONE, Uid(0), Gid(0), mode);
    OwnerBytes::of(&owner)
}

fn kind_of<S: Sys>(is: &Is<S>) -> Kind {
    match is {
        Is::File(_) => Kind::File,
        Is::Link(_) => Kind::Link,
        Is::Folder | Is::Threads | Is::Processes => Kind::Folder,
    }
}

/// Bare: synthetic `/proc` inode number.
fn file_nr(key: Key) -> u64 {
    let tag = u64::from(key.row.get()).saturating_add(1);
    let low = if key.inside != 0 {
        u64::from(key.inside)
    } else {
        u64::from(key.of)
    };
    (tag << 32) | low
}

impl<S: Sys> Proc<S> {
    #[inline(never)]
    fn list_processes(
        &self,
        at: &mut At<'_, Drain>,
        after: Mark,
        to: &mut Portion,
    ) -> Result<More, FileEnd> {
        let dir_owner = owner_bytes(Mode(0o040_555));
        let link_owner = owner_bytes(Mode(0o120_777));
        if after.0 == 0 {
            let self_name = must(Name::new(b"self").ok(), "self is a valid name");
            let _ = to.push(
                self_name,
                file_nr(Key::row(ROW_SELF)),
                Kind::Link,
                link_owner,
                Mark(1),
            );
            return Ok(More::Yes(Mark(1)));
        }
        let batch = self.family.proc_list_processes(at, after.0);
        let mut tmp = [0u8; 16];
        for &pid in batch.items.get(..batch.len).unwrap_or(&[]) {
            let s = format_u32(pid, &mut tmp);
            let name = must(Name::new(s).ok(), "pid is a valid name");
            let k = Key {
                row: ROW_PID,
                of: pid,
                inside: pid,
                birth: None,
            };
            let next = u64::from(pid).saturating_add(1);
            if !to.push(name, file_nr(k), Kind::Folder, dir_owner, Mark(next)) {
                return Ok(More::Yes(Mark(u64::from(pid))));
            }
        }
        Ok(match batch.next_mark {
            Some(next) => More::Yes(Mark(next)),
            None => More::No,
        })
    }

    #[inline(never)]
    fn list_pid_dir(
        &self,
        at: &mut At<'_, Drain>,
        key: Key,
        after: Mark,
        to: &mut Portion,
    ) -> Result<More, FileEnd> {
        let dir_owner = owner_bytes(Mode(0o040_555));
        let file_owner = owner_bytes(Mode(0o100_444));
        let pid = Self::pid_of(key)?;
        if !self.family.proc_check_process(at, pid, key.birth) {
            return Err(FileEnd::Gone);
        }
        if after.0 == 0 {
            let stat_name = must(Name::new(b"stat").ok(), "stat is valid");
            let _ = to.push(
                stat_name,
                file_nr(Key {
                    row: ROW_STAT,
                    ..key
                }),
                Kind::File,
                file_owner,
                Mark(1),
            );
        }
        if after.0 <= 1 {
            let task_name = must(Name::new(b"task").ok(), "task is valid");
            let _ = to.push(
                task_name,
                file_nr(Key {
                    row: ROW_TASK,
                    ..key
                }),
                Kind::Folder,
                dir_owner,
                Mark(2),
            );
        }
        Ok(More::No)
    }

    #[inline(never)]
    fn list_tasks(
        &self,
        at: &mut At<'_, Drain>,
        key: Key,
        after: Mark,
        to: &mut Portion,
    ) -> Result<More, FileEnd> {
        let dir_owner = owner_bytes(Mode(0o040_555));
        let pid = Self::pid_of(key)?;
        let Some(batch) = self.family.proc_list_tasks(at, pid, key.birth, after.0) else {
            return Err(FileEnd::Gone);
        };
        let mut tmp = [0u8; 16];
        for &tid in batch.items.get(..batch.len).unwrap_or(&[]) {
            let s = format_u32(tid, &mut tmp);
            let name = must(Name::new(s).ok(), "tid is a valid name");
            let k = Key {
                row: ROW_TID,
                of: key.of,
                inside: tid,
                birth: key.birth,
            };
            let next = u64::from(tid).saturating_add(1);
            if !to.push(name, file_nr(k), Kind::Folder, dir_owner, Mark(next)) {
                return Ok(More::Yes(Mark(u64::from(tid))));
            }
        }
        Ok(match batch.next_mark {
            Some(next) => More::Yes(Mark(next)),
            None => More::No,
        })
    }

    #[inline(never)]
    fn list_tid_dir(
        &self,
        at: &mut At<'_, Drain>,
        key: Key,
        after: Mark,
        to: &mut Portion,
    ) -> Result<More, FileEnd> {
        let file_owner = owner_bytes(Mode(0o100_444));
        let pid = Self::pid_of(key)?;
        let tid = Self::tid_of(key)?;
        if !self.family.proc_check_thread(at, pid, tid, key.birth) {
            return Err(FileEnd::Gone);
        }
        if after.0 == 0 {
            let stat_name = must(Name::new(b"stat").ok(), "stat is valid");
            let _ = to.push(
                stat_name,
                file_nr(Key {
                    row: ROW_TID_STAT,
                    ..key
                }),
                Kind::File,
                file_owner,
                Mark(1),
            );
        }
        Ok(More::No)
    }
}

impl<S: Sys> MadeUp<S> for Proc<S> {
    fn id(&self, key: Key) -> FileId {
        FileId {
            tree: self.tree,
            nr: file_nr(key),
        }
    }

    fn attr(&self, _: &mut At<'_, Drain>, by: &Asker<'_, S>, key: Key) -> Result<Attr, FileEnd> {
        let row = self.may_look(by, key)?;
        let kind = kind_of(&row.is);
        let links = if kind == Kind::Folder { 2 } else { 1 };
        Ok(Attr {
            id: self.id(key),
            kind,
            size: 0,
            links,
            modified: PROC_TIME,
            runnable: kind == Kind::Folder,
            owner: owner_bytes(row.rights),
        })
    }

    fn above(
        &self,
        at: &mut At<'_, Drain>,
        by: &Asker<'_, S>,
        key: Key,
        name: &mut NameBuf,
    ) -> Result<Option<Key>, FileEnd> {
        let _row = self.may_look(by, key)?;
        match key.row {
            ROW_ROOT => Ok(None),
            ROW_PID => {
                let pid = Self::pid_of(key)?;
                if !self.family.proc_check_process(at, pid, key.birth) {
                    return Err(FileEnd::Gone);
                }
                let shown = if key.inside != 0 { key.inside } else { key.of };
                let mut tmp = [0u8; 16];
                let s = format_u32(shown, &mut tmp);
                let _ = name.set(s);
                Ok(Some(Key::row(ROW_ROOT)))
            }
            ROW_TASK => {
                let pid = Self::pid_of(key)?;
                if !self.family.proc_check_process(at, pid, key.birth) {
                    return Err(FileEnd::Gone);
                }
                let _ = name.set(b"task");
                Ok(Some(Key {
                    row: ROW_PID,
                    of: key.of,
                    inside: key.of,
                    birth: key.birth,
                }))
            }
            ROW_TID => {
                let pid = Self::pid_of(key)?;
                let tid = Self::tid_of(key)?;
                if !self.family.proc_check_thread(at, pid, tid, key.birth) {
                    return Err(FileEnd::Gone);
                }
                let mut tmp = [0u8; 16];
                let s = format_u32(tid.get(), &mut tmp);
                let _ = name.set(s);
                Ok(Some(Key {
                    row: ROW_TASK,
                    of: key.of,
                    inside: 0,
                    birth: key.birth,
                }))
            }
            _ => Err(FileEnd::OtherKind),
        }
    }

    fn find(
        &self,
        at: &mut At<'_, Drain>,
        by: &Asker<'_, S>,
        key: Key,
        name: Name<'_>,
    ) -> Result<Option<Key>, FileEnd> {
        let row = self.may_look(by, key)?;
        let bytes = name.bytes();
        match row.is {
            Is::Processes => {
                if rows::<S>()
                    .get(ROW_SELF.get() as usize)
                    .is_some_and(|r| bytes == r.name.to_bytes())
                {
                    return Ok(Some(Key::row(ROW_SELF)));
                }
                let Some(nr) = parse_pid(bytes) else {
                    return Ok(None);
                };
                let Some(target) = self.family.proc_find_root(at, nr) else {
                    return Ok(None);
                };
                Ok(Some(Key {
                    row: ROW_PID,
                    of: target.process.get(),
                    inside: target.thread.get(),
                    birth: Some(target.birth),
                }))
            }
            Is::Folder if key.row == ROW_PID => {
                let pid = Self::pid_of(key)?;
                if !self.family.proc_check_process(at, pid, key.birth) {
                    return Err(FileEnd::Gone);
                }
                if bytes == b"stat" {
                    return Ok(Some(Key {
                        row: ROW_STAT,
                        of: key.of,
                        inside: key.inside,
                        birth: key.birth,
                    }));
                }
                if bytes == b"task" {
                    return Ok(Some(Key {
                        row: ROW_TASK,
                        of: key.of,
                        inside: 0,
                        birth: key.birth,
                    }));
                }
                Ok(None)
            }
            Is::Threads => {
                let pid = Self::pid_of(key)?;
                if !self.family.proc_check_process(at, pid, key.birth) {
                    return Err(FileEnd::Gone);
                }
                let Some(nr) = parse_pid(bytes) else {
                    return Ok(None);
                };
                let tid = Tid::first_of(nr);
                if !self.family.proc_check_thread(at, pid, tid, key.birth) {
                    return Ok(None);
                }
                Ok(Some(Key {
                    row: ROW_TID,
                    of: key.of,
                    inside: tid.get(),
                    birth: key.birth,
                }))
            }
            Is::Folder if key.row == ROW_TID => {
                let pid = Self::pid_of(key)?;
                let tid = Self::tid_of(key)?;
                if !self.family.proc_check_thread(at, pid, tid, key.birth) {
                    return Err(FileEnd::Gone);
                }
                if bytes == b"stat" {
                    return Ok(Some(Key {
                        row: ROW_TID_STAT,
                        of: key.of,
                        inside: key.inside,
                        birth: key.birth,
                    }));
                }
                Ok(None)
            }
            Is::Folder | Is::File(_) | Is::Link(_) => Err(FileEnd::OtherKind),
        }
    }

    fn list(
        &self,
        at: &mut At<'_, Drain>,
        by: &Asker<'_, S>,
        key: Key,
        after: Mark,
        to: &mut Portion,
    ) -> Result<More, FileEnd> {
        let row = self.may_look(by, key)?;
        match row.is {
            Is::Processes => self.list_processes(at, after, to),
            Is::Folder if key.row == ROW_PID => self.list_pid_dir(at, key, after, to),
            Is::Threads => self.list_tasks(at, key, after, to),
            Is::Folder if key.row == ROW_TID => self.list_tid_dir(at, key, after, to),
            Is::Folder | Is::File(_) | Is::Link(_) => Err(FileEnd::OtherKind),
        }
    }

    fn text(
        &self,
        at: &mut At<'_, ChangeL>,
        by: &Asker<'_, S>,
        key: Key,
        _after: Mark,
        to: &mut Array<u8, S>,
    ) -> Result<More, FileEnd> {
        let row = self.may_look(by, key)?;
        match row.is {
            Is::File(f) | Is::Link(f) => {
                f(self, at, by, key, to)?;
                Ok(More::No)
            }
            Is::Folder | Is::Threads | Is::Processes => Err(FileEnd::OtherKind),
        }
    }
}

/// Bare: generated symlink target bytes.
fn write_self_link<S: Sys>(
    _proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    by: &Asker<'_, S>,
    _key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let Some(thread) = by.who.downcast_ref::<LinuxThread<S>>() else {
        return Err(FileEnd::Gone);
    };
    let pid = thread.process.family.member.pid().get();
    let mut tmp = [0u8; 16];
    let s = format_u32(pid, &mut tmp);
    push_bytes(at, to, s)
}

/// Bare: generated `/proc/<pid>/stat` bytes.
fn write_pid_stat<S: Sys>(
    proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    _by: &Asker<'_, S>,
    key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let pid = Proc::<S>::pid_of(key)?;
    let tid = Proc::<S>::tid_of(key)?;
    let Some(snap) = proc
        .family
        .proc_stat(&mut at.lend::<Drain>(), pid, tid, key.birth)
    else {
        return Err(FileEnd::Gone);
    };
    write_stat(at, &snap, to)
}

/// Bare: generated `/proc/<pid>/task/<tid>/stat` bytes.
fn write_tid_stat<S: Sys>(
    proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    _by: &Asker<'_, S>,
    key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let pid = Proc::<S>::pid_of(key)?;
    let tid = Proc::<S>::tid_of(key)?;
    let Some(snap) = proc
        .family
        .proc_stat(&mut at.lend::<Drain>(), pid, tid, key.birth)
    else {
        return Err(FileEnd::Gone);
    };
    write_stat(at, &snap, to)
}

/// Formats all 52 fields of proc_pid_stat(5) into `to`, with trailing `\n`.
///
/// Bare: generated text bytes.
fn write_stat<S: Sys>(
    at: &mut At<'_, ChangeL>,
    snap: &ProcStat,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let mut buf = [0u8; 256];
    let mut len = 0usize;
    let mut put = |bytes: &[u8]| {
        let end = len.saturating_add(bytes.len());
        if let Some(dst) = buf.get_mut(len..end) {
            dst.copy_from_slice(bytes);
            len = end;
        }
    };
    let mut tmp = [0u8; 16];
    // 1. pid (or tid)
    put(format_u32(snap.tid.get(), &mut tmp));
    // 2. (comm)
    put(b" (");
    let raw_name = snap.name.bytes();
    let comm = if wrong!(TheNameEndsTheField) {
        let cut = raw_name
            .iter()
            .position(|&b| b == b')' || b == b' ')
            .unwrap_or(raw_name.len());
        raw_name.get(..cut).unwrap_or(raw_name)
    } else {
        raw_name
    };
    put(comm);
    put(b") ");
    // 3. state
    put(&[snap.state.letter()]);
    // 4. ppid
    put(b" ");
    put(format_u32(snap.ppid.map_or(0, Pid::get), &mut tmp));
    // 5. pgrp
    put(b" ");
    put(format_u32(snap.pgrp.maker().get(), &mut tmp));
    // 6. session
    put(b" ");
    put(format_u32(snap.session.maker().get(), &mut tmp));
    // 7..19: tty_nr(7), tpgid(8), flags(9), minflt(10), cminflt(11), majflt(12), cmajflt(13),
    // utime(14), stime(15), cutime(16), cstime(17), priority(18), nice(19)
    put(b" 0 0 0 0 0 0 0 0 0 0 0 20 0 ");
    // 20. num_threads
    put(format_u32(snap.num_threads, &mut tmp));
    // 21..52: itrealvalue(21) .. exit_code(52) — 32 zero fields.
    put(b" 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n");

    let slice = buf.get(..len).unwrap_or(&[]);
    push_bytes(at, to, slice)
}

/// Bare: raw text bytes appended to output buffer.
fn push_bytes<S: Sys>(
    at: &mut At<'_, ChangeL>,
    to: &mut Array<u8, S>,
    bytes: &[u8],
) -> Result<(), FileEnd> {
    to.reserve(at, bytes.len())?;
    for &b in bytes {
        must(to.push(b).ok(), "reserved room for /proc text");
    }
    Ok(())
}

/// Parses a strictly positive base-10 PID/TID with no leading zeros or sign.
///
/// Bare: single path component bytes.
fn parse_pid(bytes: &[u8]) -> Option<Pid> {
    if bytes.is_empty() || bytes.first() == Some(&b'0') {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val
            .checked_mul(10)?
            .checked_add(u32::from(b.checked_sub(b'0')?))?;
    }
    Pid::new(val)
}

/// Formats `n` in base 10 into `tmp` and returns the formatted slice.
///
/// Bare: unsigned integer formatted as ASCII digits.
fn format_u32(mut n: u32, tmp: &mut [u8; 16]) -> &[u8] {
    let mut pos = tmp.len();
    loop {
        pos = pos.saturating_sub(1);
        if let Some(slot) = tmp.get_mut(pos) {
            *slot = b'0'.saturating_add((n % 10) as u8);
        }
        n /= 10;
        if n == 0 || pos == 0 {
            break;
        }
    }
    tmp.get(pos..).unwrap_or(b"0")
}
