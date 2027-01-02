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
    family::{Birth, Family, ProcCommError, ProcNamed, ProcStat, ProcStatus, ProcSyscall},
    linux::LinuxThread,
    listed::{Known, Listed},
    node::TextAsker,
    regs::StoppedInACall,
};
use carrick_files::{
    AsTree, Asker, Asks, Attr, FileEnd, FileId, Key, Kind, MAX_TEXT_LEN, MadeUp, Mark, More, Name,
    NameBuf, Named, Node, OwnerBytes, Portion, RowNr, Times, Tree, TreeId, WallTime,
};
use carrick_kernel::WaitingIn;
use carrick_linux_abi::{
    Device, FileSystemKind, Gid, Mode, Owner, Pid, SignalSet, ThreadName, Uid,
};
use carrick_mem::{Array, Bytes, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{At, ChangeL, Drain, Level, Locked, ObjectL};
use carrick_wire::{check, must, wrong};
use core::{ffi::CStr, marker::PhantomData};

/// Synthetic tree id for `/proc` nodes (distinct from packed image trees `1..=8192`).
const PROC_TREE: TreeId = TreeId::new(0x1_0000);
/// Non-zero timestamp shown for `/proc` entries (`proc_walk` checks `atime/mtime/ctime > 0`).
const PROC_TIME: WallTime = WallTime(1_000_000_000);

const ROW_ROOT: RowNr = RowNr::new(0);
const ROW_SELF: RowNr = RowNr::new(1);
const ROW_PID: RowNr = RowNr::new(2);
const ROW_PID_STAT: RowNr = RowNr::new(3);
const ROW_TASK: RowNr = RowNr::new(4);
const ROW_TID: RowNr = RowNr::new(5);
const ROW_TID_STAT: RowNr = RowNr::new(6);
const ROW_PID_SYSCALL: RowNr = RowNr::new(7);
const ROW_TID_SYSCALL: RowNr = RowNr::new(8);
const ROW_PID_EXE: RowNr = RowNr::new(9);
const ROW_PID_STATUS: RowNr = RowNr::new(10);
const ROW_TID_STATUS: RowNr = RowNr::new(11);
const ROW_PID_COMM: RowNr = RowNr::new(12);
const ROW_TID_COMM: RowNr = RowNr::new(13);
const ROW_MOUNTS: RowNr = RowNr::new(14);
const ROW_PID_MOUNTS: RowNr = RowNr::new(15);
const ROW_TID_MOUNTS: RowNr = RowNr::new(16);
const ROW_PID_MOUNTINFO: RowNr = RowNr::new(17);
const ROW_TID_MOUNTINFO: RowNr = RowNr::new(18);
const ROW_FILESYSTEMS: RowNr = RowNr::new(19);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProcRow {
    Root,
    SelfLink,
    Pid,
    PidStat,
    PidSyscall,
    PidExe,
    PidStatus,
    PidComm,
    Task,
    Tid,
    TidStat,
    TidSyscall,
    TidStatus,
    TidComm,
    Mounts,
    PidMounts,
    TidMounts,
    PidMountinfo,
    TidMountinfo,
    Filesystems,
}
impl ProcRow {
    fn from_nr(nr: RowNr) -> Option<ProcRow> {
        match nr {
            ROW_ROOT => Some(ProcRow::Root),
            ROW_SELF => Some(ProcRow::SelfLink),
            ROW_PID => Some(ProcRow::Pid),
            ROW_PID_STAT => Some(ProcRow::PidStat),
            ROW_PID_SYSCALL => Some(ProcRow::PidSyscall),
            ROW_PID_EXE => Some(ProcRow::PidExe),
            ROW_PID_STATUS => Some(ProcRow::PidStatus),
            ROW_PID_COMM => Some(ProcRow::PidComm),
            ROW_TASK => Some(ProcRow::Task),
            ROW_TID => Some(ProcRow::Tid),
            ROW_TID_STAT => Some(ProcRow::TidStat),
            ROW_TID_SYSCALL => Some(ProcRow::TidSyscall),
            ROW_TID_STATUS => Some(ProcRow::TidStatus),
            ROW_TID_COMM => Some(ProcRow::TidComm),
            ROW_MOUNTS => Some(ProcRow::Mounts),
            ROW_PID_MOUNTS => Some(ProcRow::PidMounts),
            ROW_TID_MOUNTS => Some(ProcRow::TidMounts),
            ROW_PID_MOUNTINFO => Some(ProcRow::PidMountinfo),
            ROW_TID_MOUNTINFO => Some(ProcRow::TidMountinfo),
            ROW_FILESYSTEMS => Some(ProcRow::Filesystems),
            _ => None,
        }
    }
}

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
    above: Option<RowNr>,
    rights: Mode,
    is: Is<S>,
}

/// All of them. It's a constant, so that nobody ever has the whole table on a kernel stack.
struct Table<S: Sys>(PhantomData<S>);
impl<S: Sys> Table<S> {
    const ALL: &'static [Row<S>] = &[
        Row {
            name: c"",
            above: None,
            rights: Mode(0o040_555),
            is: Is::Processes,
        },
        Row {
            name: c"self",
            above: Some(ROW_ROOT),
            rights: Mode(0o120_777),
            is: Is::Link(write_self_link),
        },
        Row {
            name: c"",
            above: Some(ROW_ROOT),
            rights: Mode(0o040_555),
            is: Is::Folder,
        },
        Row {
            name: c"stat",
            above: Some(ROW_PID),
            rights: Mode(0o100_444),
            is: Is::File(write_stat_row),
        },
        Row {
            name: c"task",
            above: Some(ROW_PID),
            rights: Mode(0o040_555),
            is: Is::Threads,
        },
        Row {
            name: c"",
            above: Some(ROW_TASK),
            rights: Mode(0o040_555),
            is: Is::Folder,
        },
        Row {
            name: c"stat",
            above: Some(ROW_TID),
            rights: Mode(0o100_444),
            is: Is::File(write_stat_row),
        },
        Row {
            name: c"syscall",
            above: Some(ROW_PID),
            rights: Mode(0o100_400),
            is: Is::File(write_syscall_row),
        },
        Row {
            name: c"syscall",
            above: Some(ROW_TID),
            rights: Mode(0o100_400),
            is: Is::File(write_syscall_row),
        },
        Row {
            name: c"exe",
            above: Some(ROW_PID),
            rights: Mode(0o120_777),
            is: Is::Link(write_exe_link),
        },
        Row {
            name: c"status",
            above: Some(ROW_PID),
            rights: Mode(0o100_444),
            is: Is::File(write_status_row),
        },
        Row {
            name: c"status",
            above: Some(ROW_TID),
            rights: Mode(0o100_444),
            is: Is::File(write_status_row),
        },
        Row {
            name: c"comm",
            above: Some(ROW_PID),
            rights: Mode(0o100_644),
            is: Is::File(write_comm_row),
        },
        Row {
            name: c"comm",
            above: Some(ROW_TID),
            rights: Mode(0o100_644),
            is: Is::File(write_comm_row),
        },
        Row {
            name: c"mounts",
            above: Some(ROW_ROOT),
            rights: Mode(0o120_777),
            is: Is::Link(write_mounts_link),
        },
        Row {
            name: c"mounts",
            above: Some(ROW_PID),
            rights: Mode(0o100_444),
            is: Is::File(write_mounts_row),
        },
        Row {
            name: c"mounts",
            above: Some(ROW_TID),
            rights: Mode(0o100_444),
            is: Is::File(write_mounts_row),
        },
        Row {
            name: c"mountinfo",
            above: Some(ROW_PID),
            rights: Mode(0o100_444),
            is: Is::File(write_mountinfo_row),
        },
        Row {
            name: c"mountinfo",
            above: Some(ROW_TID),
            rights: Mode(0o100_444),
            is: Is::File(write_mountinfo_row),
        },
        Row {
            name: c"filesystems",
            above: Some(ROW_ROOT),
            rights: Mode(0o100_444),
            is: Is::File(write_filesystems_row),
        },
    ];
}
fn rows<S: Sys>() -> &'static [Row<S>] {
    Table::ALL
}

/// Finds a static named child row of `parent_row` in [`rows`].
///
/// Bare: raw path component bytes.
fn static_child<S: Sys>(parent_row: RowNr, name: &[u8]) -> Option<RowNr> {
    for (idx, row) in rows::<S>().iter().enumerate() {
        let row_name = row.name.to_bytes();
        if row.above == Some(parent_row) && !row_name.is_empty() && row_name == name {
            return u32::try_from(idx).ok().map(RowNr::new);
        }
    }
    None
}

fn to_proc(n: Named) -> ProcNamed {
    ProcNamed::new(n.nr(), Birth::new(n.birth()))
}
fn from_proc(n: ProcNamed) -> Named {
    Named::new(n.nr(), n.birth().get())
}

/// One `/proc` tree per container (bound to its PID namespace [`Family`]).
pub(crate) struct Proc<S: Sys> {
    tree: TreeId,
    family: Ref<Family<S>>,
    /// As on this CPU.
    stopped: StoppedInACall,
    mounted: Locked<Known<S>, ObjectL, S>,
}
impl<S: Sys> Pooled for Proc<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Proc<S> {
    pub(crate) fn new(family: Ref<Family<S>>, stopped: StoppedInACall) -> Self {
        Proc {
            tree: PROC_TREE,
            family,
            stopped,
            mounted: Locked::new(Known(None)),
        }
    }
    /// What is mounted in the container. It's said once, before a program can ask.
    pub(crate) fn lists<H: Level>(&self, at: &mut At<'_, H>, all: Listed<S>) {
        let before = self.mounted.with(at, |mounted, _| mounted.0.replace(all));
        check(before.is_none(), "a container's mounts never change")
    }
    fn listed(&self, at: &mut At<'_, Drain>) -> Listed<S> {
        let all = self.mounted.with(at, |mounted, _| mounted.0.clone());
        must(all, "the first thread has listed them")
    }
    /// Root node of this `/proc` mount.
    pub(crate) fn root_node(this: Ref<AsTree<Proc<S>>>) -> Node<S> {
        Node::of(as_dyn!(this, dyn Tree<S>), Key::row(ROW_ROOT))
    }
    /// Single access check for every `/proc` operation.
    fn may_look(&self, _by: &Asker<'_, S>, key: Key) -> Result<&'static Row<S>, FileEnd> {
        rows::<S>().get(key.row.get() as usize).ok_or(FileEnd::Gone)
    }
    /// Returns the [`Named`] entity that `key`'s row is about:
    /// - rows under `task/<U>` ask for `key.inside` (`U`);
    /// - rows under `/proc/<N>` ask for `key.of` (`N`).
    fn target_of(key: Key) -> Result<Named, FileEnd> {
        key.inside().or_else(|| key.of()).ok_or(FileEnd::Gone)
    }
    fn check_entity(&self, at: &mut At<'_, Drain>, target: Named) -> Result<(), FileEnd> {
        if self.family.proc_check_named(at, to_proc(target)) {
            Ok(())
        } else {
            Err(FileEnd::Gone)
        }
    }
    fn check_outer_for_mistake(&self, at: &mut At<'_, Drain>, key: Key) -> Result<(), FileEnd> {
        if wrong!(TaskRowChecksOuterToo)
            && key.inside().is_some()
            && let Some(outer) = key.of()
            && !self.family.proc_check_named(at, to_proc(outer))
        {
            return Err(FileEnd::Gone);
        }
        Ok(())
    }
    /// Single decision table for every `/proc` liveness question (`Stands`, `Named`, `Used`)
    /// across every row, with an exhaustive match and no wildcard arm.
    fn check_row(&self, at: &mut At<'_, Drain>, key: Key, asks: Asks) -> Result<(), FileEnd> {
        let row = ProcRow::from_nr(key.row).ok_or(FileEnd::Gone)?;
        match (row, asks) {
            (
                ProcRow::Root | ProcRow::SelfLink | ProcRow::Mounts | ProcRow::Filesystems,
                Asks::Stands | Asks::Named | Asks::Used,
            ) => Ok(()),
            (
                ProcRow::Pid
                | ProcRow::PidStat
                | ProcRow::PidSyscall
                | ProcRow::PidExe
                | ProcRow::PidStatus
                | ProcRow::PidComm
                | ProcRow::PidMounts
                | ProcRow::PidMountinfo
                | ProcRow::Task,
                Asks::Stands | Asks::Named | Asks::Used,
            ) => {
                let target = key.of().ok_or(FileEnd::Gone)?;
                self.check_entity(at, target)
            }
            (ProcRow::Tid, Asks::Stands) => {
                self.check_outer_for_mistake(at, key)?;
                Ok(())
            }
            (ProcRow::Tid, Asks::Named) => {
                if wrong!(GetcwdUsesStandsOnTaskTid) {
                    return Ok(());
                }
                self.check_outer_for_mistake(at, key)?;
                let target = key.inside().ok_or(FileEnd::Gone)?;
                self.check_entity(at, target)
            }
            (ProcRow::Tid, Asks::Used)
            | (
                ProcRow::TidStat
                | ProcRow::TidSyscall
                | ProcRow::TidStatus
                | ProcRow::TidComm
                | ProcRow::TidMounts
                | ProcRow::TidMountinfo,
                Asks::Stands | Asks::Named | Asks::Used,
            ) => {
                self.check_outer_for_mistake(at, key)?;
                let target = key.inside().ok_or(FileEnd::Gone)?;
                self.check_entity(at, target)
            }
        }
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

/// Bare: synthetic `/proc` inode number mixing the row tag and all 64 bits of both `of` and
/// `inside` births. Two entities whose births differ only in the upper 32 bits, or two paths
/// `/proc/P/task/T` vs `/proc/T/task/T`, get distinct numbers (though as a 64-bit mix, collisions
/// remain theoretically possible).
fn file_nr(key: Key) -> u64 {
    let tag = u64::from(key.row.get()).saturating_add(1);
    let mix_named = |named: Named| {
        let use_nr = match key.row {
            ROW_TASK => wrong!(TaskFileNrUsesNumber),
            ROW_TID | ROW_TID_STAT | ROW_TID_SYSCALL | ROW_TID_STATUS | ROW_TID_COMM
            | ROW_TID_MOUNTS | ROW_TID_MOUNTINFO => {
                wrong!(TaskTidFileNrUsesNumber)
            }
            _ => false,
        };
        if use_nr {
            u64::from(named.nr())
        } else {
            named.birth().get()
        }
    };
    let outer = key.of().map_or(0u64, mix_named);
    let inner = key.inside().map_or(0u64, mix_named);
    // SplitMix64 finalizer mixes the row tag with all 64 bits of both `of` and `inside`.
    let mut x = outer.wrapping_add(tag.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = x.wrapping_add(inner.wrapping_mul(0x94D0_49BB_1331_11EB));
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let nr = x ^ (x >> 31);
    if nr == 0 { 1 } else { nr }
}

impl<S: Sys> Proc<S> {
    /// Lists static named child rows of `key` starting at 0-based row index `after`.
    /// Returns `More::Yes(Mark::at(idx))` if `to` filled up, or `More::No` when all static rows
    /// have been emitted.
    ///
    /// Bare: 0-based row index cursor.
    fn list_static(key: Key, after: u64, to: &mut Portion) -> More {
        let table = rows::<S>();
        let start = usize::try_from(after).unwrap_or(table.len());
        for (idx, row) in table.iter().enumerate().skip(start) {
            let row_name = row.name.to_bytes();
            if row.above != Some(key.row) || row_name.is_empty() {
                continue;
            }
            let Some(row_nr) = u32::try_from(idx).ok().map(RowNr::new) else {
                continue;
            };
            let name = must(Name::new(row_name).ok(), "row name is valid");
            let child_key = key.with_row(row_nr);
            let next = Mark::at(idx.saturating_add(1) as u64);
            if !to.push(
                name,
                file_nr(child_key),
                kind_of(&row.is),
                owner_bytes(row.rights),
                next,
            ) {
                return More::Yes(Mark::at(idx as u64));
            }
        }
        More::No
    }

    #[inline(never)]
    fn list_processes(
        &self,
        at: &mut At<'_, Drain>,
        after: Mark,
        to: &mut Portion,
    ) -> Result<More, FileEnd> {
        let static_end = rows::<S>().len() as u64;
        if after.get() < static_end {
            match Self::list_static(Key::row(ROW_ROOT), after.get(), to) {
                More::Yes(next) => return Ok(More::Yes(next)),
                More::No => return Ok(More::Yes(Mark::at(static_end))),
            }
        }
        let pid_after = after.get().saturating_sub(static_end);
        let dir_owner = owner_bytes(Mode(0o040_555));
        let batch = self.family.proc_list_processes(at, pid_after);
        let mut tmp = [0u8; 16];
        for &named in batch.items.get(..batch.len).unwrap_or(&[]) {
            let pid = named.nr();
            let s = format_u32(pid, &mut tmp);
            let name = must(Name::new(s).ok(), "pid is a valid name");
            let k = Key::new(ROW_PID, Some(from_proc(named)), None);
            let next = static_end.saturating_add(u64::from(pid)).saturating_add(1);
            if !to.push(name, file_nr(k), Kind::Folder, dir_owner, Mark::at(next)) {
                if wrong!(ProcListLosesTail) {
                    break;
                }
                return Ok(More::Yes(Mark::at(
                    static_end.saturating_add(u64::from(pid)),
                )));
            }
        }
        Ok(match batch.next_mark {
            Some(next) => More::Yes(Mark::at(static_end.saturating_add(next))),
            None => More::No,
        })
    }

    #[inline(never)]
    fn list_folder(
        &self,
        at: &mut At<'_, Drain>,
        key: Key,
        after: Mark,
        to: &mut Portion,
    ) -> Result<More, FileEnd> {
        self.check_row(at, key, Asks::Used)?;
        Ok(Self::list_static(key, after.get(), to))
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
        let parent = key.of().ok_or(FileEnd::Gone)?;
        let Some(batch) = self
            .family
            .proc_list_tasks(at, to_proc(parent), after.get())
        else {
            return Err(FileEnd::Gone);
        };
        let mut tmp = [0u8; 16];
        for &entry in batch.items.get(..batch.len).unwrap_or(&[]) {
            let entry_tid = entry.nr();
            let s = format_u32(entry_tid, &mut tmp);
            let name = must(Name::new(s).ok(), "tid is a valid name");
            let k = Key::new(ROW_TID, Some(parent), Some(from_proc(entry)));
            let next = u64::from(entry_tid).saturating_add(1);
            if !to.push(name, file_nr(k), Kind::Folder, dir_owner, Mark::at(next)) {
                if wrong!(TaskListLosesTail) {
                    break;
                }
                return Ok(More::Yes(Mark::at(u64::from(entry_tid))));
            }
        }
        Ok(match batch.next_mark {
            Some(next) => More::Yes(Mark::at(next)),
            None => More::No,
        })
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
            times: Times::all(PROC_TIME),
            runnable: kind == Kind::Folder,
            owner: owner_bytes(row.rights),
        })
    }

    fn alive(
        &self,
        at: &mut At<'_, Drain>,
        by: &Asker<'_, S>,
        key: Key,
        asks: Asks,
    ) -> Result<(), FileEnd> {
        let _row = self.may_look(by, key)?;
        self.check_row(at, key, asks)
    }

    fn above(
        &self,
        at: &mut At<'_, Drain>,
        by: &Asker<'_, S>,
        key: Key,
        name: &mut NameBuf,
    ) -> Result<Option<Key>, FileEnd> {
        let row = self.may_look(by, key)?;
        if kind_of(&row.is) != Kind::Folder {
            return Err(FileEnd::OtherKind);
        }
        let Some(parent_row) = row.above else {
            return Ok(None);
        };
        let row_name = row.name.to_bytes();
        if !row_name.is_empty() {
            let _ = name.set(row_name);
            return Ok(Some(key.with_row(parent_row)));
        }
        let mut tmp = [0u8; 16];
        if parent_row == ROW_ROOT {
            let of = key.of().ok_or(FileEnd::Gone)?;
            let _ = name.set(format_u32(of.nr(), &mut tmp));
            return Ok(Some(Key::row(ROW_ROOT)));
        }
        // `ROW_TID` -> `ROW_TASK`: drop `inside` and keep `of` untouched (never look up a number).
        let inside = key.inside().ok_or(FileEnd::Gone)?;
        let _ = name.set(format_u32(inside.nr(), &mut tmp));
        let of = if wrong!(ProcAboveUsesCurrentBirth)
            && let Some(old) = key.of()
            && let Some(pid) = Pid::new(old.nr())
        {
            self.family.proc_find_root(at, pid).map(from_proc)
        } else {
            key.of()
        };
        Ok(Some(Key::new(parent_row, of, None)))
    }

    fn find(
        &self,
        at: &mut At<'_, Drain>,
        by: &Asker<'_, S>,
        key: Key,
        name: Name<'_>,
    ) -> Result<Option<Key>, FileEnd> {
        let row = self.may_look(by, key)?;
        if kind_of(&row.is) != Kind::Folder {
            return Err(FileEnd::OtherKind);
        }
        let bytes = name.bytes();
        match row.is {
            Is::Processes => {
                if let Some(child_row) = static_child::<S>(key.row, bytes) {
                    return Ok(Some(key.with_row(child_row)));
                }
                let Some(nr) = parse_pid(bytes) else {
                    return Ok(None);
                };
                let Some(named) = self.family.proc_find_root(at, nr) else {
                    return Ok(None);
                };
                Ok(Some(Key::new(ROW_PID, Some(from_proc(named)), None)))
            }
            Is::Threads => {
                // Single-hold check of `key.of` + lookup of `<tid>` under `FamilyL`.
                let parent = key.of().ok_or(FileEnd::Gone)?;
                let nr = parse_pid(bytes);
                let found = self
                    .family
                    .proc_find_task(at, to_proc(parent), nr)
                    .map_err(|()| FileEnd::Gone)?;
                Ok(found
                    .map(|tid_named| Key::new(ROW_TID, Some(parent), Some(from_proc(tid_named)))))
            }
            Is::Folder => {
                if self.check_row(at, key, Asks::Used).is_err() {
                    // On Linux (`proc_walk`), looking up a child inside a gone `task/<tid>`
                    // directory returns ENOENT (unlike `/proc/<tid>`, which returns ESRCH).
                    return if key.row == ROW_TID {
                        Ok(None)
                    } else {
                        Err(FileEnd::Gone)
                    };
                }
                Ok(static_child::<S>(key.row, bytes).map(|child_row| key.with_row(child_row)))
            }
            Is::File(_) | Is::Link(_) => Err(FileEnd::OtherKind),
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
            Is::Folder => self.list_folder(at, key, after, to),
            Is::Threads => self.list_tasks(at, key, after, to),
            Is::File(_) | Is::Link(_) => Err(FileEnd::OtherKind),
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
    fn text_limit(&self, key: Key) -> usize {
        match key.row {
            ROW_PID_MOUNTS | ROW_TID_MOUNTS | ROW_PID_MOUNTINFO | ROW_TID_MOUNTINFO
                if !wrong!(AListOfMountsIsShort) =>
            {
                Bytes::<S>::MOST
            }
            _ => MAX_TEXT_LEN,
        }
    }
    fn write_limit(&self, key: Key) -> Option<usize> {
        let row = ProcRow::from_nr(key.row)?;
        match row {
            ProcRow::PidComm | ProcRow::TidComm => Some(ThreadName::LONGEST),
            // Real Linux returns EIO (not EINVAL) when writing to `/proc/filesystems` (record: `filesystems`).
            ProcRow::Filesystems => Some(0),
            ProcRow::Root
            | ProcRow::SelfLink
            | ProcRow::Mounts
            | ProcRow::PidMounts
            | ProcRow::TidMounts
            | ProcRow::PidMountinfo
            | ProcRow::TidMountinfo
            | ProcRow::Pid
            | ProcRow::PidStat
            | ProcRow::PidSyscall
            | ProcRow::PidStatus
            | ProcRow::Task
            | ProcRow::Tid
            | ProcRow::TidStat
            | ProcRow::TidSyscall
            | ProcRow::PidExe
            | ProcRow::TidStatus => None,
        }
    }
    fn write(
        &self,
        at: &mut At<'_, Drain>,
        by: &Asker<'_, S>,
        key: Key,
        bytes: &[u8],
    ) -> Result<(), FileEnd> {
        let row = ProcRow::from_nr(key.row).ok_or(FileEnd::Gone)?;
        match row {
            ProcRow::PidComm | ProcRow::TidComm => {
                let target = Self::target_of(key)?;
                self.check_outer_for_mistake(at, key)?;
                let Some(thread) = by.who.downcast_ref::<LinuxThread<S>>() else {
                    return Err(FileEnd::OtherKind);
                };
                if !thread.process.family.member.same_family(&self.family) {
                    return Err(FileEnd::OtherKind);
                }
                let asker_pid = thread.process.family.member.pid();
                let name = ThreadName::new(bytes);
                match self
                    .family
                    .proc_set_comm(at, asker_pid, to_proc(target), name)
                {
                    Ok(()) => Ok(()),
                    Err(ProcCommError::OtherProcess) => Err(FileEnd::OtherKind),
                    Err(ProcCommError::Gone) => Err(FileEnd::Gone),
                }
            }
            ProcRow::Filesystems => Err(FileEnd::Damaged),
            ProcRow::Root
            | ProcRow::SelfLink
            | ProcRow::Mounts
            | ProcRow::PidMounts
            | ProcRow::TidMounts
            | ProcRow::PidMountinfo
            | ProcRow::TidMountinfo
            | ProcRow::Pid
            | ProcRow::PidStat
            | ProcRow::PidSyscall
            | ProcRow::PidStatus
            | ProcRow::Task
            | ProcRow::Tid
            | ProcRow::TidStat
            | ProcRow::TidSyscall
            | ProcRow::PidExe
            | ProcRow::TidStatus => Err(FileEnd::OtherKind),
        }
    }
}

/// Bare: generated symlink target bytes.
fn write_self_link<S: Sys>(
    proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    by: &Asker<'_, S>,
    _key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let Some(thread) = by.who.downcast_ref::<LinuxThread<S>>() else {
        return Err(FileEnd::Gone);
    };
    if !thread.process.family.member.same_family(&proc.family) {
        return Err(FileEnd::Gone);
    }
    let pid = if wrong!(ProcSelfAlwaysLeadsToOne) {
        1
    } else {
        thread.process.family.member.pid().get()
    };
    let mut tmp = [0u8; 16];
    let s = format_u32(pid, &mut tmp);
    push_bytes(at, to, s)
}

/// Bare: generated `/proc/filesystems` bytes (`proc_filesystems(5)`).
fn write_filesystems_row<S: Sys>(
    _proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    _by: &Asker<'_, S>,
    _key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let mut seen: [&[u8]; FileSystemKind::ALL.len()] = [&[]; FileSystemKind::ALL.len()];
    let mut count = 0usize;
    for kind in FileSystemKind::ALL {
        if matches!(kind, FileSystemKind::Proc) && wrong!(ProcMissingFromFilesystems) {
            continue;
        }
        let name = kind.name().to_bytes();
        if seen.get(..count).is_some_and(|s| s.contains(&name)) {
            continue;
        }
        if let Some(slot) = seen.get_mut(count) {
            *slot = name;
            count = count.saturating_add(1);
        }
        if !kind.needs_device() {
            push_bytes(at, to, b"nodev")?;
        }
        push_bytes(at, to, b"\t")?;
        push_bytes(at, to, name)?;
        push_bytes(at, to, b"\n")?;
    }
    Ok(())
}
/// Bare: generated symlink target bytes.
fn write_mounts_link<S: Sys>(
    _proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    _by: &Asker<'_, S>,
    _key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    push_bytes(at, to, b"self/mounts")
}
/// Every process of the container has the same mounts: `unshare` and `setns` can't change that yet.
///
/// Bare: generated `/proc/<pid>/mounts` bytes.
fn write_mounts_row<S: Sys>(
    proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    _by: &Asker<'_, S>,
    key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    proc.check_entity(&mut at.lend(), Proc::<S>::target_of(key)?)?;
    let all = proc.listed(&mut at.lend());
    push_bytes(at, to, &all.mounts)
}
/// Bare: generated `/proc/<pid>/mountinfo` bytes.
fn write_mountinfo_row<S: Sys>(
    proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    _by: &Asker<'_, S>,
    key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    proc.check_entity(&mut at.lend(), Proc::<S>::target_of(key)?)?;
    let all = proc.listed(&mut at.lend());
    push_bytes(at, to, &all.info)
}

/// Bare: generated `/proc/<pid>/exe` symlink target bytes.
fn write_exe_link<S: Sys>(
    proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    by: &Asker<'_, S>,
    key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let target = Proc::<S>::target_of(key)?;
    let asker_pid = if let Some(thread) = by.who.downcast_ref::<LinuxThread<S>>() {
        if !thread.process.family.member.same_family(&proc.family) {
            return Err(FileEnd::Denied);
        }
        Some(thread.process.family.member.pid())
    } else {
        by.who.downcast_ref::<TextAsker>().map(|asker| asker.pid)
    };
    match proc
        .family
        .proc_exe(&mut at.lend::<Drain>(), to_proc(target), asker_pid)
    {
        Ok(crate::about::ExePath::Path(exe)) => push_bytes(at, to, &exe),
        Ok(crate::about::ExePath::TooLong) => Err(FileEnd::TooLong),
        Err(crate::family::ProcReadRefused::Denied) => Err(FileEnd::Denied),
        Err(crate::family::ProcReadRefused::Gone) => Err(FileEnd::Gone),
    }
}

/// Bare: generated `/proc/<pid>/stat` or `/proc/<pid>/task/<tid>/stat` bytes.
fn write_stat_row<S: Sys>(
    proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    _by: &Asker<'_, S>,
    key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let target = Proc::<S>::target_of(key)?;
    if wrong!(TaskRowChecksOuterToo)
        && key.inside().is_some()
        && let Some(outer) = key.of()
        && !proc
            .family
            .proc_check_named(&mut at.lend::<Drain>(), to_proc(outer))
    {
        return Err(FileEnd::Gone);
    }
    let Some(snap) = proc
        .family
        .proc_stat(&mut at.lend::<Drain>(), to_proc(target))
    else {
        return Err(FileEnd::Gone);
    };
    write_stat(at, &snap, to)
}

/// Bare: generated `/proc/<pid>/status` or `/proc/<pid>/task/<tid>/status` bytes.
fn write_status_row<S: Sys>(
    proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    _by: &Asker<'_, S>,
    key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let target = Proc::<S>::target_of(key)?;
    if wrong!(TaskRowChecksOuterToo)
        && key.inside().is_some()
        && let Some(outer) = key.of()
        && !proc
            .family
            .proc_check_named(&mut at.lend::<Drain>(), to_proc(outer))
    {
        return Err(FileEnd::Gone);
    }
    let Some(snap) = proc
        .family
        .proc_status(&mut at.lend::<Drain>(), to_proc(target))
    else {
        return Err(FileEnd::Gone);
    };
    write_status(at, &snap, to)
}

/// Bare: generated `/proc/<pid>/comm` or `/proc/<pid>/task/<tid>/comm` bytes.
fn write_comm_row<S: Sys>(
    proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    _by: &Asker<'_, S>,
    key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let target = Proc::<S>::target_of(key)?;
    if wrong!(TaskRowChecksOuterToo)
        && key.inside().is_some()
        && let Some(outer) = key.of()
        && !proc
            .family
            .proc_check_named(&mut at.lend::<Drain>(), to_proc(outer))
    {
        return Err(FileEnd::Gone);
    }
    let Some(snap) = proc
        .family
        .proc_stat(&mut at.lend::<Drain>(), to_proc(target))
    else {
        return Err(FileEnd::Gone);
    };
    push_bytes(at, to, snap.name.bytes())?;
    push_bytes(at, to, b"\n")
}

/// Formats the implemented fields of proc_pid_status(5) without holding any spinlock.
///
/// Bare: generated `/proc/.../status` bytes.
fn write_status<S: Sys>(
    at: &mut At<'_, ChangeL>,
    snap: &ProcStatus,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    write_status_head(at, snap, to)?;
    write_status_masks(at, snap, to)
}

/// Bare: generated `/proc/.../status` header fields.
#[inline(never)]
fn write_status_head<S: Sys>(
    at: &mut At<'_, ChangeL>,
    snap: &ProcStatus,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let mut num = [0u8; 16];
    let state_text: &[u8] = match snap.state {
        crate::family::ThreadState::Running => b"R (running)",
        crate::family::ThreadState::Sleeping => b"S (sleeping)",
        crate::family::ThreadState::SleepingDeep => b"D (disk sleep)",
        crate::family::ThreadState::Stopped => b"T (stopped)",
        crate::family::ThreadState::Zombie => b"Z (zombie)",
    };
    push_bytes(at, to, b"Name:\t")?;
    if wrong!(ProcStatusRawName) {
        push_bytes(at, to, snap.name.bytes())?;
    } else {
        for &b in snap.name.bytes() {
            match b {
                b'\n' => push_bytes(at, to, b"\\n")?,
                b'\\' => push_bytes(at, to, b"\\\\")?,
                other => push_bytes(at, to, &[other])?,
            }
        }
    }
    push_bytes(at, to, b"\nState:\t")?;
    push_bytes(at, to, state_text)?;
    push_bytes(at, to, b"\nTgid:\t")?;
    push_bytes(at, to, format_u32(snap.tgid.get(), &mut num))?;
    push_bytes(at, to, b"\nPid:\t")?;
    push_bytes(at, to, format_u32(snap.tid.get(), &mut num))?;
    push_bytes(at, to, b"\nPPid:\t")?;
    push_bytes(at, to, format_u32(snap.ppid.map_or(0, Pid::get), &mut num))?;
    push_bytes(at, to, b"\nThreads:\t")?;
    push_bytes(at, to, format_u32(snap.num_threads, &mut num))
}

/// Bare: generated `/proc/.../status` signal mask fields.
#[inline(never)]
fn write_status_masks<S: Sys>(
    at: &mut At<'_, ChangeL>,
    snap: &ProcStatus,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let zero = SignalSet::EMPTY;
    let (sig_pnd, shd_pnd) = if wrong!(ProcStatusSwapsThreadAndSharedPending) {
        (snap.shd_pnd, snap.sig_pnd)
    } else {
        (snap.sig_pnd, snap.shd_pnd)
    };
    let masks = if wrong!(ProcStatusOmitsSignalMasks) {
        [
            (&b"\nSigPnd:\t"[..], zero),
            (b"\nShdPnd:\t", zero),
            (b"\nSigBlk:\t", zero),
            (b"\nSigIgn:\t", zero),
            (b"\nSigCgt:\t", zero),
        ]
    } else {
        [
            (&b"\nSigPnd:\t"[..], sig_pnd),
            (b"\nShdPnd:\t", shd_pnd),
            (b"\nSigBlk:\t", snap.sig_blk),
            (b"\nSigIgn:\t", snap.sig_ign),
            (b"\nSigCgt:\t", snap.sig_cgt),
        ]
    };
    for (label, set) in masks {
        push_bytes(at, to, label)?;
        let hex = format_hex16(set.bits());
        push_bytes(at, to, &hex)?;
    }
    push_bytes(at, to, b"\n")
}

/// Bare: 16-character lowercase hex string for a 64-bit signal mask.
fn format_hex16(value: u64) -> [u8; 16] {
    let mut out = [b'0'; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = (15usize.saturating_sub(i)).saturating_mul(4);
        let nibble = ((value >> shift) & 0xf) as u8;
        *slot = if nibble < 10 {
            b'0'.saturating_add(nibble)
        } else {
            b'a'.saturating_add(nibble.saturating_sub(10))
        };
    }
    out
}

/// Bare: generated `/proc/<pid>/syscall` or `/proc/<pid>/task/<tid>/syscall` bytes.
fn write_syscall_row<S: Sys>(
    proc: &Proc<S>,
    at: &mut At<'_, ChangeL>,
    by: &Asker<'_, S>,
    key: Key,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let target = Proc::<S>::target_of(key)?;
    if wrong!(TaskRowChecksOuterToo)
        && key.inside().is_some()
        && let Some(outer) = key.of()
        && !proc
            .family
            .proc_check_named(&mut at.lend::<Drain>(), to_proc(outer))
    {
        return Err(FileEnd::Gone);
    }
    let asker = by
        .who
        .downcast_ref::<TextAsker>()
        .map(|asker| (asker.pid, asker.tid, asker.call));
    let snap = match proc
        .family
        .proc_syscall(&mut at.lend::<Drain>(), to_proc(target), asker)
    {
        Ok(snap) => snap,
        Err(carrick_linux_abi::Errno::EPERM) => return Err(FileEnd::Perm),
        Err(_) => return Err(FileEnd::Gone),
    };
    write_syscall(at, snap, proc.stopped, to)
}

/// Formats `proc_pid_syscall(5)` output into `to`, with trailing `\n`.
///
/// Bare: generated text bytes.
fn write_syscall<S: Sys>(
    at: &mut At<'_, ChangeL>,
    snap: ProcSyscall,
    stopped: StoppedInACall,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    match snap {
        ProcSyscall::Running => push_bytes(at, to, b"running\n"),
        ProcSyscall::Zombie => push_bytes(at, to, b"-1 0x0 0x0\n"),
        ProcSyscall::Waiting(its) => write_where(at, its, to),
        ProcSyscall::Stands(its) => write_where(at, stopped.shows(its), to),
    }
}
/// The call with its arguments, or none, and then its stack and where it is.
///
/// Bare: raw text bytes.
fn write_where<S: Sys>(
    at: &mut At<'_, ChangeL>,
    its: WaitingIn,
    to: &mut Array<u8, S>,
) -> Result<(), FileEnd> {
    let mut buf = [0u8; 256];
    let mut len = 0usize;
    let mut append = |bytes: &[u8]| {
        let take = bytes.len().min(buf.len().saturating_sub(len));
        if let (Some(dst), Some(src)) = (
            buf.get_mut(len..len.saturating_add(take)),
            bytes.get(..take),
        ) {
            dst.copy_from_slice(src);
            len = len.saturating_add(take);
        }
    };
    let mut tmp = [0u8; 24];
    match its {
        WaitingIn::Other { sp, pc } => {
            append(b"-1 ");
            append(format_hex_u64(sp.get(), &mut tmp));
            append(b" ");
            append(format_hex_u64(pc.get(), &mut tmp));
            append(b"\n");
        }
        WaitingIn::Call { nr, args, sp, pc } => {
            append(format_u64(nr.get(), &mut tmp));
            for arg in args {
                append(b" ");
                append(format_hex_u64(arg.get(), &mut tmp));
            }
            append(b" ");
            append(format_hex_u64(sp.get(), &mut tmp));
            append(b" ");
            append(format_hex_u64(pc.get(), &mut tmp));
            append(b"\n");
        }
    }
    let slice = buf.get(..len).unwrap_or(&[]);
    push_bytes(at, to, slice)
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
pub(crate) fn format_u32(mut n: u32, tmp: &mut [u8; 16]) -> &[u8] {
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

/// Formats `n` in base 10 into `tmp` and returns the formatted slice.
///
/// Bare: unsigned 64-bit integer formatted as ASCII digits.
pub(crate) fn format_u64(mut n: u64, tmp: &mut [u8; 24]) -> &[u8] {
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

/// Formats `n` as lowercase `0x<hex>` into `tmp` and returns the formatted slice.
///
/// Bare: unsigned 64-bit register word formatted as `0x` + lowercase hex digits.
fn format_hex_u64(mut n: u64, tmp: &mut [u8; 24]) -> &[u8] {
    let mut pos = tmp.len();
    loop {
        pos = pos.saturating_sub(1);
        if let Some(slot) = tmp.get_mut(pos) {
            let nibble = (n & 0xf) as u8;
            *slot = if nibble < 10 {
                b'0'.saturating_add(nibble)
            } else {
                b'a'.saturating_add(nibble.saturating_sub(10))
            };
        }
        n >>= 4;
        if n == 0 || pos <= 2 {
            break;
        }
    }
    pos = pos.saturating_sub(2);
    if let Some(prefix) = tmp.get_mut(pos..pos.saturating_add(2)) {
        prefix.copy_from_slice(b"0x");
    }
    tmp.get(pos..).unwrap_or(b"0x0")
}
