//! How a case ends on real Linux once one of its calls has had no memory, or one of its children has gone.
//!
//! Carrick can't run the cases of a later slice yet. As soon as it can, `tests/stumble.rs` takes their memory away at one place after
//! another, and then their [facts](Facts::after) have to say how they may end. #5055 brought five programs whose facts didn't, and nobody
//! noticed before they ran on carrick. Real Linux can say it at once.
//!
//! **We choose what a case loses.** Whoever listens to its calls ([`crate::listen`]) counts them, and does something about one:
//! - A call that may say ENOMEM says so once, at one of the times when it comes.
//! - A child is killed before one of the calls that it makes.
//!
//! If several children run at once, it's chance which of them makes a certain call. For such a case a good answer is a sample and no proof.
//!
//! **First it runs whole,** and has to say what its record says. Else it would lose nothing of what the record is about.
//!
//! A small program loses each of its calls like this, and any other as many as there is time for: a minute for each case.
//!
//! **What this can't see:** a child that dies while it computes, or that makes no call but its last one. And memory that is missing for
//! good.
use crate::{
    early::Image,
    facts::{self, Came, Due, Facts},
    listen::{self, Does, Heard},
    native::{
        Linux, RecordError, RecordStatus, RunDigest, compare_run, early_record_of, record_of,
    },
    programs::TargetArch,
    refused,
};
use carrick_linux_abi::{aarch64, x86_64};
use carrick_wire::{End, wrong};
use std::{
    collections::BTreeMap,
    io,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};

/// Calls of later slices with ENOMEM on their manual pages, in section 2. A call that carrick has says it in `calls/NAME.rs`.
const LATER: &[(libc::c_long, &str)] = &[
    (libc::SYS_accept, "accept"),
    (libc::SYS_accept4, "accept4"),
    (libc::SYS_bind, "bind"),
    (libc::SYS_chroot, "chroot"),
    (libc::SYS_copy_file_range, "copy_file_range"),
    (libc::SYS_epoll_create1, "epoll_create1"),
    (libc::SYS_epoll_ctl, "epoll_ctl"),
    (libc::SYS_eventfd2, "eventfd2"),
    (libc::SYS_fchmodat, "fchmodat"),
    (libc::SYS_fchownat, "fchownat"),
    (libc::SYS_inotify_add_watch, "inotify_add_watch"),
    (libc::SYS_inotify_init1, "inotify_init1"),
    (libc::SYS_linkat, "linkat"),
    (libc::SYS_memfd_create, "memfd_create"),
    (libc::SYS_mincore, "mincore"),
    (libc::SYS_mkdirat, "mkdirat"),
    (libc::SYS_mknodat, "mknodat"),
    (libc::SYS_mlock, "mlock"),
    (libc::SYS_mlock2, "mlock2"),
    (libc::SYS_mlockall, "mlockall"),
    (libc::SYS_mount, "mount"),
    (libc::SYS_msgget, "msgget"),
    (libc::SYS_msgsnd, "msgsnd"),
    (libc::SYS_msync, "msync"),
    (libc::SYS_pidfd_open, "pidfd_open"),
    (libc::SYS_process_vm_readv, "process_vm_readv"),
    (libc::SYS_process_vm_writev, "process_vm_writev"),
    (libc::SYS_pselect6, "pselect6"),
    (libc::SYS_recvfrom, "recvfrom"),
    (libc::SYS_recvmsg, "recvmsg"),
    (libc::SYS_renameat, "renameat"),
    (libc::SYS_renameat2, "renameat2"),
    (libc::SYS_semget, "semget"),
    (libc::SYS_semop, "semop"),
    (libc::SYS_sendfile, "sendfile"),
    (libc::SYS_sendmsg, "sendmsg"),
    (libc::SYS_sendto, "sendto"),
    (libc::SYS_setns, "setns"),
    (libc::SYS_shmat, "shmat"),
    (libc::SYS_shmget, "shmget"),
    (libc::SYS_signalfd4, "signalfd4"),
    (libc::SYS_socket, "socket"),
    (libc::SYS_splice, "splice"),
    (libc::SYS_statfs, "statfs"),
    (libc::SYS_symlinkat, "symlinkat"),
    (libc::SYS_sync_file_range, "sync_file_range"),
    (libc::SYS_tee, "tee"),
    (libc::SYS_timer_create, "timer_create"),
    (libc::SYS_timerfd_create, "timerfd_create"),
    (libc::SYS_umount2, "umount2"),
    (libc::SYS_unlinkat, "unlinkat"),
    (libc::SYS_unshare, "unshare"),
    (libc::SYS_vmsplice, "vmsplice"),
];
/// Only x86-64 has these.
#[cfg(target_arch = "x86_64")]
const LATER_ON_X86: &[(libc::c_long, &str)] = &[
    (libc::SYS_chmod, "chmod"),
    (libc::SYS_chown, "chown"),
    (libc::SYS_epoll_create, "epoll_create"),
    (libc::SYS_eventfd, "eventfd"),
    (libc::SYS_inotify_init, "inotify_init"),
    (libc::SYS_lchown, "lchown"),
    (libc::SYS_link, "link"),
    (libc::SYS_mkdir, "mkdir"),
    (libc::SYS_mknod, "mknod"),
    (libc::SYS_rename, "rename"),
    (libc::SYS_rmdir, "rmdir"),
    (libc::SYS_select, "select"),
    (libc::SYS_signalfd, "signalfd"),
    (libc::SYS_symlink, "symlink"),
    (libc::SYS_unlink, "unlink"),
];
#[cfg(not(target_arch = "x86_64"))]
const LATER_ON_X86: &[(libc::c_long, &str)] = &[];

/// The calls of this machine that may say ENOMEM, by their numbers.
fn may_have_no_memory(arch: TargetArch) -> BTreeMap<u32, String> {
    let numbers = match arch {
        TargetArch::X86_64 => x86_64::CALLS,
        TargetArch::Aarch64 => aarch64::CALLS,
    };
    let mut all = BTreeMap::new();
    for works in facts::calls().filter(|works| works.without_memory.contains(&Came::Refused)) {
        let its = numbers.iter().filter(|(_, call)| *call == works.call);
        all.extend(its.map(|(number, call)| (*number, format!("{call:?}").to_lowercase())))
    }
    let later = LATER.iter().chain(LATER_ON_X86);
    all.extend(later.map(|(number, name)| (*number as u32, (*name).to_owned())));
    all
}

/// So many runs a case gets at most.
const MOST: u32 = 60;
/// And so many at least, however long they take.
const FEWEST: u32 = 8;
/// So long all runs of a case may take together, and so many go on at once. Most programs are done long before.
const TIME: Duration = Duration::from_secs(60);
const AT_ONCE: usize = 4;
/// How many runs fit into that, if one takes so long.
fn room(one: Duration) -> u32 {
    let all = TIME.as_millis() * AT_ONCE as u128 / one.as_millis().max(1);
    let all = u32::try_from(all).unwrap_or(MOST);
    match wrong!(ASlowProgramGetsThemAll) {
        true => MOST,
        false => all.clamp(FEWEST, MOST),
    }
}
/// All that a case can lose that made these calls, or as much as `most` runs have room for. Each kind of call gets the same share, and
/// what one doesn't need goes to the others.
fn losses(heard: &Heard, no_memory: &BTreeMap<u32, String>, most: u32) -> Vec<Does> {
    let its = (heard.calls.iter()).filter(|(call, _)| no_memory.contains_key(call));
    // How often each kind comes, and whose it is. None is the children's.
    let mut kinds: Vec<_> = its.map(|(&call, &often)| (often, Some(call))).collect();
    kinds.push((heard.of_others, None));
    kinds.sort();
    let (mut room, mut left) = (most, kinds.len() as u32);
    let mut all = Vec::new();
    for (often, call) in kinds {
        let some = often.min(room / left);
        (room, left) = (room - some, left - 1);
        all.extend(spread(often, some).into_iter().map(|time| match call {
            Some(call) => Does::NoMemory { call, time },
            None => Does::Kills { time },
        }))
    }
    all
}
/// So many of these times, the first one and the last one among them.
fn spread(often: u32, some: u32) -> Vec<u32> {
    let last = some.saturating_sub(1).max(1);
    let times = (0..some).map(|n| 1 + n * (often - 1) / last);
    match wrong!(TheFirstTimeIsEnough) {
        true => times.take(1).collect(),
        false => times.collect(),
    }
}

/// How a run has ended. None if it still ran when the time was over.
type Ended = Option<RecordStatus>;
/// Do its facts say that it may end like this once it has lost something?
fn may_end(facts: &Facts, ended: &Ended) -> bool {
    match ended {
        None => facts.may_never_end.is_some(),
        Some(status) => {
            let end = match *status {
                RecordStatus::Exited(code) => facts::exits(code.into()),
                RecordStatus::Signalled(signal) => facts::faults(signal.unsigned_abs()),
            };
            let ends: &[End] = facts.ends_after();
            ends.contains(&end) || wrong!(AnyEndWillDo)
        }
    }
}

/// What has come of all the runs of one case.
#[derive(Debug, Default)]
pub struct Losses {
    /// How many runs have lost something.
    pub lost: usize,
    /// How many of them ended in each way.
    pub ended: BTreeMap<String, usize>,
    /// The runs in which that call never came, so nothing was lost.
    pub missed: usize,
    /// The ends that its facts don't have, each with what was lost.
    pub wrong: Vec<String>,
}
impl Linux {
    /// Takes one thing after another away from this case, each time in a run of its own. This needs the container of
    /// [`Linux::that_kills`].
    ///
    /// # Errors
    /// If it can't be run at all, or nobody can listen to it. Or if it isn't what its record is about: it needs another image, or says
    /// something else before it has lost anything.
    pub fn takes_from(&self, facts: &Facts, arch: TargetArch) -> io::Result<Losses> {
        let image = facts.case.files.image();
        if image != Image::Small && !wrong!(AnyImageWillDo) {
            return Err(io::Error::other(format!(
                "it is for the image {image:?}, and only programs of the small one can lose something so far"
            )));
        }
        let begins = Instant::now();
        let counts = Does::Kills { time: 0 };
        let (whole, heard) = self.run_but(&facts.case, counts, listen::TO_THE_END)?;
        if heard.late {
            return Err(io::Error::other("it makes too many calls to listen to"));
        }
        is_as_recorded(facts, arch, &whole).map_err(|why| {
            let why = why.in_words();
            io::Error::other(format!(
                "it has lost nothing yet, and isn't its record: {why}"
            ))
        })?;
        let one = begins.elapsed();
        // It may wait for ever, and then nobody has to wait for that. But it gets far longer than it ever needs.
        let most = match facts.may_never_end {
            Some(_) => (one * 3).max(Duration::from_secs(5)),
            None => listen::TO_THE_END,
        };
        let names = may_have_no_memory(arch);
        let all = losses(&heard, &names, room(one));
        let next = AtomicUsize::new(0);
        let losses = Mutex::new(Losses::default());
        let runs = || -> io::Result<()> {
            while let Some(&does) = all.get(next.fetch_add(1, Relaxed)) {
                let (run, heard) = self.run_but(&facts.case, does, most)?;
                let ended = (!heard.late).then_some(run.status);
                let mut losses = losses.lock().expect("nobody panics with it");
                let Some(at) = heard.hit else {
                    losses.missed += 1;
                    continue;
                };
                losses.lost += 1;
                let how = match &ended {
                    None => "never ends".to_owned(),
                    Some(how) => format!("{how:?}"),
                };
                if !may_end(facts, &ended) {
                    let at = names.get(&at).cloned().unwrap_or(format!("call {at}"));
                    let lost = match does {
                        Does::Kills { time } | Does::KillsOnce { time, .. } => {
                            format!("a child was killed before call {time} of all children, {at}")
                        }
                        Does::NoMemory { time, .. } => format!("{at} had no memory, time {time}"),
                        Does::Nothing | Does::Without(_) => "nothing".to_owned(),
                    };
                    let says = if run == whole {
                        ", and says what it always says"
                    } else {
                        ""
                    };
                    losses.wrong.push(format!("{how}{says}, after {lost}"));
                    if ended.is_none() {
                        // Whoever may never end, and doesn't say so, takes two minutes each time. One such run is enough.
                        next.store(all.len(), Relaxed)
                    }
                }
                *losses.ended.entry(how).or_insert(0) += 1
            }
            Ok(())
        };
        thread::scope(|scope| {
            let all = [(); AT_ONCE].map(|()| scope.spawn(runs));
            all.into_iter().try_for_each(|one| {
                one.join()
                    .unwrap_or_else(|_| Err(io::Error::other("panicked")))
            })
        })?;
        Ok(losses.into_inner().expect("nobody panics with it"))
    }
}

/// Whether a run is what the record of this case says. Whoever only ever says the same when nobody listens is let through:
/// [`refused::UNHEARD`].
fn is_as_recorded(facts: &Facts, arch: TargetArch, run: &RunDigest) -> Result<(), RecordError> {
    let case = &facts.case;
    let record = match facts.due {
        Due::Now => record_of(case, arch)?,
        Due::With(_) | Due::AlreadyIn(_) | Due::Later { .. } => {
            early_record_of(case, arch, &Linux::taken(arch, case.files.image())?)?
        }
    };
    if refused::is_unheard(case.name) || wrong!(AnyWholeRunWillDo) {
        return Ok(());
    }
    compare_run(&record, &record.kernel, run)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn its(name: &str) -> &'static Facts {
        let its = facts::cases().find(|facts| facts.case.name == name);
        its.expect("it is ours")
    }

    /// In a container without its files a case ends early, and would lose nothing of what its record is about.
    #[test]
    fn a_whole_run_is_its_record() {
        let arch = TargetArch::host().expect("our programs run on this CPU");
        // One that has to pass, and one of a later slice.
        for name in ["forks", "behind_the_end"] {
            let facts = its(name);
            let record = match facts.due {
                Due::Now => record_of(&facts.case, arch),
                Due::With(_) | Due::AlreadyIn(_) | Due::Later { .. } => {
                    let now = Linux::taken(arch, Image::Small).expect("our files are here");
                    early_record_of(&facts.case, arch, &now)
                }
            };
            let record = record.expect("it is committed");
            let run = |status| RunDigest {
                status,
                stdout_bytes: record.stdout_bytes,
                stdout_sha256: record.stdout_sha256.clone(),
                stdout: record.stdout.clone(),
                stderr_bytes: record.stderr_bytes,
                stderr_sha256: record.stderr_sha256.clone(),
                stderr: record.stderr.clone(),
            };
            let whole = run(record.status);
            is_as_recorded(facts, arch, &whole).expect("it says what its record says");
            let early = run(RecordStatus::Exited(77));
            is_as_recorded(facts, arch, &early).expect_err("it has ended early");
        }
    }

    #[test]
    fn a_small_program_loses_each_of_its_calls() {
        let heard = |write, fork, of_others| Heard {
            calls: [(1, write), (39, 5), (57, fork)].into_iter().collect(),
            of_others,
            late: false,
            hit: None,
        };
        let names = [(1, "write"), (57, "fork")];
        let names = names.map(|(call, name)| (call, name.to_owned()));
        let names = names.into_iter().collect();
        let times = |heard: Heard, most| {
            let (mut of_write, mut of_fork, mut kills) = (Vec::new(), Vec::new(), Vec::new());
            for does in losses(&heard, &names, most) {
                match does {
                    Does::NoMemory { call: 1, time } => of_write.push(time),
                    Does::NoMemory { call: 57, time } => of_fork.push(time),
                    Does::Kills { time } => kills.push(time),
                    Does::Nothing
                    | Does::Without(_)
                    | Does::NoMemory { .. }
                    | Does::KillsOnce { .. } => {
                        panic!("nobody asked for that: {does:?}")
                    }
                }
            }
            (of_write, of_fork, kills)
        };
        let all = (vec![1, 2, 3, 4], vec![1, 2], vec![1]);
        assert_eq!(times(heard(4, 2, 1), 60), all, "it was lost only once");
        assert_eq!(times(heard(4, 2, 1), 7), all);
        // `write` gets what the others leave, and its last time is always among that.
        let some = (vec![1, 50, 100], vec![1, 2], vec![]);
        assert_eq!(times(heard(100, 2, 0), 5), some);
        let none = (vec![], vec![], vec![]);
        assert_eq!(times(heard(0, 0, 0), 60), none);
        assert_eq!(times(heard(u32::MAX / 60, 0, 0), 60).0.len(), 60);
    }

    #[test]
    fn a_slow_program_gets_fewer_runs() {
        let room = |millis| room(Duration::from_millis(millis));
        assert_eq!([0, 500, 4_000].map(room), [MOST; 3]);
        assert_eq!(room(8_000), 30, "it takes many minutes");
        assert_eq!([60_000, 600_000].map(room), [FEWEST; 2]);
    }

    #[test]
    fn calls_of_later_slices_can_have_no_memory_too() {
        let arch = TargetArch::host().expect("our programs run on this CPU");
        let names = may_have_no_memory(arch);
        // Nobody has written `calls/epoll_ctl.rs` yet.
        for name in ["mmap", "clone", "epoll_ctl"] {
            assert!(names.values().any(|its| its == name), "{name}: {names:?}");
        }
        assert!(!names.values().any(|its| its == "getpid"), "{names:?}");
    }
}
