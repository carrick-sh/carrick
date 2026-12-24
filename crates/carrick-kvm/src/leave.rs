//! Getting a thread off a host CPU that doesn't let its guest in.
//!
//! `sched_yield` doesn't do that: the thread waits for its turn on the same CPU. Only a mask without that CPU moves it.
//! The mask is the embedder's, so it is borrowed for a moment, and only made smaller. An embedder that wants another one sets
//! it before the CPU runs: [`leave`] says why.
use carrick_wire::wrong;
use std::{fmt, io};

/// A CPU of the host, by Linux's number for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostCpu(pub u32);

/// Why a thread is still where it was.
#[derive(Debug)]
pub enum Stays {
    /// Its mask has no other CPU.
    NoOther,
    /// The host doesn't let us ask, or doesn't do it.
    Host(io::Error),
}
impl fmt::Display for Stays {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Stays::NoOther => f.write_str("it may run on no other"),
            Stays::Host(why) => write!(f, "the host doesn't let it: {why}"),
        }
    }
}

/// Moves the calling thread off `refusing`, and if it can choose, to none of `refused` either. Says where it went.
///
/// Afterwards the thread may run wherever it could before, also on `refusing`: that one may be well again, and nobody
/// would undo a smaller mask while the guest runs. That goes for every way out of here.
///
/// **If somebody else changes the mask meanwhile, theirs may be lost.** It stays if it's there when we look whether the
/// mask is still ours. But Linux can't compare a mask and set it in one step. So one that comes between a look of ours and
/// our change after it is overwritten: with the smaller mask at first, or with the old one at the end. Nobody hears of
/// that, and the old mask is what the thread has then.
pub fn leave(refusing: HostCpu, refused: &[HostCpu]) -> Result<HostCpu, Stays> {
    leave_while(refusing, refused, || ())
}
/// `away` runs while the thread has the smaller mask.
fn leave_while(
    refusing: HostCpu,
    refused: &[HostCpu],
    away: impl FnOnce(),
) -> Result<HostCpu, Stays> {
    let own = Mask::now().map_err(Stays::Host)?;
    let from = if wrong!(LeavesTheEmbeddersMask) {
        Mask([u64::MAX; WORDS])
    } else {
        own
    };
    let others = from.others(refusing, refused).ok_or(Stays::NoOther)?;
    if !wrong!(OnlyYields) {
        others.set().map_err(Stays::Host)?;
    }
    // The thread has the smaller mask now, so nothing may return before the old one is back.
    // SAFETY: only asks.
    let here = u32::try_from(unsafe { libc::sched_getcpu() });
    let here = here.map_err(|_| Stays::Host(io::Error::last_os_error()));
    away();
    let now = Mask::now();
    if wrong!(AsksAndGivesUp) && now.is_err() {
        return here.map(HostCpu);
    }
    // If nobody tells whose mask it is, it's most likely ours.
    let theirs = now.is_ok_and(|now| now != others) && !wrong!(PutsBackAnyway);
    if !theirs && !wrong!(KeepsTheSmallMask) {
        from.set().map_err(Stays::Host)?;
    }
    here.map(HostCpu)
}

/// 8,192 CPUs. A host with more refuses to tell, and then the thread stays where it is.
const WORDS: usize = 128;

/// The CPUs on which a thread may run, a bit for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mask([u64; WORDS]);
impl Mask {
    /// The calling thread's.
    fn now() -> io::Result<Mask> {
        let mut mask = Mask([0; WORDS]);
        let to = (&raw mut mask.0).cast();
        // SAFETY: it fills in no more than it is told, and any bits are a mask.
        match unsafe { libc::sched_getaffinity(0, size_of::<Mask>(), to) } {
            0 => Ok(mask),
            _ => Err(io::Error::last_os_error()),
        }
    }
    /// From now on the calling thread runs only there. If it was elsewhere, it has moved when this returns.
    fn set(&self) -> io::Result<()> {
        let from = (&raw const self.0).cast();
        // SAFETY: it reads no more than it is told.
        match unsafe { libc::sched_setaffinity(0, size_of::<Mask>(), from) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
    /// Without all that have refused. If that leaves none, only without the one that did just now.
    fn others(&self, refusing: HostCpu, refused: &[HostCpu]) -> Option<Mask> {
        let without = |cpus: &[HostCpu]| {
            let mut left = *self;
            for &HostCpu(cpu) in cpus {
                if let Some(word) = left.0.get_mut(cpu as usize / 64) {
                    *word &= !(1 << (cpu % 64));
                }
            }
            (left.0 != [0; WORDS]).then_some(left)
        };
        without(&[&[refusing], refused].concat()).or_else(|| without(&[refusing]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    impl Mask {
        fn of(cpus: &[HostCpu]) -> Mask {
            let mut mask = Mask([0; WORDS]);
            for &HostCpu(cpu) in cpus {
                mask.0[cpu as usize / 64] |= 1 << (cpu % 64);
            }
            mask
        }
        fn cpus(&self) -> Vec<HostCpu> {
            let all = (0..64 * WORDS as u32).map(HostCpu);
            all.filter(|&HostCpu(cpu)| self.0[cpu as usize / 64] >> (cpu % 64) & 1 == 1)
                .collect()
        }
    }
    /// The mask is a thread's own, so each test has a thread that it may leave with any.
    fn on_a_thread(test: impl FnOnce(Vec<HostCpu>) + Send) {
        thread::scope(|s| {
            let test = s.spawn(|| test(Mask::now().unwrap().cpus()));
            test.join().unwrap();
        });
    }

    #[test]
    fn a_thread_leaves_the_cpu_that_refuses() {
        on_a_thread(|own| {
            for &refusing in own.iter().cycle().take(100) {
                // There it is, and nothing but `leave` takes it away.
                Mask::of(&[refusing]).set().unwrap();
                Mask::of(&own).set().unwrap();
                match leave(refusing, &[refusing]) {
                    Ok(here) => {
                        assert_ne!(
                            here, refusing,
                            "the thread is still on the CPU that refuses"
                        );
                        assert!(own.contains(&here), "{here:?} isn't one of {own:?}");
                    }
                    Err(Stays::NoOther) => assert_eq!(own, [refusing]),
                    Err(why) => panic!("{why}"),
                }
                let after = Mask::now().unwrap().cpus();
                assert_eq!(after, own, "the thread's mask isn't what it was");
            }
        });
    }
    /// The embedder keeps its threads on two CPUs, or on one.
    #[test]
    fn a_thread_stays_where_the_embedder_wants_it() {
        on_a_thread(|all| {
            let few = &all[..all.len().min(2)];
            Mask::of(few).set().unwrap();
            for &refusing in few.iter().cycle().take(100) {
                if let Ok(here) = leave(refusing, &[refusing]) {
                    assert!(
                        few.contains(&here),
                        "outside the mask: {here:?}, not {few:?}"
                    );
                }
                let after = Mask::now().unwrap().cpus();
                assert_eq!(after, few, "outside the mask from now on");
            }
            Mask::of(&few[..1]).set().unwrap();
            let left = leave(few[0], &[few[0]]);
            assert!(matches!(left, Err(Stays::NoOther)), "{left:?}");
            assert_eq!(Mask::now().unwrap().cpus(), few[..1]);
        });
    }
    #[test]
    fn a_mask_that_somebody_sets_meanwhile_stays() {
        on_a_thread(|own| {
            let (refusing, theirs) = (own[0], Mask::of(&own[own.len() - 1..]));
            let left = leave_while(refusing, &[], || theirs.set().unwrap());
            assert_eq!(left.is_ok(), own.len() > 1, "{left:?}");
            // With two CPUs, theirs and ours are the same mask, and nobody can tell.
            if own.len() > 2 {
                let after = Mask::now().unwrap();
                assert_eq!(after.cpus(), theirs.cpus(), "somebody else's mask is gone");
            }
        });
    }
    /// From now on the host doesn't tell the calling thread its mask. Linux keeps such a filter until the thread ends.
    fn nobody_may_ask() {
        let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
        let equal = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
        let done = libc::BPF_RET | libc::BPF_K;
        let step = |code: u32, k: u32, jt, jf| libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        };
        let refusal = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
        let mut steps = [
            step(load, 0, 0, 0), // the number of the call
            step(equal, libc::SYS_sched_getaffinity as u32, 0, 1),
            step(done, refusal, 0, 0),
            step(done, libc::SECCOMP_RET_ALLOW, 0, 0),
        ];
        let filter = libc::sock_fprog {
            len: steps.len() as u16,
            filter: steps.as_mut_ptr(),
        };
        // SAFETY: both only change what this thread may do from now on, and `filter` has as many steps as it says.
        unsafe {
            assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            let mode = libc::SECCOMP_MODE_FILTER;
            let set = libc::prctl(libc::PR_SET_SECCOMP, mode, &raw const filter);
            assert_eq!(set, 0, "{}", io::Error::last_os_error());
        }
    }
    /// Where Linux says that the calling thread may run. It's another way to ask, and nobody refuses it.
    fn allowed() -> String {
        let all = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        let line = all.lines().find(|l| l.starts_with("Cpus_allowed_list:"));
        line.unwrap().to_owned()
    }
    #[test]
    fn the_old_mask_comes_back_if_nobody_may_ask_for_it() {
        on_a_thread(|own| {
            let before = allowed();
            let left = leave_while(own[0], &[], nobody_may_ask);
            assert_eq!(
                allowed(),
                before,
                "the thread keeps the small mask: {left:?}"
            );
            if own.len() > 1 {
                assert!(Mask::now().is_err(), "somebody may ask");
                assert_ne!(left.unwrap(), own[0]);
            }
        });
    }
    #[test]
    fn it_tries_each_cpu_before_it_comes_back_to_one() {
        let [a, b, c] = [3, 70, 8191].map(HostCpu);
        let own = Mask::of(&[a, b, c]);
        let after = |refusing, refused: &[_]| own.others(refusing, refused).unwrap().cpus();
        assert_eq!(after(a, &[a]), [b, c]);
        assert_eq!(after(b, &[a, b]), [c]);
        assert_eq!(
            after(c, &[a, b, c]),
            [a, b],
            "all have refused, so it begins again"
        );
        // The kernel may name one that isn't in the mask, or that no mask has.
        assert_eq!(after(HostCpu(4), &[]), [a, b, c]);
        assert_eq!(after(HostCpu(u32::MAX), &[]), [a, b, c]);
        assert_eq!(Mask::of(&[a]).others(a, &[]), None);
    }
}
