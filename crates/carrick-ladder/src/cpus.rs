//! Which two CPUs each side gets, when `against-docker` times them. carrick's machine has two, so Docker's Linux mustn't choose
//! among all that a host has. And if only Docker were tied to two, whatever else runs there would slow only Docker down.
use carrick_wire::wrong;
use std::{fmt, fs, io, path::Path};

/// The number of a CPU, as Linux counts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CpuNumber(pub u32);

/// A CPU of this host, with what it shares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostCpu {
    pub number: CpuNumber,
    /// All that are on its core, and itself. Two of them are less than two CPUs.
    pub core: Vec<CpuNumber>,
    /// All that have its last cache too, and itself. Nobody else if Linux doesn't say.
    pub cache: Vec<CpuNumber>,
}

/// Two CPUs, and what we know of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TwoCpus {
    pub numbers: [CpuNumber; 2],
    pub known: Known,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Known {
    /// On two cores, with one cache.
    ShareACache,
    /// On two cores, and no two cores here share a cache.
    ShareNothing,
    /// Docker's Linux is in a virtual machine, and its host moves those CPUs as it likes.
    Virtual,
}
/// As `docker run --cpuset-cpus` wants them.
impl fmt::Display for TwoCpus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [one, other] = self.numbers;
        write!(f, "{},{}", one.0, other.0)
    }
}
impl TwoCpus {
    /// The first two that are on two cores and share a cache, because a program with two processes is fastest there. Without such,
    /// the first two on two cores. `None` if there is only one core.
    pub fn of(all: &[HostCpu]) -> Option<TwoCpus> {
        let pairs = || {
            let others = |(n, one)| all.iter().skip(n + 1).map(move |other| (one, other));
            let pairs = all.iter().enumerate().flat_map(others);
            pairs.filter(|(one, other): &(&HostCpu, &HostCpu)| {
                !one.core.contains(&other.number) || wrong!(TwoOnOneCoreWillDo)
            })
        };
        let near = pairs().find(|(one, other)| one.cache.contains(&other.number));
        let near = near.filter(|_| !wrong!(AnyTwoCoresWillDo));
        let (known, (one, other)) = match near {
            Some(pair) => (Known::ShareACache, pair),
            None => (Known::ShareNothing, pairs().next()?),
        };
        Some(TwoCpus {
            numbers: [one.number, other.number],
            known,
        })
    }
    /// From here on this thread runs on no others, and neither does any thread or process that it starts. Threads that are there
    /// already stay where they are: sched_setaffinity(2). Only Linux can do this.
    pub fn tie(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if !wrong!(CarrickRunsAnywhere) {
            let most = 8 * size_of::<libc::cpu_set_t>();
            // SAFETY: it's a set of bits, and none is in it.
            let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            for CpuNumber(number) in self.numbers {
                let number = number as usize;
                assert!(number < most, "Linux has a set for {most} CPUs");
                // SAFETY: the set is ours, and has a bit for this one.
                unsafe { libc::CPU_SET(number, &mut set) }
            }
            // SAFETY: it reads the set, which is ours, and it's about this thread.
            let done = unsafe { libc::sched_setaffinity(0, size_of_val(&set), &raw const set) };
            if done != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        #[cfg(not(target_os = "linux"))]
        return Err(io::ErrorKind::Unsupported.into());
        #[cfg(target_os = "linux")]
        Ok(())
    }
    /// The first two of a Linux that isn't this host.
    pub fn of_a_virtual_machine() -> TwoCpus {
        TwoCpus {
            numbers: [0, 1].map(CpuNumber),
            known: Known::Virtual,
        }
    }
}

/// Where each thread of this process may run: proc_pid_status(5), `Cpus_allowed_list`. For each such list once.
pub fn of_our_threads() -> io::Result<Vec<Vec<CpuNumber>>> {
    let mut all = Vec::new();
    for thread in fs::read_dir("/proc/self/task")? {
        let status = match fs::read_to_string(thread?.path().join("status")) {
            // It has ended just now.
            Err(why) if why.kind() == io::ErrorKind::NotFound => continue,
            Err(why) if why.raw_os_error() == Some(libc::ESRCH) => continue,
            status => status?,
        };
        let may = allowed(&status).ok_or_else(|| io::Error::other(status.clone()))?;
        if !all.contains(&may) {
            all.push(may)
        }
    }
    Ok(all)
}
fn allowed(status: &str) -> Option<Vec<CpuNumber>> {
    let mut lines = status.lines();
    list(lines.find_map(|line| line.strip_prefix("Cpus_allowed_list:\t"))?)
}

/// All CPUs of this Linux that run: sysfs(5).
pub fn of_this_linux() -> io::Result<Vec<HostCpu>> {
    let all = Path::new("/sys/devices/system/cpu");
    let numbers = |file: &Path| {
        let text = fs::read_to_string(file)?;
        let why = || io::Error::other(format!("{}: {text:?}", file.display()));
        list(&text).ok_or_else(why)
    };
    let about = |number: CpuNumber| {
        let its = all.join(format!("cpu{}", number.0));
        let mut cache = vec![number];
        // The higher its index, the farther it is from the CPU.
        for index in 0.. {
            let file = its.join(format!("cache/index{index}/shared_cpu_list"));
            if !file.exists() {
                break;
            }
            cache = numbers(&file)?
        }
        Ok(HostCpu {
            number,
            core: numbers(&its.join("topology/thread_siblings_list"))?,
            cache,
        })
    };
    let online = numbers(&all.join("online"))?;
    online.into_iter().map(about).collect()
}
/// `0-2,8` are four CPUs: cpuset(7), "List format".
fn list(text: &str) -> Option<Vec<CpuNumber>> {
    let mut all = Vec::new();
    for part in text.trim_end().split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let (first, last): (u32, u32) = (first.parse().ok()?, last.parse().ok()?);
        all.extend((first..=last).map(CpuNumber))
    }
    Some(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each has its core and its cache, as Linux writes them.
    fn host(all: &[(&str, &str)]) -> Vec<HostCpu> {
        let cpu = |(n, (core, cache)): (usize, &(&str, &str))| HostCpu {
            number: CpuNumber(n as u32),
            core: list(core).expect("a list"),
            cache: list(cache).expect("a list"),
        };
        all.iter().enumerate().map(cpu).collect()
    }
    fn two_of(all: &[(&str, &str)]) -> Option<(String, Known)> {
        TwoCpus::of(&host(all)).map(|two| (two.to_string(), two.known))
    }
    #[test]
    fn a_list_as_linux_writes_it() {
        let numbers = |all: &[u32]| Some(all.iter().copied().map(CpuNumber).collect());
        assert_eq!(list("0\n"), numbers(&[0]));
        assert_eq!(list("0-2,8,10-11\n"), numbers(&[0, 1, 2, 8, 10, 11]));
        for wrong in ["\n", "x\n", "0-\n", "0,,1\n"] {
            assert_eq!(list(wrong), None, "{wrong:?}")
        }
    }
    #[test]
    fn two_cores_with_one_cache() {
        let near = |two: &str| Some((two.to_owned(), Known::ShareACache));
        // Two threads on each core, side by side.
        let smt = [
            ("0-1", "0-3"),
            ("0-1", "0-3"),
            ("2-3", "0-3"),
            ("2-3", "0-3"),
        ];
        assert_eq!(two_of(&smt), near("0,2"));
        // The same, but the second threads come after all of the first.
        let smt = [
            ("0,2", "0-3"),
            ("1,3", "0-3"),
            ("0,2", "0-3"),
            ("1,3", "0-3"),
        ];
        assert_eq!(two_of(&smt), near("0,1"));
        // CPU 0 is alone with its cache.
        let caches = [("0", "0"), ("1", "1,3"), ("2", "2"), ("3", "1,3")];
        assert_eq!(two_of(&caches), near("1,3"));
    }
    #[test]
    fn no_two_cores_with_one_cache() {
        let alone = [
            ("0-1", "0-1"),
            ("0-1", "0-1"),
            ("2-3", "2-3"),
            ("2-3", "2-3"),
        ];
        assert_eq!(two_of(&alone), Some(("0,2".into(), Known::ShareNothing)));
        assert_eq!(two_of(&[("0-1", "0-1"), ("0-1", "0-1")]), None);
        assert_eq!(two_of(&[("0", "0")]), None)
    }
    /// carrick's machine starts its threads from the one that is tied.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_tied_thread_ties_those_that_it_starts() {
        use std::thread;
        let may = || {
            let status = fs::read_to_string("/proc/thread-self/status").expect("Linux says");
            allowed(&status).expect("a list")
        };
        let before = may();
        let (first, last) = (before[0], before[before.len() - 1]);
        assert_ne!(first, last, "with one CPU nobody can see this");
        let two = TwoCpus {
            numbers: [first, last],
            known: Known::ShareNothing,
        };
        // In a thread of its own, so no other test is tied.
        let (tied, started) = thread::spawn(move || {
            two.tie().expect("they are ours");
            let ours = of_our_threads().expect("Linux says");
            assert!(
                ours.contains(&vec![first, last]),
                "nobody is tied: {ours:?}"
            );
            let started = thread::spawn(may).join().expect("it only looks");
            (may(), started)
        })
        .join()
        .expect("a thread that is tied");
        assert_eq!(tied, [first, last]);
        assert_eq!(started, [first, last]);
        assert_eq!(may(), before, "somebody else is tied");
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn this_host_has_cpus() {
        let all = of_this_linux().expect("Linux says what its CPUs are");
        for cpu in &all {
            assert!(cpu.core.contains(&cpu.number), "{cpu:?}");
            assert!(cpu.cache.contains(&cpu.number), "{cpu:?}")
        }
        let asked = std::thread::available_parallelism().expect("a number");
        assert!(all.len() >= asked.get(), "{all:?}")
    }
}
