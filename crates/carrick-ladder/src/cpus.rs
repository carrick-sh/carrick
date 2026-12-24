//! Which two CPUs each side gets, when `against-docker` times them. carrick's machine has two, so Docker's Linux mustn't choose
//! among all that a host has. And if only Docker were tied to two, whatever else runs there would slow only Docker down.
use carrick_wire::wrong;
use std::{fmt, fs, io, path::Path, time::Duration};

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
    /// Are these threads on no others? [`of_our_threads`] says where they may run. One that the host has refused to run may have
    /// only one of the two for a moment: `carrick_kvm`'s `leave`.
    pub fn have(&self, threads: &[Vec<CpuNumber>]) -> bool {
        let is_ours = |may: &Vec<CpuNumber>| {
            if wrong!(ANarrowOneIsntTied) {
                *may == self.numbers
            } else {
                may.iter().all(|number| self.numbers.contains(number))
            }
        };
        !threads.is_empty() && threads.iter().all(is_ours)
    }
    /// What was taken from somebody who had a CPU for `own` between these two looks. `None` if Linux didn't count one of the
    /// two CPUs, or if the second look came before the first.
    ///
    /// Some kernels count what was stolen from a program as its own time too. We don't know which one this is, so all of it
    /// goes off again. If that's wrong, it makes the others' time too long, and never too short.
    pub fn taken(&self, before: &[Counted], after: &[Counted], own: Duration) -> Option<Taken> {
        let (mut busy, mut stolen) = (Duration::ZERO, Duration::ZERO);
        for number in self.numbers {
            let find = |all: &[Counted]| all.iter().copied().find(|cpu| cpu.number == number);
            let (before, after) = (find(before)?, find(after)?);
            busy += after.busy.checked_sub(before.busy)?;
            stolen += after.stolen.checked_sub(before.stolen)?;
        }
        let own = if wrong!(NobodyElseWasBusy) { busy } else { own };
        Some(Taken {
            others: busy.saturating_sub(own.saturating_sub(stolen)),
            stolen,
        })
    }
    /// The first two of a Linux that isn't this host.
    pub fn of_a_virtual_machine() -> TwoCpus {
        TwoCpus {
            numbers: [0, 1].map(CpuNumber),
            known: Known::Virtual,
        }
    }
}

/// What Linux has counted for one CPU since it started: proc_stat(5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counted {
    pub number: CpuNumber,
    /// It did something, for whomever.
    pub busy: Duration,
    /// It had something to do, and the host of this virtual machine ran somebody else.
    pub stolen: Duration,
}
/// From the lines of `/proc/stat`. The first is for all CPUs together, and others may come after theirs.
pub fn counted(text: &str) -> Option<Vec<Counted>> {
    let of_one = |line: &str| {
        let mut words = line.split_ascii_whitespace();
        let number = CpuNumber(words.next()?.parse().ok()?);
        let times: Result<Vec<u64>, _> = words.map(str::parse).collect();
        // What a guest had is in `user` and `nice` too.
        let [user, nice, system, _idle, _wait, irq, soft, steal, ..] = times.ok()?[..] else {
            return None;
        };
        // For programs a tick is a hundredth of a second, on both of our CPUs.
        let time = |ticks: u64| Duration::from_millis(10 * ticks);
        Some(Counted {
            number,
            busy: time(user + nice + system + irq + soft),
            stolen: time(steal),
        })
    };
    let lines = text.lines().filter_map(|line| line.strip_prefix("cpu"));
    let lines = lines.filter(|line| !line.starts_with(' '));
    lines.map(of_one).collect()
}
/// The time of two CPUs that somebody didn't get while they ran there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Taken {
    /// Others on this Linux had it, or Linux itself for others.
    pub others: Duration,
    pub stolen: Duration,
}
impl Taken {
    /// Nobody waited longer than that for a CPU that others had, even if each bit of it was waited for.
    pub fn all(&self) -> Duration {
        if wrong!(StolenTimeIsNobodys) {
            return self.others;
        }
        self.others + self.stolen
    }
}

/// Where each thread of this process may run: proc_pid_status(5), `Cpus_allowed_list`. For each such list once. If a thread ends
/// meanwhile, Linux may leave out others that are still there.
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
    /// Two looks at three CPUs, a second apart. Between them, 0 is busy for 0.5 s and 2 for 0.9 s, of which 0.7 s are a guest's.
    /// 0.05 s are stolen from 2. CPU 1 isn't ours.
    #[test]
    fn whatever_isnt_ours_was_taken() {
        let before = "cpu  600 60 90 9000 30 3 6 9 200 0
cpu0 200 20 30 3000 10 1 2 3 0 0
cpu1 200 20 30 3000 10 1 2 3 0 0
cpu2 200 20 30 3000 10 1 2 3 200 0
intr 12345 0 0
";
        let after = "cpu  1000 60 90 9000 30 3 6 9 200 0
cpu0 220 25 45 3050 10 6 7 3 0 0
cpu1 300 20 30 3000 10 1 2 3 0 0
cpu2 280 20 40 3005 10 1 2 8 270 0
";
        let [before, after] = [before, after].map(|text| counted(text).expect("Linux's words"));
        assert_eq!(before.len(), 3);
        let two = |numbers: [u32; 2]| TwoCpus {
            numbers: numbers.map(CpuNumber),
            known: Known::ShareACache,
        };
        let taken = |own| {
            let taken = two([0, 2]).taken(&before, &after, Duration::from_millis(own));
            let taken = taken.expect("both are there");
            (taken.others.as_millis(), taken.stolen.as_millis())
        };
        // The 50 may be among the 1100.
        assert_eq!(taken(1100), (350, 50), "others were busy too");
        // Ticks aren't exact.
        assert_eq!(taken(1460), (0, 50));
        let backwards = two([0, 2]).taken(&after, &before, Duration::ZERO);
        assert_eq!(backwards, None, "the looks are swapped");
        assert_eq!(two([0, 3]).taken(&before, &after, Duration::ZERO), None);
        for wrong in [
            "cpu0 1 2 3\n",
            "cpux 1 2 3 4 5 6 7 8\n",
            "cpu0 1 2 3 4 5 6 7 x\n",
        ] {
            assert_eq!(counted(wrong), None, "{wrong:?}")
        }
    }
    #[test]
    fn a_thread_that_leaves_a_cpu_is_still_tied() {
        let two = TwoCpus {
            numbers: [1, 3].map(CpuNumber),
            known: Known::ShareACache,
        };
        let have = |threads: &[&[u32]]| {
            let may = |may: &&[u32]| may.iter().copied().map(CpuNumber).collect();
            two.have(&threads.iter().map(may).collect::<Vec<_>>())
        };
        assert!(have(&[&[1, 3]]));
        assert!(have(&[&[1, 3], &[3]]), "it is on one of the two");
        assert!(!have(&[&[1, 3], &[1, 2, 3]]));
        assert!(!have(&[&[2]]));
        assert!(!have(&[]));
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
    ///
    /// In a process of its own. If threads of other tests end while Linux lists all of them, the list may lack one that is there.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_tied_thread_ties_those_that_it_starts() {
        let name = "cpus::tests::a_tied_thread_ties_those_that_it_starts";
        crate::alone::alone(name, tied_and_started)
    }
    #[cfg(target_os = "linux")]
    fn tied_and_started() {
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
        let text = fs::read_to_string("/proc/stat").expect("Linux says what it has counted");
        let counted = counted(&text).expect("Linux's words");
        for cpu in &all {
            assert!(counted.iter().any(|one| one.number == cpu.number));
            assert!(cpu.core.contains(&cpu.number), "{cpu:?}");
            assert!(cpu.cache.contains(&cpu.number), "{cpu:?}")
        }
        let asked = std::thread::available_parallelism().expect("a number");
        assert!(all.len() >= asked.get(), "{all:?}")
    }
}
