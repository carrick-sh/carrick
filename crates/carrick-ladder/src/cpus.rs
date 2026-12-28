//! Which CPUs each side gets, when `against-docker` times them. carrick's machine has two, or as many as somebody wants, so Docker's
//! Linux mustn't choose among all that a host has. And if only Docker were tied to them, whatever else runs there would slow only
//! Docker down.
use carrick_wire::wrong;
use std::{fmt, fs, io, num::NonZeroUsize, path::Path, process::Command, time::Duration};

/// The name of this host's CPU, as its maker gave it.
pub fn name() -> io::Result<String> {
    if cfg!(target_os = "macos") {
        let said = Command::new("sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()?;
        return Ok(String::from_utf8_lossy(&said.stdout).trim().to_owned());
    }
    let about = fs::read_to_string("/proc/cpuinfo")?;
    let name = about
        .lines()
        .find_map(|line| line.strip_prefix("model name"));
    let name = name.map(|name| name.trim_start_matches([' ', '\t', ':']).trim_end());
    Ok(name.unwrap_or("a CPU without a name").to_owned())
}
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

/// The CPUs that each side has, one after the other, and what we know of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SideCpus {
    pub numbers: Vec<CpuNumber>,
    pub known: Known,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Known {
    /// Each on a core of its own, and all with one cache.
    ShareACache,
    /// Each on a core of its own, and no cache here has so many cores.
    ShareNothing,
    /// Docker's Linux is in a virtual machine, and its host moves those CPUs as it likes.
    Virtual,
}
/// As `docker run --cpuset-cpus` wants them.
impl fmt::Display for SideCpus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let numbers = self.numbers.iter().map(|number| number.0.to_string());
        f.write_str(&numbers.collect::<Vec<_>>().join(","))
    }
}
impl SideCpus {
    /// The first so many that are on cores of their own and share a cache, because a program with several processes is fastest there.
    /// Without such, the first on cores of their own. `None` if there aren't so many cores.
    pub fn of(all: &[HostCpu], count: NonZeroUsize) -> Option<SideCpus> {
        // The first one from there on, and each of `among` after it that is on no core of those before.
        let from = |first: usize, among: &dyn Fn(&HostCpu) -> bool| {
            let mut found: Vec<&HostCpu> = Vec::new();
            for cpu in all.iter().skip(first).filter(|cpu| among(cpu)) {
                let is_new = !found.iter().any(|one| one.core.contains(&cpu.number));
                if found.len() < count.get() && (is_new || wrong!(TwoOnOneCoreWillDo)) {
                    found.push(cpu)
                }
            }
            (found.len() == count.get())
                .then(|| found.iter().map(|cpu| cpu.number).collect::<Vec<_>>())
        };
        let mut near = (all.iter().enumerate())
            .filter_map(|(n, first)| from(n, &|cpu| first.cache.contains(&cpu.number)));
        let near = near.next().filter(|_| !wrong!(AnyTwoCoresWillDo));
        let (known, numbers) = match near {
            Some(numbers) => (Known::ShareACache, numbers),
            None => (Known::ShareNothing, from(0, &|_| true)?),
        };
        Some(SideCpus { numbers, known })
    }
    /// From here on this thread runs on no others, and neither does any thread or process that it starts. Threads that are there
    /// already stay where they are: sched_setaffinity(2). Only Linux can do this.
    pub fn tie(&self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if !wrong!(CarrickRunsAnywhere) {
            let most = 8 * size_of::<libc::cpu_set_t>();
            // SAFETY: it's a set of bits, and none is in it.
            let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            for &CpuNumber(number) in &self.numbers {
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
    /// What was taken from somebody who had a CPU for `own` between these two looks. `None` if Linux didn't count one of
    /// them, or if the second look came before the first.
    ///
    /// Some kernels count what was stolen from a program as its own time too. We don't know which one this is, so all of it
    /// goes off again. If that's wrong, it makes the others' time too long, and never too short.
    pub fn taken(&self, before: &[Counted], after: &[Counted], own: Duration) -> Option<Taken> {
        let (mut busy, mut stolen) = (Duration::ZERO, Duration::ZERO);
        for &number in &self.numbers {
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
    /// The first ones of a Linux that isn't this host.
    pub fn of_a_virtual_machine(count: NonZeroUsize) -> SideCpus {
        SideCpus {
            numbers: (0..).map(CpuNumber).take(count.get()).collect(),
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
/// The time of its CPUs that somebody didn't get while they ran there.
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
    fn some_of(count: usize, all: &[(&str, &str)]) -> Option<(String, Known)> {
        let count = NonZeroUsize::new(count).expect("nobody has no CPU");
        SideCpus::of(&host(all), count).map(|side| (side.to_string(), side.known))
    }
    fn two_of(all: &[(&str, &str)]) -> Option<(String, Known)> {
        some_of(2, all)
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
        let two = |numbers: [u32; 2]| SideCpus {
            numbers: numbers.map(CpuNumber).into(),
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
        let two = SideCpus {
            numbers: [1, 3].map(CpuNumber).into(),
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
    #[test]
    fn as_many_cores_as_somebody_wants() {
        // Two threads on each core, side by side, and two cores on each cache.
        let host: Vec<_> = (0..16)
            .map(|n| {
                let (core, cache) = (n / 2 * 2, n / 4 * 4);
                (
                    format!("{core}-{}", core + 1),
                    format!("{cache}-{}", cache + 3),
                )
            })
            .collect();
        let host: Vec<_> = (host.iter())
            .map(|(core, cache)| (core.as_str(), cache.as_str()))
            .collect();
        let some = |count| some_of(count, &host);
        assert_eq!(some(1), Some(("0".into(), Known::ShareACache)));
        assert_eq!(some(2), Some(("0,2".into(), Known::ShareACache)));
        assert_eq!(some(4), Some(("0,2,4,6".into(), Known::ShareNothing)));
        let all = "0,2,4,6,8,10,12,14";
        assert_eq!(some(8), Some((all.into(), Known::ShareNothing)));
        assert_eq!(some(9), None, "there are only eight cores");
        // CPU 0 is alone with its cache, and the others share one.
        let others = [
            ("0", "0"),
            ("1", "1-4"),
            ("2", "1-4"),
            ("3", "1-4"),
            ("4", "1-4"),
        ];
        assert_eq!(
            some_of(4, &others),
            Some(("1,2,3,4".into(), Known::ShareACache))
        );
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
        let two = SideCpus {
            numbers: vec![first, last],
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
