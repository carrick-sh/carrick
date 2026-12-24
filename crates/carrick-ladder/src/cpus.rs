//! Which two CPUs Docker gets, when `against-docker` times it. carrick's machine has two, so Docker's Linux mustn't choose among all
//! that a host has.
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
    /// The first two of a Linux that isn't this host.
    pub fn of_a_virtual_machine() -> TwoCpus {
        TwoCpus {
            numbers: [0, 1].map(CpuNumber),
            known: Known::Virtual,
        }
    }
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
