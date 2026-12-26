//! Which number the clock of another process has, or of another thread. No manual page says it, so we have it from the C library:
//! clock_getcpuclockid(3) and pthread_getcpuclockid(3). `native/c-library-clocks` has what they said for real ones, on each CPU.
//! `programs/clocks.rs` works its numbers out in the way that follows from there, and here is what checks that.

use carrick_ladder::{
    early::SLICES,
    native::{Linux, early_record_of},
    programs::TargetArch,
};
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf};

#[derive(Debug, Serialize, Deserialize)]
struct Said {
    date: String,
    library: String,
    kernel: String,
    arch: String,
    command: String,
    /// What clock_getcpuclockid(3) said.
    processes: Vec<Clock>,
    /// What pthread_getcpuclockid(3) said.
    threads: Vec<Clock>,
}
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
struct Clock {
    /// Of the process or the thread.
    of: i64,
    clock: i64,
}

fn path(arch: TargetArch) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("native/c-library-clocks")
        .join(format!("{}.json", arch.name()))
}
fn recorded(arch: TargetArch) -> Said {
    let path = path(arch);
    let why = "the_c_library_says_the_same prints it on that CPU";
    let text = fs::read_to_string(&path).unwrap_or_else(|_| panic!("no {path:?}: {why}"));
    let said: Said = serde_json::from_str(&text).expect("a record");
    assert_eq!(said.arch, arch.name());
    said
}

/// Clocks whose numbers go on by the same step from each process to the next.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Line {
    start: Clock,
    step: i64,
}
impl Line {
    /// From the lowest and the highest. All the others have to be on it.
    fn through(all: &[Clock]) -> Line {
        let first = *all.iter().min_by_key(|one| one.of).expect("some");
        let last = *all.iter().max_by_key(|one| one.of).expect("some");
        let (far, clocks) = (last.of - first.of, last.clock - first.clock);
        assert!(all.len() > 2 && far > 0, "too few to tell: {all:?}");
        assert_eq!(clocks % far, 0, "no whole step: {all:?}");
        let line = Line {
            start: first,
            step: clocks / far,
        };
        line.has(all);
        line
    }
    fn at(self, of: i64) -> i64 {
        self.start.clock + self.step * (of - self.start.of)
    }
    #[track_caller]
    fn has(self, all: &[Clock]) {
        for one in all {
            assert_eq!(one.clock, self.at(one.of), "the clock of {}", one.of)
        }
    }
}

/// The program says which numbers it takes for 1 and for 100. They have to follow from what the C library said, on both CPUs.
#[test]
fn clocks_has_its_numbers_from_the_c_library() {
    for arch in TargetArch::ALL {
        let said = recorded(arch);
        let mut all = SLICES
            .iter()
            .flat_map(|early| early.cases(arch).map(move |case| (case, early.image)));
        let case = all.find(|(case, _)| case.name == "clocks-cpu-time");
        let (case, image) = case.expect("it is ours");
        let now = Linux::taken(arch, image).expect("the runner's files are committed");
        let record = early_record_of(case, arch, &now);
        let record = record.expect("its record").stdout.expect("a short one");
        for (title, all) in [
            (
                "the clock with the CPU time of process 1, and of 100\n",
                said.processes,
            ),
            (
                "the clock with the CPU time of thread 1, and of 100\n",
                said.threads,
            ),
        ] {
            let (_, lines) = record.split_once(title).expect("the program says them");
            let ours: Vec<i64> = lines
                .lines()
                .take(2)
                .map(|line| line.trim().parse().expect("a number"))
                .collect();
            let line = Line::through(&all);
            let want = [1, 100].map(|of| line.at(of));
            assert_eq!(ours, want, "{title}on {}", arch.name());
        }
    }
}

/// Asks the C library about processes and threads that are there now. Without a record it prints one, and fails.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs Linux")]
fn the_c_library_says_the_same() {
    #[cfg(target_os = "linux")]
    {
        let arch = TargetArch::host().expect("supported Linux architecture");
        let now = linux::ask(arch);
        if !path(arch).exists() {
            let json = serde_json::to_string(&now).expect("a record");
            carrick_ladder::native::say_now(&format!("C LIBRARY CLOCKS {json}"));
            panic!("the new record is above")
        }
        let then = recorded(arch);
        Line::through(&then.processes).has(&now.processes);
        Line::through(&then.threads).has(&now.threads);
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{Clock, Said};
    use carrick_ladder::{native::linux_kernel_release, programs::TargetArch};
    use std::{
        ffi::CStr,
        os::unix::process::parent_id,
        process::{self, Command, Stdio},
        thread,
    };

    pub fn ask(arch: TargetArch) -> Said {
        // It is there until its input ends.
        let mut child = Command::new("cat").stdin(Stdio::piped()).spawn();
        let child = child.as_mut().expect("a child");
        let processes = [1, parent_id(), process::id(), child.id()].map(of_process);
        drop(child.stdin.take());
        child.wait().expect("it ends");
        let another = || thread::spawn(of_this_thread).join().expect("its clock");
        let threads = [of_this_thread(), another(), another()];
        // SAFETY: it gives a text that is there for as long as the program.
        let library = unsafe { CStr::from_ptr(libc::gnu_get_libc_version()) };
        let date = Command::new("date").args(["-u", "+%F"]).output();
        let date = String::from_utf8(date.expect("run date").stdout).expect("text");
        Said {
            date: date.trim().to_owned(),
            library: format!("glibc {}", library.to_str().expect("text")),
            kernel: linux_kernel_release().expect("read kernel release"),
            arch: arch.name().to_owned(),
            command: "cargo test --locked -p carrick-ladder --test native the_c_library_says_the_same -- --nocapture".to_owned(),
            processes: processes.to_vec(),
            threads: threads.to_vec(),
        }
    }
    fn of_process(process: u32) -> Clock {
        let mut clock = 0;
        let number = process.try_into().expect("a process");
        // SAFETY: it writes to `clock`, and to nothing else.
        let answer = unsafe { libc::clock_getcpuclockid(number, &raw mut clock) };
        assert_eq!(answer, 0, "process {process} has a clock");
        Clock {
            of: process.into(),
            clock: clock.into(),
        }
    }
    fn of_this_thread() -> Clock {
        let mut clock = 0;
        // SAFETY: this thread asks about itself, so it's there. The call writes to `clock`, and to nothing else.
        let (thread, answer) = unsafe {
            let me = libc::pthread_self();
            (
                libc::gettid(),
                libc::pthread_getcpuclockid(me, &raw mut clock),
            )
        };
        assert_eq!(answer, 0, "thread {thread} has a clock");
        Clock {
            of: thread.into(),
            clock: clock.into(),
        }
    }
}
