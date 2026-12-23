//! Questions to a Mac, for #4559. Not for `next`. Each one prints what it sees, in a process of its own.
use super::{output::*, process::*, *};
use std::{
    ffi::CStr,
    fs::File,
    io::{self, Write},
    net::{TcpListener, TcpStream},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::{fs::MetadataExt, net::UnixStream},
    sync::atomic::{AtomicU32, AtomicUsize, Ordering::SeqCst},
};

static TAKEN: AtomicU32 = AtomicU32::new(0);
static BY: AtomicUsize = AtomicUsize::new(0);
static MAIN: AtomicU32 = AtomicU32::new(9);
fn note() -> usize {
    extern "C" fn note(_: i32) {
        // SAFETY: both only look at the thread that calls.
        unsafe {
            BY.store(libc::pthread_self() as usize, SeqCst);
            #[cfg(target_os = "macos")]
            MAIN.store(libc::pthread_main_np() as u32, SeqCst);
        }
        TAKEN.fetch_add(1, SeqCst);
    }
    note as extern "C" fn(i32) as usize
}
fn who() -> String {
    let (n, by) = (TAKEN.swap(0, SeqCst), BY.load(SeqCst));
    if n == 0 {
        return "nobody took it".into();
    }
    let mut name = [0; 64];
    // SAFETY: that thread is still there, for all that we know.
    let rc = unsafe { libc::pthread_getname_np(by as libc::pthread_t, name.as_mut_ptr(), 64) };
    // SAFETY: it ends with a zero.
    let name = unsafe { CStr::from_ptr(name.as_ptr()) };
    format!(
        "taken {n} times, last by {name:?} ({rc}), main: {}",
        MAIN.load(SeqCst)
    )
}
fn say(what: &str) {
    eprintln!("LOOK {what}");
}
fn show(name: &str) -> bool {
    let Some(mut child) = again_in("look", name) else {
        return false;
    };
    let output = child.stdin(std::process::Stdio::null()).output().unwrap();
    println!("LOOK === {name}: {}", output.status);
    print!("{}", String::from_utf8_lossy(&output.stderr));
    true
}

/// Until this thread's CPU time doesn't matter any more: a moment on the clock, and what the process used in it.
fn used_meanwhile() -> Duration {
    let cpu = || {
        let mut now = std::mem::MaybeUninit::<libc::rusage>::uninit();
        // SAFETY: it fills it in.
        let now = unsafe {
            libc::getrusage(libc::RUSAGE_SELF, now.as_mut_ptr());
            now.assume_init()
        };
        let one = |t: libc::timeval| {
            Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64)
        };
        one(now.ru_utime) + one(now.ru_stime)
    };
    let (_tell, never) = std::sync::mpsc::channel::<()>();
    let before = cpu();
    never.recv_timeout(Duration::from_millis(500)).unwrap_err();
    cpu() - before
}
#[test]
fn a_file_over_its_limit() {
    if show("a_file_over_its_limit") {
        return;
    }
    here(|| {
        handle(libc::SIGXFSZ, note());
        let limit = libc::rlimit {
            rlim_cur: 1000,
            rlim_max: libc::RLIM_INFINITY,
        };
        // SAFETY: this process has nothing else to write to files.
        say(&format!("limit: {}", unsafe {
            libc::setrlimit(libc::RLIMIT_FSIZE, &limit)
        }));
        let path = std::env::temp_dir().join(format!("look-{}", std::process::id()));
        let to = File::create(&path).unwrap();
        let writes = move || {
            mask(libc::SIG_BLOCK, &(1..32).collect::<Vec<_>>());
            [(); 3].map(|()| (&to).write(&[1; 700]))
        };
        let done = thread::Builder::new()
            .name("writer".into())
            .spawn(writes)
            .unwrap()
            .join();
        std::fs::remove_file(path).unwrap();
        used_meanwhile();
        say(&format!(
            "blocked where we write: {:?}, {}",
            done.unwrap(),
            who()
        ));
    })
}
#[test]
fn which_place_is_a_socket() {
    if show("which_place_is_a_socket") {
        return;
    }
    here(|| {
        let place = |it: OwnedFd| {
            let it = File::from(it).metadata().unwrap();
            (it.dev(), it.ino())
        };
        let listens = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = listens.local_addr().unwrap();
        let all = [(); 2].map(|()| TcpStream::connect(to).unwrap());
        say(&format!(
            "two of TCP: {:?}",
            all.map(|one| place(one.into()))
        ));
        let (one, other) = UnixStream::pair().unwrap();
        let again = one.try_clone().unwrap();
        say(&format!(
            "a pair: {:?}, and the first once more: {:?}",
            [one, other].map(|it| place(it.into())),
            place(again.into())
        ));
        let (one, other) = (io::pipe().unwrap(), io::pipe().unwrap());
        say(&format!(
            "two pipes, the ends to write to: {:?}",
            [one.1, other.1].map(|it| place(it.into()))
        ));
        let null = || File::options().write(true).open("/dev/null").unwrap();
        say(&format!(
            "/dev/null twice: {:?}",
            [null(), null()].map(|it| place(it.into()))
        ));
    })
}
/// Nobody reads it, and it never blocks. Does `poll` wait until it has room?
#[test]
fn poll_on_a_full_terminal() {
    if show("poll_on_a_full_terminal") {
        return;
    }
    here(|| {
        // SAFETY: a new pair, which is ours alone.
        let (own, other) = unsafe {
            let own = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
            assert!(own >= 0 && libc::grantpt(own) == 0 && libc::unlockpt(own) == 0);
            let name = CStr::from_ptr(libc::ptsname(own)).to_owned();
            let other = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
            assert!(other >= 0, "{name:?}");
            (File::from_raw_fd(own), File::from_raw_fd(other))
        };
        // SAFETY: it only sets a flag.
        unsafe {
            libc::fcntl(
                other.as_raw_fd(),
                libc::F_SETFL,
                libc::O_RDWR | libc::O_NONBLOCK,
            )
        };
        let mut there = 0;
        let full = loop {
            match (&other).write(&[b'x'; 1000]) {
                Ok(n) => there += n,
                Err(why) => break why,
            }
        };
        say(&format!("full after {there} bytes: {full}"));
        let poll = |fd: i32, ms| {
            let mut it = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            let start = Instant::now();
            // SAFETY: it is one.
            let n = unsafe { libc::poll(&mut it, 1, ms) };
            (n, it.revents, start.elapsed().as_millis())
        };
        say(&format!(
            "poll for 300 ms: (how many, what, ms) = {:?}",
            poll(other.as_raw_fd(), 300)
        ));
        let mut some = vec![0; there];
        let n = io::Read::read(&mut (&own), &mut some).unwrap();
        say(&format!(
            "read {n}, and then poll: {:?}",
            poll(other.as_raw_fd(), 300)
        ));
    })
}
/// The same with the library in between.
#[test]
fn a_program_and_a_full_terminal() {
    if show("a_program_and_a_full_terminal") {
        return;
    }
    here(|| {
        // SAFETY: a new pair. The one for programs takes the place of standard output.
        let _own = unsafe {
            let own = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
            assert!(own >= 0 && libc::grantpt(own) == 0 && libc::unlockpt(own) == 0);
            let other = libc::open(libc::ptsname(own), libc::O_RDWR | libc::O_NOCTTY);
            libc::fcntl(other, libc::F_SETFL, libc::O_RDWR | libc::O_NONBLOCK);
            assert_eq!(libc::dup2(other, 1), 1);
            File::from_raw_fd(own)
        };
        let all = script()
            .loaded(1)
            .open(2, 1)
            .ask(20, send(2, 1 << 20))
            .ring();
        let machine = machine();
        let program = machine.run(LaunchSpec {
            stdout: Stdio::Inherit,
            ..all.wait(1).end()
        });
        program.unwrap().loaded().unwrap();
        used_meanwhile();
        say(&format!(
            "CPU time in 500 ms while it is full: {:?}",
            used_meanwhile()
        ));
        machine.give_up();
    })
}
