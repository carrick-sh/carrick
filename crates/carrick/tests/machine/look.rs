//! Questions to a Mac, for #4559. Not for `next`. Each one prints what it sees, in a process of its own.
use super::{process::*, *};
use std::{
    ffi::CStr,
    fs::File,
    io::{self, Read, Write, pipe},
    os::fd::{AsRawFd, OwnedFd},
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
/// A thread that blocks everything writes there.
fn writer(to: File, bytes: Vec<u8>) -> thread::JoinHandle<io::Result<usize>> {
    let life = move || {
        mask(libc::SIG_BLOCK, &(1..32).collect::<Vec<_>>());
        (&to).write(&bytes)
    };
    thread::Builder::new()
        .name("writer".into())
        .spawn(life)
        .unwrap()
}
fn file(writer: std::io::PipeWriter) -> File {
    File::from(OwnedFd::from(writer))
}
#[cfg(target_os = "macos")]
fn flag(fd: &impl AsRawFd, set: Option<i32>) -> i32 {
    // SAFETY: reads or sets a flag of a file that is open.
    unsafe {
        match set {
            Some(on) => libc::fcntl(fd.as_raw_fd(), libc::F_SETNOSIGPIPE, on),
            None => libc::fcntl(fd.as_raw_fd(), libc::F_GETNOSIGPIPE),
        }
    }
}

#[test]
fn a_plain_write() {
    if show("a_plain_write") {
        return;
    }
    here(|| {
        handle(libc::SIGPIPE, note());
        let (reader, to) = pipe().unwrap();
        drop(reader);
        let done = writer(file(to), b"x".into()).join().unwrap();
        say(&format!(
            "SIGPIPE blocked where we write: {done:?}, {}",
            who()
        ));
    })
}
#[test]
fn a_plain_write_if_all_block_it() {
    if show("a_plain_write_if_all_block_it") {
        return;
    }
    here(|| {
        handle(libc::SIGPIPE, note());
        mask(libc::SIG_BLOCK, &[libc::SIGPIPE]);
        let (reader, to) = pipe().unwrap();
        drop(reader);
        let done = writer(file(to), b"x".into()).join().unwrap();
        say(&format!(
            "blocked here too, but not in main: {done:?}, {}",
            who()
        ));
    })
}
#[cfg(target_os = "macos")]
#[test]
fn whose_flag() {
    if show("whose_flag") {
        return;
    }
    here(|| {
        handle(libc::SIGPIPE, note());
        let (reader, to) = pipe().unwrap();
        let old = file(to);
        let new = old.try_clone().unwrap();
        say(&format!(
            "before: old {}, new {}",
            flag(&old, None),
            flag(&new, None)
        ));
        let set = flag(&new, Some(1));
        say(&format!(
            "set on new: {set}; old {}, new {}",
            flag(&old, None),
            flag(&new, None)
        ));
        drop(reader);
        let done = writer(new, b"x".into()).join().unwrap();
        say(&format!("a write to new: {done:?}, {}", who()));
        let done = writer(old.try_clone().unwrap(), b"x".into())
            .join()
            .unwrap();
        say(&format!("a write to old: {done:?}, {}", who()));
        say(&format!(
            "cleared on old: {}; {}",
            flag(&old, Some(0)),
            flag(&old, None)
        ));
        let done = writer(old, b"x".into()).join().unwrap();
        say(&format!("a write after that: {done:?}, {}", who()));
        for name in ["/dev/null", "/etc/hosts", "/dev/tty"] {
            match File::open(name) {
                Ok(it) => {
                    let (was, set) = (flag(&it, None), flag(&it, Some(1)));
                    say(&format!(
                        "{name}: was {was}, set {set}, is {}",
                        flag(&it, None)
                    ));
                }
                Err(why) => say(&format!("{name}: {why}")),
            }
        }
    })
}
/// The reader goes while a write waits in a full pipe.
#[cfg(target_os = "macos")]
#[test]
fn a_write_that_waits() {
    if show("a_write_that_waits") {
        return;
    }
    here(|| {
        handle(libc::SIGPIPE, note());
        for (first, then) in [(0, 0), (1, 1), (0, 1), (1, 0)] {
            let (mut reader, to) = pipe().unwrap();
            let to = file(to);
            flag(&to, Some(first));
            let there = writer(to.try_clone().unwrap(), vec![1; 1 << 20]);
            // Something is in there, so the write has begun, and it can't end.
            reader.read_exact(&mut [0]).unwrap();
            // Until it waits. Only this experiment may do so.
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(300) {
                thread::yield_now();
            }
            flag(&to, Some(then));
            drop(reader);
            let done = there.join().unwrap();
            // The signal comes to another thread, so it may come later.
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(300) {
                thread::yield_now();
            }
            say(&format!("flag {first}, then {then}: {done:?}, {}", who()));
        }
    })
}
#[test]
fn which_signals_say_what_they_do() {
    if show("which_signals_say_what_they_do") {
        return;
    }
    here(|| {
        let no = (1..32).filter(|&signal| {
            let mut now = std::mem::MaybeUninit::<libc::sigaction>::uninit();
            // SAFETY: it only fills in what there is.
            unsafe { libc::sigaction(signal, std::ptr::null(), now.as_mut_ptr()) != 0 }
        });
        say(&format!("these don't: {:?}", no.collect::<Vec<_>>()));
    })
}

const SIGNAL: i32 = libc::SIGUSR1;
fn block_it() -> io::Result<()> {
    mask(libc::SIG_BLOCK, &[SIGNAL]);
    Ok(())
}
fn show_blocked(name: &str) -> bool {
    use std::os::unix::process::CommandExt;
    let Some(mut child) = again_in("look", name) else {
        return false;
    };
    // SAFETY: it only changes the mask.
    unsafe { child.pre_exec(block_it) };
    let output = child.stdin(std::process::Stdio::null()).output().unwrap();
    println!("LOOK === {name}: {}", output.status);
    print!("{}", String::from_utf8_lossy(&output.stderr));
    true
}
fn send_it(what: &str) {
    // SAFETY: to this process, which handles it.
    unsafe { libc::kill(libc::getpid(), SIGNAL) };
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(300) {
        thread::yield_now();
    }
    say(&format!("{what}: {}", who()));
}
#[test]
fn a_signal_without_a_machine() {
    if show_blocked("a_signal_without_a_machine") {
        return;
    }
    here(|| {
        say(&format!("born with {:?}", mask(libc::SIG_BLOCK, &[])));
        handle(SIGNAL, note());
        send_it("no machine");
    })
}
#[test]
fn a_signal_with_a_machine() {
    if show_blocked("a_signal_with_a_machine") {
        return;
    }
    here(|| {
        handle(SIGNAL, note());
        KERNEL.len();
        send_it("with a kernel");
        let machine = machine();
        send_it("with a machine");
        let program = machine.run(script().loaded(1).wait(1).end()).unwrap();
        program.loaded().unwrap();
        send_it("with a program");
        machine.give_up();
        send_it("after it");
    })
}
#[test]
fn a_signal_with_a_machine_made_with_it_open() {
    if show_blocked("a_signal_with_a_machine_made_with_it_open") {
        return;
    }
    here(|| {
        handle(SIGNAL, note());
        KERNEL.len();
        mask(libc::SIG_UNBLOCK, &[SIGNAL]);
        let machine = machine();
        mask(libc::SIG_BLOCK, &[SIGNAL]);
        send_it("with a machine");
        let program = machine.run(script().loaded(1).wait(1).end()).unwrap();
        program.loaded().unwrap();
        send_it("with a program");
        machine.give_up();
        send_it("after it");
    })
}
#[test]
fn a_signal_with_a_kernel_built_with_it_open() {
    if show_blocked("a_signal_with_a_kernel_built_with_it_open") {
        return;
    }
    here(|| {
        handle(SIGNAL, note());
        mask(libc::SIG_UNBLOCK, &[SIGNAL]);
        KERNEL.len();
        mask(libc::SIG_BLOCK, &[SIGNAL]);
        send_it("no machine");
    })
}

/// Another way to write, which might not send the signal.
#[cfg(target_os = "macos")]
#[test]
fn an_aio_write() {
    if show("an_aio_write") {
        return;
    }
    here(|| {
        handle(libc::SIGPIPE, note());
        for gone in [false, true] {
            let (reader, to) = pipe().unwrap();
            let reader = (!gone).then_some(reader);
            let mut byte = *b"x";
            // SAFETY: zeros are a good one, but for what we fill in.
            let mut it: libc::aiocb = unsafe { std::mem::zeroed() };
            it.aio_fildes = to.as_raw_fd();
            it.aio_buf = byte.as_mut_ptr().cast();
            it.aio_nbytes = 1;
            it.aio_sigevent.sigev_notify = libc::SIGEV_NONE;
            // SAFETY: the byte and the block stay until it's done.
            let begun = unsafe { libc::aio_write(&mut it) };
            let why = io::Error::last_os_error();
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(300) {
                thread::yield_now();
            }
            // SAFETY: the same block.
            let (error, done) = unsafe { (libc::aio_error(&it), libc::aio_return(&mut it)) };
            say(&format!(
                "reader gone: {gone}: begun {begun} ({why}), error {error}, returned {done}, {}",
                who()
            ));
            drop(reader);
        }
    })
}

/// Says of one thread: is it pending there, and does it come once the thread wants it?
fn look_for_it(thread: &str) {
    let mut pending = std::mem::MaybeUninit::uninit();
    // SAFETY: the first call fills it in.
    let waits = unsafe {
        libc::sigpending(pending.as_mut_ptr());
        libc::sigismember(pending.as_ptr(), SIGNAL)
    };
    say(&format!("  {thread}: pending {waits}, before: {}", who()));
    mask(libc::SIG_UNBLOCK, &[SIGNAL]);
    a_moment();
    say(&format!("  {thread}: open, and {}", who()));
    mask(libc::SIG_BLOCK, &[SIGNAL]);
}
fn a_moment() {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(300) {
        thread::yield_now();
    }
}
/// Everybody blocks it when it comes. This runs on the process's first thread.
fn where_it_waits(what: &str, machine: bool, goes: bool) {
    handle(SIGNAL, note());
    KERNEL.len();
    mask(libc::SIG_UNBLOCK, &[SIGNAL]);
    let mut there = machine.then(self::machine);
    mask(libc::SIG_BLOCK, &[SIGNAL]);
    #[cfg(target_os = "macos")]
    // SAFETY: it only looks.
    say(&format!("{what}; on the first thread: {}", unsafe {
        libc::pthread_main_np()
    }));
    #[cfg(not(target_os = "macos"))]
    say(what);
    let sends = move || {
        // SAFETY: to this process, which handles it.
        unsafe { libc::kill(libc::getpid(), SIGNAL) };
        a_moment();
        if goes {
            drop(there.take());
        }
        look_for_it("the one that sent it");
        drop(there);
    };
    let sends = thread::Builder::new().name("sends".into()).spawn(sends);
    sends.unwrap().join().unwrap();
    let later = || look_for_it("one that came later");
    thread::Builder::new()
        .name("later".into())
        .spawn(later)
        .unwrap()
        .join()
        .unwrap();
    look_for_it("the first");
}
fn show_on_first(name: &str) -> bool {
    use std::os::unix::process::CommandExt;
    let Some(mut child) = again_in("look", name) else {
        return false;
    };
    // SAFETY: it only changes the mask.
    unsafe { child.args(["--test-threads", "1"]).pre_exec(block_it) };
    let output = child.stdin(std::process::Stdio::null()).output().unwrap();
    println!("LOOK === {name}: {}", output.status);
    print!("{}", String::from_utf8_lossy(&output.stderr));
    true
}
#[test]
fn where_it_waits_without_a_machine() {
    if !show_on_first("where_it_waits_without_a_machine") {
        where_it_waits("no machine", false, false);
    }
}
#[test]
fn where_it_waits_with_a_machine() {
    if !show_on_first("where_it_waits_with_a_machine") {
        where_it_waits("a machine", true, false);
    }
}
#[test]
fn where_it_waits_once_a_machine_has_gone() {
    if !show_on_first("where_it_waits_once_a_machine_has_gone") {
        where_it_waits("a machine that goes after the signal", true, true);
    }
}
/// What a write alone does to a descriptor.
#[test]
fn flags_after_a_write() {
    if show("flags_after_a_write") {
        return;
    }
    here(|| {
        // SAFETY: it only looks.
        let flags = |fd: i32| unsafe { libc::fcntl(fd, libc::F_GETFL) };
        let (_reader, to) = pipe().unwrap();
        let null = File::options().write(true).open("/dev/null").unwrap();
        for (name, fd) in [("a pipe", to.as_raw_fd()), ("/dev/null", null.as_raw_fd())] {
            let before = flags(fd);
            // SAFETY: a byte that is there.
            let done = unsafe { libc::write(fd, b"x".as_ptr().cast(), 1) };
            say(&format!(
                "{name}: before {before:#x}, wrote {done}, after {:#x}",
                flags(fd)
            ));
        }
        // SAFETY: it takes descriptor 2 a second time.
        let other = unsafe { libc::dup(2) };
        say(&format!(
            "2 is {:#x}, and a copy of it {:#x}",
            flags(2),
            flags(other)
        ));
    })
}
