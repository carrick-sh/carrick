//! signal(7): group stop interrupts epoll, but preserves a blocking pipe read.
//!
//! Process 1 of a container can't be stopped from inside it. So a child waits, and the program itself stops it and lets it
//! go on, and sees both with waitpid(2). It does so until the wait has ended. A stop that comes before the wait begins
//! changes nothing.

use conformance_probes::{Child, errno, pipe2, report};
use slice5::must;

#[path = "../slice5/mod.rs"]
mod slice5;

const DATA: u64 = 0x5354_4f50;

unsafe fn say(fd: i32) {
    assert_eq!(libc::write(fd, [1u8].as_ptr().cast(), 1), 1);
}

unsafe fn hear(fd: i32) {
    let mut byte = 0u8;
    assert_eq!(libc::read(fd, (&raw mut byte).cast(), 1), 1);
}

unsafe fn stop_and_go_on(pid: i32) {
    let mut status = 0;
    assert_eq!(libc::kill(pid, libc::SIGSTOP), 0);
    assert_eq!(libc::waitpid(pid, &mut status, libc::WUNTRACED), pid);
    assert!(libc::WIFSTOPPED(status), "it ended instead: {status:#x}");
    assert_eq!(libc::kill(pid, libc::SIGCONT), 0);
    assert_eq!(libc::waitpid(pid, &mut status, libc::WCONTINUED), pid);
    assert!(libc::WIFCONTINUED(status), "it ended instead: {status:#x}");
}

unsafe fn wait_epoll(ready: i32, data: i32, interrupted: i32, no_more_stops: i32) {
    let epfd = libc::epoll_create1(0);
    let mut event = libc::epoll_event {
        events: (libc::EPOLLIN | libc::EPOLLONESHOT) as u32,
        u64: DATA,
    };
    assert_eq!(
        libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, data, &mut event),
        0
    );
    say(ready);
    let rc = libc::epoll_wait(epfd, &mut event, 1, -1);
    let error = if rc < 0 { errno() } else { 0 };
    report!(epoll_rc = rc, epoll_errno = error);
    say(interrupted);
    hear(no_more_stops);
    let later_rc = libc::epoll_wait(epfd, &mut event, 1, -1);
    let later_errno = if later_rc < 0 { errno() } else { 0 };
    let (got, events) = (event.u64, event.events);
    hear(data);
    report!(
        epoll_later_rc = later_rc,
        epoll_later_errno = later_errno,
        epoll_later_event_delivered = got == DATA && events & libc::EPOLLIN as u32 != 0,
    );
}

/// Makes a child that runs `wait` in a thread that isn't its first one, and comes back when that has said that it waits. `wait`
/// says so with the end of a pipe.
unsafe fn waiter(wait: impl FnOnce(i32) + Send + 'static) -> i32 {
    let (is_ready, ready) = pipe2();
    let pid = must(libc::fork());
    if pid == 0 {
        let well = std::thread::spawn(move || wait(ready)).join().is_ok();
        libc::_exit(if well { 0 } else { 1 });
    }
    // If the child ends without a word, that ends the wait for it too.
    must(libc::close(ready));
    hear(is_ready);
    pid
}

fn main() {
    unsafe {
        let (data, send) = pipe2();
        let (was_interrupted, interrupted) = pipe2();
        let (no_more_stops, last_stop_over) = pipe2();
        let pid = waiter(move |ready| wait_epoll(ready, data, interrupted, no_more_stops));
        let mut seen = libc::pollfd {
            fd: was_interrupted,
            events: libc::POLLIN,
            revents: 0,
        };
        // If it's refused, nobody would ever tell the child to go on.
        while must(libc::poll(&mut seen, 1, 50)) == 0 {
            stop_and_go_on(pid);
        }
        say(last_stop_over);
        libc::usleep(50_000);
        say(send);
        report!(epoll_waiter_ended_well = Child::of(pid).ended() == 0);

        let (data, send) = pipe2();
        let pid = waiter(move |ready| {
            say(ready);
            let mut byte = 0u8;
            let rc = libc::read(data, (&raw mut byte).cast(), 1);
            report!(pipe_rc = rc, pipe_errno = if rc < 0 { errno() } else { 0 });
        });
        for _ in 0..3 {
            libc::usleep(50_000);
            stop_and_go_on(pid);
        }
        say(send);
        report!(pipe_waiter_ended_well = Child::of(pid).ended() == 0);
    }
}
