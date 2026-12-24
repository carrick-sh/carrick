//! A forked child writing an inherited eventfd must wake the parent's epoll.
//!
//! This is the guest-visible cross-process shape behind the in-memory epoll
//! wake registry: eventfd readiness produced after `fork` must still reach an
//! already-blocking epoll waiter in the parent.
//!
//! The child sleeps for 10 ms first, so that the parent waits by then. Nothing makes sure of it, so there are ten rounds. If the
//! child comes too early in one, a right kernel gives the same answer, and a wrong one is noticed in another round.

use conformance_probes::{Child, report};
use slice5::must;

#[path = "../slice5/mod.rs"]
mod slice5;

const ROUNDS: usize = 10;

fn main() {
    unsafe {
        let efd = libc::eventfd(0, 0);
        let ep = libc::epoll_create1(0);
        let setup_ok = efd >= 0 && ep >= 0;
        report!(setup_ok = setup_ok);
        if !setup_ok {
            if efd >= 0 {
                must(libc::close(efd));
            }
            if ep >= 0 {
                must(libc::close(ep));
            }
            return;
        }

        let mut ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: efd as u64,
        };
        let epoll_add_ok = libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, efd, &mut ev) == 0;
        report!(epoll_add_ok = epoll_add_ok);
        if !epoll_add_ok {
            must(libc::close(efd));
            must(libc::close(ep));
            return;
        }

        let (mut ended_well, mut woke, mut epollin, mut value_one) = (0, 0, 0, 0);
        for _ in 0..ROUNDS {
            let child = must(libc::fork());
            if child == 0 {
                libc::usleep(10_000);
                let one: u64 = 1;
                let wrote = libc::write(efd, (&one as *const u64).cast(), 8) == 8;
                libc::_exit(if wrote { 0 } else { 7 });
            }

            let mut out = [libc::epoll_event { events: 0, u64: 0 }; 1];
            let wakes = libc::epoll_wait(ep, out.as_mut_ptr(), 1, -1);
            woke += i32::from(wakes == 1);
            epollin += i32::from(wakes == 1 && out[0].events & libc::EPOLLIN as u32 != 0);

            let mut value = 0u64;
            let read = libc::read(efd, (&mut value as *mut u64).cast(), 8);
            value_one += i32::from(read == 8 && value == 1);
            ended_well += i32::from(Child::of(child).ended() == 0);
        }

        report!(
            child_write_ok = ended_well,
            parent_epoll_woke = woke,
            parent_epollin = epollin,
            eventfd_value_one = value_one,
        );

        must(libc::close(efd));
        must(libc::close(ep));
    }
}
