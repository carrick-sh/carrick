//! A forked child writing an inherited eventfd must wake the parent's epoll.
//!
//! This is the guest-visible cross-process shape behind the in-memory epoll
//! wake registry: eventfd readiness produced after `fork` must still reach an
//! already-blocking epoll waiter in the parent. The child writes only once `/proc` says that the parent sleeps.

use conformance_probes::{Child, report};
use slice5::must;

#[path = "../slice5/mod.rs"]
mod slice5;

/// Comes back when this process sleeps: its state is the letter behind its name, proc_pid_stat(5). `false` if nobody can say.
fn until_it_sleeps(pid: i32) -> bool {
    loop {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let behind = stat.rsplit_once(") ").map(|(_, behind)| behind);
        if behind.is_none_or(|behind| behind.starts_with('S')) {
            return behind.is_some();
        }
    }
}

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

        let parent = libc::getpid();
        let child = must(libc::fork());
        if child == 0 {
            // It writes in any case. Otherwise the parent would wait for ever, and nobody would hear why.
            let slept = until_it_sleeps(parent);
            let one: u64 = 1;
            let wrote = libc::write(efd, (&one as *const u64).cast(), 8) == 8;
            libc::_exit(if wrote && slept { 0 } else { 7 });
        }

        let mut out = [libc::epoll_event { events: 0, u64: 0 }; 1];
        let woke = libc::epoll_wait(ep, out.as_mut_ptr(), 1, -1) == 1;
        let epollin = woke && (out[0].events & libc::EPOLLIN as u32) != 0;

        let mut value = 0u64;
        let read_ok = libc::read(efd, (&mut value as *mut u64).cast(), 8) == 8;
        let ended_well = Child::of(child).ended() == 0;

        report!(
            child_write_ok = ended_well,
            parent_epoll_woke = woke,
            parent_epollin = epollin,
            eventfd_value_one = read_ok && value == 1,
        );

        must(libc::close(efd));
        must(libc::close(ep));
    }
}
