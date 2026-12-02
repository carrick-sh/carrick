//! Conformance witness for #3394: `epoll_event.data` is carried verbatim as an
//! opaque 64-bit guest token across `EPOLL_CTL_ADD`, `EPOLL_CTL_MOD`,
//! `epoll_pwait(maxevents=1)` close+reuse, and fork-shared epoll.

const EPOLLIN: u32 = 0x001;

fn main() {
    unsafe { run() }
}

unsafe fn run() {
    let tok_ptr_tag: u64 = (0x0000_7fff_1234_5678u64 << 16) | 0xbeef;
    let tok_max: u64 = u64::MAX;
    let tok_mod: u64 = 0x8000_0000_0000_0001u64;

    let epfd = libc::epoll_create1(0);
    let efd = libc::eventfd(1, libc::EFD_NONBLOCK);
    if epfd < 0 || efd < 0 {
        println!("setup=false");
        return;
    }

    let mut ev = libc::epoll_event {
        events: EPOLLIN,
        u64: tok_ptr_tag,
    };
    let mut out = [libc::epoll_event { events: 0, u64: 0 }; 1];
    libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, efd, &mut ev);
    let r1 = libc::epoll_pwait(epfd, out.as_mut_ptr(), 1, 1000, std::ptr::null());
    let got_ptr_tag = if r1 == 1 { out[0].u64 } else { 0 };

    ev.u64 = tok_max;
    libc::epoll_ctl(epfd, libc::EPOLL_CTL_MOD, efd, &mut ev);
    let r2 = libc::epoll_pwait(epfd, out.as_mut_ptr(), 1, 1000, std::ptr::null());
    let got_max = if r2 == 1 { out[0].u64 } else { 0 };

    ev.u64 = tok_mod;
    libc::epoll_ctl(epfd, libc::EPOLL_CTL_MOD, efd, &mut ev);
    let r3 = libc::epoll_pwait(epfd, out.as_mut_ptr(), 1, 1000, std::ptr::null());
    let got_mod = if r3 == 1 { out[0].u64 } else { 0 };

    libc::close(efd);
    libc::close(epfd);

    let maxevents1_reuse_ok = {
        let ep = libc::epoll_create1(0);
        let e1 = libc::eventfd(1, libc::EFD_NONBLOCK);
        let e2 = libc::eventfd(1, libc::EFD_NONBLOCK);
        let t1 = 0xdead_0001_0000_0001u64;
        let t2 = 0xdead_0002_0000_0002u64;
        let t3 = 0xbeef_0003_0000_0003u64;
        let mut ev1 = libc::epoll_event { events: EPOLLIN, u64: t1 };
        let mut ev2 = libc::epoll_event { events: EPOLLIN, u64: t2 };
        libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, e1, &mut ev1);
        libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, e2, &mut ev2);
        let n1 = libc::epoll_pwait(ep, out.as_mut_ptr(), 1, 1000, std::ptr::null());
        let first = if n1 == 1 { out[0].u64 } else { 0 };
        let (kept, stale, stale_tok) = if first == t1 {
            (e1, e2, t2)
        } else {
            (e2, e1, t1)
        };
        libc::close(stale);
        let reused = libc::eventfd(1, libc::EFD_NONBLOCK);
        assert_eq!(reused, stale, "reused fd must match closed fd");
        libc::close(kept);
        let mut ev3 = libc::epoll_event { events: EPOLLIN, u64: t3 };
        libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, reused, &mut ev3);
        let n2 = libc::epoll_pwait(ep, out.as_mut_ptr(), 1, 1000, std::ptr::null());
        let second = if n2 == 1 { out[0].u64 } else { 0 };
        libc::close(reused);
        libc::close(ep);
        n1 == 1 && n2 == 1 && second != stale_tok && second == t3
    };

    let fork_shared_ok = {
        let ep = libc::epoll_create1(0);
        let mut fds = [0i32; 2];
        if libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK) != 0 {
            false
        } else {
            let tok_fork = (0x1234_5678_9abcu64 << 16) | 0xcafe;
            let pid = libc::fork();
            if pid == 0 {
                std::thread::sleep(std::time::Duration::from_millis(20));
                let mut cev = libc::epoll_event {
                    events: EPOLLIN,
                    u64: tok_fork,
                };
                libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, fds[0], &mut cev);
                libc::write(fds[1], b"x".as_ptr().cast(), 1);
                libc::_exit(0);
            }
            let n = libc::epoll_pwait(ep, out.as_mut_ptr(), 1, 2000, std::ptr::null());
            let mut status = 0i32;
            for _ in 0..200 {
                if libc::waitpid(pid, &mut status, libc::WNOHANG) == pid {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let ok = n == 1 && out[0].u64 == tok_fork;
            libc::close(fds[0]);
            libc::close(fds[1]);
            libc::close(ep);
            ok
        }
    };

    println!("tok_ptr_tag={got_ptr_tag:#x}");
    println!("tok_max={got_max:#x}");
    println!("tok_mod={got_mod:#x}");
    println!("maxevents1_reuse_ok={maxevents1_reuse_ok}");
    println!("fork_shared_ok={fork_shared_ok}");
}
