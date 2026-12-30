use carrick_linux_abi::{BadEnd, ChildDid, ExitCode, Signal, Status, WaitStatus};
use carrick_wire::{End, How, bytes_of};

#[test]
fn an_end_becomes_the_right_status() {
    for code in [0u32, 7, 255] {
        let end = End {
            how: How::Exited,
            code,
        };
        let status = Status::Exited(ExitCode::new(code).unwrap());
        assert_eq!(Status::try_from(end), Ok(status));
        assert_eq!(End::from(status), end);
    }
    assert_eq!(
        Status::try_from(End {
            how: How::Exited,
            code: 256
        }),
        Err(BadEnd::ExitCodeOutOfRange(256))
    );

    assert_eq!(
        Status::try_from(End {
            how: How::Faulted,
            code: 0
        }),
        Ok(Status::Signalled(Signal::SIGSEGV))
    );
    let bus = End {
        how: How::Faulted,
        code: 7,
    };
    assert_eq!(
        Status::try_from(bus),
        Ok(Status::Signalled(Signal::new(7).unwrap()))
    );
    assert_eq!(End::from(Status::Signalled(Signal::new(7).unwrap())), bus);
    assert_eq!(
        Status::try_from(End {
            how: How::Faulted,
            code: 65
        }),
        Err(BadEnd::SignalOutOfRange(65))
    );

    let killed = End {
        how: How::Killed,
        code: 0,
    };
    assert_eq!(
        Status::try_from(killed),
        Ok(Status::Signalled(Signal::SIGKILL))
    );
    assert_eq!(End::from(Status::Signalled(Signal::SIGKILL)), killed);
    assert_eq!(
        Status::try_from(End {
            how: How::Killed,
            code: 15
        }),
        Err(BadEnd::UnexpectedCode {
            how: How::Killed,
            code: 15
        })
    );
    assert_eq!(
        Status::try_from(End {
            how: How::Killed,
            code: 65
        }),
        Err(BadEnd::UnexpectedCode {
            how: How::Killed,
            code: 65
        })
    );

    assert_eq!(
        Status::try_from(End {
            how: How::OutOfMemory,
            code: 0
        }),
        Ok(Status::Signalled(Signal::SIGKILL))
    );
    assert_eq!(
        Status::try_from(End {
            how: How::OutOfMemory,
            code: 9
        }),
        Err(BadEnd::UnexpectedCode {
            how: How::OutOfMemory,
            code: 9
        })
    );

    assert_eq!(ExitCode::from_arg(263).get(), 7);
    assert_eq!(ExitCode::from_arg(7 | (1u64 << 32)).get(), 7);
    assert_eq!(ExitCode::from_arg(u64::MAX).get(), 255);
    assert_eq!(ExitCode::new(256), None);

    assert_eq!(Signal::new(0), None);
    assert_eq!(Signal::new(1).map(Signal::get), Some(1));
    assert_eq!(Signal::new(64).map(Signal::get), Some(64));
    assert_eq!(Signal::new(65), None);
}

/// What `wait4` writes: wait(2) has macros that take it apart. The numbers are real Linux's, on both CPUs, and it is
/// asked again below.
#[test]
fn a_parent_hears_how_its_child_ended() {
    let [zero, seven, last] = [0, 7, 255].map(|code| ExitCode::new(code).unwrap());
    for (code, word) in [(zero, 0u32), (seven, 0x700), (last, 0xff00)] {
        let ours = WaitStatus::from(Status::Exited(code));
        assert_eq!(bytes_of(&ours), bytes_of(&word), "after code {code:?}");
    }
    for n in 1..=64 {
        let ours = WaitStatus::from(Status::Signalled(Signal::new(n).unwrap()));
        assert_eq!(bytes_of(&ours), bytes_of(&n), "after signal {n}");
    }
    // `waitid_writes_two_parts` asks real Linux for these two.
    let stops = WaitStatus::from(ChildDid::Stopped(Signal::SIGSTOP));
    assert_eq!(bytes_of(&stops), bytes_of(&0x137f_u32), "after a stop");
    let goes_on = WaitStatus::from(ChildDid::WentOn);
    assert_eq!(bytes_of(&goes_on), bytes_of(&0xffff_u32), "as it goes on");
}
#[test]
#[cfg(target_os = "linux")]
fn linux_writes_the_same_status() {
    let ends = |does: &dyn Fn()| {
        // SAFETY: the child makes only calls that are safe after a fork, and nobody else waits for it.
        unsafe {
            let child = libc::fork();
            if child == 0 {
                does();
                libc::_exit(99)
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(child, &mut status, 0), child);
            status
        }
    };
    for code in [0, 7, 255] {
        // SAFETY: it ends the child.
        let linux = ends(&|| unsafe { libc::_exit(code) });
        let ours = WaitStatus::from(Status::Exited(ExitCode::new(code as u32).unwrap()));
        assert_eq!(bytes_of(&ours), bytes_of(&(linux as u32)), "code {code}");
        assert!(libc::WIFEXITED(linux) && libc::WEXITSTATUS(linux) == code);
    }
    // One of each kind that ends a program: signal(7).
    for signal in [
        libc::SIGHUP,
        libc::SIGKILL,
        libc::SIGSEGV,
        libc::SIGTERM,
        34,
        64,
    ] {
        // SAFETY: all of these are safe after a fork. Without a core file, or its bit is in the status too.
        let linux = ends(&|| unsafe {
            libc::prctl(libc::PR_SET_DUMPABLE, 0);
            libc::signal(signal, libc::SIG_DFL);
            libc::kill(libc::getpid(), signal);
        });
        let ours = WaitStatus::from(Status::Signalled(Signal::new(signal as u32).unwrap()));
        assert_eq!(
            bytes_of(&ours),
            bytes_of(&(linux as u32)),
            "signal {signal}"
        );
        assert!(libc::WIFSIGNALED(linux) && libc::WTERMSIG(linux) == signal);
    }
}
