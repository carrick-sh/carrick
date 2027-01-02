//! The list of features, and the sets that can be made of it.
use carrick_linux_abi::{Call, Feature, Features, MissingNeed, aarch64, x86_64};

#[test]
fn everything_is_on_unless_somebody_says_so() {
    let first = Features::default();
    assert_eq!(Features::without([]), Ok(first));
    for &feature in Feature::ALL {
        assert!(Features::EVERYTHING.has(feature), "{feature:?}");
        assert!(first.has(feature), "{feature:?} at first");
    }
    let everything =
        Features::without(Feature::ALL.iter().copied()).expect("nothing is left that needs any");
    for &feature in Feature::ALL {
        assert!(!everything.has(feature), "{feature:?}");
    }
}
/// Each by itself, together with whatever needs it.
#[test]
fn one_goes_and_the_others_stay() {
    for &off in Feature::ALL {
        let gone = |one: Feature| one == off || one.entry().needs.contains(&off);
        let set = Features::without(Feature::ALL.iter().copied().filter(|one| gone(*one)));
        let set = set.expect("nothing that is on needs it");
        for &one in Feature::ALL {
            let on = !gone(one);
            assert_eq!(set.has(one), on, "{one:?} without {off:?}");
        }
    }
}
#[test]
fn a_need_that_is_off_is_named() {
    let missing = MissingNeed {
        feature: Feature::Internet,
        needs: Feature::Sockets,
    };
    let got = Features::without([Feature::Sockets]);
    assert_eq!(got, Err(missing), "the internet without sockets");
    assert_eq!(
        missing.to_string(),
        "`internet` needs `sockets`, which is off"
    );
    // The other way round it's no mistake.
    assert!(Features::without([Feature::Internet]).is_ok());
}
#[test]
fn each_has_a_name_and_something_of_its_own() {
    // The owner's limits: #4606.
    assert!((10..=15).contains(&Feature::ALL.len()));
    for &feature in Feature::ALL {
        let entry = feature.entry();
        let letter = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        assert!(entry.name.chars().all(letter), "{}", entry.name);
        assert_eq!(Feature::named(entry.name), Some(feature), "{}", entry.name);
        let one_sentence = entry.what.ends_with('.') && !entry.what.contains(". ");
        assert!(one_sentence, "{}", entry.what);
        let all = entry.calls.len() + entry.flags.len() + entry.files.len();
        assert!(all > 0, "{} has nothing", entry.name);
    }
    assert_eq!(Feature::named("Sockets"), None);
    assert_eq!(Feature::named(""), None);
}
/// Both CPUs know whose each call is, by the low half of its number. What has a place in the door already has the same
/// name there.
#[test]
fn each_call_is_its_features() {
    const HIGH: u64 = 1 << 32;
    for &feature in Feature::ALL {
        for call in feature.entry().calls {
            for number in [call.x86_64.into(), HIGH | u64::from(call.x86_64)] {
                assert_eq!(x86_64::feature(number), Some(feature), "{}", call.name);
            }
            for number in call.aarch64.into_iter().map(u64::from) {
                assert_eq!(aarch64::feature(number), Some(feature), "{}", call.name);
                assert_eq!(aarch64::feature(HIGH | number), Some(feature));
            }
        }
    }
    let count = |of: fn(u64) -> Option<Feature>| (0..1000).filter(|n| of(*n).is_some()).count();
    let calls = || Feature::ALL.iter().flat_map(|one| one.entry().calls);
    assert_eq!(count(x86_64::feature), calls().count());
    let on_arm = calls().filter(|call| call.aarch64.is_some()).count();
    assert_eq!(count(aarch64::feature), on_arm);

    let named = |call: Call| {
        let name = format!("{call:?}");
        let mut out = String::new();
        for c in name.chars() {
            if c.is_uppercase() && !out.is_empty() {
                out.push('_');
            }
            out.extend(c.to_lowercase());
        }
        out
    };
    let mut placed = Vec::new();
    for &(number, call) in x86_64::CALLS {
        if let Some(entry) = x86_64::feature(number.into()).map(Feature::entry) {
            let same = |one: &&_| -> bool {
                let one: &carrick_linux_abi::Numbered = one;
                one.x86_64 == number && one.name == named(call)
            };
            assert!(entry.calls.iter().any(|one| same(&one)), "{call:?}");
            placed.push(call);
        }
    }
    // In the order of x86-64's numbers.
    let has_a_place = [
        Call::Socket,
        Call::Connect,
        Call::Accept,
        Call::Sendto,
        Call::Recvfrom,
        Call::Shutdown,
        Call::Socketpair,
        Call::Sendmsg,
        Call::Recvmsg,
        Call::Bind,
        Call::Listen,
        Call::Getsockname,
        Call::Getpeername,
        Call::Setsockopt,
        Call::Getsockopt,
        Call::EpollCreate,
        Call::EpollWait,
        Call::EpollCtl,
        Call::EpollPwait,
        Call::Signalfd,
        Call::TimerfdCreate,
        Call::Eventfd,
        Call::TimerfdSettime,
        Call::TimerfdGettime,
        Call::Accept4,
        Call::Signalfd4,
        Call::Eventfd2,
        Call::EpollCreate1,
        Call::Rseq,
        Call::PidfdSendSignal,
        Call::PidfdOpen,
        Call::EpollPwait2,
    ];
    assert_eq!(placed, has_a_place);
}

/// Each number beside the `libc` crate's, for the CPU that this runs on.
#[cfg(target_os = "linux")]
#[test]
fn every_feature_has_linuxs_numbers() {
    macro_rules! theirs {
        ($($name:ident)+) => { [$((stringify!($name), $name),)+] };
    }
    use libc::*;
    let both = theirs! {
        SYS_socket SYS_connect SYS_accept SYS_sendto SYS_recvfrom SYS_sendmsg SYS_recvmsg SYS_shutdown SYS_bind
        SYS_listen SYS_getsockname SYS_getpeername SYS_socketpair SYS_setsockopt SYS_getsockopt SYS_accept4
        SYS_recvmmsg SYS_sendmmsg
        SYS_epoll_ctl SYS_epoll_pwait SYS_epoll_create1 SYS_epoll_pwait2
        SYS_timerfd_create SYS_timerfd_settime SYS_timerfd_gettime SYS_signalfd4 SYS_eventfd2
        SYS_pidfd_send_signal SYS_pidfd_open SYS_pidfd_getfd
        SYS_inotify_add_watch SYS_inotify_rm_watch SYS_inotify_init1
        SYS_flock SYS_name_to_handle_at SYS_open_by_handle_at
        SYS_ptrace SYS_process_vm_readv SYS_process_vm_writev SYS_seccomp
        SYS_io_uring_setup SYS_io_uring_enter SYS_io_uring_register
        SYS_shmget SYS_shmat SYS_shmctl SYS_shmdt SYS_semget SYS_semop SYS_semctl SYS_semtimedop
        SYS_msgget SYS_msgsnd SYS_msgrcv SYS_msgctl
        SYS_rseq
    };
    #[cfg(target_arch = "aarch64")]
    let more: [(&str, c_long); 0] = [];
    #[cfg(target_arch = "x86_64")]
    let more = theirs! {
        SYS_epoll_create SYS_epoll_wait SYS_signalfd SYS_eventfd SYS_inotify_init
    };
    let mut theirs: Vec<_> = both.into_iter().chain(more).collect();
    let calls = Feature::ALL.iter().flat_map(|one| one.entry().calls);
    let ours = calls.filter_map(|call| {
        let number = if cfg!(target_arch = "aarch64") {
            call.aarch64
        } else {
            Some(call.x86_64)
        };
        Some((format!("SYS_{}", call.name), i64::from(number?)))
    });
    let mut ours: Vec<_> = ours.collect();
    ours.sort();
    theirs.sort();
    let theirs: Vec<_> = theirs
        .into_iter()
        .map(|(name, n)| (name.to_owned(), n))
        .collect();
    assert_eq!(ours, theirs);
}
