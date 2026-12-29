//! The shared `Kick<T>` state, independent of any hypervisor.
use carrick_machine::{AlreadyListening, Kick};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    thread,
};

#[test]
fn kick_before_listen_is_kept_and_stop_clears_target() {
    let kick = Kick::<u64>::new();
    let calls = AtomicUsize::new(0);
    kick.send(|_| {
        calls.fetch_add(1, SeqCst);
    });
    assert_eq!(calls.load(SeqCst), 0);
    assert!(kick.wanted());
    assert!(!kick.wanted());

    kick.listen(0x42).unwrap();
    let mut got = None;
    // The CPU may come out and look before this has returned.
    kick.send(|target| {
        let why = "the CPU is out, and nobody had asked for that";
        assert!(kick.wanted(), "{why}");
        got = Some(target)
    });
    assert_eq!(got, Some(0x42));
    assert!(!kick.wanted());

    kick.stop_listening();
    kick.send(|_| {
        calls.fetch_add(1, SeqCst);
    });
    assert_eq!(calls.load(SeqCst), 0);
    assert!(kick.wanted());
}

#[test]
fn thread_exit_clears_target_even_without_stop_listening() {
    let kick = Arc::new(Kick::<u64>::new());
    let k = kick.clone();
    thread::spawn(move || {
        k.listen(0x99).unwrap();
    })
    .join()
    .unwrap();
    let mut called = false;
    kick.send(|_| called = true);
    assert!(!called, "exit guard must clear a leaked target");
    assert!(kick.wanted());
}

#[test]
fn send_waits_for_stop_and_never_interrupts_an_exited_target() {
    let kick = Arc::new(Kick::<u64>::new());
    let entered = Arc::new(AtomicBool::new(false));
    let exited = Arc::new(AtomicBool::new(false));
    let saw_exited = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(std::sync::Barrier::new(2));

    let (k, ent, e, bad, r) = (
        kick.clone(),
        entered.clone(),
        exited.clone(),
        saw_exited.clone(),
        ready.clone(),
    );
    let kicker = thread::spawn(move || {
        r.wait();
        let mut ran = false;
        k.send(|_| {
            ran = true;
            ent.store(true, SeqCst);
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2);
            while std::time::Instant::now() < deadline {
                if e.load(SeqCst) {
                    bad.store(true, SeqCst);
                    break;
                }
                std::hint::spin_loop();
            }
        });
        assert!(ran, "send never overlapped with listen");
    });
    let (k, ent, e, r) = (kick.clone(), entered.clone(), exited.clone(), ready.clone());
    thread::spawn(move || {
        k.listen(1).unwrap();
        r.wait();
        while !ent.load(SeqCst) {
            std::hint::spin_loop();
        }
        k.stop_listening();
        e.store(true, SeqCst);
    })
    .join()
    .unwrap();
    kicker.join().unwrap();
    assert!(!saw_exited.load(SeqCst), "send ran after stop_listening");
}

#[test]
fn listen_refuses_a_second_target_on_one_thread() {
    let first = Kick::<u64>::new();
    let second = Kick::<u64>::new();
    first.listen(1).unwrap();
    assert_eq!(second.listen(2), Err(AlreadyListening));
    let mut got = None;
    second.send(|target| got = Some(target));
    assert_eq!(got, None, "refused listen must not register a target");
    first.send(|target| got = Some(target));
    assert_eq!(got, Some(1));
    first.stop_listening();
    second.listen(2).unwrap();
    second.stop_listening();
}

#[test]
fn listen_refuses_a_second_thread_on_the_same_kick() {
    let kick = Arc::new(Kick::<u64>::new());
    kick.listen(1).unwrap();
    let other = kick.clone();
    let refused = thread::spawn(move || other.listen(2)).join().unwrap();
    assert_eq!(refused, Err(AlreadyListening));
    let mut got = None;
    kick.send(|target| got = Some(target));
    assert_eq!(got, Some(1), "refused second thread cleared first target");
    kick.stop_listening();
}

#[test]
fn panic_in_send_does_not_poison_kick() {
    let kick = Arc::new(Kick::<u64>::new());
    kick.listen(7).unwrap();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        kick.send(|_| panic!("adapter boom"));
    }));
    assert!(res.is_err());
    let mut got = None;
    kick.send(|target| got = Some(target));
    assert_eq!(got, Some(7));
    kick.stop_listening();
    let k = kick.clone();
    thread::spawn(move || {
        k.listen(9).unwrap();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            k.send(|_| panic!("adapter boom 2"));
        }));
    })
    .join()
    .unwrap();
    let mut got = None;
    kick.send(|target| got = Some(target));
    assert_eq!(got, None);
}

/// A CPU's thread wants to go while somebody makes it come out for a look. It has to wait, or the signal would hit a thread that is gone, or another
/// one with its number.
#[test]
fn a_thread_cannot_go_during_a_look() {
    const LONG: std::time::Duration = std::time::Duration::from_millis(200);
    let kick = Arc::new(Kick::<u64>::new());
    let (listens, has_begun) = std::sync::mpsc::channel();
    let (goes, may_go) = std::sync::mpsc::channel();
    let (gone, is_gone) = std::sync::mpsc::channel();
    let its = kick.clone();
    let cpu = thread::spawn(move || {
        its.listen(1).unwrap();
        listens.send(()).unwrap();
        may_go.recv().unwrap();
        its.stop_listening();
        // Whoever looked may be content with that already.
        let _ = gone.send(());
    });
    has_begun.recv().unwrap();
    let listened = kick.only_interrupt(|_| {
        goes.send(()).unwrap();
        let gone = is_gone.recv_timeout(LONG);
        assert!(gone.is_err(), "the thread went in the middle of a look");
    });
    assert!(listened);
    cpu.join().unwrap();
}

#[test]
fn a_look_kicks_nobody() {
    let kick = Kick::<u64>::new();
    assert!(!kick.only_interrupt(|_| unreachable!("nobody listens")));
    kick.listen(0x42).unwrap();
    let mut got = None;
    assert!(kick.only_interrupt(|target| got = Some(target)));
    assert_eq!(got, Some(0x42));
    assert!(!kick.wanted(), "the CPU would stop for good");
}
