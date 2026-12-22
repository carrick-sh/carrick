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
    kick.send(|target| got = Some(target));
    assert_eq!(got, Some(0x42));
    assert!(kick.wanted());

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
    for _ in 0..200 {
        let kick = Arc::new(Kick::<u64>::new());
        let exited = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let saw_exited = Arc::new(AtomicBool::new(false));

        let (k, e, s, bad) = (
            kick.clone(),
            exited.clone(),
            stop.clone(),
            saw_exited.clone(),
        );
        let kicker = thread::spawn(move || {
            while !s.load(SeqCst) {
                k.send(|_| {
                    if e.load(SeqCst) {
                        bad.store(true, SeqCst);
                    }
                });
            }
        });
        let (k, e) = (kick.clone(), exited.clone());
        thread::spawn(move || {
            k.listen(1).unwrap();
            k.stop_listening();
            e.store(true, SeqCst);
        })
        .join()
        .unwrap();
        stop.store(true, SeqCst);
        kicker.join().unwrap();
        assert!(!saw_exited.load(SeqCst), "send ran after stop_listening");
    }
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
