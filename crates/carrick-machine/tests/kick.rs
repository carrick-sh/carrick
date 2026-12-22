//! The shared `Kick<T>` state, independent of any hypervisor.
use carrick_machine::Kick;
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

    kick.listen(0x42);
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
        k.listen(0x99);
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
            k.listen(1);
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
