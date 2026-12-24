//! Threads that make small calls as fast as they can, while signals keep coming in: SIGURG from another thread with
//! `tgkill`, as Go does to interrupt its threads, and SIGALRM from a timer every millisecond. No call gives a wrong
//! answer, and no thread is lost.
//!
//! In the old carrick, a signal could come while a thread was in the code that makes the call for it. Then the thread went
//! on at the wrong place, and died of SIGSEGV.
//!
//! It goes on until each thread has made 1000 rounds and there were enough signals of each kind.

use conformance_probes::report;
use slice5::{alarm_every_ms, first, install_handler};
use std::{
    sync::{
        Barrier,
        atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering::SeqCst},
    },
    thread,
    time::Duration,
};

#[path = "../slice5/mod.rs"]
mod slice5;

const WORKERS: usize = 4;
const ROUNDS: u64 = 1000;
const SIGNALS: u64 = 200;
static STOP: AtomicBool = AtomicBool::new(false);
static URGENT: AtomicU64 = AtomicU64::new(0);
static ALARMS: AtomicU64 = AtomicU64::new(0);

extern "C" fn count(signal: i32) {
    let counter = if signal == libc::SIGURG {
        &URGENT
    } else {
        &ALARMS
    };
    counter.fetch_add(1, SeqCst);
}

fn main() {
    first::tgkill();
    let process = unsafe { libc::getpid() };
    for signal in [libc::SIGURG, libc::SIGALRM] {
        assert!(unsafe { install_handler(signal, count, libc::SA_RESTART) });
    }
    let tids = [const { AtomicI32::new(0) }; WORKERS];
    let rounds = [const { AtomicU64::new(0) }; WORKERS];
    let ready = Barrier::new(WORKERS + 1);
    let wrong = AtomicU64::new(0);
    thread::scope(|scope| {
        for (tid, rounds) in tids.iter().zip(&rounds) {
            let (ready, wrong) = (&ready, &wrong);
            scope.spawn(move || unsafe {
                tid.store(libc::gettid(), SeqCst);
                ready.wait();
                while !STOP.load(SeqCst) {
                    let mut right = libc::getpid() == process;
                    right &= libc::sched_yield() == 0;
                    let file = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                    right &= file >= 0 && libc::close(file) == 0;
                    wrong.fetch_add(u64::from(!right), SeqCst);
                    rounds.fetch_add(1, SeqCst);
                }
            });
        }
        ready.wait();
        unsafe { alarm_every_ms(1) };
        let mut failed_kills = 0;
        while rounds.iter().any(|rounds| rounds.load(SeqCst) < ROUNDS)
            || [&URGENT, &ALARMS]
                .iter()
                .any(|counter| counter.load(SeqCst) < SIGNALS)
        {
            for tid in &tids {
                let tid = tid.load(SeqCst);
                let rc = unsafe { libc::syscall(libc::SYS_tgkill, process, tid, libc::SIGURG) };
                failed_kills += u64::from(rc != 0);
                thread::sleep(Duration::from_micros(200));
            }
        }
        STOP.store(true, SeqCst);
        report!(failed_kills = failed_kills);
    });
    report!(wrong_answers = wrong.load(SeqCst), all_threads_ended = true);
}
