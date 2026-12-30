//! What futex(2) doesn't do yet, and what nobody can ask real Linux about. The programs in the ladder have the rest: `futex`, `futex_wake`
//! and `futex_requeue`.
extern crate std;

use super::*;
use crate::calls::{DATA, ENDED, boot_on, call, ends, no, program};
use carrick_ladder::{
    alone::alone,
    hosted::{launch_linux, stop},
};
use carrick_linux_abi::{FromArg, x86_64::*};
use carrick_sync::Alerts;
use carrick_wire::{Count, bytes_of};
use core::iter;
use std::{vec, vec::Vec};

/// Somebody else adds 1 just between the look and the change. Then nobody has changed anything here, and the second try finds the new number.
#[test]
fn no_change_is_lost() {
    /// `FUTEX_OP_ADD`, and 16.
    const ADD: u64 = 1 << 28 | 16 << 12;
    let change = FutexChange::from_arg(ADD).expect("Linux has it");
    let (mut number, mut others) = (5, 1);
    let mut cpu = |op| {
        let was = number;
        match op {
            UserOp::Load => {
                number += others;
                others = 0
            }
            UserOp::CompareAndSwap { old, new } if old == number => number = new,
            UserOp::CompareAndSwap { .. } => {}
        }
        Ok(was)
    };
    let first = in_one_step(change, &mut cpu);
    assert_eq!(first, Ok(None), "somebody else was faster");
    assert_eq!(in_one_step(change, &mut cpu), Ok(Some(FutexNumber(6))));
    assert_eq!(number, 5 + 1 + 16);
}

/// The core's table knows no bits. It asks [`Bits`], and so whoever sleeps with others than a wake names is passed.
#[test]
fn the_table_asks_the_bits() {
    let bits = |raw| Bits(FutexBits::from_arg(raw).expect("not 0"));
    assert!(!bits(1).meets(bits(6)), "they have no bit together");
    assert!(bits(3).meets(bits(6)), "they have one together");
    assert!(Bits::ALL.meets(bits(1 << 31)) && bits(1 << 31).meets(Bits::ALL));
}

/// The operations for a lock that knows its owner, and two newer calls that wait for a number too. Nobody has written those, so a program
/// hears ENOSYS, and each one is counted.
/// No mistake: checks that each unwritten futex operation and newer futex syscall answers ENOSYS and is counted.
#[test]
fn what_nobody_has_written_is_counted() {
    alone("futex::tests::what_nobody_has_written_is_counted", || {
        const NUMBER: u32 = 7;
        /// The number has 32 bits, for the newer calls.
        const SIZE: u32 = 2;
        const FUTEX_WAITV: u32 = 449;
        const FUTEX_WAIT: u32 = 455;
        let mut host = boot_on(1);
        let owners = [6, 7, 8, 11, 12, 13];
        // Each also with `FUTEX_PRIVATE_FLAG`, and with `FUTEX_CLOCK_REALTIME`.
        let owners = owners.map(|one| [one, 128 | one, 256 | one]);
        let steps: Vec<_> = (owners.iter().flatten())
            .map(|one| call(SYS_FUTEX, [DATA, *one, NUMBER]))
            .chain([
                call(FUTEX_WAITV, [DATA + 8, 1, 0, 0]),
                call(FUTEX_WAIT, [DATA, NUMBER, u32::MAX, SIZE]),
            ])
            .collect();
        // The number, and for `futex_waitv` what it expects, where, and its size.
        let data = [NUMBER, 0, NUMBER, 0, DATA, 0, SIZE, 0];
        let program = program(&steps, bytes_of(&data));
        let ended = ends(&mut host, 1, |host| {
            launch_linux(host, 1, [0, 1, 0], &program)
        });
        let refused = iter::repeat_n(no(Errno::ENOSYS), steps.len());
        assert_eq!(ended, Ok((vec![], refused.collect(), ENDED)));
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, steps.len() as u64, "each one is counted");
        stop(host)
    })
}

/// A key of the kernel's page also has its container.
#[test]
fn a_kernel_page_key_has_its_container() {
    use carrick_arch::{Frame, PAGE, Rights};
    use carrick_kernel::{
        AllIdle, Ask, Finding, LastOut, Launch, Named, Personality, ProcessRole, Real, Roles,
        StallReport, ThreadRole, Trouble, run,
    };
    use carrick_ladder::{
        fake_cpu::FakeCpu,
        hosted::{Slow, boot_with, launch_as},
    };
    use carrick_mem::{Bytes, Pool, Pooled, Ref, as_dyn};
    use carrick_sync::{Alerts, Drain};
    use carrick_wire::{End, PersonalityName, StartError};
    use std::sync::Mutex;

    type S = Real<FakeCpu>;
    static SEEN: Mutex<Vec<(ContainerNr, SpaceNr)>> = Mutex::new(Vec::new());

    const PROBE: PersonalityName = PersonalityName::of(b"kkey");
    struct Probe {
        processes: Pool<Proc>,
        threads: Pool<Thr>,
    }
    struct Proc;
    struct Thr;
    impl Pooled for Proc {
        fn last(&mut self, _: &mut At<'_, Drain>) {}
    }
    impl Pooled for Thr {
        fn last(&mut self, _: &mut At<'_, Drain>) {}
    }
    impl ProcessRole<S> for Proc {
        fn ending(&self, _: &mut LastOut<'_, S>, _: End) {}
        fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
        fn oom_weight(&self) -> u8 {
            0
        }
        fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
            Ok(())
        }
        fn describe(&self, _: &mut StallReport) {}
    }
    impl ThreadRole<S> for Thr {
        fn load(&self, cx: &mut Cx<'_, S>, _: &Bytes<S>) -> Result<(), StartError> {
            SEEN.lock()
                .expect("lock")
                .push((cx.process().container().number(), cx.space.number()));
            Err(StartError::BadProgram)
        }
        fn syscall(&self, _: &mut Cx<'_, S>, _: u16) {}
        fn trouble(&self, _: &mut Cx<'_, S>, _: Trouble) {}
        fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {}
        fn ending(&self, _: &mut carrick_kernel::Exiting<'_, S>) {}
    }
    impl Named for Probe {
        const NAME: PersonalityName = PROBE;
    }
    impl Personality<S> for Probe {
        fn admit(
            &'static self,
            at: &mut At<'_, Top>,
            _: &Launch<S>,
        ) -> Result<Roles<S>, StartError> {
            let process = Ref::new(at, &self.processes, Proc)?;
            let thread = Ref::new(at, &self.threads, Thr)?;
            Ok(Roles {
                process: as_dyn!(process, dyn ProcessRole<S>),
                thread: as_dyn!(thread, dyn ThreadRole<S>),
            })
        }
        fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
            Ok(())
        }
    }

    alone("futex::tests::a_kernel_page_key_has_its_container", || {
        let mut host = boot_with(1, 32 << 20, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| {
                kinds.add(
                    at,
                    Probe {
                        processes: Pool::new::<S>(),
                        threads: Pool::new::<S>(),
                    },
                )
            })
        });
        let mut slow = Slow::new(PAGE);
        for job in [1, 2] {
            launch_as(&mut host, PROBE, job, [0; 3], &[]);
            slow.serve(&mut host, |_, _| ());
        }
        let got = SEEN.lock().expect("lock");
        assert_eq!(got.len(), 2, "both containers ran");
        let (c1, s1) = got[0];
        let (c2, _) = got[1];
        assert_ne!(c1, c2, "two containers");
        let va = UserVa::new(0x1000_0000).expect("user va");
        let whose = Whose::Shared(ObjectPlace::kernel_page(Frame(1)));
        let rights = Rights {
            write: false,
            execute: true,
        };
        let k1 = Key::from_whose(c1, s1, va, whose, rights).expect("key 1");
        let k2 = Key::from_whose(c2, s1, va, whose, rights).expect("key 2");
        assert_ne!(k1, k2, "a key of the kernel's page also has its container");
        drop(got);
        stop(host)
    })
}

/// Whoever sleeps at a number and has nothing to finish pays for that with one look. `a_reader_with_nothing_to_finish_looks_once` is the same for
/// a pipe.
///
/// No mistake: `EverySleepGoesThroughTheDoor` belongs to `carrick-sync`, which may not name the Linux part. Its witness is that other test, and
/// this one notices it too.
#[test]
fn a_futex_wait_looks_once() {
    use carrick_kernel::Secret;
    use carrick_ladder::{
        barrier::Barrier,
        fake_cpu::{Fake, Setup},
        one_each::{NOTHING_TO_FINISH, Place, own_errands},
    };
    use std::{boxed::Box, thread::yield_now};

    alone("futex::tests::a_futex_wait_looks_once", || {
        let gates: Vec<_> = iter::repeat_with(SleepGate::empty).take(GATES).collect();
        let table = Sleepers::new(Secret::new([1, 2]), Box::leak(gates.into()));
        let futexes: Futexes<Fake> = Futexes(table);
        let sleeps = Barrier::new();
        let meet = || {
            let waits = || {
                yield_now();
                true
            };
            assert!(sleeps.come(2, waits))
        };
        let setup = Setup {
            cpus: 2,
            ram: 8 << 20,
            drain: own_errands,
        };
        Fake::run(setup, |cpu, at, me| {
            let key = Key::Shared(ObjectPlace::kernel_page(carrick_arch::Frame(1)));
            if cpu.0 == 1 {
                meet();
                return futexes.wakes_one(at, me, key);
            }
            let whom = Whom {
                key,
                mark: Bits::ALL,
            };
            let until = Until {
                deadline: None,
                accept: Alerts::NONE,
            };
            let ended = Fake::during(Place::FallsAsleep, meet, || {
                let look = || Ok::<_, core::convert::Infallible>(());
                futexes.0.sleep(at, me, whom, until, look)
            });
            assert!(matches!(ended, Ok(Ok(()))), "somebody has woken it");
            assert_eq!(Fake::before_it_left(), NOTHING_TO_FINISH)
        });
    })
}
