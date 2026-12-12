#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::collections::BTreeSet;
use std::vec::Vec;

const SETTLEMENTS: [IdleSettlement; 3] = [
    IdleSettlement::SettledSlot,
    IdleSettlement::ServiceReceipt,
    IdleSettlement::RootExitReceipt,
];

fn phases() -> Vec<SeatPhase> {
    use SeatPhase as P;
    std::vec![
        P::Unclaimed,
        P::Idle(IdleArm::Unarmed),
        P::Idle(IdleArm::Armed),
        P::IdleInGuest,
        P::IdleSettling,
        P::Loading,
        P::Loaded,
        P::Armed,
        P::Stopped,
        P::Releasing,
        P::Dead,
    ]
}

fn inputs() -> Vec<SeatInput> {
    use SeatInput as I;
    let mut inputs = std::vec![
        I::Claim,
        I::ArmIdle,
        I::DisarmIdle,
        I::EnterIdle,
        I::IdleStop,
        I::Grant,
        I::LoadComplete,
        I::Ingress,
        I::ArmLoaded,
        I::RefuseEntry,
        I::Run,
        I::Settle(StopSettlement::HandOff),
        I::Settle(StopSettlement::Terminal),
        I::Settle(StopSettlement::ResumeSameSeat {
            owed_resched: false
        }),
        I::Settle(StopSettlement::ResumeSameSeat { owed_resched: true }),
        I::Published,
        I::BrokenInvariant,
    ];
    inputs.extend(SETTLEMENTS.map(I::SettleIdle));
    inputs
}

/// Every accepted (phase, input) pair, exactly: a deleted arm or an added
/// one changes this table.
#[test]
fn seat_accepts_exactly_the_designed_transitions() {
    use SeatAction as A;
    use SeatInput as I;
    use SeatPhase as P;
    let mut expected = std::vec![
        (P::Unclaimed, I::Claim, P::Idle(IdleArm::Unarmed), A::None),
        (
            P::Idle(IdleArm::Unarmed),
            I::ArmIdle,
            P::Idle(IdleArm::Armed),
            A::ProbeRunnable
        ),
        (
            P::Idle(IdleArm::Armed),
            I::DisarmIdle,
            P::Idle(IdleArm::Unarmed),
            A::None
        ),
        (
            P::Idle(IdleArm::Armed),
            I::EnterIdle,
            P::IdleInGuest,
            A::EnterGuest
        ),
        (P::IdleInGuest, I::IdleStop, P::IdleSettling, A::None),
        (P::Idle(IdleArm::Unarmed), I::Grant, P::Loading, A::LoadTask),
        (P::Loading, I::LoadComplete, P::Loaded, A::None),
        (P::Loaded, I::Ingress, P::Loaded, A::None),
        (P::Loaded, I::ArmLoaded, P::Armed, A::ProbeRunnable),
        (P::Armed, I::RefuseEntry, P::Loaded, A::None),
        (P::Armed, I::Run, P::Stopped, A::EnterGuest),
        (
            P::Stopped,
            I::Settle(StopSettlement::HandOff),
            P::Releasing,
            A::PublishHandOff
        ),
        (
            P::Stopped,
            I::Settle(StopSettlement::Terminal),
            P::Releasing,
            A::PublishTerminal
        ),
        (
            P::Releasing,
            I::Published,
            P::Idle(IdleArm::Unarmed),
            A::ReturnToPool
        ),
    ];
    for owed_resched in [false, true] {
        expected.push((
            P::Stopped,
            I::Settle(StopSettlement::ResumeSameSeat { owed_resched }),
            P::Loaded,
            A::Resume { owed_resched },
        ));
    }
    for settlement in SETTLEMENTS {
        expected.push((
            P::IdleSettling,
            I::SettleIdle(settlement),
            P::Idle(IdleArm::Unarmed),
            A::ApplyIdleSettlement(settlement),
        ));
    }
    for phase in phases() {
        if phase != P::Dead {
            expected.push((phase, I::BrokenInvariant, P::Dead, A::Retire));
        }
    }
    let mut accepted = Vec::new();
    for phase in phases() {
        for input in inputs() {
            match step(phase, input) {
                Ok((next, action)) => accepted.push((phase, input, next, action)),
                Err(kind) => {
                    assert_eq!(kind.domain, SEAT_INVARIANT_DOMAIN);
                    let want = if phase == P::Dead {
                        SEAT_DEAD
                    } else if (phase, input) == (P::Idle(IdleArm::Armed), I::Grant) {
                        SEAT_GRANT_WHILE_ARMED
                    } else {
                        SEAT_INPUT_OUT_OF_PHASE
                    };
                    assert_eq!(kind, want, "{phase:?} {input:?}");
                }
            }
        }
    }
    let key = |row: &(SeatPhase, SeatInput, SeatPhase, SeatAction)| std::format!("{row:?}");
    let accepted: BTreeSet<_> = accepted.iter().map(key).collect();
    let expected: BTreeSet<_> = expected.iter().map(key).collect();
    assert_eq!(accepted, expected);
}

/// The negative controls: a grant to an armed idle seat, any input to a
/// dead seat, and an entry from a seat with no armed task are refused, and
/// the refusal returns no phase (the caller's phase is unchanged).
#[test]
fn seat_refuses_out_of_phase_inputs_typed() {
    assert_ne!(SEAT_GRANT_WHILE_ARMED, SEAT_INPUT_OUT_OF_PHASE);
    assert_ne!(SEAT_DEAD, SEAT_INPUT_OUT_OF_PHASE);
    assert_ne!(SEAT_DEAD, SEAT_GRANT_WHILE_ARMED);
    assert_eq!(
        step(SeatPhase::Idle(IdleArm::Armed), SeatInput::Grant),
        Err(SEAT_GRANT_WHILE_ARMED)
    );
    assert_eq!(step(SeatPhase::Dead, SeatInput::Claim), Err(SEAT_DEAD));
    assert_eq!(
        step(SeatPhase::Dead, SeatInput::BrokenInvariant),
        Err(SEAT_DEAD)
    );
    assert_eq!(
        step(SeatPhase::Loaded, SeatInput::Run),
        Err(SEAT_INPUT_OUT_OF_PHASE)
    );
    assert_eq!(
        step(SeatPhase::IdleSettling, SeatInput::Grant),
        Err(SEAT_INPUT_OUT_OF_PHASE)
    );
    assert_eq!(
        step(SeatPhase::Releasing, SeatInput::Grant),
        Err(SEAT_INPUT_OUT_OF_PHASE)
    );
}

#[cfg(feature = "loom")]
mod loom_models {
    use super::*;
    use loom::sync::{Arc, Mutex, mpsc};
    use loom::thread;

    fn start_task(seat: &mut SeatPhase) {
        for input in [
            SeatInput::Grant,
            SeatInput::LoadComplete,
            SeatInput::ArmLoaded,
        ] {
            *seat = step(*seat, input).unwrap().0;
        }
        let (stopped, action) = step(*seat, SeatInput::Run).unwrap();
        assert_eq!(action, SeatAction::EnterGuest);
        *seat = stopped;
    }

    fn settle(seat: &mut SeatPhase, settlement: StopSettlement, action: SeatAction) {
        let (releasing, published) = step(*seat, SeatInput::Settle(settlement)).unwrap();
        assert_eq!(published, action);
        *seat = releasing;
    }

    fn return_seat(seat: &mut SeatPhase) {
        let (idle, action) = step(*seat, SeatInput::Published).unwrap();
        assert_eq!(action, SeatAction::ReturnToPool);
        *seat = idle;
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct ReleaseGeneration(u64);

    struct ReleaseSource {
        generation: ReleaseGeneration,
        waiter: Option<mpsc::Sender<ReleaseGeneration>>,
    }

    impl ReleaseSource {
        fn enrol(&mut self, observed: ReleaseGeneration) -> mpsc::Receiver<ReleaseGeneration> {
            assert_eq!(observed, self.generation);
            let (send, receive) = mpsc::channel();
            assert!(self.waiter.replace(send).is_none());
            receive
        }

        fn release(mut self) {
            self.generation = ReleaseGeneration(self.generation.0 + 1);
            if let Some(waiter) = self.waiter.take() {
                waiter.send(self.generation).unwrap();
            }
        }
    }

    struct ParkedOperation {
        expected: ReleaseGeneration,
        ready: bool,
    }

    impl ParkedOperation {
        fn notify(&mut self, generation: ReleaseGeneration) {
            if generation == self.expected {
                self.ready = true;
            }
        }
    }

    #[test]
    fn seat_model_two_tasks_one_seat_releases_capacity_and_progresses() {
        loom::model(|| {
            let mut seat = step(SeatPhase::Unclaimed, SeatInput::Claim).unwrap().0;
            let mut holder = ReleaseSource {
                generation: ReleaseGeneration(7),
                waiter: None,
            };
            start_task(&mut seat);
            settle(
                &mut seat,
                StopSettlement::HandOff,
                SeatAction::PublishHandOff,
            );
            let inbox = holder.enrol(holder.generation);
            let mut parked = ParkedOperation {
                expected: ReleaseGeneration(8),
                ready: false,
            };
            return_seat(&mut seat);

            parked.notify(ReleaseGeneration(7));
            assert!(!parked.ready, "a stale notice cannot make A runnable");
            let release = thread::spawn(move || holder.release());

            // B takes the only seat while A still waits for the enrolled notice.
            start_task(&mut seat);
            assert!(!parked.ready);
            settle(
                &mut seat,
                StopSettlement::Terminal,
                SeatAction::PublishTerminal,
            );
            return_seat(&mut seat);

            release.join().unwrap();
            let notice = inbox
                .try_recv()
                .expect("the holder must notify the enrolled operation");
            parked.notify(notice);
            assert!(parked.ready, "A must rerun on its holder's release");
            start_task(&mut seat);
            settle(
                &mut seat,
                StopSettlement::Terminal,
                SeatAction::PublishTerminal,
            );
            return_seat(&mut seat);
        });
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct TerminalReceipt(u64);

    #[derive(Debug, Eq, PartialEq)]
    enum ReceiptSlot {
        Empty,
        Published(TerminalReceipt),
        Consumed,
    }

    impl ReceiptSlot {
        fn publish(&mut self, receipt: TerminalReceipt) {
            assert_eq!(*self, Self::Empty);
            *self = Self::Published(receipt);
        }

        fn consume(&mut self) -> Option<TerminalReceipt> {
            match *self {
                Self::Published(receipt) => {
                    *self = Self::Consumed;
                    Some(receipt)
                }
                Self::Empty | Self::Consumed => None,
            }
        }
    }

    #[test]
    fn seat_model_terminal_receipt_has_one_consumer() {
        loom::model(|| {
            let mut seat = step(SeatPhase::Unclaimed, SeatInput::Claim).unwrap().0;
            start_task(&mut seat);
            let slot = Arc::new(Mutex::new(ReceiptSlot::Empty));
            let reader_slot = Arc::clone(&slot);
            let reader = thread::spawn(move || reader_slot.lock().unwrap().consume());

            let expected = TerminalReceipt(0x8000_0000_0000_0007);
            settle(
                &mut seat,
                StopSettlement::Terminal,
                SeatAction::PublishTerminal,
            );
            slot.lock().unwrap().publish(expected);
            return_seat(&mut seat);
            let local = slot.lock().unwrap().consume();
            let remote = reader.join().unwrap();

            assert!(
                (local, remote) == (Some(expected), None)
                    || (local, remote) == (None, Some(expected)),
                "exactly one reader must consume the published receipt: {local:?}, {remote:?}"
            );
            assert_eq!(*slot.lock().unwrap(), ReceiptSlot::Consumed);
        });
    }
}

/// #3958 interim (deleted at L4): a ring-owned leader that is its slot's
/// loaded home vacates that home; a switched-in leader takes an ordinary
/// current release. The release itself is witnessed in `carrick-core`'s
/// `entry` tests and the x86 CLI witnesses.
#[test]
fn ring_leader_home_retirement_vacates_only_a_loaded_home() {
    assert_eq!(RingLeaderHome::retire(true), RingLeaderHome::Vacate);
    assert!(RingLeaderHome::retire(true).vacates_home());
    assert_eq!(RingLeaderHome::retire(false), RingLeaderHome::Switched);
    assert!(!RingLeaderHome::retire(false).vacates_home());
}
