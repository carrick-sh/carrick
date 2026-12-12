#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::collections::{BTreeSet, VecDeque};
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

/// Model: two tasks share one reusable seat. Task A's operation blocks
/// (hand-off), its holder releases it later; task B runs to its terminal.
/// Every interleaving of the scheduler's choices is explored. Properties:
/// the seat is free (idle) while A's operation waits; each hand-off and
/// terminal receipt is published exactly once; and under fair scheduling
/// with the holder's eventual release, both tasks finish.
#[test]
fn seat_model_two_tasks_one_seat_releases_capacity_and_progresses() {
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
    enum Task {
        Ready,
        Running,
        HandingOff,
        Parked,
        Released,
        Done,
    }
    #[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
    struct State {
        seat: SeatPhase,
        on_seat: Option<usize>,
        tasks: [Task; 2],
        /// Task A blocks once; then it runs to its terminal.
        a_blocked_once: bool,
        published: [u8; 2],
        handoffs: u8,
    }
    fn apply(state: &State, input: SeatInput) -> Option<State> {
        let (seat, action) = step(state.seat, input).ok()?;
        let mut next = state.clone();
        next.seat = seat;
        match action {
            SeatAction::PublishHandOff => {
                let task = next.on_seat?;
                next.tasks[task] = Task::HandingOff;
                next.handoffs += 1;
            }
            SeatAction::PublishTerminal => {
                let task = next.on_seat?;
                next.tasks[task] = Task::Done;
                next.published[task] += 1;
            }
            SeatAction::ReturnToPool => {
                // The hand-off is published to its owner as the seat
                // releases: only then is the operation parked.
                let task = next.on_seat.take()?;
                if next.tasks[task] == Task::HandingOff {
                    next.tasks[task] = Task::Parked;
                }
            }
            _ => {}
        }
        Some(next)
    }
    fn successors(state: &State) -> Vec<State> {
        let mut out = Vec::new();
        // The holder releases A's parked operation at any time.
        if state.tasks[0] == Task::Parked {
            let mut next = state.clone();
            next.tasks[0] = Task::Released;
            out.push(next);
        }
        match state.seat {
            SeatPhase::Unclaimed => out.extend(apply(state, SeatInput::Claim)),
            SeatPhase::Idle(IdleArm::Unarmed) => {
                for task in 0..2 {
                    if matches!(state.tasks[task], Task::Ready | Task::Released) {
                        if let Some(mut next) = apply(state, SeatInput::Grant) {
                            next.on_seat = Some(task);
                            next.tasks[task] = Task::Running;
                            out.push(next);
                        }
                    }
                }
            }
            SeatPhase::Loading => out.extend(apply(state, SeatInput::LoadComplete)),
            SeatPhase::Loaded => out.extend(apply(state, SeatInput::ArmLoaded)),
            SeatPhase::Armed => out.extend(apply(state, SeatInput::Run)),
            SeatPhase::Stopped => {
                let settle = if state.on_seat == Some(0) && !state.a_blocked_once {
                    StopSettlement::HandOff
                } else {
                    StopSettlement::Terminal
                };
                if let Some(mut next) = apply(state, SeatInput::Settle(settle)) {
                    if settle == StopSettlement::HandOff {
                        next.a_blocked_once = true;
                    }
                    out.push(next);
                }
            }
            SeatPhase::Releasing => out.extend(apply(state, SeatInput::Published)),
            _ => {}
        }
        out
    }
    let start = State {
        seat: SeatPhase::Unclaimed,
        on_seat: None,
        tasks: [Task::Ready; 2],
        a_blocked_once: false,
        published: [0; 2],
        handoffs: 0,
    };
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::from([start]);
    let mut terminals = 0;
    while let Some(state) = queue.pop_front() {
        if !seen.insert(state.clone()) {
            continue;
        }
        // Capacity: while A's operation waits, the seat holds no task of A.
        if state.tasks[0] == Task::Parked {
            assert_ne!(state.on_seat, Some(0), "{state:?}");
        }
        assert!(state.published.iter().all(|count| *count <= 1), "{state:?}");
        assert!(state.handoffs <= 1, "{state:?}");
        let next = successors(&state);
        if next.is_empty() {
            // Progress: the only end is both tasks done, each receipt once.
            assert_eq!(state.tasks, [Task::Done; 2], "stuck: {state:?}");
            assert_eq!(state.published, [1, 1]);
            assert_eq!(state.handoffs, 1);
            assert_eq!(state.seat, SeatPhase::Idle(IdleArm::Unarmed));
            terminals += 1;
        }
        queue.extend(next);
    }
    assert!(terminals > 0);
    // B can use the seat while A is parked: some reachable state has B
    // loaded and A parked.
    assert!(
        seen.iter()
            .any(|state| state.tasks[0] == Task::Parked && state.on_seat == Some(1))
    );
}
