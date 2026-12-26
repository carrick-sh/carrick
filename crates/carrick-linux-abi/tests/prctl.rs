//! What a thread says about itself with prctl(2).
use carrick_linux_abi::{
    Ambient, Answer, AtItsParentsEnd, BrokenMemory, Capabilities, Capability, Dumpable, FromAnyArg,
    FromArg, HugePages, InAnInt, IsIn, ItsMemory, Itself, KeepsRights, MceKill, NewCode, NoWayBack,
    Orphans, Prctl, Signal, TimerSlack,
};
use carrick_wire::{Cursor, bytes_of};

/// Each says that it's one of these numbers, and nothing else is one. The upper half counts.
fn only<T: FromArg>(what: &str, these: &[u64]) {
    let upper = [1 << 32, 1 << 32 | 1, u64::MAX];
    for number in (0..100).chain(upper) {
        let is_one = T::from_arg(number).is_some();
        assert_eq!(is_one, these.contains(&number), "{what} {number:#x}");
    }
}

#[test]
fn an_operation_takes_only_its_numbers() {
    only::<KeepsRights>("whether it keeps its rights", &[0, 1]);
    only::<MceKill>("what PR_MCE_KILL does", &[0, 1]);
    only::<BrokenMemory>("when it hears of broken memory", &[0, 1, 2]);
    only::<Ambient>("what PR_CAP_AMBIENT does", &[1, 2, 3, 4]);
    let capabilities: Vec<_> = (0..=40).collect();
    only::<Capability>("a capability", &capabilities);
    let signals: Vec<_> = (0..=64).collect();
    only::<AtItsParentsEnd>("a signal at its parent's end", &signals);
    only::<NewCode>("whether it gets new code", &[0, 1, 3]);
    // For these any number is a yes, if it isn't 0.
    for number in [1, 5, 1 << 32, u64::MAX] {
        assert_eq!(Orphans::from_any_arg(number), Orphans::ComeHere);
        assert_eq!(HugePages::from_any_arg(number), HugePages::Never);
    }
    assert_eq!(Orphans::from_any_arg(0), Orphans::GoOn);
    assert_eq!(HugePages::from_any_arg(0), HugePages::MayBe);
}

/// Linux 6.12 on x86-64 was asked: `itself` in `carrick-ladder/programs` does so again.
#[test]
fn a_child_and_the_next_program_have_most_of_it() {
    let late = |itself: Itself| Answer::from(itself.late()).register();
    let slack = TimerSlack::from_any_arg;
    assert_eq!(late(Itself::FIRST), 50_000);

    let signal = AtItsParentsEnd(Some(Signal::SIGTERM));
    let mut says = Itself::FIRST;
    says.at_its_parents_end = signal;
    says.orphans = Orphans::ComeHere;
    says.keeps_rights = KeepsRights::Yes;
    says.broken_memory = BrokenMemory::Early;
    says.may_be_late(slack(12_345));

    let child = says.for_a_child();
    assert_eq!(
        child.at_its_parents_end,
        AtItsParentsEnd(None),
        "a child's signal"
    );
    assert_eq!(child.orphans, Orphans::GoOn, "a child's orphans");
    assert_eq!(child.keeps_rights, KeepsRights::Yes);
    assert_eq!(child.broken_memory, BrokenMemory::Early);
    assert_eq!(late(child), 12_345, "a child's timers");

    // What the next program has of the parent's.
    let mut without = says;
    without.keeps_rights = KeepsRights::No;
    let next = says.for_another_program();
    assert_eq!(next, without, "what the next program has");

    // The way back is to what each of them began with.
    for (who, mut its, began) in [("itself", says, 50_000), ("a child", child, 12_345)] {
        its.may_be_late(slack(1));
        assert_eq!(late(its), 1, "{who}");
        its.may_be_late(slack(0));
        assert_eq!(late(its), began, "{who} goes back");
        let mut next = its.for_another_program();
        next.may_be_late(slack(7));
        next.may_be_late(slack(0));
        assert_eq!(late(next), began, "{who} as another program goes back");
    }
}

/// What is said about a memory stays in a copy of it. The next program's may leave a core file again.
#[test]
fn a_copied_memory_says_the_same() {
    let mut says = ItsMemory::FIRST;
    says.dumpable = Dumpable::No;
    says.huge_pages = HugePages::Never;
    assert_eq!(says.copied(), says, "a child with a copy");
    let next = says.for_another_program();
    says.dumpable = Dumpable::Yes;
    assert_eq!(next, says, "the next program's memory");
}

/// PR_SET_MDWE(2const). There is no way back. If a process has asked for its own memory only, its children are free of it, and so is the
/// next program.
#[test]
fn whoever_gets_no_new_code_gets_none_any_more() {
    const ALL: [NewCode; 3] = [NewCode::May, NewCode::Never, NewCode::NeverHere];
    for first in ALL {
        for then in ALL {
            let mut its = ItsMemory::FIRST;
            assert_eq!(its.new_code(), NewCode::May);
            its.may_get_code(first).expect("it has said nothing yet");
            let free = first == NewCode::May || first == then;
            let want = if free { Ok(()) } else { Err(NoWayBack) };
            let what = std::format!("{first:?}, and then {then:?}");
            assert_eq!(its.may_get_code(then), want, "{what}");
            let now = if free { then } else { first };
            assert_eq!(its.new_code(), now, "{what}");
            let in_new_memory = match now {
                NewCode::NeverHere => NewCode::May,
                its @ (NewCode::May | NewCode::Never) => its,
            };
            let next = its.for_another_program().new_code();
            assert_eq!(next, in_new_memory, "the next program, {what}");
            let child = its.copied().new_code();
            assert_eq!(child, in_new_memory, "a child, {what}");
        }
    }
}

/// As `/proc/self/status` shows them for it in a container of Docker's.
#[test]
fn root_has_dockers_capabilities() {
    let its = Capabilities::OF_A_CONTAINER;
    let has = |number| {
        let one = Capability::from_arg(number).expect("there are 41");
        u64::from(its.has(one) == IsIn::Yes) << number
    };
    let all: u64 = (0..=40).map(has).sum();
    assert_eq!(all, 0xa804_25fb, "{all:#x}");
    assert_eq!(its.to_string(), "00000000a80425fb", "as Linux shows them");
}

/// An `int` has 4 bytes.
#[test]
fn two_operations_answer_in_an_int() {
    let says = |it: InAnInt| Cursor::new(bytes_of(&it)).take::<u32>().expect("4 bytes");
    assert_eq!(says(AtItsParentsEnd(None).into()), 0);
    assert_eq!(says(AtItsParentsEnd(Some(Signal::SIGKILL)).into()), 9);
    assert_eq!(says(Orphans::GoOn.into()), 0);
    assert_eq!(says(Orphans::ComeHere.into()), 1);
}

/// Whatever Linux may know has to be counted. It gives out its numbers one by one, but two spell a name.
#[test]
fn an_unknown_operation_is_far_behind_all_others() {
    let is = |number: u64| Prctl::from_any_arg(number);
    for number in [0, 1000, 0x7fff_ffff, 0xffff_ffff, u64::MAX] {
        assert_eq!(is(number), Prctl::Unknown, "operation {number:#x}");
    }
    let written = (0..1000).filter(|&number| is(number) != Prctl::Unwritten);
    let written: Vec<_> = written.collect();
    let ours = [
        0, 1, 2, 3, 4, 7, 8, 13, 14, 15, 16, 23, 27, 29, 30, 33, 34, 36, 37, 38, 39, 41, 42, 47,
        65, 66,
    ];
    assert_eq!(written, ours);
    // PR_SET_VMA and PR_SET_PTRACER
    for number in [0x5356_4d41, 0x5961_6d61] {
        assert_eq!(is(number), Prctl::Unwritten, "operation {number:#x}");
    }
}
