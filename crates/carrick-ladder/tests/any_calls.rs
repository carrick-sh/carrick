//! Calls with random and wrong arguments (#5575): that every call is among them, and that the lists with the known seeds stop nobody.
//! The program `any-calls` plays others, on our own machines.
use carrick_ladder::{
    any_calls::{
        GROUP, KNOWN, List, Place, Played, STEPS, Seed, Stop, Table, Takes, Tally, Told, ToldPage,
        Went, check_builtin_types_list, check_types_list,
    },
    programs::TargetArch,
};
use carrick_linux_abi::Call;
use carrick_wire::bytes_of;

/// What a call takes stands in the kernel's source, and nowhere else. If somebody writes a call or an argument that this can't read, it says so
/// here.
#[test]
fn the_source_says_what_each_call_takes() {
    let count = check_builtin_types_list().expect("any_calls.types must be sorted and unique");
    assert!(count >= 90, "expected full types list, got {count}");
    assert!(
        check_types_list("B = Choice\nA = Choice\n").is_err(),
        "unsorted list must be refused"
    );
    assert!(
        check_types_list("A = Choice\nA = Choice\n").is_err(),
        "duplicate entry must be refused"
    );
    use Takes::*;
    for arch in TargetArch::ALL {
        let table = Table::read(arch).expect("the kernel's source");
        let takes = |call| {
            let mut all = table.calls();
            all.find(|(its, _)| *its == call).map(|(_, takes)| takes)
        };
        // One with an attribute before an argument, one with two registers for one argument, and one whose types have parameters.
        let openat: &[_] = &[Folder, Path, Choice, Choice];
        assert_eq!(takes(Call::Openat), Some(openat), "openat");
        assert_eq!(takes(Call::Read), Some(&[Descriptor, Record, Length][..]));
        let mask: &[_] = &[Choice, Record, Record, Length];
        assert_eq!(takes(Call::RtSigprocmask), Some(mask), "rt_sigprocmask");
        assert_eq!(takes(Call::Setuid), Some(&[Choice][..]), "setuid");
        assert_eq!(takes(Call::Geteuid), Some(&[][..]), "geteuid");
    }
}
/// A seed is a list, always the same one. And no call of the kernel's table is left out for long.
#[test]
fn a_seed_is_a_list_and_no_call_is_left_out() {
    for arch in TargetArch::ALL {
        let table = Table::read(arch).expect("the kernel's source");
        let list = |seed| List::new(Seed(seed), &table);
        assert_eq!(list(1), list(1));
        assert_eq!(list(1).bytes(), list(1).bytes());
        assert_ne!(list(1).steps, list(2).steps);
        let some: Vec<_> = (1..=10).map(list).collect();
        for (call, _) in table.calls() {
            let name = format!(" {call:?}(");
            let is_in =
                |list: &List| (0..STEPS).any(|step| list.says(step, &table).contains(&name));
            assert!(some.iter().any(is_in), "{call:?} is in none of ten lists");
        }
        // Whoever writes a new call changes the steps that it gets, and no others. Otherwise nobody would know the known lists any more.
        let before = table.without(Call::Statx);
        let (old, new) = (List::new(Seed(1), &before), list(1));
        let changed = (0..STEPS).filter(|&step| old.steps[step] != new.steps[step]);
        let is_its = |step| new.says(step, &table).contains(" Statx(");
        let others = changed.clone().filter(|&step| !is_its(step)).count();
        // Now and then the number of a call is another one on purpose.
        assert!(
            changed.count() < 40 && others < 5,
            "a new call changes {others} steps that it doesn't get"
        );
        // `the_known_lists_stop_nobody` has to notice a bad address that stops the kernel, and that needs no luck.
        for seed in KNOWN {
            let groups = List::new(*seed, &table).groups_with_a_bad_address(&table);
            assert!(
                groups >= 2,
                "only {groups} groups of the list {seed} have a bad address"
            );
        }
    }
}
/// On GitHub's machines everybody can read which seed was played, and what came of it.
#[test]
fn a_public_machine_plays_only_what_is_known() {
    let one = |seed| Seed(seed)..=Seed(seed);
    for Seed(known) in KNOWN {
        assert_eq!(Place::Public.may_play(one(*known)), Ok(()));
    }
    let asked = [one(4_711), Seed(1)..=Seed(1_000), Seed(1)..=Seed(u64::MAX)];
    for seeds in asked {
        let answer = Place::Public.may_play(seeds.clone());
        assert!(answer.is_err(), "a public machine plays {seeds:?}");
        assert_eq!(Place::Ours.may_play(seeds), Ok(()));
    }
}
/// A list has stopped the kernel. A log that everybody can read says that, and nothing from which somebody could do it again.
#[test]
fn nobody_reads_which_list_stopped_the_kernel() {
    let words = ["7654321", "Uname(0x1)", "a law is broken"];
    let [_, call, why] = words;
    for calls in [None, Some(vec![]), Some(vec![call.to_owned()])] {
        let stop = Stop::at(Seed(7_654_321), why.to_owned(), calls.clone());
        let public = stop.says(Place::Public);
        for word in words {
            assert!(!public.contains(word), "a public log has {word}: {public}");
        }
        assert_eq!(public, "the kernel stopped, look on our own machine");
        let ours = stop.says(Place::Ours);
        let knows_the_call = calls.is_some_and(|calls| !calls.is_empty());
        for (word, is_there) in words.into_iter().zip([true, knows_the_call, true]) {
            assert_eq!(ours.contains(word), is_there, "our own log: {ours}");
        }
    }
}
/// After a stop, what each step told is somewhere in the machine's memory, its pages in any order, and beside those of other lists.
#[test]
fn the_calls_on_their_way_are_found() {
    let page = |seed: u64, first: u64, answers: &[(usize, i64)]| {
        let mut page = ToldPage {
            magic: ToldPage::MAGIC,
            seed,
            first,
            answers: [ToldPage::NOT_YET; 509],
        };
        for (nth, answer) in answers {
            page.answers[*nth] = *answer
        }
        bytes_of(&page).to_vec()
    };
    const BEGUN: i64 = ToldPage::BEGUN;
    // The group of step 512 goes over the end of the first page.
    let second = page(7, 509, &[(3, 0), (4, BEGUN), (5, -14), (6, BEGUN)]);
    let first = page(7, 0, &[(0, 5), (1, BEGUN)]);
    let other = page(8, 0, &[(0, BEGUN)]);
    let nothing = vec![0; 4096];
    let memory = [&nothing, &second, &other, &nothing, &first].map(|page| &page[..]);
    let told = Told::of(&memory.concat(), Seed(7)).expect("it's there");
    let went: Vec<_> = told
        .steps()
        .filter(|(_, went)| *went != Went::NotYet)
        .collect();
    let want = [
        (0, Went::Answered(5)),
        (1, Went::Begun),
        (512, Went::Answered(0)),
        (513, Went::Begun),
        (514, Went::Answered(-14)),
        (515, Went::Begun),
    ];
    assert_eq!(went, want);
    assert_eq!(
        told.on_their_way(),
        [513, 515],
        "in the group {}",
        512 / GROUP
    );
    assert_eq!(Told::of(&memory.concat(), Seed(9)), None);
}

/// The player may end each group before its calls are made, or never get to them. Then nothing stops the kernel, and that says nothing.
#[test]
fn lists_that_try_nothing_are_red() {
    let table = Table::read(TargetArch::X86_64).expect("the kernel's source");
    let list = List::new(Seed(1), &table);
    // The first `many` calls of a list have this answer, and the others were never made.
    let after = |many: usize, answer: i64| {
        let pages = (0..STEPS).step_by(509).map(|first| {
            let mut page = ToldPage {
                magic: ToldPage::MAGIC,
                seed: 1,
                first: first as u64,
                answers: [ToldPage::NOT_YET; 509],
            };
            let its = page.answers.iter_mut().take(many.saturating_sub(first));
            its.for_each(|one| *one = answer);
            bytes_of(&page).to_vec()
        });
        let told = Told::of(&pages.collect::<Vec<_>>().concat(), Seed(1));
        let mut tally = Tally::default();
        tally.add(&list, &Played::Whole(told.expect("it's there")), &table);
        tally
    };
    let nothing = [
        Tally::default(),
        after(0, 0),
        after(STEPS, ToldPage::BEGUN),
        after(STEPS / 2 - 1, 0),
    ];
    for tally in nothing {
        let says = tally.has_tried_enough();
        assert!(says.is_err(), "a run without answers is green: {tally}");
    }
    let half = after(STEPS / 2, -14);
    assert_eq!(half.has_tried_enough(), Ok(()));
    assert!(half.in_short().starts_with("512 of 1024 calls have"));
    let mut enough = after(STEPS, -14);
    // Those that are cut short count as lists that have tried nothing.
    enough.add(&list, &Played::CutShort, &table);
    assert_eq!(enough.has_tried_enough(), Ok(()));
    enough.add(&list, &Played::CutShort, &table);
    assert!(
        enough.has_tried_enough().is_err(),
        "a run without answers is green: {enough}"
    );
}

/// The kernel answers, or ends the program that asks, and goes on. A kernel for tests has more checks than the one that ships.
#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64")
))]
mod machine {
    use super::*;
    use carrick::System;
    use carrick_bare::{HangLimit, alone, build_kernel};
    use carrick_ladder::any_calls::Plays;
    use std::sync::LazyLock;

    static KERNEL: LazyLock<Vec<u8>> =
        LazyLock::new(|| build_kernel("carrick-ladder", "kernel-test"));

    #[test]
    fn the_known_lists_stop_nobody() {
        LazyLock::force(&KERNEL);
        alone(HangLimit::secs(120), || {
            const LIMIT: HangLimit = HangLimit::secs(50);
            let place = Place::of_this_process();
            let machine = carrick::Machine::builder(System::from_kernel_file(KERNEL.clone()))
                .cpus(2)
                .memory(Plays::MEMORY)
                .start(LIMIT.time())
                .expect("a machine");
            let plays = Plays::on(machine, LIMIT).expect("the kernel's source");
            let lists: Vec<_> = KNOWN
                .iter()
                .map(|seed| List::new(*seed, plays.table()))
                .collect();
            // It's said at the end, and nothing is counted on the way. If a list stops the kernel, nobody can tell from this which one it was.
            let mut did = Vec::new();
            for list in &lists {
                match plays.play(list) {
                    Ok(played @ Played::Whole(_)) => {
                        let mut tally = Tally::default();
                        tally.add(list, &played, plays.table());
                        tally
                            .has_tried_enough()
                            .unwrap_or_else(|why| panic!("the list {}: {why}", list.seed));
                        did.push(format!("the list {}: {}", list.seed, tally.in_short()))
                    }
                    Ok(Played::CutShort) => {
                        panic!("the list {} is cut short, and shows little", list.seed)
                    }
                    Err(stop) => panic!("{}", stop.says(place)),
                }
            }
            let last = lists.last().expect("there are some");
            plays
                .end(last)
                .unwrap_or_else(|stop| panic!("{}", stop.says(place)));
            eprintln!("{}", did.join("\n"))
        })
    }
}
