//! `clone3`: `clone` with its arguments in a record. `programs/clone3.rs` asks real Linux.
use super::{
    threads::{NUMBER, THIRD},
    *,
};

const CLONE3: u64 = 435;
const CLEAR_SIGHAND: u64 = 1 << 32;

impl Family {
    /// A child with these flags, whose number goes to `parents`. The record is as long as the first one that there was.
    fn asks_by_record(&mut self, flags: u64, parents: u32, child: Begin, number: u32) {
        let at_its_end = Signal::SIGCHLD.get().into();
        self.puts(&[flags, 0, 0, parents.into(), at_its_end, 0, 0, 0]);
        self.0.push(Step::Call([CLONE3, TAKES.into(), 64]));
        self.back(child, number)
    }
}
/// `CLONE_CLEAR_SIGHAND`: a signal that has a handler in the parent ends the child, also if it comes before the child's first instruction,
/// and before the parent goes on. The parent is held at the place for the child's number, and its other thread sends the signal and hears of
/// the end.
#[test]
fn a_child_never_has_its_parents_handlers() {
    /// Beside the thread's.
    const CHILDS: u32 = NUMBER + 0x80;
    let mut all = Family::new();
    let handler = all.handler_marks((CHILDS + 8).into(), 1);
    let child = all.here();
    all.comes_to(FIRST);
    all.ends();
    let sender = all.here();
    all.comes_to(SECOND);
    all.does([KILL, 3, Signal::SIGUSR1.get().into()]);
    all.waits_for_one_that(3, Signal::SIGUSR1.get().into());
    all.comes_to(THIRD);
    all.leaves();
    let begins = all.here();
    all.catches(Signal::SIGUSR1, handler, 0, 0);
    all.adds(sender, 2, NUMBER);
    all.asks_by_record(CLEAR_SIGHAND | TELLS_PARENT as u64, CHILDS, child, 3);
    all.finds_at(CHILDS.into(), 3);
    all.joins(2, NUMBER);
    all.waits_for_nobody();
    all.ends();
    alone("clone3::a_child_never_has_its_parents_handlers", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        let places = [FIRST, SECOND, THIRD, CHILDS.into()];
        places.into_iter().for_each(|at| host.hold(at));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let are_at = |host: &_| {
            let mut held: Vec<_> = Host::held(host).into_iter().map(|(_, at)| at).collect();
            held.sort();
            held
        };
        let mut want = [SECOND, CHILDS.into()];
        want.sort();
        assert_eq!(
            are_at(&host),
            want,
            "one makes a child, and the other waits"
        );
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        let mut want = [THIRD, CHILDS.into()];
        want.sort();
        assert_eq!(are_at(&host), want, "the signal has ended the child");
        for goes in [CHILDS.into(), THIRD] {
            host.let_go(goes);
            slow.serve(&mut host, |_, _| ())
        }
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the first one ended");
        stop(host)
    })
}
/// Two numbers of one's own choice, and no process can have a 0. The first number is a mistake by itself. The second one says nothing yet:
/// Linux first asks whether the caller may choose the first (record: `clone3-rights`), and nobody has written who may.
#[test]
fn only_the_first_number_is_a_mistake() {
    const LIST: u32 = TAKES + 0x80;
    let two = |first: u64, second: u64| first | second << 32;
    let mut all = Family::new();
    let begins = all.here();
    let at_its_end = Signal::SIGCHLD.get().into();
    all.puts(&[0, 0, 0, 0, at_its_end, 0, 0, 0, LIST.into(), 2]);
    for (list, answer) in [
        (two(0, 1), Errno::EINVAL),
        (two(1, 0), Errno::ENOSYS),
        (two(1, 1), Errno::ENOSYS),
    ] {
        all.0.push(Step::Store(LIST.into(), list));
        all.asks([CLONE3, TAKES.into(), 80], answer.into());
    }
    all.ends();
    alone("clone3::only_the_first_number_is_a_mistake", || {
        let (mut host, mut slow) = (linux(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "which numbers are a mistake");
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, 2, "what nobody has written is counted");
        stop(host)
    })
}
