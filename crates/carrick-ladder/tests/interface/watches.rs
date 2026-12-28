//! Slice 5's waits, written out from the outside: one thread that waits for two unlike things, and an object that watches one. Nothing here
//! runs, because `Gate::wait_or_any` has no body yet. It only has to compile.
use super::*;
use std::pin::Pin;

/// Anything that shows something, such as a pipe's end.
struct Shows {
    ready: bool,
}
impl State for Shows {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "something that shows whether it's ready";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.ready
    }
    fn take(&mut self, _: &(), _: &()) {}
}

/// One line of `poll`'s list: the watch, and which descriptor it's for. So many lines are one array.
struct Line<'g, S: Sys> {
    watch: Pin<Box<Watch<'g, Shows, ObjectL, S>>>,
    descriptor: u32,
}
struct Lines<'g, S: Sys>(Vec<Line<'g, S>>);
impl<S: Sys> WatchSet<S> for Lines<'_, S> {
    fn nth(&self, n: usize) -> Option<Pin<&dyn Watched<S>>> {
        let line = self.0.get(n)?;
        Some(line.watch.as_ref())
    }
}
/// A futex wait with a time on the wall clock is the same with one watch: the first gate looks at the word in the hold that queues.
fn sleeps_at_both<S: Sys>(
    cx: &mut Cx<'_, S>,
    word: &Gate<Shows, ObjectL, S>,
    others: &Lines<'_, S>,
) -> Result<Option<u32>, Ended> {
    let until = Until::default();
    let won = word.wait_or_any(&mut cx.at, &cx.me, until, others, |shows, _| {
        if shows.ready {
            Err("the word has changed")
        } else {
            Ok(())
        }
    });
    match won {
        Ok(Ok(Won::This(()))) | Err(_) => Ok(None),
        Ok(Ok(Won::Another(n))) => Ok(others.0.get(n).map(|line| line.descriptor)),
        Ok(Err(ended)) => Err(ended),
    }
}

struct List {
    is_ready: bool,
}
impl Law for List {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// A set that somebody waits for, as `epoll` has them, with one thing in it.
struct Set<S: Sys> {
    /// Which of them are ready. It can look at a thing under this lock, and not the other way round.
    list: Locked<List, WatchL, S>,
    thing: Gate<Shows, ObjectL, S>,
    node: Node<Shows, ObjectL, S>,
}
impl<S: Sys> Pooled for Set<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Observer<Shows> for Set<S> {
    type Ref = Ref<Self>;
    /// The grant is a hint, so it looks again.
    fn granted(this: &Ref<Self>, at: &mut At<'_, Drain>, (): ()) {
        this.list.with(at, |list, at| {
            list.is_ready = this.thing.with(at, |shows, _| shows.ready)
        });
        this.thing.enrol(at, this, |set: &Self| &set.node, ())
    }
}
