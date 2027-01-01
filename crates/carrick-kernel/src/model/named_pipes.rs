//! The ends of a pipe with a name: several open files at each of them, and any may come and go at any time.
//!
//! **It runs the kernel's own pipe,** `pipe.rs`. Nobody writes a byte here: `model/pipes.rs` and the sketch have that.
use super::{
    machine::{beside, join_all, nothing_is_left, runs, start_with},
    platform::{Loom, World, drain, top, whole},
};
use crate::{
    finishes, lookout,
    pipe::{Awaits, Counts, Others, Pipe, Pipes, Reader, Seen, View, Writer},
};
use carrick_arch::Pages;
use carrick_mem::{Pool, Pooled, Ref, Tally};
use carrick_sync::{At, Drain, Ended, Node, ObjectL, Observer, Until};
use std::{
    boxed::Box,
    sync::{Arc, Mutex},
    vec::Vec,
};

crate::scenarios! {
    what_each_end_sees = what_each_end_sees::<SHIPS>, None;
    two_open_at_once = two_open_at_once::<SHIPS>, Some(3);
    somebody_comes_and_goes = somebody_comes_and_goes::<SHIPS>, Some(3);
    nobody_reads_and_nobody_hears = nobody_reads_and_nobody_hears::<SHIPS>, Some(3);
    a_kill_beside_the_other_end = a_kill_beside_the_other_end::<SHIPS>, Some(3);
    one_goes_as_another_comes = one_goes_as_another_comes::<SHIPS>, None;
    the_last_reader_goes_beside_an_open = the_last_reader_goes_beside_an_open::<SHIPS>, None;
    two_wait_for_one_who_comes = two_wait_for_one_who_comes::<SHIPS>, Some(2);
    a_side_ends_twice = a_side_ends_twice::<SHIPS>, Some(2);
}
type S<const SHIPS: bool> = Loom<SHIPS>;
type Its<const SHIPS: bool> = Ref<Pipe<S<SHIPS>>>;

fn with<const SHIPS: bool>(does: impl FnOnce(&Its<SHIPS>, &'static World<SHIPS>)) {
    start_with::<SHIPS>(1024, |_, _| Ok(()));
    // They stay until the next order has begun, as the machine does.
    let world: &'static World<SHIPS> = Box::leak(Box::new(World::new()));
    let pipes: &'static Pipes<S<SHIPS>> = Box::leak(Box::default());
    runs(world.me(0));
    let by = Tally::new(&mut top()).expect("there is memory");
    let pipe = pipes.with_a_name(&mut top(), Pages(1), &by);
    let pipe = pipe.expect("there is memory");
    does(&pipe, world);
    join_all::<SHIPS>();
    nobody_has_it(&pipe);
    drop((pipe, by));
    drain();
    nothing_is_left::<SHIPS>()
}
/// Each end that somebody has opened is closed, and no other.
#[track_caller]
fn nobody_has_it<const SHIPS: bool>(pipe: &Its<SHIPS>) {
    let writer = Pipe::writes_if_read(pipe, &mut top());
    assert!(writer.is_none(), "somebody reads who has gone");
    let reader = Pipe::reads(pipe, &mut top());
    assert_eq!(
        sees(&reader),
        Others::NotYet,
        "somebody writes who has gone"
    );
    closes(reader)
}
/// As an open file does with it at its end.
trait AnEnd<const SHIPS: bool> {
    fn goes(&self, at: &mut At<'_, Drain>);
}
impl<const SHIPS: bool> AnEnd<SHIPS> for Reader<S<SHIPS>> {
    fn goes(&self, at: &mut At<'_, Drain>) {
        self.close(at)
    }
}
impl<const SHIPS: bool> AnEnd<SHIPS> for Writer<S<SHIPS>> {
    fn goes(&self, at: &mut At<'_, Drain>) {
        self.close(at)
    }
}
fn closes<const SHIPS: bool>(end: impl AnEnd<SHIPS>) {
    end.goes(&mut top().lend());
    drop(end);
    drain()
}
fn sees<const SHIPS: bool>(reader: &Reader<S<SHIPS>>) -> Others {
    reader.look(&mut top()).others
}
/// Its call goes back.
fn goes_back<const SHIPS: bool>() {
    finishes::<S<SHIPS>>(&mut top().lend());
    drain()
}

/// One CPU, and one after the other. Linux says the same: `named_pipes` in the ladder has asked.
fn what_each_end_sees<const SHIPS: bool>() {
    with::<SHIPS>(|pipe, _| {
        let refused = Pipe::writes_if_read(pipe, &mut top());
        assert!(refused.is_none(), "nobody reads");
        let reader = Pipe::reads(pipe, &mut top());
        assert_eq!(sees(&reader), Others::NotYet, "no writer has come yet");
        let heard = reader.look(&mut top()).news;
        let first = Pipe::writes_if_read(pipe, &mut top()).expect("somebody reads");
        let second = Pipe::writes(pipe, &mut top());
        assert_eq!(sees(&reader), Others::There, "two write");
        let news = reader.look(&mut top()).news;
        assert!(
            news == heard,
            "somebody has opened it, and no byte has come"
        );
        closes(first);
        assert_eq!(sees(&reader), Others::There, "one of the two still writes");
        closes(second);
        assert_eq!(sees(&reader), Others::Gone, "both have gone");
        let news = reader.look(&mut top()).news;
        assert!(news > heard, "that is news");
        let late = Pipe::reads(pipe, &mut top());
        assert_eq!(
            sees(&late),
            Others::NotYet,
            "they went before this one came"
        );
        let writer = Pipe::writes(pipe, &mut top());
        assert_eq!(sees(&reader), Others::There, "a writer is back");
        closes(writer);
        assert_eq!(sees(&late), Others::Gone, "this time it was there");
        closes(reader);
        closes(late);
        // Both ends by one open.
        let reader = Pipe::reads(pipe, &mut top());
        let writer = Pipe::writes(pipe, &mut top());
        assert_eq!(sees(&reader), Others::There, "it is there itself");
        let others = writer.look(&mut top()).others;
        assert_eq!(others, Others::There, "it is there itself");
        closes(reader);
        closes(writer)
    })
}
/// One opens it to read and one to write, and each waits for the other.
fn two_open_at_once<const SHIPS: bool>() {
    with::<SHIPS>(|pipe, world| {
        let its = pipe.clone();
        beside::<SHIPS>(move || {
            let me = world.me(1);
            runs(world.me(1));
            let writer = Pipe::writes(&its, &mut top());
            let writer = writer.waits_for_others(&mut top(), &me, Until::default());
            closes(writer.expect("nobody ends it"));
            drop(its);
            goes_back::<SHIPS>()
        });
        let reader = Pipe::reads(pipe, &mut top());
        let reader = reader.waits_for_others(&mut top(), &world.me(0), Until::default());
        closes(reader.expect("nobody ends it"));
        goes_back::<SHIPS>()
    })
}
/// One opens it to read, and waits. A writer comes and goes again at once. So its `open` is done, whatever it finds then.
fn somebody_comes_and_goes<const SHIPS: bool>() {
    with::<SHIPS>(|pipe, world| {
        let its = pipe.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            if let Some(writer) = Pipe::writes_if_read(&its, &mut top()) {
                closes(writer)
            } else {
                // It was too early. This one waits, and whoever reads comes.
                let writer = Pipe::writes(&its, &mut top());
                let writer = writer.waits_for_others(&mut top(), &world.me(1), Until::default());
                closes(writer.expect("nobody ends it"))
            }
            drop(its);
            goes_back::<SHIPS>()
        });
        let reader = Pipe::reads(pipe, &mut top());
        let reader = reader.waits_for_others(&mut top(), &world.me(0), Until::default());
        let reader = reader.expect("nobody ends it");
        assert_ne!(
            sees(&reader),
            Others::NotYet,
            "its open is done, and nobody has come"
        );
        closes(reader);
        goes_back::<SHIPS>()
    })
}
/// Somebody mustn't wait and finds no reader. Whoever opens it to read beside that never hears of it, and waits until it's killed.
fn nobody_reads_and_nobody_hears<const SHIPS: bool>() {
    with::<SHIPS>(|pipe, world| {
        let its = pipe.clone();
        let was_there = Arc::new(Mutex::new(false));
        let its_word = was_there.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            let writer = Pipe::writes_if_read(&its, &mut top());
            *its_word.lock().unwrap() = writer.is_some();
            if let Some(writer) = writer {
                closes(writer)
            }
            drop(its);
            goes_back::<SHIPS>();
            world.word[0].kill(&mut top())
        });
        let reader = Pipe::reads(pipe, &mut top());
        let waited = reader.waits_for_others(&mut top(), &world.me(0), Until::default());
        join_all::<SHIPS>();
        match waited {
            Ok(reader) => {
                closes(reader);
                let was_there = *was_there.lock().unwrap();
                assert!(was_there, "an open hears of a writer that was refused")
            }
            Err(why) => assert!(matches!(why, Ended::Killed(_)), "{why:?}"),
        }
        goes_back::<SHIPS>()
    })
}
/// One waits for a writer, and is killed as one comes. That one waits for somebody who reads, and gets another reader.
fn a_kill_beside_the_other_end<const SHIPS: bool>() {
    with::<SHIPS>(|pipe, world| {
        let its = pipe.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            let reader = Pipe::reads(&its, &mut top());
            match reader.waits_for_others(&mut top(), &world.me(1), Until::default()) {
                Ok(reader) => closes(reader),
                Err(why) => assert!(matches!(why, Ended::Killed(_)), "{why:?}"),
            }
            drop(its);
            goes_back::<SHIPS>()
        });
        world.word[1].kill(&mut top());
        let writer = Pipe::writes(pipe, &mut top());
        // Nobody else may ever come, so this one doesn't wait.
        closes(writer);
        goes_back::<SHIPS>()
    })
}
/// A writer goes, and another one comes on another CPU. Whoever reads sees one in the end, whichever of them was first.
fn one_goes_as_another_comes<const SHIPS: bool>() {
    with::<SHIPS>(|pipe, world| {
        let reader = Pipe::reads(pipe, &mut top());
        let first = Pipe::writes(pipe, &mut top());
        let its = pipe.clone();
        let second = Arc::new(Mutex::new(None));
        let its_place = second.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            let writer = Pipe::writes(&its, &mut top());
            *its_place.lock().unwrap() = Some(writer);
            drop(its);
            goes_back::<SHIPS>()
        });
        closes(first);
        join_all::<SHIPS>();
        assert_eq!(sees(&reader), Others::There, "the second one writes");
        let second = second.lock().unwrap().take();
        closes(second.expect("it's open"));
        assert_eq!(sees(&reader), Others::Gone, "both have gone");
        closes(reader);
        goes_back::<SHIPS>()
    })
}
/// Somebody opens it to write and mustn't wait, and beside that the last reader goes. Either nobody reads, or a reader was there and has gone. That
/// nobody has come yet is no answer.
fn the_last_reader_goes_beside_an_open<const SHIPS: bool>() {
    with::<SHIPS>(|pipe, world| {
        let reader = Pipe::reads(pipe, &mut top());
        beside::<SHIPS>(move || {
            runs(world.me(1));
            closes(reader);
            goes_back::<SHIPS>()
        });
        let writer = Pipe::writes_if_read(pipe, &mut top());
        join_all::<SHIPS>();
        if let Some(writer) = writer {
            let others = writer.look(&mut top()).others;
            closes(writer);
            assert_eq!(others, Others::Gone, "it was opened because somebody read")
        }
        goes_back::<SHIPS>()
    })
}
/// Two open it to read and wait, and here a hold looks at one. Both hear of the one writer who comes, and who stays until they have.
fn two_wait_for_one_who_comes<const SHIPS: bool>() {
    with::<SHIPS>(|pipe, world| {
        for who in [1, 2] {
            let its = pipe.clone();
            beside::<SHIPS>(move || {
                runs(world.me(who));
                let reader = Pipe::reads(&its, &mut top());
                let reader = reader.waits_for_others(&mut top(), &world.me(who), Until::default());
                closes(reader.expect("nobody ends it"));
                drop(its);
                goes_back::<SHIPS>()
            })
        }
        let writer = Pipe::writes(pipe, &mut top());
        join_all::<SHIPS>();
        closes(writer);
        goes_back::<SHIPS>()
    })
}

struct Hears<const SHIPS: bool> {
    who: u8,
    log: Arc<Mutex<Vec<u8>>>,
    node: Node<Seen, ObjectL, S<SHIPS>>,
}
impl<const SHIPS: bool> Pooled for Hears<SHIPS> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<const SHIPS: bool> Observer<Seen> for Hears<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, _: View) {
        this.log.lock().unwrap().push(this.who)
    }
}
/// Three watch for the end, and here a hold looks at one. The last writer goes, and another one comes and goes while the rest is still on the first
/// thread's list. Each of the three hears once.
fn a_side_ends_twice<const SHIPS: bool>() {
    with::<SHIPS>(|pipe, world| {
        fn node<const SHIPS: bool>(hears: &Hears<SHIPS>) -> &Node<Seen, ObjectL, S<SHIPS>> {
            &hears.node
        }
        let all: &Pool<_> = Box::leak(Box::new(Pool::new::<S<SHIPS>>()));
        let reader = Pipe::reads(pipe, &mut top());
        let first = Pipe::writes(pipe, &mut top());
        let log = Arc::new(Mutex::new(Vec::new()));
        for who in 0..3 {
            let new = Hears {
                who,
                log: log.clone(),
                node: Node::new(),
            };
            let new = Ref::new(&mut top(), all, new).expect("there is memory");
            let the_end = Awaits::new(Counts::TheEnd, lookout::Awaits::Something);
            reader.sees().enrol(&mut top(), &new, node, the_end)
        }
        let its = pipe.clone();
        beside::<SHIPS>(move || {
            runs(world.me(1));
            closes(Pipe::writes(&its, &mut top()));
            drop(its);
            goes_back::<SHIPS>()
        });
        closes(first);
        goes_back::<SHIPS>();
        join_all::<SHIPS>();
        let mut heard = log.lock().unwrap().clone();
        heard.sort_unstable();
        assert_eq!(heard, [0, 1, 2], "who has heard");
        closes(reader)
    })
}
