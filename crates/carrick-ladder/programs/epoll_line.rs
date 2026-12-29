#![no_std]
#![no_main]

//! epoll(7): "If multiple file descriptors are ready", whoever has room for some of them only hears of the others later: "round robin". The
//! pages don't say in which order they come, or how many threads hear of one thing. Real Linux has answered that here.
//!
//! - `epoll_line` has five things in a set and room for two.
//! - `epoll_line news` has a set in a set that tells of news only.
//! - `epoll_line untaken` asks the same after a second write, while nobody has taken what the first one brought.
//! - `epoll_line threads` has four threads at one set, and one write.
//!
//! So the events are said in the order in which they come. The other programs sort them.

use core::ptr::addr_of_mut;

mod shared;
mod shared_in_call;
mod shared_proc;
mod shared_signals;
use shared::*;
use shared_in_call::*;
use shared_signals::*;

/// Which ones there are, in their order.
#[track_caller]
fn say_line(words: &[u8], set: &Epoll, room: usize) {
    let mut events = [OLD_EVENT; 8];
    let answer = set.wait_raw(events.as_mut_ptr() as u64, room as u64, AT_ONCE);
    say(words, answer);
    for event in &events[..must(answer) as usize] {
        say(b"      for ", { event.data } as i64);
    }
}
/// Five pipes, whose numbers in the set are 1 to 5.
fn five(set: &Epoll, how: u32) -> [(Reader, Writer); 5] {
    let mut data = 0;
    [(); 5].map(|()| {
        let (reader, writer) = Pipe::ends();
        data += 1;
        set.add(reader.descriptor(), EPOLLIN | how, data);
        (reader, writer)
    })
}
fn the_order() {
    // Neither the order in which they were added, nor that of their numbers.
    const COME: [usize; 5] = [3, 1, 5, 2, 4];
    for (words, how) in [
        (&b"five are ready, with room for two"[..], 0),
        (b"the same with EPOLLET", EPOLLET),
        (b"the same with EPOLLONESHOT", EPOLLONESHOT),
    ] {
        title(words);
        let set = Epoll::new();
        let pipes = five(&set, how);
        for nth in COME {
            pipes[nth - 1].1.give(1)
        }
        for _ in 0..4 {
            say_line(b"  it says ", &set, 2)
        }
        title(b"  somebody writes to the first one again");
        pipes[0].1.give(1);
        say_line(b"  it says ", &set, 8);
        say_line(b"  once more ", &set, 8);
        set.close()
    }

    title(b"five are ready, with room for two, and somebody reads one that wasn't told yet");
    let set = Epoll::new();
    let pipes = five(&set, 0);
    for nth in COME {
        pipes[nth - 1].1.give(1)
    }
    say_line(b"  it says ", &set, 2);
    pipes[4].0.take();
    say_line(b"  5 has nothing any more ", &set, 2);
    pipes[4].1.give(1);
    say_line(b"  5 has something again ", &set, 8);

    title(b"EPOLL_CTL_MOD for one that is in line");
    say(
        b"  for 2 ",
        set.control(MOD, pipes[1].0.descriptor(), EPOLLIN, 2),
    );
    say_line(b"  it says ", &set, 8);
    title(b"one is ready before it is added");
    let (reader, writer) = Pipe::ends();
    writer.give(1);
    set.add(reader.descriptor(), EPOLLIN, 6);
    say_line(b"  it says ", &set, 8);
}

/// What is news for the outer one, if it wants only news of the inner one.
fn a_set_in_a_set() {
    for (words, inner_how) in [
        (&b"a set in a set. EPOLLET in the outer one"[..], 0),
        (b"EPOLLET in both", EPOLLET),
    ] {
        title(words);
        let (outer, inner) = (Epoll::new(), Epoll::new());
        let (first, writes_first) = Pipe::ends();
        let (second, writes_second) = Pipe::ends();
        inner.add(first.descriptor(), EPOLLIN | inner_how, 1);
        inner.add(second.descriptor(), EPOLLIN | inner_how, 2);
        outer.add(inner.0, EPOLLIN | EPOLLET, 9);
        let says = |words: &[u8]| {
            say_line(words, &outer, 8);
            say_line(b"    and once more ", &outer, 8)
        };
        says(b"  nothing has happened. The outer one says ");
        writes_first.give(1);
        says(b"  somebody writes to the first pipe ");
        writes_second.give(1);
        says(b"  to the second one ");
        say_line(b"  the inner one says ", &inner, 8);
        says(b"  somebody has asked the inner one ");
        first.take();
        says(b"  somebody has read all of the first ");
        second.take();
        says(b"  and of the second ");
        say_line(b"  the inner one says ", &inner, 8);
        writes_first.give(1);
        says(b"  somebody writes to the first one ");
        first.take();
        writes_first.give(1);
        says(b"  it's read and written again before the outer one is asked ");
        outer.close();
        inner.close()
    }
}

/// The inner set has something, and more of it comes. A program that takes until there is nothing never gets here.
fn nobody_takes() {
    for (words, inner_how) in [
        (&b"a set in a set. EPOLLET in the outer one"[..], 0),
        (b"EPOLLET in both", EPOLLET),
    ] {
        title(words);
        let (outer, inner) = (Epoll::new(), Epoll::new());
        let (reader, writer) = Pipe::ends();
        inner.add(reader.descriptor(), EPOLLIN | inner_how, 1);
        outer.add(inner.0, EPOLLIN | EPOLLET, 9);
        writer.give(1);
        say_line(b"  somebody writes. The outer one says ", &outer, 8);
        writer.give(1);
        say_line(b"  once more. The outer one says ", &outer, 8);
        say_line(b"  the inner one says ", &inner, 8);
        outer.close();
        inner.close()
    }
}

const THREADS: usize = 4;
static mut TOLD: [Event; THREADS] = [OLD_EVENT; THREADS];
/// Each sleeps in its call before the next one comes, and has a place of its own for one event.
#[track_caller]
fn all_wait(set: &Epoll) -> [InCall; THREADS] {
    core::array::from_fn(|nth| {
        let place = addr_of_mut!(TOLD) as u64 + (nth * size_of::<Event>()) as u64;
        InCall::new(EPOLL_PWAIT, [set.0, place, 1, FOR_EVER])
    })
}
fn one_write() {
    title(b"four threads wait at one set, and somebody writes once and never reads");
    let set = Epoll::new();
    let (reader, writer) = Pipe::ends();
    set.add(reader.descriptor(), EPOLLIN, 1);
    let threads = all_wait(&set);
    writer.give(1);
    for thread in threads {
        say(b"  one has heard ", thread.answer())
    }

    title(b"the same with EPOLLET");
    set.remove(reader.descriptor());
    reader.take();
    set.add(reader.descriptor(), EPOLLIN | EPOLLET, 1);
    let mut threads = all_wait(&set).map(Some);
    for _ in 0..THREADS {
        writer.give(1);
        // One of them has heard of it. The others sleep still, or again.
        until(|| has_heard(&threads) > 0);
        let still = threads.iter().flatten().filter(|one| one.waits()).count();
        say(
            b"  somebody writes. So many have heard ",
            has_heard(&threads) as i64,
        );
        say(b"    and wait still ", still as i64);
        for thread in &mut threads {
            if thread.as_ref().is_some_and(InCall::has_answered)
                && let Some(gone) = thread.take()
            {
                say(b"    it has heard ", gone.answer())
            }
        }
    }
}
fn has_heard(threads: &[Option<InCall>]) -> usize {
    threads
        .iter()
        .flatten()
        .filter(|one| one.has_answered())
        .count()
}
fn main(start: Start) {
    match start.part {
        b"" => the_order(),
        b"news" => a_set_in_a_set(),
        b"untaken" => nobody_takes(),
        b"threads" => one_write(),
        _ => no_such_part(),
    }
}
