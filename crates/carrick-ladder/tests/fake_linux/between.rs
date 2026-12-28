//! Somebody comes in between two steps of a call, at each place where that can be.
//!
//! What a program takes for one step may be several holds of a lock here. Tests that name the place in between find what their authors
//! have thought of. These name none. In [`everywhere`] one thread stops where it has just opened a lock, the others run until they rest,
//! and it goes on: for each thread, and for each such place, once. At night [`again_and_again`] just starts each program for a while, and
//! finds what needs two threads in the middle of something.
use super::*;
use carrick_ladder::fake_cpu::{Made, Place, Stop};
use carrick_ladder::{hosted::launch_in, run::packed};
use carrick_linux::Packer;
use carrick_wire::Gpa;
use std::{
    fmt::Write as _,
    time::{Duration, Instant},
};

#[path = "between/programs.rs"]
mod programs;

/// One machine, which starts one program again and again.
struct Tries {
    host: Host,
    slow: Slow,
    ran: u32,
    launch: LinuxLaunch,
    /// Places count once this thread is there.
    since: Made,
    /// Where its image is. One is enough for all.
    image: Range<Gpa>,
}
impl Tries {
    fn new(cpus: u32, launch: LinuxLaunch) -> Tries {
        let (mut host, mut slow) = (linux_with(cpus), Slow::new(PAGE));
        host.stop_the_clock();
        let image = packed(Packer::new(), launch.files.clone());
        let image = host.map_image(image.file());
        // What the kernel does once it has booted isn't the program's.
        slow.serve(&mut host, |_, _| ());
        let ran = 0;
        Tries {
            host,
            slow,
            ran,
            launch,
            since: Made(2),
            image,
        }
    }
    /// How it went, if it didn't go well.
    fn once(&mut self) -> Result<(), String> {
        self.ran += 1;
        self.slow.news.clear();
        let (image, payload) = (Some(&self.image), &self.launch.payload);
        launch_in(&mut self.host, LINUX, image, self.ran, [0; 3], payload);
        loop {
            self.slow.serve(&mut self.host, |_, _| ());
            if !self.host.goes_on() {
                break;
            }
        }
        let its = |(job, news): &&(u32, News)| *job == self.ran && matches!(news, News::Ended(_));
        let news = self.slow.news.iter().find(its).map(|(_, news)| *news);
        match news {
            Some(EXITED) => Ok(()),
            Some(news) => Err(format!("{news:?}")),
            None => {
                kill(&mut self.host, self.ran);
                self.slow.serve(&mut self.host, |_, _| ());
                Err("it sleeps for ever".to_owned())
            }
        }
    }
    /// The same with a thread that stops. Every place that this shows and `known` doesn't have goes there.
    fn with(&mut self, stop: Option<Stop>, known: &mut Vec<Vec<Place>>) -> Result<(), String> {
        self.host.stops_between(stop, self.since);
        let well = self.once();
        let said = self.host.was_between();
        known.resize(known.len().max(said.places.len()), Vec::new());
        for (known, places) in known.iter_mut().zip(said.places) {
            for place in places {
                if !known.contains(&place) {
                    known.push(place)
                }
            }
        }
        well
    }
}
/// A stop where it goes wrong is tried so often again. A mistake at that place is there each time. If it isn't, then chance has shown one
/// that is somewhere else, and that is just as much a mistake.
const AGAIN: u32 = 50;
/// One thread stops at each of its places. If it goes wrong then, `wrong` says what that means. Each of `who` does that, or everybody if
/// that names nobody, and from the moment on when thread `since` has been made.
fn everywhere(name: &str, launch: LinuxLaunch, (who, since): (&[Made], Made), wrong: &str) {
    alone(name, || {
        let mut all = Tries::new(4, launch);
        all.since = since;
        let (mut known, mut red) = (Vec::new(), String::new());
        let well = all.with(None, &mut known);
        well.unwrap_or_else(|why| panic!("{wrong}, without any stop: {why}"));
        let (mut nth, named) = (0, who);
        'all: while nth < known.len() {
            let (who, mut n) = (Made(nth as u32 + 1), 0);
            let stops = named.is_empty() || named.contains(&who);
            while stops && let Some(&at) = known[nth].get(n) {
                let stop = Some(Stop { who, at });
                if let Err(why) = all.with(stop, &mut known) {
                    let again = (0..AGAIN).filter(|_| all.with(stop, &mut known).is_err());
                    let again = again.count();
                    writeln!(
                        red,
                        "{who:?} at {at:x?}: {why}. Again {again} of {AGAIN} times"
                    )
                    .expect("a string");
                    // One certain place is enough to look at.
                    if again == AGAIN as usize {
                        break 'all;
                    }
                }
                n += 1
            }
            nth += 1
        }
        let places: Vec<_> = known.iter().map(Vec::len).collect();
        println!(
            "{name}: {} launches, places of each thread: {places:?}",
            all.ran
        );
        assert!(red.is_empty(), "{wrong}:\n{red}");
        stop(all.host)
    })
}
/// How long each program begins anew at night, on each number of CPUs.
const A_WHILE: Duration = Duration::from_secs(20);
fn again_and_again(name: &str, cpus: u32, launch: LinuxLaunch, wrong: &str) {
    alone(name, || {
        let mut all = Tries::new(cpus, launch);
        let began = Instant::now();
        while began.elapsed() < A_WHILE {
            let well = all.once();
            let ran = all.ran;
            well.unwrap_or_else(|why| panic!("{wrong}, in launch {ran}: {why}"))
        }
        println!("{name}: {} launches", all.ran);
        stop(all.host)
    })
}
/// Who stops, and once how many have been made. Without numbers everybody does, as soon as there are two.
macro_rules! stops {
    () => { (&[], Made(2)) };
    ([$($who:literal),*] of $since:literal) => { (&[$(Made($who)),*], Made($since)) };
}
/// What it means if one goes wrong. All of them run at night, and those of the first list stop everywhere too. If one has numbers, only
/// those threads stop, in the order in which they are made: the others prepare something, or are all alike.
macro_rules! programs {
    (
        everywhere { $($name:ident $([$($who:literal),*] of $since:literal)?: $wrong:literal,)* }
        at_night { $($more:ident: $what:literal,)* }
    ) => {
        $(#[test]
        fn $name() {
            let name = concat!("between::", stringify!($name));
            everywhere(name, programs::$name(), stops!($([$($who),*] of $since)?), $wrong)
        })*
        programs!(on_two_cpus 2 $($name: $wrong,)* $($more: $what,)*);
        programs!(on_three_cpus 3 $($name: $wrong,)* $($more: $what,)*);
        programs!(on_four_cpus 4 $($name: $wrong,)* $($more: $what,)*);
    };
    ($cpus:ident $n:literal $($name:ident: $wrong:literal,)*) => {
        mod $cpus {
            use super::{again_and_again, programs};
            $(#[test]
            #[ignore = "it takes long, so it runs each night"]
            fn $name() {
                let name = concat!("between::", stringify!($cpus), "::", stringify!($name));
                again_and_again(name, $n, programs::$name(), $wrong)
            })*
        }
    };
}
programs! {
    everywhere {
    a_child_hears_that_its_maker_has_gone: "the thread's number has gone, and its child has no signal yet",
    a_child_has_what_its_handler_needs: "a child has the new handler, and not the word before it",
    a_fork_beside_a_signal: "a handler runs once, and there is one child",
    a_wake_at_two_words_beside_a_move: "a wake at two words misses who is moved between them",
    a_new_group_beside_a_wait: "a child is moved to a group and found by a wait",
    a_go_and_a_stop_beside_a_thread_that_leaves: "only the later one of a go and a stop is there",
    a_child_hears_of_its_parents_end: "its parent has been waited for, and the child has no signal yet",
    an_exec_beside_an_end: "a process ends as one of its threads says, or runs the other program",
    a_kill_for_a_group_beside_a_fork: "a kill for a group leaves nobody",
    a_dup_and_a_close_beside_a_fork: "a pipe ends once nobody has a number for it",
    two_numbers_crosswise: "two that dup crosswise end with one file",
    a_file_moves_beside_a_fork [1] of 2: "a child has a file at one of its two numbers",
    a_kill_for_a_group_whose_leader_ends [2] of 20: "a kill for a group reaches those whose parent is just leaving",
    }
    at_night {
    the_last_writer_goes_beside_a_read: "a reader gets the byte, and then the end",
    the_last_reader_goes_beside_a_write: "a write ends once there is no reader",
    a_close_beside_a_read_of_it: "a read ends, and then there is no reader",
    another_file_beside_a_write: "a byte is in one of two pipes",
    new_numbers_beside_an_exec: "the next program has none of the numbers that close on exec",
    a_parent_ends_beside_two_waits: "each wait gets one of the two",
    two_waits_for_one_child: "one of two waits gets the child",
    children_change_hands_beside_two_waits: "each wait gets one of the two",
    a_poll_beside_the_last_writers_end: "a poll finds the byte, and then the end",
    new_memory_beside_a_fork: "a child has the words from before its fork",
    }
}
