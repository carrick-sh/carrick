//! Plays lists of calls with random and wrong arguments, each in a container of its own (#5575): `any_calls.rs` in carrick-ladder says what is
//! in them. For a machine of our own: whatever stops the kernel stands in the output, with all that somebody needs to do it again. A public
//! machine plays only the known seeds.
//!
//! `any-calls --seed 1000 --seconds 3600 --cpus 2 --kernel checked`
use carrick::{Machine, System};
use carrick_bare::{GUEST_PROFILE, HangLimit, build_kernel_as};
use carrick_ladder::any_calls::{List, Place, Plays, Seed, Stop, Tally};
use std::{
    env,
    process::ExitCode,
    time::{Duration, Instant},
};

/// Far longer than a list takes on any CPU. No list waits longer than its groups together, and that's a few seconds.
const LIMIT: HangLimit = HangLimit::secs(60);
/// So many lists has a machine. Then it ends, and the next one begins. So if a list alone does nothing, these are all that may belong to it.
const EACH: u64 = 100;
/// How often a list is played again by itself.
const AGAIN: u32 = 10;
/// After so many finds nobody learns anything new.
const MOST: usize = 20;

struct Asked {
    seed: u64,
    seconds: Option<u64>,
    count: u64,
    cpus: u32,
    profile: &'static str,
}
fn main() -> ExitCode {
    let asked = match asked() {
        Ok(asked) => asked,
        Err(why) => {
            eprintln!("any-calls: {why}");
            return ExitCode::FAILURE;
        }
    };
    let last = match asked.seconds {
        Some(_) => u64::MAX,
        None => asked.seed.saturating_add(asked.count.saturating_sub(1)),
    };
    let place = Place::of_this_process();
    if let Err(why) = place.may_play(Seed(asked.seed)..=Seed(last)) {
        eprintln!("any-calls: {why}");
        return ExitCode::FAILURE;
    }
    match plays(&asked, last, place) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(why) => {
            eprintln!("any-calls: {why}");
            ExitCode::FAILURE
        }
    }
}
fn asked() -> Result<Asked, String> {
    let mut asked = Asked {
        seed: 1,
        seconds: None,
        count: 1,
        cpus: 2,
        profile: "checked",
    };
    let mut words = env::args().skip(1);
    while let Some(word) = words.next() {
        let value = words
            .next()
            .ok_or_else(|| format!("{word} needs a value"))?;
        let number = value.parse().map_err(|_| format!("{word} {value}?"));
        match word.as_str() {
            "--seed" => asked.seed = number?,
            "--seconds" => asked.seconds = Some(number?),
            "--count" => asked.count = number?,
            "--cpus" => {
                asked.cpus = u32::try_from(number?).map_err(|_| "too many CPUs".to_owned())?
            }
            "--kernel" => {
                asked.profile = match value.as_str() {
                    "checked" => "checked",
                    "ships" => GUEST_PROFILE,
                    _ => return Err(format!("no kernel {value}: checked or ships")),
                }
            }
            _ => return Err(format!("what is {word}?")),
        }
    }
    Ok(asked)
}
/// How many finds there were.
fn plays(asked: &Asked, last: u64, place: Place) -> Result<usize, String> {
    let kernel = build_kernel_as(asked.profile, "carrick-ladder", "kernel-test");
    let began = Instant::now();
    let is_over = || {
        let most = asked.seconds.map(Duration::from_secs);
        most.is_some_and(|most| began.elapsed() >= most)
    };
    let (mut tally, mut lists, mut finds) = (Tally::default(), 0u64, 0);
    let mut seed = asked.seed;
    while seed <= last && !is_over() && finds < MOST {
        let plays = starts(&kernel, asked)?;
        let first = seed;
        let (mut stopped, mut its) = (None, Tally::default());
        let mut list = List::new(Seed(seed), plays.table());
        loop {
            match plays.play(&list) {
                Ok(played) => its.add(&list, &played, plays.table()),
                Err(stop) => stopped = Some(stop),
            }
            lists += 1;
            seed += 1;
            if stopped.is_some() || seed > last || seed - first >= EACH || is_over() {
                break;
            }
            list = List::new(Seed(seed), plays.table());
        }
        if stopped.is_none() {
            stopped = plays.end(&list).err();
        }
        if let Some(stop) = stopped {
            if place == Place::Public {
                // Nothing after this line either: how many lists there were would say which one it was.
                println!("{}", stop.says(place));
                return Ok(1);
            }
            finds += 1;
            println!(
                "=== FIND {finds}, {:.0?} after the beginning ===",
                began.elapsed()
            );
            println!("{}", stop.says(place));
            println!("this machine's first list had the seed {first}");
            again(&kernel, asked, &stop)?
        }
        println!(
            "{:.0?}: {lists} lists, {finds} finds, and in this machine {}",
            began.elapsed(),
            its.in_short()
        );
        // It goes no further if a whole machine has tried nothing. A few lists alone may be unlucky.
        let enough = its.has_tried_enough();
        tally.and(its);
        if seed - first >= EACH {
            enough?
        }
    }
    println!("{lists} lists, {finds} finds. {tally}");
    tally.has_tried_enough().map(|()| finds)
}
fn starts(kernel: &[u8], asked: &Asked) -> Result<Plays, String> {
    let machine = Machine::builder(System::from_kernel_file(kernel.to_vec()))
        .cpus(asked.cpus)
        .memory(Plays::MEMORY)
        .start(LIMIT.time());
    Plays::on(
        machine.map_err(|why| format!("no machine: {why:?}"))?,
        LIMIT,
    )
}
/// Whether that list does it alone. If not, it may be a race, or a list before it belongs to it too.
fn again(kernel: &[u8], asked: &Asked, stop: &Stop) -> Result<(), String> {
    let mut times = 0;
    for _ in 0..AGAIN {
        let plays = starts(kernel, asked)?;
        let list = List::new(stop.seed, plays.table());
        let ends = plays.play(&list).and_then(|_| plays.end(&list));
        times += u32::from(ends.is_err())
    }
    println!("alone, in a new machine each time: {times} of {AGAIN} times");
    Ok(())
}
