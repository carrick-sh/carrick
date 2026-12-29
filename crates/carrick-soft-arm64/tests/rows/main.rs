//! Two and three soft CPUs at the same time, on the same few bytes. Each row is a small guest in `guest.s` without a
//! kernel, and asks one question. It follows `carrick-soft-x86/tests/rows`.
//!
//! - **A row counts how often its CPUs met,** and goes on until they have done so often enough. If they never ran at the
//!   same moment, it has shown nothing.
//! - **Each row runs twice:** by itself, and under `loaded` beside twice as many busy threads as there are CPUs.
//! - **No two CPUs of a row share one of the host's.**
//! - **`sb_plain` shows that the CPUs run at the same moment.** Each stores and then loads what the other stores, and it
//!   must happen that neither sees the other's. In turns, however short, whoever loads last sees it. So if the engine let
//!   its CPUs take turns, this row would fail.
//! - **`add_plain` must go wrong too.** It shows that the rows which add would notice a lost add. It says nothing about
//!   turns: a turn may end between its load and its store.
//! - **If the host has too few CPUs there is no race.** The row only checks its answers then, and says "NO RACE TRIED". In
//!   CI, where `CI` is set, such a row fails.
//! - **Most rows run on the host's own CPU too,** under `natively`. If one is right here and wrong there, the row asks for
//!   something that Arm doesn't promise. If it's the other way round, the engine is wrong.
//! - **A row that hangs is over in seconds,** and says how far each CPU got.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]

mod machine;
mod native;

use carrick_machine::Ticks;
use carrick_soft_arm64::{
    cpu::{Cpu, WINDOW_BLOCKS},
    dispatch::Stop,
    exception::Syndrome,
    state::{RegisterValue, Sctlr, StackSelect, VirtualAddress},
};
use machine::{BASE, Flushed, Found, Machine, NODES, SH};
use std::{
    hint,
    io::Write as _,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    thread,
    time::{Duration, Instant},
};

std::arch::global_asm!(include_str!("guest.s"), options(raw));

/// Where the guest's code begins, and each label in it.
const BLOB: u64 = BASE + 0x1_0000;

/// The guest-physical address of a label in `guest.s`.
macro_rules! at {
    ($label:ident) => {{
        unsafe extern "C" {
            static guest_start: u8;
            static $label: u8;
        }
        let (start, label) = (&raw const guest_start, &raw const $label);
        $crate::BLOB + (label.addr() - start.addr()) as u64
    }};
}
use at;

/// What a row looks at when its CPUs are through.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Check {
    /// What they say themselves.
    Answers,
    /// `call` answers, with each wrong sample's `(diff, bound)` recorded in the caller's slot.
    Code,
    /// That, and whether each add is in the word.
    Sum,
    /// It must have lost an add.
    LosesAdds,
    /// It must have gone wrong.
    GoesWrong,
    /// Each node must be there once.
    Nodes,
    /// Their answers. Only the engine can tell how often they met: a page changed while it made a block from it.
    CutShort,
}
use Check::*;

/// Formats one recorded wrong answer from `call` (`diff | (bound << 8)`):
/// `diff = (r - a) & 63` exceeded `bound = (b - a) + 1` (at most 62).
fn describe_code_off(word: u32) -> String {
    let diff = word & 0x3f;
    let bound = (word >> 8) & 0x3f;
    let new_by = diff.saturating_sub(bound);
    let old_by = 64 - diff;
    let how = if old_by < new_by {
        format!("old by {old_by}")
    } else if new_by < old_by {
        format!("new by {new_by}")
    } else {
        format!("off (+{new_by}/-{old_by})")
    };
    format!("{how} (diff {diff}, allowed 0..={bound})")
}

/// Who runs the guest.
#[derive(Clone, Copy, PartialEq, Eq)]
enum On {
    Engine,
    /// The same, beside a load.
    LoadedEngine,
    Host,
}

struct Row {
    on: On,
    name: &'static str,
    cpus: Vec<u64>,
    /// How many rounds one machine runs, and how often its CPUs must meet, in as many machines as it takes.
    rounds: u64,
    met: u64,
    check: Check,
    /// What it means if it goes wrong.
    says: &'static str,
}

/// Rows run one at a time, or they would keep each other's CPUs apart.
static ONE: Mutex<()> = Mutex::new(());
fn one() -> impl Drop {
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}
/// How long a row may look for what it must lose.
const LOSES_WITHIN: Duration = Duration::from_secs(30);
const COUNT: u64 = 8;

impl Row {
    fn run(mut self, on: On) {
        let _one = one();
        self.on = on;
        let loaded = on == On::LoadedEngine;
        let host = thread::available_parallelism().unwrap().get();
        let busy = if loaded { 2 * host } else { 0 };
        // Beside a load, each round takes much longer, and longer still if three CPUs must run at once.
        let slower = match (loaded, self.cpus.len()) {
            (false, _) => 1,
            (true, 1 | 2) => 8,
            (true, _) => 40,
        };
        // A real CPU keeps a word that others want for a long time. In `lock` the two met only 7 times in 400,000 rounds.
        let rarer = if on == On::Host { 10 } else { 1 };
        let races = host >= self.cpus.len().max(2);
        if !races {
            let way = match on {
                On::Engine => "",
                On::LoadedEngine => "loaded::",
                On::Host => "natively::",
            };
            let name = way.to_owned() + self.name;
            // Past the test harness, which would show it only for a row that fails.
            writeln!(
                std::io::stderr(),
                "NO RACE TRIED: {name} has only {host} CPUs here"
            )
            .expect("a green row that has shown nothing must say so");
            let ci = std::env::var_os("CI").is_some();
            assert!(!ci, "{name} can't race on {host} CPUs, and in CI it must");
        }
        let (rounds, want) = match races {
            true => (self.rounds / slower, (self.met / slower / rarer).max(1)),
            false => (100, 0),
        };
        let quit = AtomicBool::new(false);
        let end = thread::scope(|s| {
            for _ in 0..busy {
                s.spawn(|| {
                    while !quit.load(Relaxed) {
                        hint::spin_loop()
                    }
                });
            }
            let end = self.go_on(rounds, want, races, LOSES_WITHIN);
            quit.store(true, Relaxed);
            end
        });
        if let Err(why) = end {
            panic!("{}: {why}", self.name);
        }
    }

    /// Runs machines until they have met `want` times, and a row that must lose has lost.
    fn go_on(
        &self,
        rounds: u64,
        want: u64,
        races: bool,
        loses_within: Duration,
    ) -> Result<(), String> {
        let must_lose = races && matches!(self.check, LosesAdds | GoesWrong);
        let start = Instant::now();
        let (mut met, mut lost, mut machines) = (0, 0, 0);
        loop {
            let (met_now, wrong, detail) = self.once(rounds)?;
            machines += 1;
            met += met_now;
            let took = start.elapsed();
            let so_far =
                format!("met {met} times, wrong {wrong}, in {machines} machines and {took:.2?}");
            match self.check {
                LosesAdds | GoesWrong => lost += wrong,
                _ if wrong != 0 => return Err(format!("{}: {so_far}{detail}", self.says)),
                Answers | Code | Sum | Nodes | CutShort => {}
            }
            if met >= want && (lost > 0 || !must_lose) {
                println!("{}: {so_far}, lost {lost}", self.name);
                return Ok(());
            }
            if must_lose && lost == 0 && took > loses_within {
                return Err(format!(
                    "it has to go wrong, and never did: {}: {so_far}",
                    self.says
                ));
            }
            if took > machine::LIMIT {
                return Err(format!(
                    "too slow, and nothing was wrong: {so_far}, and not {want}"
                ));
            }
        }
    }

    /// One machine, from its start to its end: how often its CPUs met, how much was wrong, and any sample detail.
    fn once(&self, rounds: u64) -> Result<(u64, u64, String), String> {
        let machine = match self.on {
            On::Engine | On::LoadedEngine => Machine::new(),
            On::Host => Machine::native(),
        };
        let place = |i: u64| NODES + 128 * i;
        let node = |i: u64| machine.seen(place(i));
        if self.check == Nodes {
            machine.put(SH, node(0));
            (1..COUNT).for_each(|i| machine.put(place(i - 1), node(i)));
        }
        let said = match self.on {
            On::Engine | On::LoadedEngine => machine.run(&self.cpus, rounds),
            On::Host => machine.run_natively(&self.cpus, rounds),
        };
        let said = said.map_err(|why| format!("{}: {why}", self.says))?;
        let wrong: u64 = said.iter().map(|cpu| cpu.wrong).sum();
        let detail = if wrong != 0 && matches!(self.check, Code | CutShort) {
            let samples = machine.wrong_code_samples(&said);
            let shown: Vec<String> = samples.into_iter().map(describe_code_off).collect();
            let more = if wrong > shown.len() as u64 {
                format!(", ... ({wrong} total)")
            } else {
                String::new()
            };
            format!("; off: {}{more}", shown.join(", "))
        } else {
            String::new()
        };
        let met = said.iter().map(|cpu| {
            if self.check == CutShort {
                cpu.cut_short
            } else {
                cpu.met
            }
        });
        let adds: u64 = said.iter().map(|cpu| cpu.rounds).sum();
        let lost = match self.check {
            Sum | LosesAdds => adds.abs_diff(machine.get(SH)),
            Nodes => {
                let mut left = [1; COUNT as usize];
                let mut at = machine.get(SH);
                for _ in 0..2 * COUNT {
                    let i = (0..COUNT).find(|&i| node(i) == at);
                    let Some(i) = i else { break };
                    left[i as usize] -= 1;
                    at = machine.get(place(i));
                }
                left.iter().filter(|&&left: &&i32| left != 0).count() as u64
            }
            Answers | Code | GoesWrong | CutShort => 0,
        };
        Ok((met.sum(), wrong + lost, detail))
    }
}

/// `name: labels, rounds, how often they must meet, what to look at, what it says if that is wrong`.
macro_rules! rows {
    ($($(#[$about:meta])* $name:ident: [$($label:ident)+], $rounds:expr, $met:expr, $check:expr, $says:literal;)+) => {
        mod row {
            use super::*;
            $($(#[$about])* pub fn $name() -> Row {
                Row {
                    on: On::Engine,
                    name: stringify!($name),
                    cpus: vec![$(at!($label)),+],
                    rounds: $rounds,
                    met: $met,
                    check: $check,
                    says: $says,
                }
            })+
        }
        $(#[test] fn $name() { row::$name().run(On::Engine) })+
        mod loaded {
            $(#[test] fn $name() { super::row::$name().run(super::On::LoadedEngine) })+
        }
    };
}

/// The rows that a program could run too. The others need EL1, but for `first_run`: it asks how the engine makes a block.
macro_rules! natively {
    ($($name:ident)+) => {
        mod natively {
            $(#[test] fn $name() { super::row::$name().run(super::On::Host) })+
        }
    };
}
natively! {
    ldxr_ldxr ldxr_lse lse_lse cas_ldxr lock pair casp_casp casp_pair stray_casp slow_casp many_casp long_ldxr long_long full_ldxr full_full
    long_lse store_vs_ldxr store_vs_long stack held
    rewrite rewrite_behind_isb rewrite_beside_store turns_simd turns_odd tear mp_dmb mp_acquire sb_dmb sb_acquire add_plain sb_plain
}

/// Rounds of the rows whose CPUs wait for each other in each one.
const N: u64 = 10_000;
/// Rounds of the others. They meet only now and then.
const MANY: u64 = 400_000;
/// So often a page must change while the engine makes a block from it.
const CUT: u64 = 400;
rows! {
    // The guest's exclusives and atomics. Arm ARM B2.9.
    ldxr_ldxr: [add_ldxr add_ldxr], MANY, N, Sum, "an add was lost";
    ldxr_lse: [add_ldxr add_lse], MANY, N, Sum, "an add was lost";
    lse_lse: [add_lse add_lse], MANY, N, Sum, "an add was lost";
    cas_ldxr: [add_cas add_ldxr], MANY, N, Sum, "an add was lost";
    lock: [add_locked add_locked], MANY, N, Sum, "two had the lock";
    pair: [add_pair add_pair], MANY, N, Sum, "half of a pair was old";
    casp_casp: [add_casp add_casp], MANY, N, Sum, "half of a pair was old";
    casp_pair: [add_casp add_pair], MANY, N, Sum, "half of a pair was old";
    /// One of them has an exclusive store left over that failed.
    stray_casp: [stray_then_casp add_casp], MANY, N, Sum, "half of a pair was old";
    /// One of them does it in Rust, with the other CPU stopped.
    slow_casp: [add_casp_slowly add_casp], N, N / 10, Sum, "half of a pair was old";
    /// Three of them stop all others, each for a window that the engine can't copy.
    many_casp: [add_casp_slowly add_casp_slowly add_casp_slowly add_casp], N, N / 10, Sum, "half of a pair was old";
    /// The engine can't copy this window, so it stops the other CPU.
    long_ldxr: [add_long add_ldxr], N, N / 10, Sum, "an add was lost";
    long_long: [add_long add_long], N, N / 10, Sum, "an add was lost";
    /// The engine has no register for the address in this one, so it takes the same way.
    full_ldxr: [add_full add_ldxr], N, N / 10, Sum, "an add was lost";
    full_full: [add_full add_full], N, N / 10, Sum, "an add was lost";
    long_lse: [add_long add_lse], N, N / 10, Sum, "an add was lost";
    store_vs_ldxr: [add_until store_check], MANY, N, Answers, "a store was lost";
    store_vs_long: [add_until_long store_check], MANY, N / 10, Answers, "a store was lost";
    stack: [stack stack], N, N / 10, Nodes, "two had the same node";
    held: [held_0 held_1], N / 4, N / 4, Answers, "it stored after somebody else had";

    // Pages that move. D5.10, "TLB maintenance requirements".
    unmap: [unmap_0 unmap_1], N, N, Answers, "it read a page that was gone";

    // Code that changes. B2.4.4.
    rewrite: [rewrite_page call_latest], N, N, Code, "it called code that was gone";
    /// The branch that changes stands directly behind the caller's ISB.
    rewrite_behind_isb: [rewrite_page call_behind_isb], N, N, Code, "it called code that was gone";
    rewrite_all: [rewrite_all call_latest], N, N, Code, "it called code that was gone";
    /// The caller stores beside its own code while the other one changes the page that it calls.
    rewrite_beside_store: [rewrite_page call_and_store], N, N, Code, "it called code that was gone";
    first_run: [rewrite_page call_latest call_latest], N, CUT, CutShort, "it called code that was gone";

    // One store is one store. B2.2.1, "Single-copy atomicity".
    turns_simd: [turns_simd_0 turns_simd_1], MANY / 4, MANY / 4, Answers, "a second store wiped out the answer";
    turns_odd: [turns_odd_0 turns_odd_1], MANY / 4, MANY / 4, Answers, "a second store wiped out the answer";
    tear: [tear_0 tear_1], MANY, N, Answers, "it saw half of a store";

    // Which store is seen first. B2.3.
    mp_dmb: [mp_dmb_0 mp_dmb_1], MANY, N, Answers, "it saw the second store and not the first";
    mp_acquire: [mp_acquire_0 mp_acquire_1], MANY, N, Answers, "it saw the second store and not the first";
    sb_dmb: [sb_dmb_0 sb_dmb_1], 5 * N, 5 * N, Answers, "both missed the other's store";
    sb_acquire: [sb_acquire_0 sb_acquire_1], 5 * N, 5 * N, Answers, "both missed the other's store";

    // These two must go wrong. The top of this file says why.
    add_plain: [add_plain add_plain], MANY, N, LosesAdds, "without an atomic no add was lost";
    sb_plain: [sb_plain_0 sb_plain_1], N / 4, 5 * N, GoesWrong, "without a barrier each saw the other's store";
}

/// If `sb_plain` can't lose, it must fail and not go on for good. So here it gets the CPUs of `sb_dmb`, and little time.
#[test]
fn a_row_that_cant_lose_fails() {
    let _one = one();
    let fenced = Row {
        cpus: row::sb_dmb().cpus,
        ..row::sb_plain()
    };
    let end = fenced.go_on(100, 100, true, Duration::from_millis(300));
    let why =
        end.expect_err("a load went before a barrier, or nobody asked whether anything was lost");
    assert!(why.contains("it has to go wrong, and never did"), "{why}");
}

/// Between the two halves of an exclusive, its page gets another frame. The store-exclusive must fail. If it gets the same one
/// again, it may pass, and does now and then.
#[test]
fn an_exclusive_is_of_a_frame() {
    let _one = one();
    let [other, same] = [at!(recycle_other), at!(recycle_same)].map(|entry| {
        let said = Machine::new().run(&[entry], N / 10).unwrap();
        (said[0].wrong, said[0].met)
    });
    assert_eq!(other, (0, 0), "it stored into a frame that it hadn't read");
    assert!(same.1 > 0, "a window that never passes shows nothing");
}

/// A CPU that isn't running can't be told of a flush. When it comes back, it drops what every one of them named, and all it
/// has if there were too many.
#[test]
fn a_cpu_that_was_away_hears_of_each_flush() {
    let _one = one();
    for others in [0, 1, 62, 63, 64, 65, 300] {
        let sees = Machine::new().sees_the_new_page(others);
        assert!(sees, "it read a page that was gone, {others} flushes later");
    }
}
/// A flush of one page leaves the others alone. The kernel flushes pages all the time.
#[test]
fn a_flush_is_for_what_it_names() {
    let _one = one();
    let [few, many] = [1, 100].map(|flushes| Machine::new().walks_beside_flushes(flushes));
    assert_eq!(few, many, "each flush cost a walk");
}

/// A flush of a space is for the pages that aren't global, whichever level runs their code.
#[test]
fn a_space_flush_is_for_its_own_code() {
    let _one = one();
    let answers = Machine::new().calls_its_own();
    assert_eq!(answers, [1, 2], "it called a page that was gone");
}
/// A program's code has links of its own, and the next program may have the same tables and the same addresses.
#[test]
fn a_space_flush_is_for_a_programs_code() {
    let _one = one();
    let answers = Machine::new().a_program_calls_its_own();
    assert_eq!(answers, [1, 2], "it called a page that was gone");
}
/// Its data has two places where a CPU remembers it: its translations, and the pages that translated code uses by itself. This is
/// what keeps one program's pages from the next.
#[test]
fn a_space_flush_is_for_a_programs_data() {
    let _one = one();
    let answers = Machine::new().a_program_reads_its_own();
    assert_eq!(answers, [[1, 2]; 2], "it used a page that was gone");
}
/// A CPU's tables have few places for many pages. A loop that uses two pages with the same ones mustn't throw one of them out
/// for the other each time: it would walk the tables at every turn. That is what a kernel did whose stack and data
/// happened to be so (#4682). Translations have four places, and pages that translated code uses by itself have two.
#[test]
fn pages_with_the_same_places_stay() {
    let _one = one();
    let costs = |pages| [5, 55].map(|rounds| Machine::new().costs_of_going_round(pages, rounds));
    let [[few, _], [many, _]] = costs(4);
    assert_eq!(few, many, "it walked the tables for them again");
    let [[_, few], [_, many]] = costs(2);
    assert_eq!(few, many, "translated code asked for them again");
}
/// So a flush has to look at each of those places. This goes over what a CPU has for a program's loads, stores and calls.
#[test]
fn a_flush_reaches_every_place() {
    every_place(false);
}
#[test]
fn another_cpus_flush_reaches_every_place() {
    every_place(true);
}
fn every_place(by_another: bool) {
    let _one = one();
    let mut wrong = String::new();
    for (flushed, name) in [
        (Flushed::Page, "a page"),
        (Flushed::Space, "a space"),
        (Flushed::Everything, "everything"),
    ] {
        // As many as there are places of either kind. With more pages than places, some have gone before the flush.
        for pages in [2, 4] {
            let found = Machine::new().finds(pages, flushed, by_another);
            if found != Found::all_right(pages) {
                wrong += &format!("a flush of {name} left some of {pages}: {found:?}\n");
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong}");
}
/// The one that it waits for may have no core, if there are more CPUs than those.
#[test]
fn whoever_waits_gives_its_core_away() {
    let _one = one();
    let times = Machine::new().gives_way(10_000);
    // The first few turns are before their block is translated.
    assert!(
        (9..=10).contains(&times),
        "it gave its core away {times} times in 10,000 turns"
    );
}
/// A flush of one page names a space. If the page is global, all of them have it, and so it goes from all of them.
#[test]
fn a_global_page_goes_from_every_space() {
    let _one = one();
    let answers = Machine::new().two_spaces_call();
    assert_eq!(answers, [[1, 1], [2, 2]], "it called a page that was gone");
}
/// A block has the checks that `SCTLR_EL1` asked for when it was made. So it's for no other one.
#[test]
fn a_block_is_for_its_sctlr() {
    let _one = one();
    let [first, again, checked] = Machine::new().odd_loads();
    assert_eq!([first, again], [Syndrome(0); 2]);
    // A data abort at the same level, for the alignment.
    let what = (checked.0 >> 26, checked.0 & 0x3f);
    assert_eq!(what, (0x25, 0x21), "an odd load went through");
}
/// And not for the global ones, which are the kernel's. It flushes a space each time that it goes to one, and mustn't have
/// to find its own blocks again.
#[test]
fn a_space_flush_leaves_the_kernels_code() {
    let _one = one();
    let [few, many] = [10, 110].map(|flushes| Machine::new().leaves_beside_flushes(flushes));
    let each = (many - few) / 100;
    // One is for the flush itself, and one for the block behind it.
    assert!(
        each <= 2,
        "it left translated code {each} times for each flush"
    );
}

/// `DC CVAU` translates its address, so it faults where a load would.
#[test]
fn a_clean_faults_like_a_load() {
    let _one = one();
    let said = Machine::new().run(&[at!(clean)], 1).unwrap();
    assert_eq!(
        (said[0].met, said[0].wrong),
        (0, 1),
        "faults with a page, and without one"
    );
}

/// The wall in front of pages that several share: an atomic stores, so it needs a page that may be written, though it
/// loads too.
#[test]
fn a_page_that_may_only_be_read() {
    let _one = one();
    let said = Machine::new().run(&[at!(read_only)], 1000).unwrap();
    assert_eq!(said[0].met, 0, "an atomic wrote to it");
    assert_eq!(said[0].wrong, 0, "an exclusive wrote to it");
}

/// A block that jumps to its own start goes there without a look at its link. It counts its steps and its instructions all the
/// same, and stops after as many as it may do.
#[test]
fn a_loop_in_one_block_counts_its_steps() {
    let _one = one();
    let machine = Machine::new();
    let mut cpu = machine.cpu(at!(turns));
    let read = |cpu: &Cpu, number| cpu.state.read_operand(machine::register(number)).0;
    // The first block, and then so many turns.
    for (steps, turns) in [(1, 0), (1, 1), (2, 3), (300, 303), (600, 903)] {
        assert_eq!(cpu.run(steps), (steps, Stop::Budget));
        assert_eq!([read(&cpu, 0), read(&cpu, 1)], [1000 - turns, 3 * turns]);
        assert_eq!(cpu.work.executed_blocks, 1 + turns);
        assert_eq!(cpu.work.retired_instructions, 3 + 3 * turns);
    }
    let (steps, stop) = cpu.run(1_000);
    // 97 turns are left, and the block with the `hvc`.
    assert!(matches!(stop, Stop::Event { .. }), "left with {stop:?}");
    assert_eq!(steps, 98);
    assert_eq!([read(&cpu, 0), read(&cpu, 1)], [0, 3_000]);
}
/// `CASP` needs its page to be lent once. The slow way stops all other CPUs, and that is for pages that nobody may lend.
#[test]
fn a_swapped_pair_stays_in_translated_code() {
    let _one = one();
    // A lent page has its place by the last bits of its number. The two pairs differ in the bit that doesn't count, so a look
    // at the wrong place finds one of them all the same.
    for pair in [SH, SH + (2 << 20)] {
        let machine = Machine::new();
        let mut cpu = machine.cpu(at!(add_casp));
        for (number, value) in [(0, machine.seen(pair)), (28, 1000)] {
            cpu.state
                .write_operand(machine::register(number), RegisterValue(value));
        }
        let (_, stop) = cpu.run(100_000);
        assert!(matches!(stop, Stop::Event { .. }), "left with {stop:?}");
        assert_eq!(machine.get(pair), 1000);
        let times = cpu.work.memory_exits;
        // The load at the start finds no page either.
        assert!(
            times <= 1,
            "it left translated code {times} times for {pair:#x}"
        );
    }
}
/// A `CASP` or a `CAS` isn't part of any exclusive that was there before it. It finishes, and stays in translated code. Only
/// a load that nobody stored behind keeps the CPU out of it, and no longer than its window.
#[test]
fn an_exclusive_that_is_left_over_stops_no_atomic() {
    let _one = one();
    // Each of the two exclusives leaves it, and so does the load at the start.
    for (name, entry, most) in [
        ("a stray store and CASP", at!(stray_then_casp), 2),
        ("a stray store and CAS", at!(stray_then_cas), 3),
        (
            "a stray store, CLREX, ERET and CASP",
            at!(stray_and_back),
            2,
        ),
        ("a load and CASP", at!(open_then_casp), 2 + WINDOW_BLOCKS),
        (
            "a load elsewhere and CASP",
            at!(open_elsewhere_then_casp),
            2 + WINDOW_BLOCKS,
        ),
    ] {
        let (sum, times) = adds_alone(entry, |_| {});
        assert_eq!(sum, 1000, "{name}: it never finished");
        assert!(
            times <= most,
            "{name}: it left translated code {times} times"
        );
    }
}
/// Without the MMU no page is ever lent, so all of it runs in Rust.
#[test]
fn atomics_finish_without_the_mmu() {
    let _one = one();
    for (name, entry) in [("LDXR and STXR", at!(add_ldxr)), ("CASP", at!(add_casp))] {
        let (sum, _) = adds_alone(entry, |cpu| cpu.state.el1.sctlr = Sctlr(0));
        assert_eq!(sum, 1000, "{name}: it never finished");
    }
}
/// 1,000 rounds on the machine's only CPU: how far the word is then, and how often it left translated code.
fn adds_alone(entry: u64, change: impl FnOnce(&mut Cpu)) -> (u64, u64) {
    let machine = Machine::new();
    let mut cpu = machine.cpu(entry);
    cpu.state
        .write_operand(machine::register(28), RegisterValue(1000));
    change(&mut cpu);
    let _ = cpu.run(100_000);
    (machine.get(SH), cpu.work.memory_exits)
}
/// So do the choice of a stack pointer, the other one's value, and masking interrupts.
#[test]
fn stacks_change_in_translated_code() {
    let _one = one();
    let (cpu, dispatches) = Machine::new().alone(at!(stacks));
    let read = |number| cpu.read_operand(machine::register(number)).0;
    assert_eq!([9, 10, 3].map(read), [0x1020, 0x2010, 0x1060]);
    assert_eq!([cpu.sp_el0.0, cpu.sp_el1.0], [0x1060, 0x2010]);
    assert_eq!(
        (cpu.pstate.sp, cpu.pstate.daif.0 & 3),
        (StackSelect::El1, 3)
    );
    assert!(
        dispatches <= 2,
        "it left translated code {dispatches} times"
    );
}
#[test]
fn the_stack_in_use_has_no_name() {
    let _one = one();
    let machine = Machine::new();
    let mut cpu = machine.cpu(at!(own_stack));
    cpu.state.el1.vbar = VirtualAddress(at!(fault_vectors));
    let start = cpu.state.pc.0;
    // As far as the instruction itself, which is undefined.
    while cpu.state.el1.esr.0 == 0 {
        assert_eq!(cpu.run(1).1, Stop::Budget);
    }
    assert_eq!(
        (cpu.state.el1.esr.0, cpu.state.el1.elr.0),
        (1 << 25, start + 4)
    );
}
/// A system register that is only a value stays in translated code, and so does a load of what is beside the code. The kernel
/// does both dozens of times for each call of a program.
#[test]
fn a_mere_value_stays_in_translated_code() {
    let _one = one();
    let (cpu, dispatches) = Machine::new().alone(at!(values));
    let read = |number| cpu.read_operand(machine::register(number)).0;
    let (all, word) = (u64::MAX, u64::from(u32::MAX));
    // SPSR_EL1 and ESR_EL1 have 32 bits.
    let written = [all, all - 1, word - 2, word - 3, all - 4, all - 5, all - 6];
    assert_eq!([7, 8, 9, 10, 11, 12, 13].map(read), written);
    assert_eq!(read(14), 0);
    let beside = 0x1234_5678_fedc_ba98;
    assert_eq!(
        [15, 16, 17].map(read),
        [0xfedc_ba98, beside, 0xffff_ffff_fedc_ba98]
    );
    let el1 = &cpu.el1;
    let kept = [el1.tpidr.0, el1.elr.0, el1.spsr.0, el1.esr.0, el1.far.0];
    assert_eq!(kept, [0, written[1], written[2], written[3], written[4]]);
    assert_eq!(
        [cpu.named.tpidrel0.0, cpu.named.tpidrroel0.0],
        [written[5], written[6]]
    );
    // One for the block, and one more after the first load has asked for its page.
    assert!(
        dispatches <= 3,
        "it left translated code {dispatches} times"
    );
}
/// All 32 vector registers get into translated code and out of it again, whichever block uses them (#5486).
#[test]
fn every_vector_register_gets_there_and_back() {
    let _one = one();
    let machine = Machine::new();
    let mut cpu = machine.cpu(at!(doubles));
    let first = |n: usize| ((n as u128 + 1) << 64) | (n as u128 + 101);
    cpu.state.vectors = std::array::from_fn(first);
    assert!(matches!(cpu.run(1_000).1, Stop::Event { .. }));
    let now = cpu.state.vectors;
    let lost: Vec<_> = (0..32).filter(|&n| now[n] != 2 * first(n)).collect();
    assert!(
        lost.is_empty(),
        "these vector registers were lost: {lost:?}"
    );
}
/// The kernel looks at the clock with each call of a program.
#[test]
fn the_clock_is_read_in_translated_code() {
    let _one = one();
    let machine = Machine::new();
    let (cpu, dispatches) = machine.alone(at!(clock));
    let Ticks(latest) = machine.counter.now();
    let [first, second] = [9, 10].map(|number| cpu.read_operand(machine::register(number)).0);
    assert!(0 < first && first <= second, "{first} and then {second}");
    assert!(
        second <= latest,
        "its counter says {second}, and only {latest} have gone by"
    );
    // As in the test above.
    assert!(
        dispatches <= 3,
        "it left translated code {dispatches} times"
    );
}
/// The signal that Linux gives a program for this exception (Arm ARM D13.2.37 for the numbers).
fn signal_for(exception: Syndrome) -> libc::c_int {
    let (class, status) = (exception.0 >> 26, exception.0 & 0x3f);
    match class {
        // An abort. 0x21 is an alignment fault, and the rest is about pages.
        0x20 | 0x24 if status == 0x21 => libc::SIGBUS,
        0x20 | 0x24 => libc::SIGSEGV,
        // The PC, and the stack.
        0x22 | 0x26 => libc::SIGBUS,
        0x3c => libc::SIGTRAP,
        // Undefined, or a system register that the program may not use.
        0 | 0x18 => libc::SIGILL,
        _ => panic!("no program should get {exception:?}"),
    }
}
/// The same programs on the engine and on the host's own CPU: the same instruction faults, with the same
/// signal.
#[test]
fn faults_are_those_of_a_real_cpu() {
    let mut wrong = Vec::new();
    macro_rules! compare {
        ($($name:ident: $signal:ident)+) => {$({
            let (exception, at) = Machine::new().fault(at!($name));
            let host = Machine::native().fault_natively(at!($name));
            let all = format!("{}: {exception:x?} at {at:#x}, and the host: {host:x?}", stringify!($name));
            println!("{all}");
            if (signal_for(exception), at) != host || host.0 != libc::$signal {
                wrong.push(all);
            }
        })+};
    }
    let _one = one();
    compare! {
        stack_load: SIGBUS
        stack_store: SIGBUS
        stack_byte: SIGBUS
        stack_pair: SIGBUS
        stack_vector: SIGBUS
        stack_vectors: SIGBUS
        stack_acquire: SIGBUS
        stack_exclusive: SIGBUS
        stack_window: SIGBUS
        odd_acquire: SIGBUS
        odd_release: SIGBUS
        odd_exclusive: SIGBUS
        odd_pair: SIGBUS
        odd_jump: SIGBUS
        nothing_there: SIGSEGV
        breakpoint: SIGTRAP
        undefined: SIGILL
        privileged: SIGILL
    }
    // These get to their end, which is undefined.
    compare! {
        stack_prefetch: SIGILL
        stack_address: SIGILL
        even_stack: SIGILL
        odd_load: SIGILL
    }
    assert!(
        wrong.is_empty(),
        "another fault than on the host's CPU: {wrong:#?}"
    );
}

/// A kick that is there already when somebody enters the CPU.
#[test]
fn kick_before_entry() {
    let _one = one();
    let entered = Machine::new().enter_kicked(at!(add_lse));
    assert_eq!(entered, (0, false), "it ran a block after a kick");
}

#[test]
fn a_kick_ends_a_loop() {
    let _one = one();
    assert_eq!(Machine::new().kick_a_loop(at!(spin)), "Kicked");
}

#[test]
fn code_off_names_old_and_new() {
    // r = b + 2 when a == b: diff = 2, bound = 1 -> new by 1.
    assert_eq!(
        describe_code_off(2 | (1 << 8)),
        "new by 1 (diff 2, allowed 0..=1)"
    );
    // r = a - 1 when a == b: diff = 63, bound = 1 -> old by 1.
    assert_eq!(
        describe_code_off(63 | (1 << 8)),
        "old by 1 (diff 63, allowed 0..=1)"
    );
    // r = a - 3 when b == a + 1: diff = 61, bound = 2 -> old by 3.
    assert_eq!(
        describe_code_off(61 | (2 << 8)),
        "old by 3 (diff 61, allowed 0..=2)"
    );
    // Exact halfway tie: bound = 2, diff = 33 -> new_by = 31, old_by = 31.
    assert_eq!(
        describe_code_off(33 | (2 << 8)),
        "off (+31/-31) (diff 33, allowed 0..=2)"
    );
}
