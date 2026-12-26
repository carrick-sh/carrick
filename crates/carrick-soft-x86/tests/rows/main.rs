//! Two and three soft CPUs at the same time, on the same few bytes. Each row is a small guest in `guest.s`
//! without a kernel, and asks one question.
//!
//! - **A row counts how often its CPUs met,** and wants to see so many meetings. If they never ran at the same
//!   moment, it has shown nothing.
//!   In `first_run` a page changes while the engine makes a block from it. In `second_run` a CPU wants to run a page that
//!   another one is still making into code. The guest can't see these moments, so the engine counts them, and the two rows go
//!   on until there have been enough.
//! - **Each row runs twice:** by itself, and under `loaded` beside twice as many busy threads as there are CPUs.
//! - **No two CPUs of a row share one of the host's.** Each has a share of them for itself. The host's CPUs are the logical
//!   ones that Linux counts, so two of them may be threads of one core.
//! - **If the host has too few CPUs there is no race.** The row's CPUs run in turns then, so it only checks its answers. It
//!   says so on the terminal, even if it passes: "NO RACE TRIED". `first_run` and `second_run` need three, the others two.
//!   In CI, where `CI` is set, such a row fails: nobody reads the terminal there. It also fails if a mistake is planted.
//!   Whether it notices that one would be luck.
//! - **A row that hangs is over in seconds,** and says how far each CPU got.
//! - **Two rows must go wrong:** `inc_plain` and `sb_plain`. They show that this machine really runs two CPUs at
//!   once, and that a loss would be seen. How often that happens is up to the host's CPUs, so these two go on as well
//!   until it has. If it never does, they fail.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

mod machine;

use machine::{D0, Machine, Moment, Moments, OTHER, PML4, Ram, Run};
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

std::arch::global_asm!(include_str!("guest.s"), options(att_syntax, raw));

/// Where the guest's code begins, and each label in it.
const BLOB: u64 = 0x2_0000;
/// The page that everybody shares, and what is where in it. As in `guest.s`.
const SH: u64 = 0x1_0000;
mod shared {
    pub const ROUNDS: u64 = 0x88;
    pub const WANT: u64 = 0x8c;
    pub const NCPU: u64 = 0x84;
    pub const DONE: u64 = 0x90;
    pub const ENOUGH: u64 = 0x94;
    pub const FAIL_A: u64 = 0x100;
    pub const FAIL_B: u64 = 0x104;
    pub const BADV: u64 = 0x108;
    pub const BADF: u64 = 0x10c;
    pub const MET: u64 = 0x110;
    pub const FAIL_C: u64 = 0x120;
    pub const NEW_CR4: u64 = 0x400;
    pub const SPACES: u64 = 0x410;
    /// One for each CPU, 64 bytes apart. The guest finds its own in %r11.
    pub const PROGRESS: u64 = 0x340;
}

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

/// What a row must have seen when it's over.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Must {
    /// Nothing wrong.
    BeRight,
    /// Old code is allowed, because nothing serialized. Rubbish isn't.
    NotBeRubbish,
    /// It must have lost something.
    Lose,
}
use Must::*;

struct Row {
    name: &'static str,
    cpus: Vec<u64>,
    /// How many rounds, and how often the CPUs must meet in them. A row whose rounds have no number goes on
    /// until they have met that often. Rows whose moment is rarer (`first_run`, `second_run`, `retire`, and
    /// `sb_plain`) stop a machine early once their moment has come often enough, using `rounds` only as a
    /// per-machine cap.
    rounds: u32,
    met: u32,
    must: Must,
    /// What it means if it doesn't.
    says: &'static str,
}

/// What one machine has shown.
struct Seen {
    /// How often its CPUs met.
    met: u32,
    /// How often something was lost. Only in a row that must [`Lose`].
    lost: u32,
    /// Non-empty if the machine ran out of its time limit while every CPU was still getting on.
    late: Option<String>,
}

/// Rows run one at a time, or they would keep each other's CPUs apart.
static ONE: Mutex<()> = Mutex::new(());

impl Row {
    fn run(self, loaded: bool) {
        let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
        let host = thread::available_parallelism().unwrap().get();
        let busy = if loaded { 2 * host } else { 0 };
        // Beside a load, each round takes much longer, and longer still if three CPUs must run at once.
        let part = match (loaded, self.cpus.len()) {
            (false, _) => 1,
            (true, 1 | 2) => 8,
            (true, _) => 40,
        };
        // If the host has fewer CPUs than the row they run in turns, and each time that one waits for another costs a time slice.
        // No race shows then, and they needn't meet. Every answer must be right all the same.
        let (needs, turns) = (self.needs(), self.takes_turns(host));
        if turns {
            // Past the test harness, which would show it only for a row that fails.
            let name = if loaded { "loaded::" } else { "" }.to_owned() + self.name;
            let said = writeln!(
                std::io::stderr(),
                "NO RACE TRIED: {name} needs {needs} logical CPUs and this host has {host}. Its CPUs run in turns."
            );
            said.expect("a green row that has shown nothing must say so");
            let why = [
                ("CI", "in CI"),
                ("CARRICK_PLANTED", "to notice a planted mistake"),
            ];
            for (set, why) in why {
                assert!(
                    std::env::var_os(set).is_none(),
                    "{name} can't race here, and {why} it must: it needs {needs} logical CPUs, not {host}"
                );
            }
        }
        let (rounds, want) = match turns {
            true => (TURNS, 0),
            false => (self.rounds / part, (self.met / part).max(1)),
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
            let end = self.go_on(rounds, want, host, busy, machine::LIMIT);
            quit.store(true, Relaxed);
            end
        });
        if let Err(why) = end {
            panic!("{why}");
        }
    }

    /// Runs the row until its moment has come often enough (and a row that must lose has lost), stopping each
    /// machine as soon as the remaining target is reached.
    fn go_on(
        &self,
        rounds: u32,
        want: u32,
        host: usize,
        busy: usize,
        limit: Duration,
    ) -> Result<(), String> {
        let name = self.name;
        let may_repeat = self.moment().is_some() || name == "retire";
        let must_lose = self.must == Lose && !self.takes_turns(host);
        let start = Instant::now();
        let (mut met, mut lost, mut machines) = (0, 0, 0);
        loop {
            machines += 1;
            let need = if met < want { want - met } else { want };
            let remaining = limit.saturating_sub(start.elapsed());
            let seen = self.once(rounds, need, host, busy, remaining)?;
            met += seen.met;
            lost += seen.lost;
            if seen.late.is_none() && met >= want && (lost > 0 || !must_lose) {
                return Ok(());
            }
            let took = start.elapsed();
            let detail = seen
                .late
                .as_deref()
                .map_or(String::new(), |d| format!(" ({d})"));
            let so_far = format!("met {met} times, in {machines} machines and {took:.2?}{detail}");
            if seen.late.is_none() && met < want && !may_repeat {
                return Err(format!("{name}: they must meet {want} times: {so_far}"));
            }
            if seen.late.is_some() || took > limit {
                return Err(if must_lose && lost == 0 {
                    let says = self.says;
                    format!("{name}: it has to go wrong, and never did: {says}: {so_far}")
                } else if met == 0 && want > 0 {
                    format!(
                        "{name}: its moment never came, and nothing was wrong: {so_far}, and not {want}"
                    )
                } else {
                    format!("{name}: too slow, and nothing was wrong: {so_far}, and not {want}")
                });
            }
        }
    }

    /// Which engine-counted moment this row looks for, if any.
    fn moment(&self) -> Option<Moment> {
        match self.name {
            "first_run" => Some(Moment::CutShort),
            "second_run" => Some(Moment::HalfWay),
            _ => None,
        }
    }
    /// How often the row's moment came, if the engine counts it.
    fn moments(&self, seen: Moments) -> Option<u32> {
        self.moment().map(|kind| match kind {
            Moment::CutShort => seen.cut_short,
            Moment::HalfWay => seen.half_way,
        })
    }
    /// Whether the host has too few cores for a race.
    fn takes_turns(&self, host: usize) -> bool {
        host < self.needs()
    }
    fn needs(&self) -> usize {
        self.cpus.len().max(2)
    }

    /// One machine, from its start to its end.
    fn once(
        &self,
        rounds: u32,
        want: u32,
        host: usize,
        busy: usize,
        limit: Duration,
    ) -> Result<Seen, String> {
        let ram = Ram::new();
        ram.load(self.cpus.len());
        ram.word(SH + shared::ROUNDS).store(rounds, Relaxed);
        ram.word(SH + shared::WANT).store(want, Relaxed);
        let machine = Machine::new(ram);
        let counts = [shared::FAIL_A, shared::FAIL_B, shared::FAIL_C];
        let end = machine.run(&Run {
            cpus: &self.cpus,
            host_retires: (self.name == "retire").then_some((rounds, want)),
            moment: self.moment().map(|kind| (kind, want)),
            must_be_0: match self.must {
                BeRight => &counts,
                NotBeRubbish => &counts[1..],
                Lose => &[],
            },
            limit,
        });
        let get = |at| machine.ram().word(SH + at).load(Relaxed);
        let wrong = counts.map(get);
        let met = (self.moments(end.moments)).unwrap_or_else(|| get(shared::MET));
        let Row { name, says, .. } = self;
        let report = format!(
            "met {met} times, wrong {wrong:?}, {} CPUs {} {host}, {busy} busy threads, {:.2?}",
            self.cpus.len(),
            if self.takes_turns(host) {
                "in turns on"
            } else {
                "on"
            },
            end.took,
        );
        println!("{name}: {report}");
        let report = format!(
            "{report}, the last {:#x} against {:#x}{}",
            get(shared::BADV),
            get(shared::BADF),
            end.note,
        );
        if let Some(why) = end.why {
            if end.too_slow {
                return Ok(Seen {
                    met,
                    lost: wrong[0],
                    late: Some(format!("{why}; {report}")),
                });
            }
            return Err(format!("{name}: {says}: {why}; {report}"));
        }
        let right = match self.must {
            BeRight => wrong == [0; 3],
            NotBeRubbish => wrong[1..] == [0; 2],
            Lose => true,
        };
        if right {
            Ok(Seen {
                met,
                lost: wrong[0],
                late: None,
            })
        } else {
            Err(format!("{name}: {says}: {report}"))
        }
    }
}

/// `name: labels, rounds, how often they must meet, what it must do, what it says if it doesn't`.
macro_rules! rows {
    ($($(#[$about:meta])* $name:ident: [$($label:ident)+], $rounds:expr, $met:expr, $must:expr, $says:literal;)+) => {
        mod row {
            use super::*;
            $($(#[$about])* pub fn $name() -> Row {
                Row {
                    name: stringify!($name),
                    cpus: vec![$(at!($label)),+],
                    rounds: $rounds,
                    met: $met,
                    must: $must,
                    says: $says,
                }
            })+
        }
        $(#[test] fn $name() { row::$name().run(false) })+
        mod loaded {
            $(#[test] fn $name() { super::row::$name().run(true) })+
        }
    };
}

/// Rounds of the rows whose fault shows often enough. A round takes some microseconds.
const N: u32 = 10_000;
/// So often a page must change while the engine makes a block from it. If the block keeps old bytes, each of these gives one
/// wrong answer.
const CUT: u32 = 10;
/// So often a CPU must find a page half way to code. If it doesn't wait there, it may run what another CPU still changes. That
/// needs luck, but not much: 100 runs of 100 noticed it.
const HALF_WAY: u32 = 100;
/// And of those where it hides between two instructions of the host.
const MANY: u32 = 250_000;
/// And of all of them, if the host has too few CPUs for a race.
const TURNS: u32 = 100;
rows! {
    // Code that changes. Intel's manual, volume 3A, "Handling Self- and Cross-Modifying Code".
    /// The writer sets a flag. The other CPU reads it, serializes, and runs the page.
    smc_flag: [smc_flag_0 smc_flag_1], N, N, BeRight, "it ran the old code";
    /// The flag is the code itself.
    smc_self: [smc_self_0 smc_self_1], N, N, BeRight, "it saw the new bytes, and ran the old ones";
    smc_ipi: [smc_ipi_0 smc_ipi_1], N, N, BeRight, "it ran the old code after an interrupt";
    smc_nobar: [smc_nobar_0 smc_nobar_1], N, N, NotBeRubbish, "it ran what nobody has written";
    smc_rep: [smc_rep_0 smc_rep_1], N / 4, N / 4, BeRight, "it ran the old code of one of three pages";
    smc_mutual: [smc_mutual_0 smc_mutual_1], 0, N, BeRight, "two that change one page lost a change";
    first_run: [first_run_0 first_run_1 first_run_1], N, CUT, BeRight,
        "it ran an instruction that was gone before the page was finished";
    second_run: [second_run_0 second_run_1 first_run_1], N, HALF_WAY, BeRight,
        "it ran a page that somebody could still write";

    // Pages that move. The same volume, "Propagation of Paging-Structure Changes to Multiple Processors".
    code_remap: [code_remap_0 code_remap_1], N, N, BeRight, "it ran a page that had moved";
    pte_flip: [pte_flip_0 pte_flip_1], N, N, BeRight, "it ran the page that was there before the flush";
    data_remap: [data_remap_0 data_remap_1], N, N, BeRight, "it used the old page after the flush";
    unmap: [unmap_0 unmap_1], N, N, BeRight, "it reached a page that was gone";
    /// The host takes the page away, and waits for the CPU. Sometimes that is out already.
    retire: [retire_0], N, N / 10, BeRight, "it stored into a frame that the host had taken";

    // Locks. The same volume, "Locked Atomic Operations".
    inc_plain: [inc_plain_0 inc_plain_1], 0, N, Lose, "without a lock nothing was lost";
    lock_line: [lock_line_0 lock_line_1], 0, N, BeRight, "a locked add was lost";
    lock_neighbour: [lock_neighbour_0 lock_neighbour_1], 0, N, BeRight, "a lock damaged what is beside it";
    lock_two_words: [lock_two_words_0 lock_two_words_1], 0, N, BeRight, "a lock damaged what is beside it";
    lock_cross_line: [lock_cross_line_0 lock_cross_line_1], 0, N, BeRight, "an update across two lines was lost";
    line_vs_lock: [line_vs_lock_0 line_vs_lock_1], 0, N / 4, BeRight, "an update across two lines was lost";
    line_vs_store: [line_vs_store_0 line_vs_store_1], 0, N / 4, BeRight, "an update across two lines was lost";
    split_vs_split: [split_vs_split_0 split_vs_split_1], 0, N / 4, BeRight, "an update across two pages was lost";
    split_vs_lock: [split_vs_lock_0 split_vs_lock_1], 0, N / 4, BeRight, "an update across two pages was lost";
    split_vs_store: [split_vs_store_0 split_vs_store_1], 0, N / 4, BeRight, "an update across two pages was lost";
    xchg_line: [xchg_line_0 xchg_line_1], 0, N, BeRight, "nobody got the lock, or two did";
    xchg_split: [xchg_split_0 xchg_split_1], 0, N / 4, BeRight, "nobody got the lock, or two did";
    lock_code_page: [lock_code_page_0 lock_code_page_1], 0, N / 4, BeRight, "a locked add to a page of code was lost";

    // One store is one store. The same volume, "Guaranteed Atomic Operations" and "Memory Ordering".
    turns_stos: [turns_stos_0 turns_1], MANY, MANY, BeRight, "a second store wiped out the answer";
    turns_pop: [turns_pop_0 turns_1], MANY, MANY, BeRight, "a second store wiped out the answer";
    turns_avx: [turns_avx_0 turns_1], MANY, MANY, BeRight, "a second store wiped out the answer";
    turns_x87: [turns_x87_0 turns_1], MANY, MANY, BeRight, "a second store wiped out the answer";
    turns_frame: [turns_frame_0 turns_frame_1], MANY, MANY, BeRight, "a second store wiped out the answer";
    turns_split: [turns_split_0 turns_split_1], MANY, MANY, BeRight, "a second store wiped out the answer";
    tear_16: [tear_16_0 tear_16_1], 0, 10 * N, BeRight, "it saw half of a 16-byte store";

    // Which store is seen first.
    mp: [mp_0 mp_1], 0, 10 * N, BeRight, "it saw the second store and not the first";
    sb_plain: [sb_plain_0 sb_plain_1], 10 * N, 1, Lose, "without a fence each saw the other's store";
    sb_fence: [sb_fence_0 sb_fence_1], N, N, BeRight, "a load went before the fence";
    sb_cpuid: [sb_cpuid_0 sb_cpuid_1], N, N, BeRight, "a load went before CPUID";
    sb_invlpg: [sb_invlpg_0 sb_invlpg_1], N, N, BeRight, "a load went before INVLPG";
}

/// `sb_plain` goes on until each CPU has missed the other's store once. If that can't happen, it must fail and not go on for
/// good. So here it gets the CPUs of `sb_fence`, and little time.
#[test]
fn a_row_that_cant_lose_fails() {
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    let Row { must, says, .. } = row::sb_plain();
    let fenced = Row {
        must,
        says,
        ..row::sb_fence()
    };
    // As if there were two cores: with one, it wouldn't have to lose.
    let end = fenced.go_on(TURNS, TURNS, 2, 0, Duration::from_millis(300));
    let why =
        end.expect_err("a load went before a fence, or nobody asked whether anything was lost");
    assert!(why.contains("it has to go wrong, and never did"), "{why}");
}

/// `first_run` and `second_run` go on until their moment has come. If it never does, that isn't "too slow". Here `first_run`
/// gets the CPUs of `sb_fence` (which never change code: once in short machines so `go_on` notices, and once in a machine
/// longer than the time limit so a single-machine timeout notices too), and `second_run` gets one CPU (so no second CPU
/// can ever find a page half way to code).
#[test]
fn a_row_whose_moment_never_comes_says_so() {
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    for (still, rounds) in [
        (
            Row {
                name: row::first_run().name,
                ..row::sb_fence()
            },
            TURNS,
        ),
        (
            Row {
                name: row::first_run().name,
                ..row::sb_fence()
            },
            MANY,
        ),
        (
            Row {
                name: row::second_run().name,
                cpus: vec![at!(first_run_0)],
                ..row::sb_fence()
            },
            TURNS,
        ),
    ] {
        let end = still.go_on(rounds, 1, 2, 0, Duration::from_millis(100));
        let why = end.expect_err("nobody asked whether it ever happened");
        assert!(why.contains("its moment never came"), "{why}");
    }
}

/// A kick that is there already when somebody enters the CPU.
#[test]
fn kick_before_entry() {
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    let ram = Ram::new();
    ram.load(1);
    let (blocks, moved) = Machine::new(ram).enter_kicked(at!(mp_0));
    assert_eq!((blocks, moved), (0, false), "it ran a block after a kick");
}

/// `MOV CR3` takes away what the CPU knows of the space before. This is what keeps one program's pages from the next, and arm64
/// has the same test. The CPU remembers data in two places, one for loads and one for stores.
#[test]
fn a_space_flush_is_for_a_programs_data() {
    a_new_space(CR4);
}
/// Without `CR4.PGE` it takes away the global pages too, and that's another way through the engine.
#[test]
fn a_flush_of_everything_is_for_a_programs_data() {
    a_new_space(CR4 & !(1 << 7));
}
/// As our kernel has it, which has no use for `PCIDE`.
const CR4: u64 = 0x0034_06f0;

fn a_new_space(cr4: u64) {
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    let [even, odd] = [D0 | 3, (D0 + 0x1000) | 3];
    // Two programs with tables of their own. And two of which the second one got the first one's table.
    for (how, spaces) in [
        ("another table", [(PML4, even), (OTHER, even)]),
        ("the same table", [(PML4, even), (PML4, odd)]),
    ] {
        let ram = Ram::new();
        ram.load(1);
        ram.word(SH + shared::ROUNDS).store(TURNS, Relaxed);
        ram.put(SH + shared::NEW_CR4, cr4);
        for (at, (table, entry)) in (SH + shared::SPACES..).step_by(16).zip(spaces) {
            ram.put(at, table);
            ram.put(at + 8, entry);
        }
        let machine = Machine::new(ram);
        let end = machine.run(&Run {
            cpus: &[at!(new_space_0)],
            host_retires: None,
            moment: None,
            must_be_0: &[],
            limit: machine::LIMIT,
        });
        let get = |at| machine.ram().word(SH + at).load(Relaxed);
        let [loads, stores] = [shared::FAIL_A, shared::FAIL_B].map(get);
        assert_eq!((end.why, get(shared::MET)), (None, TURNS), "{how}");
        assert!(
            (loads, stores) == (0, 0),
            "it used a page that was gone: {loads} loads and {stores} stores in {TURNS} rounds, {how}"
        );
    }
}
