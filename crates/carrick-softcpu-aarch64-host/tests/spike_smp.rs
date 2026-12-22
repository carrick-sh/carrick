//! Spike #4398: can the soft arm64 engine run several CPUs at once with
//! correct atomics, and at what cost? Throwaway; it doesn't land on main.
//!
//! Two host threads, two engine instances, one shared guest RAM, no kernel and
//! no zone, seat or lifecycle code. Every guest program is position-independent
//! and is also called natively, on the same memory, as the comparison.
//!
//! cargo test --release -p carrick-softcpu-aarch64-host --test spike_smp -- \
//!     --ignored --nocapture --test-threads=1
#![cfg(all(target_arch = "aarch64", target_os = "linux"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "spike_smp/machine.rs"]
mod machine;
#[path = "spike_smp/programs.rs"]
mod programs;

use machine::{Atomics, BASE, Engine, Flush, NOWHERE, Native, PAGE, Ram, Runner, Today};
use programs as p;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Instant;

/// Guest addresses the programs use, all identity-mapped.
const X: u64 = BASE + 0x20_0000;
const Y: u64 = BASE + 0x24_0000;
const RESULTS: [u64; 2] = [BASE + 0x28_0000, BASE + 0x2c_0000];
const FLAGS: [u64; 2] = [BASE + 0x30_0000, BASE + 0x30_1000];
const NODES: u64 = BASE + 0x31_0000;
const JIT: u64 = BASE + 0x32_0000;
/// The page the unmap rows take away, and the frame behind it.
const WINDOW: u64 = BASE + 0x34_0000;
const FRAME: u64 = BASE + 0x35_0000;

fn rounds(n: u64) -> u64 {
    let scale: f64 = std::env::var("SPIKE_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1.0);
    ((n as f64 * scale) as u64).max(n.min(64))
}

/// Run `f` idle, then with two busy threads per host CPU.
fn idle_and_loaded(mut f: impl FnMut(&str)) {
    f("idle");
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..2 * std::thread::available_parallelism().unwrap().get() {
            s.spawn(|| {
                while !stop.load(Relaxed) {
                    std::hint::spin_loop();
                }
            });
        }
        f("loaded");
        stop.store(true, Relaxed);
    });
}

/// Every test owns the one guest RAM while it runs, however many test threads
/// the caller asked for.
fn alone() -> std::sync::MutexGuard<'static, ()> {
    static RAM: std::sync::Mutex<()> = std::sync::Mutex::new(());
    RAM.lock().unwrap_or_else(|failed| failed.into_inner())
}

fn row(name: &str, load: &str, who: &str, text: String) {
    static LAST: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);
    let last = LAST.lock().unwrap().replace(Instant::now());
    let took = last.map_or(0.0, |at| at.elapsed().as_secs_f64());
    println!("SPIKE {name:<22} {load:<6} {who:<22} {text} took={took:.1}s");
}

/// The runners each correctness row compares.
fn runners() -> Vec<Box<dyn Runner>> {
    vec![
        Box::new(Native::new()),
        Box::new(Engine::new(Atomics::Native, Flush::Rendezvous)),
    ]
}

/// Two CPUs add to one word; the total must be exact.
fn counter(r: &dyn Runner, a: &p::Prog, b: &p::Prog, n: u64) -> (i64, f64) {
    r.ram().zero();
    let t = Instant::now();
    r.pair([(a, vec![X, n]), (b, vec![X, n])]);
    let ns = t.elapsed().as_nanos() as f64 / (2 * n) as f64;
    (r.ram().get(X) as i64 - 2 * n as i64, ns)
}

#[test]
#[ignore = "spike #4398: needs a Linux arm64 host"]
fn spike_1_counters_are_exact() {
    let _alone = alone();
    let mut bad = 0;
    idle_and_loaded(|load| {
        for r in runners() {
            for (name, a, b) in [
                ("ldxr+ldxr", &p::ADD_LLSC, &p::ADD_LLSC),
                ("ldxr+lse", &p::ADD_LLSC, &p::ADD_LSE),
                ("lse+lse", &p::ADD_LSE, &p::ADD_LSE),
                ("cas+ldxr", &p::ADD_CAS, &p::ADD_LLSC),
                ("spinlock", &p::ADD_LOCKED, &p::ADD_LOCKED),
            ] {
                let n = rounds(2_000_000);
                let (off, ns) = counter(&*r, a, b, n);
                bad += u64::from(off != 0 && r.name() != "native");
                row(
                    name,
                    load,
                    r.name(),
                    format!("adds={} off_by={off} ns/add={ns:.1} {}", 2 * n, r.stops()),
                );
            }
        }
    });
    assert_eq!(bad, 0);
}

/// One CPU adds 1 to a word with LDXR/STXR; the other plainly stores `k << 32`
/// to it (and scribbles on its neighbour) and reads it back. A store lost
/// under a store-exclusive reads back as an older `k`.
fn lost_stores(r: &dyn Runner, n: u64) -> String {
    r.ram().zero();
    let out = r.pair([
        (&p::ADD_UNTIL, vec![X, FLAGS[0]]),
        (&p::STORE_CHECK, vec![X, n, FLAGS[0]]),
    ]);
    format!(
        "stores={n} lost={} adds={} {}",
        out[1][0],
        out[0][0],
        r.stops()
    )
}

#[test]
#[ignore = "spike #4398: needs a Linux arm64 host"]
fn spike_2_plain_stores_are_not_lost() {
    let _alone = alone();
    let mut bad = 0;
    idle_and_loaded(|load| {
        for r in runners() {
            let text = lost_stores(&*r, rounds(2_000_000));
            bad += u64::from(!text.contains("lost=0 ") && r.name() != "native");
            row("store-vs-ldxr", load, r.name(), text);
        }
    });
    // The deliberate bug, and the reason today's engine needs its lock: the
    // reservation table never hears about a peer's inline stores.
    let r = Engine::new(Atomics::Table, Flush::Rendezvous);
    let text = lost_stores(&r, rounds(2_000_000));
    row("store-vs-ldxr", "idle", "BUG today's-table", text.clone());
    assert!(
        !text.contains("lost=0 "),
        "the harness must catch the table"
    );
    assert_eq!(bad, 0);
}

/// A lock-free stack whose pop reads `head->next` inside the window: right
/// under LL/SC, corrupt under value compare-and-swap (A-B-A).
fn stack(r: &dyn Runner, n: u64) -> (u64, String) {
    const COUNT: u64 = 8;
    r.ram().zero();
    let node = |i: u64| NODES + 128 * i;
    for i in 0..COUNT {
        r.ram()
            .put(NODES + 128 * i, if i + 1 < COUNT { node(i + 1) } else { 0 });
    }
    r.ram().put(X, node(0));
    let t = Instant::now();
    let out = r.pair([(&p::STACK, vec![X, n]), (&p::STACK, vec![X, n])]);
    let ns = t.elapsed().as_nanos() as f64 / (2 * n) as f64;
    // Walk what is left: every node exactly once.
    let mut seen = [0u64; COUNT as usize];
    let (mut at, mut steps) = (r.ram().get(X), 0);
    while at != 0 && steps < 4 * COUNT {
        let i = at.wrapping_sub(node(0)) / 128;
        if i >= COUNT {
            break;
        }
        seen[i as usize] += 1;
        at = r.ram().get(NODES + 128 * i);
        steps += 1;
    }
    let wrong = out[0][0] + out[1][0] + seen.iter().filter(|s| **s != 1).count() as u64;
    (
        wrong,
        format!(
            "rounds={} corrupt={wrong} ns/round={ns:.0} {}",
            2 * n,
            r.stops()
        ),
    )
}

#[test]
#[ignore = "spike #4398: needs a Linux arm64 host"]
fn spike_3_a_stack_survives_aba() {
    let _alone = alone();
    let mut bad = 0;
    idle_and_loaded(|load| {
        for r in runners() {
            let (wrong, text) = stack(&*r, rounds(if load == "idle" { 100_000 } else { 10_000 }));
            bad += u64::from(wrong != 0 && r.name() != "native");
            row("aba-stack", load, r.name(), text);
        }
    });
    let (wrong, text) = stack(
        &Engine::new(Atomics::ValueCas, Flush::Rendezvous),
        rounds(400_000),
    );
    row("aba-stack", "idle", "BUG value-cas", text);
    assert!(wrong != 0, "the harness must catch value compare-and-swap");
    assert_eq!(bad, 0);
}

/// CPU 0 opens a reservation, tells CPU 1, and waits for it before storing.
/// CPU 1 does `what` in between. Counts store-exclusives that succeeded.
fn held(r: &dyn Runner, what: u64, n: u64) -> String {
    r.ram().zero();
    let out = r.pair([
        (&p::HOLD, vec![X, FLAGS[0], FLAGS[1], n]),
        (&p::DISTURB, vec![X, FLAGS[0], FLAGS[1], n, what]),
    ]);
    format!("windows={n} stxr_ok={}", out[0][0])
}

#[test]
#[ignore = "spike #4398: needs a Linux arm64 host"]
fn spike_4_a_peer_store_breaks_an_open_reservation() {
    let _alone = alone();
    let mut bad = 0;
    for r in runners() {
        // What it stores is what was there: only the reservation can tell.
        let same = held(&*r, 1, rounds(20_000));
        bad += u64::from(!same.ends_with("stxr_ok=0") && r.name() != "native");
        row("held:same-value", "idle", r.name(), same);
        row(
            "held:nothing",
            "idle",
            r.name(),
            held(&*r, 0, rounds(20_000)),
        );
    }
    let text = held(
        &Engine::new(Atomics::ValueCas, Flush::Rendezvous),
        1,
        rounds(20_000),
    );
    row("held:same-value", "idle", "BUG value-cas", text.clone());
    assert!(
        !text.ends_with("stxr_ok=0"),
        "the harness must catch value-cas"
    );

    // One CPU: the page moves to another frame between the two halves.
    let r = Engine::new(Atomics::Native, Flush::Rendezvous);
    r.ram().zero();
    r.ram().map(WINDOW, Some(FRAME));
    let n = rounds(20_000);
    let pte = r.ram().pte_at(WINDOW);
    let (a, b) = (Ram::leaf(FRAME), Ram::leaf(FRAME + PAGE));
    // Mapping the same frame again is the control: the same window can pass.
    let [moved, same] = [("held:recycled-page", b), ("held:same-page", a)].map(|(name, to)| {
        let ok = r.one(&p::RECYCLE, vec![WINDOW, pte, a, to, n])[0];
        row(name, "idle", r.name(), format!("windows={n} stxr_ok={ok}"));
        ok
    });
    assert_eq!((bad, moved), (0, 0));
    assert!(same != 0, "a window that never passes proves nothing");
}

/// CPU 0 unmaps a page, poisons its frame through another mapping, then maps
/// it back; CPU 1 reads the page throughout. Poison seen through the page is a
/// read that outlived the unmap.
fn unmap(r: &dyn Runner, n: u64) -> (u64, String) {
    r.ram().zero();
    // Start unmapped: the reader must never cache the identity mapping.
    r.ram().map(WINDOW, None);
    let t = Instant::now();
    let (stale, reads, faults) = r.unmap_race(WINDOW, FRAME, FLAGS[0], n);
    let us = t.elapsed().as_micros() as f64 / n as f64;
    (
        stale,
        format!(
            "unmaps={n} good_reads={reads} faults={faults} stale={stale} us/round={us:.2} {}",
            r.stops()
        ),
    )
}

#[test]
#[ignore = "spike #4398: needs a Linux arm64 host"]
fn spike_5_an_unmap_waits_for_the_peer() {
    let _alone = alone();
    let mut bad = 0;
    idle_and_loaded(|load| {
        for r in runners() {
            let (stale, text) = unmap(&*r, rounds(if load == "idle" { 50_000 } else { 1_000 }));
            bad += stale + u64::from(r.name() != "native" && !text.ends_with("intruded=0"));
            row("unmap-vs-reader", load, r.name(), text);
        }
    });
    // A reader that enters the engine again for every block it runs.
    for (flush, name) in [
        (Flush::Rendezvous, "engine"),
        (Flush::NoLook, "BUG no second look"),
    ] {
        let r = Engine::new(Atomics::Native, flush).bouncing();
        let (stale, text) = unmap(&r, rounds(50_000));
        // The rule itself: a stop is over only when nobody else is inside.
        let kept = text.ends_with("intruded=0");
        bad += stale * u64::from(flush == Flush::Rendezvous);
        row("unmap-vs-entering", "idle", name, text);
        assert_eq!(kept, flush == Flush::Rendezvous, "{name}");
    }
    // Not waiting only shows when the peer is preempted inside a block, so
    // both deliberate bugs run under load.
    let mut missed = 0;
    idle_and_loaded(|load| {
        for (flush, name) in [
            (Flush::NoWait, "BUG no wait"),
            (Flush::Skip, "BUG no flush"),
        ] {
            let (stale, text) = unmap(&Engine::new(Atomics::Native, flush), rounds(1_000));
            let caught = stale != 0 || !text.ends_with("intruded=0");
            row("unmap-vs-reader", load, name, text);
            missed += u64::from(load == "loaded" && !caught);
        }
    });
    assert_eq!(missed, 0, "the harness must catch both deliberate bugs");
    assert_eq!(bad, 0);
}

/// CPU 0 retargets a branch, does the architecture's cache maintenance and
/// publishes a version; CPU 1 reads the version, takes an ISB and calls it.
/// Landing on a target older than the version is a stale block.
fn rewrite(r: &dyn Runner, runners: usize, n: u64) -> (u64, String) {
    r.ram().zero();
    p::write_targets(r.ram(), JIT);
    let t = Instant::now();
    let mut work = vec![(&p::CALL_LATEST, vec![JIT, X, n]); runners];
    work.insert(0, (&p::REWRITE, vec![JIT, X, n]));
    let out = r.team(&work);
    let [stale, calls] = [0, 1].map(|i| out[1..].iter().map(|cpu| cpu[i]).sum::<u64>());
    let us = t.elapsed().as_micros() as f64 / n as f64;
    let first = out[1..].iter().map(|cpu| cpu[2]).find(|&first| first != 0);
    let first = first.map_or(String::new(), |f| {
        let [version, behind, passed] = [f >> 32, f >> 8 & 0xff, f & 0xff];
        format!(" first: version={version} code-behind={behind} passed-meanwhile={passed}")
    });
    (
        stale,
        format!(
            "rewrites={n} calls={calls} stale={stale}{first} us/rewrite={us:.2} {}",
            r.stops()
        ),
    )
}

/// Which chip the native rows ran on: whether it runs stale code may depend on
/// that. Linux lets a program read both registers.
#[cfg(target_os = "linux")]
fn chip() -> String {
    let (midr, ctr): (u64, u64);
    // SAFETY: reads two identification registers.
    unsafe {
        std::arch::asm!("mrs {}, midr_el1", "mrs {}, ctr_el0", out(reg) midr, out(reg) ctr);
    }
    let (maker, part) = (midr >> 24 & 0xff, midr >> 4 & 0xfff);
    let (variant, revision) = (midr >> 20 & 15, midr & 15);
    let clean = |bit: u32| ctr >> bit & 1 == 1;
    let [no_clean, no_invalidate] = [28, 29].map(clean);
    format!(
        "maker={maker:#x} part={part:#x} r{variant}p{revision} ctr={ctr:#x} \
         needs-clean={} needs-invalidate={}",
        !no_clean, !no_invalidate
    )
}

#[test]
#[ignore = "spike #4398: needs a Linux arm64 host"]
fn spike_6_rewritten_code_is_never_stale() {
    let _alone = alone();
    let mut bad = 0;
    idle_and_loaded(|load| {
        for r in runners() {
            let (stale, text) =
                rewrite(&*r, 1, rounds(if load == "idle" { 50_000 } else { 1_000 }));
            bad += stale;
            row("rewrite-vs-runner", load, r.name(), text);
        }
    });
    let (stale, text) = rewrite(
        &Engine::new(Atomics::Native, Flush::Skip),
        1,
        rounds(20_000),
    );
    row("rewrite-vs-runner", "idle", "BUG no flush", text);
    assert!(stale != 0, "the harness must catch a skipped code flush");
    assert_eq!(bad, 0);
}

/// Each rewrite makes the page data again. Two CPUs reach it as it becomes
/// code, and mark it without waiting for the third, which still writes it.
/// IC IVAU may stop the others or not: only a CPU's own ISB must see the change.
#[test]
#[ignore = "spike #4398: needs a Linux arm64 host"]
fn spike_6b_a_page_becoming_code_is_never_stale() {
    let _alone = alone();
    #[cfg(target_os = "linux")]
    row("chip", "", "native", chip());
    let engine = |marks, late_tag, flush| {
        let today = Today {
            marks,
            late_tag,
            ..Today::default()
        };
        Box::new(Engine::new(Atomics::Native, flush).like_today(today))
    };
    let mut bad = 0;
    idle_and_loaded(|load| {
        let n = rounds(if load == "idle" { 1_000_000 } else { 1_000 });
        let rows: [(Box<dyn Runner>, _); 6] = [
            (Box::new(Native::new()), "native"),
            (engine(true, false, Flush::Rendezvous), "marks, IC stops"),
            (
                engine(false, false, Flush::Rendezvous),
                "no marks, IC stops",
            ),
            (engine(true, false, Flush::NoWait), "marks, no stop"),
            (engine(false, false, Flush::NoWait), "no marks, no stop"),
            (engine(false, true, Flush::NoWait), "BUG late version tag"),
        ];
        for (r, name) in rows {
            let (stale, text) = rewrite(&*r, 2, n);
            row("becoming-code", load, name, text);
            if name.starts_with("BUG") {
                assert!(load == "loaded" || stale != 0, "{name} wasn't caught");
            } else {
                bad += stale;
            }
        }
    });
    assert_eq!(bad, 0);
}

/// `DC CVAU` translates its address: it faults where a read would.
#[test]
#[ignore = "spike #4398: needs a Linux arm64 host"]
fn spike_6d_a_cache_clean_faults_like_a_read() {
    let _alone = alone();
    let faults = runners().into_iter().map(|r| {
        r.ram().zero();
        let [mapped, unmapped] = [X, NOWHERE].map(|va| r.one(&p::CLEAN, vec![va])[0]);
        let text = format!("faults: mapped={mapped} unmapped={unmapped}");
        row("clean-by-address", "idle", r.name(), text);
        [mapped, unmapped]
    });
    assert_eq!(faults.collect::<Vec<_>>(), [[0, 1]; 2]);
}

/// Two CPUs take turns storing the next number through the slow store path. A
/// store that lands twice wipes out the peer's answer. That leaves the word at
/// `w`, the CPU that stored it waiting for `w + 1`, and the CPU that had
/// answered it waiting for `w + 2`. Both then leave, and the pair starts again.
#[test]
#[ignore = "spike #4398: needs a Linux arm64 host"]
fn spike_6c_a_slow_store_writes_once() {
    let _alone = alone();
    let engine = |memcpy, twice| {
        Engine::new(Atomics::Native, Flush::Rendezvous).like_today(Today {
            memcpy,
            twice,
            slow_page: X,
            ..Today::default()
        })
    };
    let pair = |r: &Engine, n, misses| {
        r.ram().put(X, 0);
        let out = r.pair([0, 1].map(|first| (&p::TURNS, vec![X, first, n, misses])));
        (r.ram().get(X), out)
    };
    let sve = std::arch::is_aarch64_feature_detected!("sve");
    let n = rounds(100_000_000);
    for (memcpy, planted, name, n) in [
        (false, false, "engine", n),
        (false, true, "BUG stores 1000 twice", 1_500),
        (true, false, "today's memcpy", n),
    ] {
        let r = engine(memcpy, planted);
        r.ram().zero();
        let (mut done, mut twice, mut other, mut first) = (0, 0, 0, String::new());
        while done < n {
            let (word, out) = pair(&r, n - done, 1);
            done += word.max(1);
            if out[0][0] + out[1][0] != 0 {
                let waits = [out[0][1], out[1][1]];
                let doubled = waits.iter().min() == Some(&(word + 1))
                    && waits.iter().max() == Some(&(word + 2));
                *(if doubled { &mut twice } else { &mut other }) += 1;
                if twice + other == 1 {
                    first = format!(" first: word={word} waits={waits:?}");
                }
            }
        }
        row(
            "slow-store-turns",
            "idle",
            name,
            format!("turns={n} doubled={twice} other={other} sve={sve}{first}"),
        );
        assert_eq!(other, 0);
        assert!(memcpy || twice == u64::from(planted));
    }
    // How long a pair that goes on after one doubled store stays out of step.
    let r = engine(false, true);
    r.ram().zero();
    let (word, out) = pair(&r, 1_000_000, 32);
    row(
        "slow-store-turns",
        "idle",
        "BUG twice, goes on",
        format!("word={word} [misses, waits, saw]={out:?}"),
    );
}

/// Message passing and store buffering. `weak` counts the outcome barriers
/// must forbid; without barriers the architecture allows it.
fn litmus(r: &dyn Runner, a: &p::Prog, b: &p::Prog, sb: bool, passes: u64) -> (u64, u64) {
    const SLOTS: u64 = 1024;
    let (mut weak, mut total) = (0, 0);
    r.ram().zero();
    for _ in 0..passes {
        for i in 0..SLOTS {
            let slot = [X + 256 * i, Y + 256 * i];
            let results = RESULTS.map(|at| [at + 16 * i, at + 16 * i + 8]);
            for at in slot.into_iter().chain(results.into_iter().flatten()) {
                r.ram().put(at, 0);
            }
        }
        FLAGS.iter().for_each(|at| r.ram().put(*at, 0));
        r.pair([
            (a, vec![X, Y, RESULTS[0], FLAGS[0], FLAGS[1], SLOTS]),
            (b, vec![X, Y, RESULTS[1], FLAGS[1], FLAGS[0], SLOTS]),
        ]);
        for i in 0..SLOTS {
            let [r0, r1] = RESULTS.map(|at| r.ram().get(at + 16 * i));
            let r1b = r.ram().get(RESULTS[1] + 16 * i + 8);
            weak += u64::from(if sb {
                r0 == 0 && r1 == 0
            } else {
                r1 == 1 && r1b == 0
            });
            total += 1;
        }
    }
    (weak, total)
}

#[test]
#[ignore = "spike #4398: needs a Linux arm64 host"]
fn spike_7_barriers_order_memory() {
    let _alone = alone();
    let mut bad = 0;
    idle_and_loaded(|load| {
        for r in runners() {
            for (name, a, b, sb, forbidden) in [
                ("mp:plain", &p::MP_W, &p::MP_R, false, false),
                ("mp:dmb", &p::MP_W_DMB, &p::MP_R_DMB, false, true),
                ("mp:stlr+ldar", &p::MP_W_REL, &p::MP_R_ACQ, false, true),
                ("sb:plain", &p::SB_0, &p::SB_1, true, false),
                ("sb:dmb", &p::SB_0_DMB, &p::SB_1_DMB, true, true),
                ("sb:stlr+ldar", &p::SB_0_SC, &p::SB_1_SC, true, true),
            ] {
                let passes = rounds(if load == "idle" { 1000 } else { 30 });
                let (weak, total) = litmus(&*r, a, b, sb, passes);
                bad += u64::from(forbidden && weak != 0);
                let rule = if forbidden { "forbidden" } else { "allowed" };
                row(
                    name,
                    load,
                    r.name(),
                    format!("runs={total} weak={weak} ({rule})"),
                );
            }
        }
    });
    assert_eq!(bad, 0);
}

/// A kick that lands before entry returns before any guest instruction.
#[test]
#[ignore = "spike #4398: needs a Linux arm64 host"]
fn spike_8_a_kick_before_entry_runs_nothing() {
    let _alone = alone();
    let r = Engine::new(Atomics::Native, Flush::Rendezvous);
    r.ram().zero();
    let blocks = r.kick_then_run(&p::ADD_LSE, vec![X, 1000]);
    row(
        "kick-before-entry",
        "idle",
        r.name(),
        format!("blocks={blocks} adds={}", r.ram().get(X)),
    );
    assert_eq!((blocks, r.ram().get(X)), (0, 0));
}

#[test]
#[ignore = "spike #4398: needs a Linux arm64 host"]
fn spike_9_speed() {
    let _alone = alone();
    let today = || Engine::new(Atomics::Today, Flush::Rendezvous);
    let new = || Engine::new(Atomics::Native, Flush::Rendezvous);
    for (name, prog, per_loop, n) in [
        ("alu", &p::LOOP_ALU, 8, 40_000_000),
        ("load/store", &p::LOOP_MEM, 8, 20_000_000),
        ("call/ret", &p::LOOP_CALL, 5, 20_000_000),
        ("ldxr/stxr", &p::ADD_LLSC, 6, 10_000_000),
        ("ldadd", &p::ADD_LSE, 3, 10_000_000),
    ] {
        let rate = |r: &dyn Runner, cpus: usize, n: u64| {
            let n = rounds(n);
            // Best of three; each CPU on its own data.
            let best = (0..3)
                .map(|_| {
                    r.ram().zero();
                    let t = Instant::now();
                    if cpus == 1 {
                        r.one(prog, vec![X, n]);
                    } else {
                        r.pair([(prog, vec![X, n]), (prog, vec![Y, n])]);
                    }
                    t.elapsed().as_secs_f64()
                })
                .fold(f64::MAX, f64::min);
            (cpus as u64 * per_loop * n) as f64 / best / 1e6
        };
        let native = Native::new();
        let (n1, n2) = (rate(&native, 1, n), rate(&native, 2, n));
        let slow = if name.starts_with("ld") && !name.contains("store") {
            n / 10
        } else {
            n
        };
        let t1 = rate(&today(), 1, slow);
        let (e1, e2) = (rate(&new(), 1, n), rate(&new(), 2, n));
        row(
            &format!("speed:{name}"),
            "idle",
            "Mips",
            format!(
                "native 1cpu={n1:.0} 2cpu={n2:.0} | today 1cpu={t1:.0} | spike 1cpu={e1:.0} \
                 2cpu={e2:.0} | native/spike={:.1}x spike/today={:.1}x",
                n1 / e1,
                e1 / t1
            ),
        );
    }
}
