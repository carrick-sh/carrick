//! Tests for `carrick-d`: grammar, upfront refusals, execution over `Looks`, before/after diff,
//! kept scripts, parser fuzzing/truncation, and planted mistake witnesses.
use carrick_d::{
    AggKey, BasisPoints, Catalog, DeltaBasisPoints, Direction, FieldDesc, FieldType, KeyPart,
    Limits, NameTable, NoNames, PlaceDesc, PlaceMatch, ProbeSpec, ProviderDesc, RunConfig, diff,
    parse, parse_with_catalog, run,
};
use carrick_inspect::{Call, KernelId, Stack, StackEnd};
use carrick_look::{KernelThread, Look, Looks, Lost, State, Why};
use carrick_machine::{CpuId, KernelVa, Missed, Ticks};
use std::num::NonZeroU64;
use std::path::Path;

fn hz_1ghz() -> NonZeroU64 {
    NonZeroU64::new(1_000_000_000).unwrap()
}

fn empty_looks() -> Looks {
    Looks {
        kernel: KernelId([0u8; 32]),
        counter_hz: hz_1ghz(),
        seen: Vec::new(),
        lost: Vec::new(),
    }
}

fn kernel_look(asked_ns: u64, cpu: u32, tid: u64, state: State, addrs: &[u64]) -> Look {
    let calls = addrs
        .iter()
        .enumerate()
        .map(|(i, &va)| {
            if i == 0 {
                Call::At(KernelVa(va))
            } else {
                // BackTo stores return address, so place() subtracts 1.
                Call::BackTo(KernelVa(va.wrapping_add(1)))
            }
        })
        .collect();
    Look {
        asked: Ticks(asked_ns),
        cpu: Some(CpuId(cpu)),
        thread: Some(KernelThread(tid)),
        state,
        stack: Stack {
            calls,
            end: StackEnd::Whole,
        },
    }
}

// =========================================================================
// Planted mistake witnesses (names and assertion phrases match mistakes.rs)
// =========================================================================

#[test]
fn unknown_word_is_refused() {
    let script = "BEGIN {\n    frobnicate;\n    exit(0);\n}\n";
    let err = parse(script).expect_err("unknown word must be refused before running");
    assert!(
        err.message.contains("line 2:") && err.message.contains("Nothing was run."),
        "unexpected refusal message: {}",
        err.message
    );
}

#[test]
fn table_limit_drops_are_counted_and_shown() {
    let script = parse("profile:::profile-99 { @by_cpu[cpu] = count(); }").unwrap();
    let mut looks = empty_looks();
    for cpu in 0..5u32 {
        looks.seen.push(kernel_look(
            u64::from(cpu) * 10_000_000,
            cpu,
            u64::from(cpu) + 1,
            State::InTheKernel,
            &[0x1000],
        ));
    }
    let config = RunConfig {
        max_table_rows: 2,
        ..RunConfig::default()
    };
    let out = run(&script, &looks, &NoNames, &config).unwrap();
    assert_eq!(out.tables.len(), 1);
    assert_eq!(out.tables[0].rows.len(), 2);
    assert_eq!(
        out.tables[0].dropped, 3,
        "dropped rows must be reported in table metadata"
    );
    let text = out.to_text();
    assert!(
        text.contains("dropped 3 rows in @by_cpu (table limit 2)"),
        "dropped rows must be reported in text output: {text}"
    );
    let json: serde_json::Value = serde_json::from_str(&out.to_json()).unwrap();
    assert_eq!(
        json["tables"][0]["dropped"], 3,
        "dropped rows must be reported in JSON output"
    );
}

#[test]
fn predicate_filters_events() {
    let script = parse("profile:::profile-99 /cpu == 1/ { @hits[cpu] = count(); }").unwrap();
    let mut looks = empty_looks();
    looks
        .seen
        .push(kernel_look(1_000, 0, 10, State::InTheKernel, &[0x1000]));
    looks
        .seen
        .push(kernel_look(2_000, 1, 11, State::InTheKernel, &[0x1000]));
    looks
        .seen
        .push(kernel_look(3_000, 2, 12, State::InTheKernel, &[0x1000]));
    let out = run(&script, &looks, &NoNames, &RunConfig::default()).unwrap();
    assert_eq!(out.tables.len(), 1);
    assert_eq!(
        out.tables[0].rows.len(),
        1,
        "predicate must filter out false events"
    );
    assert_eq!(
        out.tables[0].rows.get(&AggKey(vec![KeyPart::Int(1)])),
        Some(&1),
        "predicate must filter out false events"
    );
}

// =========================================================================
// Upfront refusals: DTrace features carrick does not have
// =========================================================================

#[test]
fn dtrace_features_are_refused_with_line_and_name() {
    let cases = [
        (
            "BEGIN {\n\n    copyin(0, 8);\n}",
            "line 3: copyin() is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "BEGIN {\n    ustack();\n}",
            "line 2: ustack() is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "BEGIN { trace(cpu); }",
            "line 1: trace() is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "BEGIN { @a[cpu] = sum(arg0); }",
            "line 1: sum() is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "BEGIN { @a[cpu] = quantize(arg0); }",
            "line 1: quantize() is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "profile:::profile-99 { self->ts = timestamp; }",
            "line 1: self-> is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "profile:::profile-99 { this->x = 1; }",
            "line 1: this-> is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "profile:::profile-99 /args[0] == 1/ { @a = count(); }",
            "line 1: args[] is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "BEGIN { printf(\"%d\", curthread); }",
            "line 1: curthread is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "#pragma D option quiet\nBEGIN { exit(0); }",
            "line 1: #pragma is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "syscall:::entry { @a = count(); }",
            "line 1: syscall:::entry is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "sched:::off-cpu { @a = count(); }",
            "line 1: sched:::off-cpu is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "lockstat:::spin-spin { @a = count(); }",
            "line 1: lockstat:::spin-spin is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "BEGIN { x = 1; }",
            "line 1: variable assignment is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "typedef int myint;\nBEGIN { exit(0); }",
            "line 1: typedef is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
        (
            "BEGIN { printf(\"%d\", 1 ? 2 : 3); }",
            "line 1: ternary '?:' is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
    ];

    for (src, expected) in cases {
        let err = parse(src).expect_err(&format!("expected refusal for script:\n{src}"));
        assert_eq!(err.message, expected, "for script:\n{src}");
    }
}

// =========================================================================
// Expression semantics (matching the 12 Mac dtrace comparison scripts)
// =========================================================================

#[test]
fn begin_scripts_match_dtrace_semantics() {
    let cases = [
        (
            "BEGIN { printf(\"%d %d %u %x %X\\n\", 0, -42, 42, 255, 255); exit(0); }",
            "0 -42 42 ff FF\n",
        ),
        (
            "BEGIN { printf(\"[%5d] [%-5d] [%05d] [%s]\\n\", 7, 7, 7, \"hi\"); exit(0); }",
            "[    7] [7    ] [00007] [hi]\n",
        ),
        (
            "BEGIN { printf(\"%d %d %d %d\\n\", 2 + 3 * 4, (2 + 3) * 4, 10 - 3 - 2, -3 * -4); exit(0); }",
            "14 20 5 12\n",
        ),
        (
            "BEGIN { printf(\"%d %d %d %d %d %d\\n\", 7 / 2, -7 / 2, 7 / -2, 7 % 2, -7 % 2, 7 % -2); exit(0); }",
            "3 -3 -3 1 -1 1\n",
        ),
        (
            "BEGIN { printf(\"%d %d %d %d %d %d\\n\", 3 < 5, 5 < 3, 4 <= 4, 4 == 4, 4 != 5, 5 > 5); exit(0); }",
            "1 0 1 1 1 0\n",
        ),
        (
            "BEGIN { printf(\"%d %d %d %d %d %d\\n\", 1 && 2, 1 && 0, 0 || 5, 0 || 0, !0, !7); exit(0); }",
            "1 0 1 0 1 0\n",
        ),
        (
            "BEGIN { printf(\"%d %d\\n\", 0 && (1 / (pid - pid)), 1 || (1 / (pid - pid))); exit(0); }",
            "0 1\n",
        ),
        (
            "BEGIN { printf(\"%d %d %d %d %d %d\\n\", \"a\" == \"a\", \"a\" != \"b\", \"a\" < \"b\", \"b\" < \"a\", \"ab\" < \"abc\", \"ab\" >= \"ab\"); exit(0); }",
            "1 1 1 0 1 1\n",
        ),
        (
            "BEGIN /2 + 2 == 4 && \"ok\" == \"ok\"/ { printf(\"yes\\n\"); } BEGIN /2 + 2 == 5/ { printf(\"no\\n\"); } BEGIN { exit(0); }",
            "yes\n",
        ),
        (
            "BEGIN /10 / 2 == 5/ { printf(\"div\\n\"); exit(0); }",
            "div\n",
        ),
    ];

    let looks = empty_looks();
    for (src, expected_print) in cases {
        let script = parse(src).unwrap_or_else(|e| panic!("failed to parse {src}: {e}"));
        let out = run(&script, &looks, &NoNames, &RunConfig::default()).unwrap();
        assert_eq!(out.prints.concat(), expected_print, "for script: {src}");
        assert_eq!(out.exit_code, Some(0));
    }
}

#[test]
fn aggregation_order_and_begin_end() {
    let src = "BEGIN { printf(\"start\\n\"); @c[\"b\"] = count(); @c[\"a\"] = count(); @c[\"a\"] = count(); @c[\"c\"] = count(); @c[\"c\"] = count(); @c[\"c\"] = count(); exit(0); } END { printf(\"done\\n\"); @c[\"b\"] = count(); }";
    let script = parse(src).unwrap();
    let out = run(&script, &empty_looks(), &NoNames, &RunConfig::default()).unwrap();
    assert_eq!(out.prints.concat(), "start\ndone\n");
    // b has 2, a has 2, c has 3 -> ascending order: a (2), b (2), c (3)
    let json: serde_json::Value = serde_json::from_str(&out.to_json()).unwrap();
    let rows = json["tables"][0]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["key"][0], "a");
    assert_eq!(rows[0]["count"], 2);
    assert_eq!(rows[1]["key"][0], "b");
    assert_eq!(rows[1]["count"], 2);
    assert_eq!(rows[2]["key"][0], "c");
    assert_eq!(rows[2]["count"], 3);
}

#[test]
fn timeout_stops_script_without_exit_after_60s() {
    let script = parse("profile:::profile-99 { @hits = count(); }").unwrap();
    let mut looks = empty_looks();
    // Samples at 0s, 30s, 60s, and 61s. The 61s sample must be cut off by the 60s default limit.
    for secs in [0u64, 30, 60, 61] {
        looks.seen.push(kernel_look(
            secs * 1_000_000_000,
            0,
            1,
            State::InTheKernel,
            &[0x1000],
        ));
    }
    let out = run(&script, &looks, &NoNames, &RunConfig::default()).unwrap();
    assert!(out.timed_out);
    assert_eq!(out.exit_code, None);
    assert_eq!(out.tables[0].rows.get(&AggKey(vec![])), Some(&3));
    assert!(out.to_text().contains("ended after 60s limit"));
}

#[test]
fn tick_probe_fires_and_exits_early() {
    let script = parse(
        "profile:::profile-99 { @hits = count(); }\ntick-10s { printf(\"tick\\n\"); exit(0); }",
    )
    .unwrap();
    let mut looks = empty_looks();
    for secs in [0u64, 5, 11, 20] {
        looks.seen.push(kernel_look(
            secs * 1_000_000_000,
            0,
            1,
            State::InTheKernel,
            &[0x1000],
        ));
    }
    let out = run(&script, &looks, &NoNames, &RunConfig::default()).unwrap();
    assert!(!out.timed_out);
    assert_eq!(out.exit_code, Some(0));
    assert_eq!(out.prints.concat(), "tick\n");
    // Only samples at 0s and 5s ran before tick-10s exited prior to the 11s sample.
    assert_eq!(out.tables[0].rows.get(&AggKey(vec![])), Some(&2));
}

#[test]
fn lost_samples_are_reported_in_text_and_json() {
    let script = parse("profile:::profile-99 { @hits = count(); }").unwrap();
    let mut looks = empty_looks();
    looks.lost.push(Lost {
        asked: Ticks(100),
        why: Why::Cpu(CpuId(0), Missed::Late),
    });
    looks.lost.push(Lost {
        asked: Ticks(200),
        why: Why::ListChanged,
    });
    let out = run(&script, &looks, &NoNames, &RunConfig::default()).unwrap();
    assert_eq!(out.lost.total, 2);
    assert_eq!(out.lost.cpu, 1);
    assert_eq!(out.lost.list_changed, 1);
    assert!(out.to_text().contains("lost 2 samples"));
    let json: serde_json::Value = serde_json::from_str(&out.to_json()).unwrap();
    assert_eq!(json["lost"]["total"], 2);
    assert_eq!(json["lost"]["cpu"], 1);
    assert_eq!(json["lost"]["list_changed"], 1);
}

// =========================================================================
// Before-against-after diff across two kernels with different addresses
// =========================================================================

#[test]
fn diff_compares_two_kernels_by_function_name_not_address() {
    let script = parse("profile:::profile-99 { @fn[func(arg0)] = count(); }").unwrap();

    // Kernel A: lock_wait at 0x1000, sys_open at 0x2000
    let mut names_a = NameTable::new();
    names_a.insert(KernelVa(0x1000), 0x100, "lock_wait");
    names_a.insert(KernelVa(0x2000), 0x100, "sys_open");
    let mut before = empty_looks();
    before.kernel = KernelId([1u8; 32]);
    for i in 0..8u64 {
        before
            .seen
            .push(kernel_look(i * 1000, 0, 1, State::InTheKernel, &[0x1020]));
    }
    for i in 8..10u64 {
        before
            .seen
            .push(kernel_look(i * 1000, 0, 1, State::InTheKernel, &[0x2010]));
    }

    // Kernel B: completely different addresses (lock_wait at 0x9000, sys_open at 0xA000)
    let mut names_b = NameTable::new();
    names_b.insert(KernelVa(0x9000), 0x100, "lock_wait");
    names_b.insert(KernelVa(0xA000), 0x100, "sys_open");
    let mut after = empty_looks();
    after.kernel = KernelId([2u8; 32]);
    for i in 0..2u64 {
        after
            .seen
            .push(kernel_look(i * 1000, 0, 1, State::InTheKernel, &[0x9040]));
    }
    for i in 2..10u64 {
        after
            .seen
            .push(kernel_look(i * 1000, 0, 1, State::InTheKernel, &[0xA030]));
    }

    let d = diff(
        &script,
        (&before, &names_a),
        (&after, &names_b),
        &RunConfig::default(),
    )
    .unwrap();
    assert_eq!(d.tables.len(), 1);
    let rows = &d.tables[0].rows;
    assert_eq!(rows.len(), 2);

    let lock_row = rows
        .iter()
        .find(|r| r.key == AggKey(vec![KeyPart::Str("lock_wait".to_owned())]))
        .unwrap();
    assert_eq!(lock_row.before_count, 8);
    assert_eq!(lock_row.after_count, 2);
    assert_eq!(lock_row.delta_count, -6);
    assert_eq!(lock_row.before_share, BasisPoints(8000));
    assert_eq!(lock_row.after_share, BasisPoints(2000));
    assert_eq!(lock_row.delta_share, DeltaBasisPoints(-6000));
    assert_eq!(lock_row.direction, Direction::Shrank);

    let open_row = rows
        .iter()
        .find(|r| r.key == AggKey(vec![KeyPart::Str("sys_open".to_owned())]))
        .unwrap();
    assert_eq!(open_row.before_count, 2);
    assert_eq!(open_row.after_count, 8);
    assert_eq!(open_row.delta_count, 6);
    assert_eq!(open_row.direction, Direction::Grew);

    // Both text and JSON render cleanly.
    let text = d.to_text();
    assert!(text.contains("lock_wait"));
    assert!(text.contains("sys_open"));
    let json: serde_json::Value = serde_json::from_str(&d.to_json()).unwrap();
    assert_eq!(json["schema"], 1);
    assert_eq!(json["tables"][0]["rows"].as_array().unwrap().len(), 2);
}

// =========================================================================
// Kept scripts in crates/carrick-d/scripts/
// =========================================================================

fn read_kept_script(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap();
    let first_line = text.lines().next().unwrap_or("");
    assert!(
        first_line.starts_with("/* Question:") && first_line.ends_with("*/"),
        "{name} must start with its question comment on line 1"
    );
    text
}

#[test]
fn kept_script_lock_waiters() {
    let script = parse(&read_kept_script("lock-waiters.d")).unwrap();
    let mut names = NameTable::new();
    names.insert(KernelVa(0x1000), 0x100, "carrick_sync::lock::Lock::wait");
    names.insert(KernelVa(0x2000), 0x100, "sys_open");
    names.insert(KernelVa(0x3000), 0x100, "sys_read");

    let mut looks = empty_looks();
    looks.seen.push(kernel_look(
        1000,
        0,
        1,
        State::InTheKernel,
        &[0x1010, 0x2020],
    ));
    looks.seen.push(kernel_look(
        2000,
        1,
        2,
        State::InTheKernel,
        &[0x1010, 0x2020],
    ));
    looks
        .seen
        .push(kernel_look(3000, 0, 3, State::InTheKernel, &[0x3010]));

    let out = run(&script, &looks, &names, &RunConfig::default()).unwrap();
    assert_eq!(out.tables.len(), 1);
    assert_eq!(out.tables[0].rows.len(), 1);
    let key = AggKey(vec![KeyPart::Stack(vec![
        "carrick_sync::lock::Lock::wait".to_owned(),
        "sys_open".to_owned(),
    ])]);
    assert_eq!(out.tables[0].rows.get(&key), Some(&2));

    // Stripping leading lock frames leaves the caller on top and shows what was stripped.
    let stripped_cfg = RunConfig {
        strip_leading_frames: vec!["carrick_sync::lock::Lock::wait".to_owned()],
        ..RunConfig::default()
    };
    let stripped_out = run(&script, &looks, &names, &stripped_cfg).unwrap();
    let stripped_key = AggKey(vec![KeyPart::Stack(vec!["sys_open".to_owned()])]);
    assert_eq!(stripped_out.tables[0].rows.get(&stripped_key), Some(&2));
    assert!(
        stripped_out
            .to_text()
            .contains("stripped leading frames: carrick_sync::lock::Lock::wait")
    );
    let json: serde_json::Value = serde_json::from_str(&stripped_out.to_json()).unwrap();
    assert_eq!(json["stripped_frames"][0], "carrick_sync::lock::Lock::wait");
}

#[test]
fn profile_probefunc_is_empty_and_func_and_caller_resolve_names() {
    let script = parse(
        "profile:::profile-99 { printf(\"pf=[%s] pm=[%s] fn=[%s] caller=[%s]\\n\", probefunc, probemod, func(arg0), func(caller)); }",
    )
    .unwrap();
    let mut names = NameTable::new();
    names.insert(KernelVa(0x1000), 0x100, "inner_fn");
    names.insert(KernelVa(0x2000), 0x100, "outer_fn");

    let mut looks = empty_looks();
    looks.seen.push(kernel_look(
        1000,
        0,
        7,
        State::InTheKernel,
        &[0x1020, 0x2040],
    ));
    let out = run(&script, &looks, &names, &RunConfig::default()).unwrap();
    assert_eq!(
        out.prints.concat(),
        "pf=[] pm=[] fn=[inner_fn] caller=[outer_fn]\n"
    );
}

#[test]
fn kept_script_thread_waits() {
    let script = parse(&read_kept_script("thread-waits.d")).unwrap();
    let mut names = NameTable::new();
    names.insert(KernelVa(0x4000), 0x100, "pipe_read");
    names.insert(KernelVa(0x5000), 0x100, "sys_read");

    let mut looks = empty_looks();
    looks
        .seen
        .push(kernel_look(1000, 0, 5, State::Sleeps, &[0x4010, 0x5020]));
    looks
        .seen
        .push(kernel_look(2000, 0, 6, State::Ready, &[0x4010, 0x5020]));

    let out = run(&script, &looks, &names, &RunConfig::default()).unwrap();
    assert_eq!(out.tables.len(), 1);
    assert_eq!(out.tables[0].rows.len(), 1);
    let key = AggKey(vec![KeyPart::Stack(vec![
        "pipe_read".to_owned(),
        "sys_read".to_owned(),
    ])]);
    assert_eq!(out.tables[0].rows.get(&key), Some(&1));
}

#[test]
fn kept_script_cpu_idle() {
    let script = parse(&read_kept_script("cpu-idle.d")).unwrap();
    let mut looks = empty_looks();
    looks.seen.push(Look {
        asked: Ticks(1000),
        cpu: Some(CpuId(0)),
        thread: None,
        state: State::Idle,
        stack: Stack::NONE,
    });
    looks.seen.push(Look {
        asked: Ticks(2000),
        cpu: Some(CpuId(2)),
        thread: None,
        state: State::Idle,
        stack: Stack::NONE,
    });
    looks.seen.push(Look {
        asked: Ticks(3000),
        cpu: Some(CpuId(2)),
        thread: None,
        state: State::Idle,
        stack: Stack::NONE,
    });
    looks
        .seen
        .push(kernel_look(4000, 1, 9, State::InTheKernel, &[0x1000]));

    let out = run(&script, &looks, &NoNames, &RunConfig::default()).unwrap();
    assert_eq!(out.tables.len(), 1);
    assert_eq!(
        out.tables[0].rows.get(&AggKey(vec![KeyPart::Int(0)])),
        Some(&1)
    );
    assert_eq!(
        out.tables[0].rows.get(&AggKey(vec![KeyPart::Int(2)])),
        Some(&2)
    );
    assert_eq!(out.tables[0].rows.get(&AggKey(vec![KeyPart::Int(1)])), None);
}

// =========================================================================
// Parser safety: random inputs, every truncation prefix, and depth/length limits
// =========================================================================

#[test]
fn parser_never_panics_on_random_or_truncated_inputs() {
    let sample = "profile:::profile-99, threads:::waits-99 /cpu >= 0 && (probefunc == \"a\" || !0)/ { @t[stack(), cpu] = count(); printf(\"%d %s\\n\", cpu, probefunc); exit(0); }";
    let chars: Vec<char> = sample.chars().collect();
    for cut in 0..=chars.len() {
        let prefix: String = chars[..cut].iter().collect();
        let _ = parse(&prefix);
    }

    // Deterministic LCG generating 500 random ASCII scripts.
    let alphabet: Vec<char> = "abc0123456789 \n\t:;,./{}()[]@=!<>&|+-*%\"\\#?^~$`"
        .chars()
        .collect();
    let mut seed: u64 = 0x5EED_CAFE_BABE_1234;
    for case in 0..500 {
        let len = (case % 97) + 1;
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let idx = ((seed >> 33) as usize) % alphabet.len();
            s.push(alphabet[idx]);
        }
        let _ = parse(&s);
    }

    // Depth limit: 100 nested parens must be refused, never stack overflow.
    let deep = format!(
        "BEGIN {{ printf(\"%d\", {}1{}); exit(0); }}",
        "(".repeat(100),
        ")".repeat(100)
    );
    assert!(parse(&deep).is_err());

    // Length limit: > 64 KiB must be refused immediately.
    let huge = " ".repeat(70 * 1024);
    assert!(parse(&huge).is_err());
}

// =========================================================================
// Real macOS M4 dtrace records (byte-for-byte stdout comparison)
// =========================================================================

#[test]
fn real_dtrace_records_match_byte_for_byte() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("dtrace-records");
    let mut entries: Vec<_> = std::fs::read_dir(root.join("scripts"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("d"))
        .collect();
    entries.sort();
    assert_eq!(entries.len(), 20, "expected all 20 recorded dtrace scripts");

    for script_path in entries {
        let name = script_path.file_stem().unwrap().to_str().unwrap();
        let src = std::fs::read_to_string(&script_path).unwrap();
        let expected_out =
            std::fs::read_to_string(root.join("said").join(format!("{name}.out"))).unwrap();
        let expected_err =
            std::fs::read_to_string(root.join("said").join(format!("{name}.err"))).unwrap();

        match name {
            // Refused at compile time by both dtrace and carrick; our wording intentionally names
            // the line and ends with "Nothing was run." rather than dtrace's compiler message.
            "07_short_circuit" => {
                assert!(expected_out.is_empty());
                assert!(expected_err.contains("division by zero"));
                assert!(expected_err.contains("exit 1"));
                let err = parse(&src).expect_err("07_short_circuit must be refused at parse time");
                assert!(
                    err.message.contains("division by zero")
                        && err.message.contains("Nothing was run."),
                    "unexpected error for {name}: {}",
                    err.message
                );
            }
            "18_unknown" => {
                assert!(expected_out.is_empty());
                assert!(expected_err.contains("no_such_word"));
                assert!(expected_err.contains("exit 1"));
                let err = parse(&src).expect_err("18_unknown must be refused at parse time");
                assert!(
                    err.message.contains("no_such_word")
                        && err.message.contains("Nothing was run."),
                    "unexpected error for {name}: {}",
                    err.message
                );
            }
            _ => {
                assert!(
                    expected_err.contains("exit 0"),
                    "{name}: expected exit 0 in recorded .err"
                );
                let parsed = parse(&src).unwrap_or_else(|e| panic!("{name}: parse failed: {e}"));
                let mut looks = empty_looks();
                if name == "13_profile_names" {
                    looks
                        .seen
                        .push(kernel_look(1000, 0, 1, State::InTheKernel, &[0x1000]));
                }
                let out = run(&parsed, &looks, &NoNames, &RunConfig::default())
                    .unwrap_or_else(|e| panic!("{name}: run failed: {e}"));
                assert_eq!(
                    out.to_text(),
                    expected_out,
                    "{name}: stdout differed from real macOS dtrace record"
                );
                assert_eq!(out.exit_code, Some(0), "{name}: expected exit code 0");
                if name == "20_divide_by_zero" {
                    // Runtime divide-by-zero aborts only that clause and records an error; our
                    // error wording differs on purpose from dtrace's DIF offset message.
                    assert_eq!(out.errors.len(), 1, "{name}: expected one clause error");
                    assert!(out.errors[0].contains("division by zero"));
                } else {
                    assert!(out.errors.is_empty(), "{name}: unexpected runtime errors");
                }
            }
        }
    }
}

// =========================================================================
// Single catalog table: adding a provider takes one row, no parser changes
// =========================================================================

#[test]
fn custom_provider_takes_one_table_row_without_parser_changes() {
    const LOCK_FIELDS: &[FieldDesc] = &[
        FieldDesc {
            name: "lock_name",
            ty: FieldType::Str,
            doc: "name of the kernel lock",
        },
        FieldDesc {
            name: "owner_tid",
            ty: FieldType::Int,
            doc: "thread currently holding the lock",
        },
    ];
    const LOCK_PLACES: &[PlaceDesc] = &[PlaceDesc {
        display: "held",
        matcher: PlaceMatch::Exact("held"),
        doc: "snapshot of who holds a kernel lock",
        fields: LOCK_FIELDS,
    }];
    const EXTRA: &[ProviderDesc] = &[ProviderDesc {
        name: "locks",
        allow_shorthand: false,
        doc: "kernel lock ownership probes",
        places: LOCK_PLACES,
    }];

    let src = "locks:::held /lock_name == \"kernel\" && owner_tid > 0/ { @who[lock_name, owner_tid] = count(); }";

    // Default catalog does not have `locks`, so it refuses before anything runs.
    let err = parse(src).expect_err("default catalog must refuse unknown provider");
    assert!(err.message.contains("unknown probe 'locks:::held'"));

    // Adding ONE ProviderDesc row makes the parser accept the probe and its typed fields.
    let catalog = Catalog::with_extra(EXTRA);
    let parsed = parse_with_catalog(src, &catalog, Limits::default()).unwrap();
    assert_eq!(parsed.clauses.len(), 1);
    assert_eq!(
        parsed.clauses[0].probes,
        vec![ProbeSpec::Custom {
            provider: "locks".to_owned(),
            name: "held".to_owned(),
        }]
    );

    // An undeclared field on the custom probe is still refused upfront.
    let bad = "locks:::held /bogus_field == 1/ { @who = count(); }";
    let err = parse_with_catalog(bad, &catalog, Limits::default())
        .expect_err("undeclared field on custom provider must be refused");
    assert!(err.message.contains("unknown identifier 'bogus_field'"));

    // Help text is generated from the same single table.
    let help = catalog.help();
    assert!(help.contains("locks: kernel lock ownership probes"));
    assert!(help.contains("locks:::held - snapshot of who holds a kernel lock"));
    assert!(help.contains("lock_name (str): name of the kernel lock"));
    assert!(help.contains("owner_tid (int): thread currently holding the lock"));
}
