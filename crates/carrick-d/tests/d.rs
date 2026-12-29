//! Tests for `carrick-d`:
//! - All 28 real macOS M4 `dtrace` records (20 compared whole, 2 adapted from `pid` to `cpu`,
//!   5 compile-time refusals, 1 macOS SIP refusal)
//! - All 12 `carrick-d` planted mistake witnesses (13th is in `carrick-ladder/tests/d_scripts.rs`)
//! - Upfront static checking pass (availability, rates, symbols, DWARF lines, types, printf, keys)
//! - Canonical naming with DWARF lines (`<file>:<fn>`) and without (full demangled path)
//! - Idle CPU `arg0` unknown semantics (`<idle>`, false in `==`/`!=`, error in arithmetic/`func()`)
//! - `LooksFacts` (missing rate/bounds, 5% shortfall warning, losses scoped to exit, unknown-count `ListChanged`)
//! - Single provider catalog table and parser safety limits
use carrick_d::{
    AggKey, Availability, ByteLimit, Catalog, CustomEvent, DType, DurationNs, FieldDesc,
    FieldValue, KernelSymbols, KeyPart, Limits, LooksFacts, PlaceDesc, PlaceMatch, ProbeSpec,
    ProviderDesc, RateHz, RowLimit, RunConfig, RuntimeError, format_named, parse,
    parse_with_catalog, run, run_full,
};
use carrick_elf::{
    Address, FileHeader, FileKind, FileOffset, Ident, Machine, Section, Segment, SegmentFlags,
    SegmentKind, Symbol,
};
use carrick_inspect::{
    Call, Cut, KernelId, KernelImage, Line as SrcLine, Named, Names, Stack, StackEnd,
};
use carrick_look::{KernelThread, Look, Looks, Lost, State, Why};
use carrick_machine::{CpuId, KernelVa, Missed, Ticks};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::path::Path;

const CODE_AT: u64 = 0xffff_ffff_8000_0000;

fn hz_1ghz() -> NonZeroU64 {
    NonZeroU64::new(1_000_000_000).expect("test")
}

fn empty_looks() -> Looks {
    Looks::new(KernelId([0u8; 32]), hz_1ghz())
}

fn config_99hz() -> RunConfig {
    RunConfig {
        facts: LooksFacts {
            asked_rate: RateHz::new(99),
            reached_rate: RateHz::new(99),
            began: Some(Ticks(0)),
            ended: Some(Ticks(1_000_000_000)),
        },
        ..RunConfig::default()
    }
}

fn make_look(
    asked_ns: u64,
    cpu: Option<u32>,
    tid: Option<u64>,
    state: State,
    stack: Stack,
) -> Look {
    let mut look = Look::new(Ticks(asked_ns), state, stack);
    look.cpu = cpu.map(CpuId);
    look.thread = tid.map(KernelThread);
    look
}

fn kernel_look(asked_ns: u64, cpu: u32, tid: u64, state: State, addrs: &[u64]) -> Look {
    let calls = addrs
        .iter()
        .enumerate()
        .map(|(i, &va)| {
            if i == 0 {
                Call::At(KernelVa(va))
            } else {
                Call::BackTo(KernelVa(va.wrapping_add(1)))
            }
        })
        .collect();
    make_look(
        asked_ns,
        Some(cpu),
        Some(tid),
        state,
        Stack {
            calls,
            end: StackEnd::Whole,
        },
    )
}

fn make_kernel_elf(code_at: u64, functions: &[(&str, u64, u64)]) -> Vec<u8> {
    let code = [0x90u8; 8];
    let mut header = FileHeader {
        ident: Ident::ELF64,
        kind: FileKind::FIXED,
        machine: Machine::X86_64,
        version: 1,
        entry: Address(code_at),
        segments: FileOffset(size_of::<FileHeader>() as u64),
        sections: FileOffset(0),
        flags: 0,
        own_len: u16::try_from(size_of::<FileHeader>()).expect("FileHeader fits u16"),
        segment_len: u16::try_from(size_of::<Segment>()).expect("Segment fits u16"),
        segment_count: 1,
        section_len: u16::try_from(size_of::<Section>()).expect("Section fits u16"),
        section_count: 2,
        section_names: 0,
    };
    let segment = Segment {
        kind: SegmentKind::LOAD,
        flags: SegmentFlags(SegmentFlags::READ.0 | SegmentFlags::EXECUTE.0),
        offset: FileOffset((size_of::<FileHeader>() + size_of::<Segment>()) as u64),
        address: Address(code_at),
        physical: Address(0x1000),
        file_len: 8,
        memory_len: 8,
        align: 1,
    };
    let mut strtab = vec![0u8];
    let mut symtab = Vec::new();
    for (name, offset, len) in functions {
        let sym = Symbol {
            name: u32::try_from(strtab.len()).expect("strtab fits u32"),
            info: 2, // STT_FUNC
            other: 0,
            section: 0,
            at: Address(code_at + offset),
            len: *len,
        };
        symtab.extend_from_slice(carrick_wire::bytes_of(&sym));
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    let body_len = size_of::<FileHeader>() + size_of::<Segment>() + code.len();
    let symbols_at = body_len as u64;
    let names_at = symbols_at + symtab.len() as u64;
    header.sections = FileOffset(names_at + strtab.len() as u64);
    let mk_sec = |kind, offset, len| Section {
        name: 0,
        kind,
        flags: 0,
        address: Address(0),
        offset: FileOffset(offset),
        len,
        link: 0,
        info: 0,
        align: 1,
        entry_len: 0,
    };
    let s0 = mk_sec(3, names_at, strtab.len() as u64);
    let s1 = mk_sec(2, symbols_at, symtab.len() as u64);
    [
        carrick_wire::bytes_of(&header),
        carrick_wire::bytes_of(&segment),
        &code,
        &symtab,
        &strtab,
        carrick_wire::bytes_of(&s0),
        carrick_wire::bytes_of(&s1),
    ]
    .concat()
}

fn names_and_syms(
    code_at: u64,
    functions: &[(&str, u64, u64)],
) -> (KernelId, Names, KernelSymbols) {
    let elf = make_kernel_elf(code_at, functions);
    let image = KernelImage::parse(&elf).expect("test");
    let id = image.id();
    let names = Names::of(&image).expect("test");
    let syms = KernelSymbols::from_elf(&elf, image.machine(), &names).expect("test");
    (id, names, syms)
}

// =========================================================================
// 12 Planted mistake witnesses in carrick-d (13th is in carrick-ladder)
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
    let script = parse("profile:::profile-99 { @by_cpu[cpu] = count(); }").expect("test");
    let mut looks = empty_looks();
    for cpu in 0..5u32 {
        looks.seen.push(kernel_look(
            u64::from(cpu) * 10_000_000,
            cpu,
            u64::from(cpu) + 1,
            State::InTheKernel,
            &[CODE_AT],
        ));
    }
    let config = RunConfig {
        max_table_rows: RowLimit(2),
        ..config_99hz()
    };
    let out = run(&script, &looks, None, &config).expect("test");
    assert_eq!(out.tables.len(), 1);
    assert_eq!(out.tables.first().expect("table 0").rows.len(), 2);
    assert_eq!(
        out.tables.first().expect("table 0").dropped,
        3,
        "dropped updates must be reported in table metadata"
    );
    assert!(
        out.to_text()
            .contains("dropped 3 updates in @by_cpu (table limit 2)"),
        "dropped updates must be reported in text output"
    );
    let json: serde_json::Value = serde_json::from_str(&out.to_json()).expect("test");
    assert_eq!(
        json.pointer("/tables/0/dropped"),
        Some(&serde_json::json!(3)),
        "dropped updates must be reported in JSON output"
    );
}

#[test]
fn predicate_filters_events() {
    let script = parse("profile:::profile-99 /cpu == 1/ { @hits[cpu] = count(); }").expect("test");
    let mut looks = empty_looks();
    for cpu in 0..3u32 {
        looks.seen.push(kernel_look(
            u64::from(cpu + 1) * 1_000,
            cpu,
            u64::from(cpu) + 10,
            State::InTheKernel,
            &[CODE_AT],
        ));
    }
    let out = run(&script, &looks, None, &config_99hz()).expect("test");
    assert_eq!(
        out.tables.first().expect("table 0").rows.len(),
        1,
        "predicate must filter out false events"
    );
    assert_eq!(
        out.tables
            .first()
            .expect("table 0")
            .rows
            .get(&AggKey(vec![KeyPart::Int(1)])),
        Some(&1),
        "predicate must filter out false events"
    );
}

#[test]
fn samples_are_sorted_by_time() {
    let script = parse("profile:::profile-99 { printf(\"%d,\", cpu); }").expect("test");
    let mut looks = empty_looks();
    looks
        .seen
        .push(kernel_look(3_000, 2, 1, State::InTheKernel, &[CODE_AT]));
    looks
        .seen
        .push(kernel_look(1_000, 0, 1, State::InTheKernel, &[CODE_AT]));
    looks
        .seen
        .push(kernel_look(2_000, 1, 1, State::InTheKernel, &[CODE_AT]));
    let out = run(&script, &looks, None, &config_99hz()).expect("test");
    assert_eq!(
        out.prints.concat(),
        "0,1,2,",
        "samples must be sorted by time"
    );
}

#[test]
fn guest_counter_rate_is_honored() {
    let script = parse("profile:::profile-99 { printf(\"%u\\n\", timestamp); }").expect("test");
    let mut looks = Looks::new(
        KernelId([0u8; 32]),
        NonZeroU64::new(1_000_000).expect("test"),
    );
    looks
        .seen
        .push(kernel_look(1_000_000, 0, 1, State::InTheKernel, &[CODE_AT]));
    let out = run(&script, &looks, None, &config_99hz()).expect("test");
    assert_eq!(
        out.prints.concat(),
        "1000000000\n",
        "counter_hz must govern timestamps"
    );
}

#[test]
fn two_ticks_same_interval_fire_once_each() {
    let script = parse(
        "tick-100ms { @a = count(); }\ntick-100ms { @b = count(); }\ntick-250ms { exit(0); }",
    )
    .expect("test");
    let mut looks = empty_looks();
    looks
        .seen
        .push(kernel_look(0, 0, 1, State::InTheKernel, &[CODE_AT]));
    looks.seen.push(kernel_look(
        300_000_000,
        0,
        1,
        State::InTheKernel,
        &[CODE_AT],
    ));
    let out = run(&script, &looks, None, &config_99hz()).expect("test");
    assert_eq!(
        out.tables
            .first()
            .expect("table 0")
            .rows
            .get(&AggKey(vec![])),
        Some(&2),
        "two tick clauses must fire once per interval"
    );
    assert_eq!(
        out.tables
            .get(1)
            .expect("table 1")
            .rows
            .get(&AggKey(vec![])),
        Some(&2),
        "two tick clauses must fire once per interval"
    );
}

#[test]
fn caller_uses_call_place_not_return_addr() {
    // Border between `caller_fn` [CODE_AT, CODE_AT+4) and `next_fn` [CODE_AT+4, CODE_AT+8).
    // A `Call::BackTo(CODE_AT + 4)` returns to the boundary right after the call in `caller_fn`,
    // so `caller` must be `CODE_AT + 3` (`caller_fn`), NOT `CODE_AT + 4` (`next_fn`).
    let (id, names, syms) = names_and_syms(CODE_AT, &[("caller_fn", 0, 4), ("next_fn", 4, 4)]);
    let script = parse("profile-99 { printf(\"%s\\n\", func(caller)); }").expect("test");
    let mut looks = Looks::new(id, hz_1ghz());
    looks.seen.push(make_look(
        1000,
        Some(0),
        Some(1),
        State::InTheKernel,
        Stack {
            calls: vec![
                Call::At(KernelVa(CODE_AT)),
                Call::BackTo(KernelVa(CODE_AT + 4)),
            ],
            end: StackEnd::Whole,
        },
    ));
    let out = run_full(
        &script,
        &looks,
        Some(&names),
        Some(&syms),
        &[],
        &config_99hz(),
    )
    .expect("test");
    assert_eq!(
        out.prints.concat(),
        "caller_fn\n",
        "caller must use call place (return_addr - 1), not return_addr"
    );
}

#[test]
fn same_short_name_in_two_files_stays_distinct() {
    let lock_wait = Named {
        function: "wait".to_owned(),
        line: Some(SrcLine {
            file: "/build/crates/carrick-sync/src/lock.rs".to_owned(),
            line: 771,
        }),
    };
    let gate_wait = Named {
        function: "wait".to_owned(),
        line: Some(SrcLine {
            file: "/build/crates/carrick-sync/src/gate.rs".to_owned(),
            line: 624,
        }),
    };
    let a = format_named(&lock_wait, None);
    let b = format_named(&gate_wait, None);
    assert_ne!(
        a, b,
        "same short name in two files must stay distinct: {a} vs {b}"
    );
    assert_eq!(a, "carrick-sync/src/lock.rs:wait");
    assert_eq!(b, "carrick-sync/src/gate.rs:wait");
}

#[test]
fn lineless_names_keep_generics_distinct() {
    let wait_sym = Named {
        function: "carrick_sync::lock::SpinLock<P>::wait".to_owned(),
        line: None,
    };
    let leave_sym = Named {
        function: "carrick_sync::lock::SpinLock<P>::leave_it".to_owned(),
        line: None,
    };
    let a = format_named(&wait_sym, None);
    let b = format_named(&leave_sym, None);
    assert_ne!(
        a, b,
        "lineless generic symbols must stay distinct: {a} vs {b}"
    );
    assert_eq!(a, "carrick_sync::lock::SpinLock<P>::wait");
    assert_eq!(b, "carrick_sync::lock::SpinLock<P>::leave_it");

    // If a demangler shortens generics to `<...>`, fall back to the raw symbol.
    let shortened = Named {
        function: "carrick_sync::lock::SpinLock<...>::wait".to_owned(),
        line: None,
    };
    assert_eq!(
        format_named(&shortened, Some("_ZN12carrick_sync4waitE")),
        "_ZN12carrick_sync4waitE"
    );
}

#[test]
fn idle_arg0_is_unknown_not_zero() {
    // 8 program samples + 8 idle samples: `/arg0 == 0/` must count 8 (programs only), NEVER 16.
    let prog_script = parse("profile-99 /arg0 == 0/ { @user = count(); }").expect("test");
    let mut looks = empty_looks();
    for i in 0..8u64 {
        looks.seen.push(make_look(
            i * 1000,
            Some(0),
            Some(1),
            State::InAProgram,
            Stack::NONE,
        ));
    }
    for i in 8..16u64 {
        looks
            .seen
            .push(make_look(i * 1000, Some(0), None, State::Idle, Stack::NONE));
    }
    let out = run(&prog_script, &looks, None, &config_99hz()).expect("test");
    assert_eq!(
        out.tables
            .first()
            .expect("table 0")
            .rows
            .get(&AggKey(vec![])),
        Some(&8),
        "idle arg0 must not match 0"
    );

    // As a key, idle arg0 prints `<idle>`.
    let key_script = parse("profile-99 { @a[arg0] = count(); }").expect("test");
    let kout = run(&key_script, &looks, None, &config_99hz()).expect("test");
    assert_eq!(
        kout.tables
            .first()
            .expect("table 0")
            .rows
            .get(&AggKey(vec![KeyPart::Idle])),
        Some(&8)
    );
    assert!(kout.to_text().contains("<idle>"));

    // Arithmetic on idle arg0 is an error that is counted and shown.
    let arith_script = parse("profile-99 { @a[arg0 + 1] = count(); }").expect("test");
    let aout = run(&arith_script, &looks, None, &config_99hz()).expect("test");
    assert_eq!(aout.errors.len(), 8);
    assert!(
        aout.errors
            .first()
            .expect("error 0")
            .contains("arg0 is unknown on an idle CPU")
    );
    assert!(aout.to_text().contains("error: "));
}

#[test]
fn missing_asked_rate_refuses_specific_rate_probe() {
    let s99 = parse("profile-99 { @a = count(); }").expect("test");
    let err = run(&s99, &empty_looks(), None, &RunConfig::default())
        .expect_err("missing asked_rate must refuse specific rate probe");
    assert!(
        err.to_string()
            .contains("sampling rate of Looks is not recorded"),
        "unexpected error: {err}"
    );

    // Wildcard `profile-*` is accepted when asked_rate is None and reports `asked_rate=unknown`.
    let swild = parse("profile-* { @a = count(); }").expect("test");
    let out = run(&swild, &empty_looks(), None, &RunConfig::default()).expect("test");
    assert!(out.to_text().contains("asked_rate=unknown"));
    assert!(
        out.to_text()
            .contains("duration=unknown (bounds not in Looks)")
    );
}

#[test]
fn losses_after_exit_are_not_counted() {
    let script = parse("tick-100ms { exit(0); }").expect("test");
    let mut looks = empty_looks();
    looks
        .seen
        .push(kernel_look(0, 0, 1, State::InTheKernel, &[CODE_AT]));
    looks.seen.push(kernel_look(
        200_000_000,
        0,
        1,
        State::InTheKernel,
        &[CODE_AT],
    ));
    // One loss at 50 ms (before exit at 100 ms), and 5 losses at 20 s (long after exit).
    looks.lost.push(Lost {
        asked: Ticks(50_000_000),
        why: Why::Cpu(CpuId(0), Missed::Late),
    });
    for i in 0..5u64 {
        looks.lost.push(Lost {
            asked: Ticks(20_000_000_000 + i * 1_000_000),
            why: Why::Cpu(CpuId(0), Missed::Late),
        });
    }
    let out = run(&script, &looks, None, &config_99hz()).expect("test");
    assert_eq!(out.lost.total, 1, "losses after exit must be excluded");
}

// =========================================================================
// All 28 real macOS M4 dtrace records (01..28)
// =========================================================================

#[test]
fn real_dtrace_records_match_byte_for_byte() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("dtrace-records");
    let mut entries: Vec<_> = std::fs::read_dir(root.join("scripts"))
        .expect("test")
        .map(|e| e.expect("test").path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("d"))
        .collect();
    entries.sort();
    assert_eq!(entries.len(), 28, "expected all 28 recorded dtrace scripts");

    for script_path in entries {
        let name = script_path
            .file_stem()
            .expect("test")
            .to_str()
            .expect("test");
        let src = std::fs::read_to_string(&script_path).expect("test");
        let expected_out =
            std::fs::read_to_string(root.join("said").join(format!("{name}.out"))).expect("test");
        let expected_err =
            std::fs::read_to_string(root.join("said").join(format!("{name}.err"))).expect("test");

        match name {
            // 5 compile-time refusals in both dtrace and carrick.
            "07_short_circuit"
            | "18_unknown"
            | "25_printf_extra_arg"
            | "26_agg_key_mismatch"
            | "27_str_plus_int" => {
                assert!(expected_out.is_empty(), "{name}: expected empty .out");
                assert!(expected_err.contains("exit 1"), "{name}: expected exit 1");
                let err = parse(&src)
                    .expect_err(&format!("{name}: must be refused before anything runs"));
                assert!(
                    err.message.contains("Nothing was run."),
                    "{name}: unexpected refusal message: {}",
                    err.message
                );
            }
            // 1 macOS SIP refusal: dtrace refuses `caller`; carrick supports `caller` as uintptr_t.
            "22_caller_sign" => {
                assert!(expected_err.contains("invalid kernel access"));
                let parsed = parse(&src).expect("test");
                let mut looks = empty_looks();
                looks.seen.push(kernel_look(
                    1000,
                    0,
                    1,
                    State::InTheKernel,
                    &[CODE_AT, CODE_AT + 0x100],
                ));
                let out = run(&parsed, &looks, None, &config_99hz()).expect("test");
                assert_eq!(out.to_dtrace_text(), "gt0=1\n\n");
            }
            // 2 divide-by-zero records using `pid - pid` on macOS (pid refused in carrick until labels).
            "20_divide_by_zero" | "28_div0_in_predicate" => {
                assert!(expected_err.contains("divide-by-zero"));
                assert!(expected_err.contains("exit 0"));
                let err = parse(&src).expect_err("pid must be refused until labels land");
                assert!(err.message.contains("pid is not available"));

                let adapted = src.replace("pid - pid", "cpu - cpu");
                let parsed = parse(&adapted).expect("test");
                let out = run(&parsed, &empty_looks(), None, &config_99hz()).expect("test");
                assert_eq!(
                    out.to_dtrace_text(),
                    expected_out,
                    "{name}: stdout differed from real macOS dtrace record"
                );
                assert_eq!(out.exit_code, Some(0));
                assert_eq!(out.errors.len(), 1);
                assert!(
                    out.errors
                        .first()
                        .expect("error 0")
                        .contains("division by zero")
                );
            }
            // 20 records compared byte-for-byte whole against macOS M4 dtrace output.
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
                        .push(kernel_look(1000, 0, 1, State::InTheKernel, &[CODE_AT]));
                } else if name == "23_tick_1sec" {
                    looks
                        .seen
                        .push(kernel_look(0, 0, 1, State::InTheKernel, &[CODE_AT]));
                    looks.seen.push(kernel_look(
                        1_500_000_000,
                        0,
                        1,
                        State::InTheKernel,
                        &[CODE_AT],
                    ));
                } else if name == "24_two_ticks_same_time" {
                    looks
                        .seen
                        .push(kernel_look(0, 0, 1, State::InTheKernel, &[CODE_AT]));
                    looks.seen.push(kernel_look(
                        300_000_000,
                        0,
                        1,
                        State::InTheKernel,
                        &[CODE_AT],
                    ));
                }
                let out = run(&parsed, &looks, None, &config_99hz())
                    .unwrap_or_else(|e| panic!("{name}: run failed: {e}"));
                assert_eq!(
                    out.to_dtrace_text(),
                    expected_out,
                    "{name}: stdout differed from real macOS dtrace record"
                );
                assert_eq!(out.exit_code, Some(0), "{name}: expected exit code 0");
                assert!(out.errors.is_empty(), "{name}: unexpected runtime errors");
            }
        }
    }
}

// =========================================================================
// Upfront refusals, rate shortfall, tick probenames, list_changed, cut stacks
// =========================================================================

#[test]
fn upfront_refusals_cover_unavailable_vars_names_lines_and_hints() {
    let parse_refusals = [
        (
            "profile-99 /pid == 0/ { @a = count(); }",
            "pid is not available",
        ),
        (
            "profile-99 /execname == \"sh\"/ { @a = count(); }",
            "execname is not available",
        ),
        (
            "profile-99 { @a[arg1] = count(); }",
            "arg1 is not available",
        ),
        (
            "profile-99 /probefunc == \"wait\"/ { @a = count(); }",
            "probefunc is always empty",
        ),
        ("BEGIN { @a = sum(cpu); }", "use count()"),
        (
            "BEGIN { printf(\"%hx\", 1); }",
            "printf length modifier 'h'",
        ),
        (
            "BEGIN { printf(\"%d\", \"hi\"); }",
            "incompatible with '%d'",
        ),
        ("BEGIN { printf(\"%s\", 1); }", "incompatible with '%s'"),
        ("BEGIN { printf(\"%d %d\", 1); }", "expects 2 argument(s)"),
        ("BEGIN { printf(\"%d\", 1, 2); }", "expects 1 argument(s)"),
        ("BEGIN { printf(\"%5.3d\", 1); }", "printf precision"),
        (
            "BEGIN { printf(\"%99999999999999d\", 1); }",
            "exceeds maximum",
        ),
        ("BEGIN { printf(\"%d\", \"a\" + 1); }", "requires integers"),
        ("BEGIN /probename == 0/ { exit(0); }", "cannot compare"),
        (
            "BEGIN { @a[cpu] = count(); @a[probename, cpu] = count(); }",
            "do not match first use",
        ),
        ("tick-1ns { exit(0); }", "below the 200us minimum"),
        ("tick-100us { exit(0); }", "below the 200us minimum"),
        ("BEGIN { printf(\"%d\", 1 << 2); }", "bitwise shift '<<'"),
        (
            "BEGIN {\n\n    copyin(0, 8);\n}",
            "line 3: copyin() is DTrace's, but carrick doesn't have it. Nothing was run.",
        ),
    ];
    for (src, needle) in parse_refusals {
        let err = parse(src).expect_err(&format!("expected refusal for: {src}"));
        assert!(
            err.message.contains(needle) && err.message.contains("Nothing was run."),
            "for {src}: expected '{needle}' in '{}'",
            err.message
        );
    }

    // `func()` without `Names` is refused upfront.
    let fscript = parse("profile-99 { @f[func(arg0)] = count(); }").expect("test");
    let err = run(&fscript, &empty_looks(), None, &config_99hz())
        .expect_err("func() without Names must be refused");
    assert!(err.to_string().contains("no symbols"));

    // Mistyped function name `/func(arg0) == "wiat"/` is refused upfront with closest suggestions.
    let (id, names, syms) = names_and_syms(CODE_AT, &[("wait", 0, 0x10), ("wake", 0x20, 0x10)]);
    let typo = parse("profile-99 /func(arg0) == \"wiat\"/ { @a = count(); }").expect("test");
    let err = run_full(
        &typo,
        &Looks::new(id, hz_1ghz()),
        Some(&names),
        Some(&syms),
        &[],
        &config_99hz(),
    )
    .expect_err("unknown function name must be refused");
    assert!(
        err.to_string().contains("not in this kernel") && err.to_string().contains("wait"),
        "expected suggestion in: {err}"
    );

    // `lock:::waits` without DWARF lines is refused naming `build_kernel_with_names`.
    let lscript = parse("lock:::waits { @w[lock, caller_place] = count(); }").expect("test");
    let err = run_full(
        &lscript,
        &Looks::new(id, hz_1ghz()),
        Some(&names),
        Some(&syms),
        &[],
        &config_99hz(),
    )
    .expect_err("lock:::waits without lines must be refused");
    assert!(
        err.to_string().contains("build_kernel_with_names"),
        "expected build_kernel_with_names hint in: {err}"
    );
}

#[test]
fn two_ticks_same_interval_keep_distinct_probenames() {
    let script = parse(
        "tick-1s /probename == \"tick-1s\"/ { @s = count(); }\ntick-1000ms /probename == \"tick-1000ms\"/ { @ms = count(); }",
    )
    .expect("test");
    let mut looks = empty_looks();
    looks
        .seen
        .push(kernel_look(0, 0, 1, State::InTheKernel, &[CODE_AT]));
    looks.seen.push(kernel_look(
        2_500_000_000,
        0,
        1,
        State::InTheKernel,
        &[CODE_AT],
    ));
    let out = run(&script, &looks, None, &config_99hz()).expect("test");
    assert_eq!(
        out.tables
            .first()
            .expect("table 0")
            .rows
            .get(&AggKey(vec![])),
        Some(&2)
    );
    assert_eq!(
        out.tables
            .get(1)
            .expect("table 1")
            .rows
            .get(&AggKey(vec![])),
        Some(&2)
    );
}

#[test]
fn rate_shortfall_over_5_percent_warns_in_text_and_json() {
    let script = parse("profile-99 { @a = count(); }").expect("test");
    let cfg = RunConfig {
        facts: LooksFacts {
            asked_rate: RateHz::new(100),
            reached_rate: RateHz::new(90),
            began: Some(Ticks(0)),
            ended: Some(Ticks(1_000_000_000)),
        },
        ..RunConfig::default()
    };
    let s100 = parse("profile-100 { @a = count(); }").expect("test");
    let _ = script;
    let out = run(&s100, &empty_looks(), None, &cfg).expect("test");
    assert!(
        out.rate_shortfall
            .as_deref()
            .is_some_and(|w| w.contains("more than 5% below"))
    );
    assert!(
        out.to_text()
            .contains("warning: reached rate 90Hz is more than 5% below asked rate 100Hz")
    );
    assert!(out.to_text().contains("empty: "));
    let json: serde_json::Value = serde_json::from_str(&out.to_json()).expect("test");
    assert!(
        json.get("rate_shortfall")
            .and_then(serde_json::Value::as_str)
            .expect("test")
            .contains("90Hz")
    );
    assert!(
        json.get("empty_reason")
            .and_then(serde_json::Value::as_str)
            .is_some()
    );
}

#[test]
fn list_changed_suppresses_lost_percentage_and_reports_unknown_count() {
    let script = parse("profile-99 { @a = count(); }").expect("test");
    let mut looks = empty_looks();
    looks
        .seen
        .push(kernel_look(1000, 0, 1, State::InTheKernel, &[CODE_AT]));
    looks.lost.push(Lost {
        asked: Ticks(1000),
        why: Why::Cpu(CpuId(0), Missed::Late),
    });
    looks.lost.push(Lost {
        asked: Ticks(1000),
        why: Why::ListChanged,
    });
    let out = run(&script, &looks, None, &config_99hz()).expect("test");
    let text = out.to_text();
    assert!(text.contains("lost 1 known samples + unknown count"));
    assert!(!text.contains("% of"));
    let json: serde_json::Value = serde_json::from_str(&out.to_json()).expect("test");
    assert_eq!(
        json.pointer("/lost/has_unknown_count"),
        Some(&serde_json::Value::Bool(true))
    );
    assert_eq!(
        json.pointer("/lost/known_total"),
        Some(&serde_json::json!(1))
    );
    assert_eq!(
        json.pointer("/lost/list_changed"),
        Some(&serde_json::json!(1))
    );
}

#[test]
fn cut_stacks_and_output_limit_and_monotonic_timestamp() {
    let (id, names, syms) = names_and_syms(CODE_AT, &[("spin", 0, 0x10)]);
    let script = parse("profile-99 { @s[stack()] = count(); }").expect("test");
    let mut looks = Looks::new(id, hz_1ghz());
    looks.seen.push(make_look(
        1000,
        Some(0),
        None,
        State::InTheKernel,
        Stack {
            calls: vec![Call::At(KernelVa(CODE_AT))],
            end: StackEnd::Whole,
        },
    ));
    looks.seen.push(make_look(
        2000,
        Some(0),
        None,
        State::InTheKernel,
        Stack {
            calls: vec![Call::At(KernelVa(CODE_AT))],
            end: StackEnd::Cut(Cut::TooDeep),
        },
    ));
    let out = run_full(
        &script,
        &looks,
        Some(&names),
        Some(&syms),
        &[],
        &config_99hz(),
    )
    .expect("test");
    assert_eq!(out.cut_stacks, 1);
    assert_eq!(out.tables.first().expect("table 0").rows.len(), 2);
    assert!(out.to_text().contains("<cut: too deep>"));

    // Output byte limit
    let pscript = parse("profile-99 { printf(\"0123456789\"); }").expect("test");
    let cfg = RunConfig {
        max_output_bytes: ByteLimit(15),
        ..config_99hz()
    };
    let pout = run(&pscript, &looks, None, &cfg).expect("test");
    assert!(pout.output_truncated);
    assert_eq!(pout.prints.concat().len(), 10);

    // Monotonic timestamp across BEGIN, samples, tick, END
    let tscript = parse(
        "BEGIN { printf(\"B=%u\\n\", timestamp); }\nprofile-99 { printf(\"P=%u\\n\", timestamp); }\ntick-1s { printf(\"T=%u\\n\", timestamp); }\nEND { printf(\"E=%u\\n\", timestamp); }",
    )
    .expect("test");
    let mut tlooks = empty_looks();
    tlooks.seen.push(kernel_look(
        5_000_000_000,
        0,
        1,
        State::InTheKernel,
        &[CODE_AT],
    ));
    tlooks.seen.push(kernel_look(
        6_500_000_000,
        0,
        1,
        State::InTheKernel,
        &[CODE_AT],
    ));
    let tcfg = RunConfig {
        facts: LooksFacts {
            asked_rate: RateHz::new(99),
            reached_rate: None,
            began: Some(Ticks(5_000_000_000)),
            ended: Some(Ticks(6_500_000_000)),
        },
        ..RunConfig::default()
    };
    let tout = run(&tscript, &tlooks, None, &tcfg).expect("test");
    assert_eq!(
        tout.prints.concat(),
        "B=5000000000\nP=5000000000\nT=6000000000\nP=6500000000\nE=6500000000\n"
    );
}

#[test]
fn kept_scripts_cpu_idle_and_thread_waits_and_custom_provider() {
    let read_script = |name: &str| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("scripts")
            .join(name);
        let text = std::fs::read_to_string(&path).expect("test");
        let first = text.lines().next().unwrap_or("");
        assert!(first.starts_with("/* Question:") && first.ends_with("*/"));
        text
    };

    // cpu-idle.d
    let idle_script = parse(&read_script("cpu-idle.d")).expect("test");
    let mut ilooks = empty_looks();
    ilooks
        .seen
        .push(make_look(1000, Some(0), None, State::Idle, Stack::NONE));
    ilooks
        .seen
        .push(make_look(2000, Some(2), None, State::Idle, Stack::NONE));
    ilooks
        .seen
        .push(make_look(3000, Some(2), None, State::Idle, Stack::NONE));
    ilooks
        .seen
        .push(kernel_look(4000, 1, 9, State::InTheKernel, &[CODE_AT]));
    let iout = run(&idle_script, &ilooks, None, &config_99hz()).expect("test");
    assert_eq!(
        iout.tables
            .first()
            .expect("table 0")
            .rows
            .get(&AggKey(vec![KeyPart::Int(0)])),
        Some(&1)
    );
    assert_eq!(
        iout.tables
            .first()
            .expect("table 0")
            .rows
            .get(&AggKey(vec![KeyPart::Int(2)])),
        Some(&2)
    );
    assert_eq!(
        iout.tables
            .first()
            .expect("table 0")
            .rows
            .get(&AggKey(vec![KeyPart::Int(1)])),
        None
    );

    // thread-waits.d
    let (id, names, syms) = names_and_syms(CODE_AT, &[("sys_read", 0, 0x40)]);
    let wait_script = parse(&read_script("thread-waits.d")).expect("test");
    let mut wlooks = Looks::new(id, hz_1ghz());
    wlooks
        .seen
        .push(kernel_look(1000, 0, 2, State::Sleeps, &[CODE_AT]));
    wlooks
        .seen
        .push(kernel_look(2000, 0, 3, State::Ready, &[CODE_AT]));
    let wout = run_full(
        &wait_script,
        &wlooks,
        Some(&names),
        Some(&syms),
        &[],
        &config_99hz(),
    )
    .expect("test");
    assert_eq!(wout.samples.waits, 1);
    assert_eq!(wout.samples.ready, 1);
    assert_eq!(wout.tables.first().expect("table 0").rows.len(), 1);

    // lock-waiters.d parses cleanly (tested against real built kernel in carrick-ladder/tests/d_scripts.rs)
    let _ = parse(&read_script("lock-waiters.d")).expect("test");

    // Custom provider added in ONE ProviderDesc row parses, fires, filters, and prints help.
    const CUSTOM_FIELDS: &[FieldDesc] = &[
        FieldDesc {
            name: "gate_name",
            ty: DType::Str,
            availability: Availability::Known,
            doc: "name of the gate",
        },
        FieldDesc {
            name: "waiters_count",
            ty: DType::Int64,
            availability: Availability::Known,
            doc: "number of waiters",
        },
    ];
    const CUSTOM_PLACES: &[PlaceDesc] = &[PlaceDesc {
        display: "parked",
        matcher: PlaceMatch::Exact("parked"),
        doc: "thread parked on a gate",
        fields: CUSTOM_FIELDS,
    }];
    const EXTRA: &[ProviderDesc] = &[ProviderDesc {
        name: "gates",
        allow_shorthand: false,
        doc: "kernel gate probes",
        places: CUSTOM_PLACES,
    }];
    let src =
        "gates:::parked /gate_name == \"pipe\" && waiters_count > 0/ { @g[gate_name] = count(); }";
    assert!(parse(src).is_err());
    let catalog = Catalog::with_extra(EXTRA);
    let parsed = parse_with_catalog(src, &catalog, Limits::default()).expect("test");
    assert_eq!(
        parsed.clauses.first().expect("clause 0").probes,
        vec![ProbeSpec::Custom {
            provider: "gates".to_owned(),
            name: "parked".to_owned(),
        }]
    );
    assert!(matches!(
        run(&parsed, &empty_looks(), None, &RunConfig::default()),
        Err(RuntimeError::Refused(_))
    ));
    let ev = CustomEvent {
        provider: "gates".to_owned(),
        place: "parked".to_owned(),
        timestamp: DurationNs(1000),
        fields: BTreeMap::from([
            ("gate_name".to_owned(), FieldValue::Str("pipe".to_owned())),
            ("waiters_count".to_owned(), FieldValue::Int(3)),
        ]),
    };
    let out = run_full(
        &parsed,
        &empty_looks(),
        None,
        None,
        &[ev],
        &RunConfig::default(),
    )
    .expect("test");
    assert_eq!(
        out.tables
            .first()
            .expect("table 0")
            .rows
            .get(&AggKey(vec![KeyPart::Str("pipe".to_owned())])),
        Some(&1)
    );
    assert!(catalog.help().contains("gates:::parked"));
    assert!(
        KernelSymbols::from_names(
            BTreeSet::from(["a".to_owned()]),
            carrick_d::LinePresence::WithoutLines,
        )
        .contains("a")
    );
}

#[test]
fn parser_limits_and_random_truncated_inputs() {
    let sample = "profile:::profile-99, threads:::waits-99 /cpu >= 0 && (func(arg0) == \"a\" || !0)/ { @t[stack(), cpu] = count(); printf(\"%d %s\\n\", cpu, probename); exit(0); }";
    let chars: Vec<char> = sample.chars().collect();
    for cut in 0..=chars.len() {
        let prefix: String = chars.iter().take(cut).collect();
        drop(parse(&prefix));
    }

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
            if let Some(&ch) = alphabet.get(idx) {
                s.push(ch);
            }
        }
        drop(parse(&s));
    }

    let long_sum = format!(
        "BEGIN {{ printf(\"%d\", {}); exit(0); }}",
        vec!["1"; 500].join("+")
    );
    assert!(parse(&long_sum).is_err());
    assert!(parse(&format!("BEGIN {{ printf(\"%d\", {}1); }}", "!".repeat(60))).is_err());
    assert!(parse(&format!("BEGIN {{ printf(\"%d\", {}1); }}", "-".repeat(60))).is_err());
    assert!(parse(&format!("BEGIN {{ {} }}", ";".repeat(9000))).is_err());
    assert!(parse(&"BEGIN { @a = count(); }\n".repeat(150)).is_err());
    assert!(parse(&" ".repeat(70 * 1024)).is_err());
}
