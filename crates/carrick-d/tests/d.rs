//! Tests for `carrick-d`:
//! - All 28 real macOS M4 `dtrace` records (byte-for-byte stdout comparison)
//! - Upfront static checking pass (types, unavailable vars, sampling rate, printf, agg keys)
//! - All 8 planted mistake witnesses
//! - All 16 missed mistakes from #5455's independent review
//! - Before-against-after diff (share of all samples of kind, noise rule on two halves of one run,
//!   cross-kernel address refusal, provenance)
//! - Single provider catalog table (one-row custom provider parses, fires, filters, and prints help)
//! - Parser safety on random, truncated, deep, and long-sum inputs
use carrick_d::{
    AggKey, Availability, BasisPoints, ByteLimit, Catalog, CustomEvent, DType, DeltaBasisPoints,
    Direction, DurationNs, FieldDesc, FieldValue, KeyPart, Limits, PlaceDesc, PlaceMatch,
    ProbeSpec, ProviderDesc, RowLimit, RunConfig, RuntimeError, diff, func_name_literals, parse,
    parse_with_catalog, run, run_with_custom_events,
};
use carrick_elf::{
    Address, FileHeader, FileKind, FileOffset, Ident, Machine, Section, Segment, SegmentFlags,
    SegmentKind, Symbol,
};
use carrick_inspect::{Call, Cut, KernelId, KernelImage, Names, Stack, StackEnd};
use carrick_look::{KernelThread, Look, Looks, Lost, State, Why};
use carrick_machine::{CpuId, KernelVa, Missed, Ticks};
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::Path;

const CODE_AT: u64 = 0xffff_ffff_8000_0000;

fn hz_1ghz() -> NonZeroU64 {
    NonZeroU64::new(1_000_000_000).unwrap()
}

fn empty_looks() -> Looks {
    Looks::new(KernelId([0u8; 32]), hz_1ghz())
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

/// Builds a tiny valid ELF64 kernel image with function symbols so tests exercise the real
/// `carrick_inspect::Names::of(&image)` resolver (never a duplicate trait).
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
        own_len: size_of::<FileHeader>() as u16,
        segment_len: size_of::<Segment>() as u16,
        segment_count: 1,
        section_len: size_of::<Section>() as u16,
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
            name: strtab.len() as u32,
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

fn names_from(code_at: u64, functions: &[(&str, u64, u64)]) -> (KernelId, Names) {
    let elf = make_kernel_elf(code_at, functions);
    let image = KernelImage::parse(&elf).unwrap();
    let id = image.id();
    let names = Names::of(&image).unwrap();
    (id, names)
}

// =========================================================================
// 8 Planted mistake witnesses (names and phrases match mistakes.rs)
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
            &[CODE_AT],
        ));
    }
    let config = RunConfig {
        max_table_rows: RowLimit(2),
        ..RunConfig::default()
    };
    let out = run(&script, &looks, None, &config).unwrap();
    assert_eq!(out.tables.len(), 1);
    assert_eq!(out.tables[0].rows.len(), 2);
    assert_eq!(
        out.tables[0].dropped, 3,
        "dropped updates must be reported in table metadata"
    );
    let text = out.to_text();
    assert!(
        text.contains("dropped 3 updates in @by_cpu (table limit 2)"),
        "dropped updates must be reported in text output: {text}"
    );
    let json: serde_json::Value = serde_json::from_str(&out.to_json()).unwrap();
    assert_eq!(
        json["tables"][0]["dropped"], 3,
        "dropped updates must be reported in JSON output"
    );
}

#[test]
fn predicate_filters_events() {
    let script = parse("profile:::profile-99 /cpu == 1/ { @hits[cpu] = count(); }").unwrap();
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
    let out = run(&script, &looks, None, &RunConfig::default()).unwrap();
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

#[test]
fn samples_are_sorted_by_time() {
    let script = parse("profile:::profile-99 { printf(\"%d,\", cpu); }").unwrap();
    let mut looks = empty_looks();
    // Push out of time order: t=3000 (cpu 2), t=1000 (cpu 0), t=2000 (cpu 1).
    looks
        .seen
        .push(kernel_look(3_000, 2, 1, State::InTheKernel, &[CODE_AT]));
    looks
        .seen
        .push(kernel_look(1_000, 0, 1, State::InTheKernel, &[CODE_AT]));
    looks
        .seen
        .push(kernel_look(2_000, 1, 1, State::InTheKernel, &[CODE_AT]));
    let out = run(&script, &looks, None, &RunConfig::default()).unwrap();
    assert_eq!(
        out.prints.concat(),
        "0,1,2,",
        "samples must be sorted by time"
    );
}

#[test]
fn diff_after_share_uses_after_total() {
    let script = parse("profile:::profile-99 /idle/ { @idle[cpu] = count(); }").unwrap();
    // Before: 100 samples, 50 idle on cpu 0 (50.00%).
    let mut before = empty_looks();
    for i in 0..100u64 {
        let state = if i < 50 {
            State::Idle
        } else {
            State::InTheKernel
        };
        before
            .seen
            .push(make_look(i * 10_000_000, Some(0), None, state, Stack::NONE));
    }
    // After: 200 samples (twice as long), 100 idle on cpu 0 (still 50.00%!).
    let mut after = empty_looks();
    for i in 0..200u64 {
        let state = if i < 100 {
            State::Idle
        } else {
            State::InTheKernel
        };
        after
            .seen
            .push(make_look(i * 10_000_000, Some(0), None, state, Stack::NONE));
    }
    let d = diff(
        &script,
        (&before, None),
        (&after, None),
        &RunConfig::default(),
    )
    .unwrap();
    let row = &d.tables[0].rows[0];
    assert_eq!(row.before_share, BasisPoints(5000));
    assert_eq!(
        row.after_share,
        BasisPoints(5000),
        "after share must use after total"
    );
    assert_eq!(row.delta_share, DeltaBasisPoints(0));
    assert_eq!(row.direction, Direction::Same);
}

#[test]
fn diff_reports_lost_samples() {
    let script = parse("profile:::profile-99 { @c[cpu] = count(); }").unwrap();
    let mut before = empty_looks();
    before
        .seen
        .push(kernel_look(1000, 0, 1, State::InTheKernel, &[CODE_AT]));
    before.lost.push(Lost {
        asked: Ticks(1000),
        why: Why::Cpu(CpuId(1), Missed::Late),
    });
    let mut after = empty_looks();
    after
        .seen
        .push(kernel_look(1000, 0, 1, State::InTheKernel, &[CODE_AT]));
    after.lost.push(Lost {
        asked: Ticks(1000),
        why: Why::ListChanged,
    });
    let d = diff(
        &script,
        (&before, None),
        (&after, None),
        &RunConfig::default(),
    )
    .unwrap();
    assert_eq!(
        d.before.lost.total, 1,
        "comparison must report lost samples"
    );
    assert_eq!(d.after.lost.total, 1, "comparison must report lost samples");
    assert!(
        d.to_text().contains("lost samples: before=1"),
        "comparison must report lost samples in text"
    );
    let json: serde_json::Value = serde_json::from_str(&d.to_json()).unwrap();
    assert_eq!(json["before"]["lost"]["total"], 1);
    assert_eq!(json["after"]["lost"]["total"], 1);
}

#[test]
fn guest_counter_rate_is_honored() {
    let script = parse("profile:::profile-99 { printf(\"%u\\n\", timestamp); }").unwrap();
    // 1 MHz counter: 1_000_000 ticks == 1_000_000_000 ns (1 second).
    let mut looks = Looks::new(KernelId([0u8; 32]), NonZeroU64::new(1_000_000).unwrap());
    looks
        .seen
        .push(kernel_look(1_000_000, 0, 1, State::InTheKernel, &[CODE_AT]));
    let out = run(&script, &looks, None, &RunConfig::default()).unwrap();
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
    .unwrap();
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
    let out = run(&script, &looks, None, &RunConfig::default()).unwrap();
    assert_eq!(
        out.tables[0].rows.get(&AggKey(vec![])),
        Some(&2),
        "two tick clauses must fire once per interval"
    );
    assert_eq!(
        out.tables[1].rows.get(&AggKey(vec![])),
        Some(&2),
        "two tick clauses must fire once per interval"
    );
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
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("d"))
        .collect();
    entries.sort();
    assert_eq!(entries.len(), 28, "expected all 28 recorded dtrace scripts");

    for script_path in entries {
        let name = script_path.file_stem().unwrap().to_str().unwrap();
        let src = std::fs::read_to_string(&script_path).unwrap();
        let expected_out =
            std::fs::read_to_string(root.join("said").join(format!("{name}.out"))).unwrap();
        let expected_err =
            std::fs::read_to_string(root.join("said").join(format!("{name}.err"))).unwrap();

        match name {
            // Compile-time refusals in both dtrace and carrick; our wording intentionally names
            // the line and ends with "Nothing was run." rather than dtrace's compiler message.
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
            // On macOS with SIP enabled, dtrace refuses `caller`; carrick supports `caller` as
            // unsigned `uintptr_t`, so `caller > 0` is 1 for any non-zero kernel address.
            "22_caller_sign" => {
                assert!(expected_err.contains("invalid kernel access"));
                let parsed = parse(&src).unwrap();
                let mut looks = empty_looks();
                looks.seen.push(kernel_look(
                    1000,
                    0,
                    1,
                    State::InTheKernel,
                    &[CODE_AT, CODE_AT + 0x100],
                ));
                let out = run(&parsed, &looks, None, &RunConfig::default()).unwrap();
                assert_eq!(out.to_dtrace_text(), "gt0=1\n\n");
            }
            // Records 20 and 28 use `pid - pid` on macOS to defeat constant folding; carrick
            // refuses `pid` until process labels land. Verify that refusal AND run the identical
            // divide-by-zero scripts with `cpu - cpu` to match stdout byte-for-byte.
            "20_divide_by_zero" | "28_div0_in_predicate" => {
                assert!(expected_err.contains("divide-by-zero"));
                assert!(expected_err.contains("exit 0"));
                let err = parse(&src).expect_err("pid must be refused until labels land");
                assert!(err.message.contains("pid is not available"));

                let adapted = src.replace("pid - pid", "cpu - cpu");
                let parsed = parse(&adapted).unwrap();
                let out = run(&parsed, &empty_looks(), None, &RunConfig::default()).unwrap();
                assert_eq!(
                    out.to_dtrace_text(),
                    expected_out,
                    "{name}: stdout differed from real macOS dtrace record"
                );
                assert_eq!(out.exit_code, Some(0));
                assert_eq!(out.errors.len(), 1);
                assert!(out.errors[0].contains("division by zero"));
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
                let out = run(&parsed, &looks, None, &RunConfig::default())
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
// Rule 1: Upfront static checks (availability, rates, types, printf, keys)
// =========================================================================

#[test]
fn unavailable_vars_and_rates_and_types_are_refused_before_running() {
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
            "BEGIN { printf(\"%d\", \"hi\"); }",
            "incompatible with '%d'",
        ),
        ("BEGIN { printf(\"%s\", 1); }", "incompatible with '%s'"),
        ("BEGIN { printf(\"%d %d\", 1); }", "expects 2 argument(s)"),
        ("BEGIN { printf(\"%d\", 1, 2); }", "expects 1 argument(s)"),
        ("BEGIN { printf(\"%5.3d\", 1); }", "printf precision"),
        (
            "BEGIN { printf(\"%q\", 1); }",
            "unsupported printf specifier",
        ),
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

    // Wrong sampling rate is refused before running.
    let s = parse("profile-10 { @ten = count(); }").unwrap();
    let err = run(&s, &empty_looks(), None, &RunConfig::default())
        .expect_err("profile-10 must be refused when sampled_rate is 99 Hz");
    assert!(
        err.to_string()
            .contains("requested 10Hz, but Looks was sampled at 99Hz"),
        "unexpected rate refusal: {err}"
    );

    // Unknown sampling rate refuses specific rate, accepts wildcard `profile-*`.
    let unknown_cfg = RunConfig {
        sampled_rate: None,
        ..RunConfig::default()
    };
    let s99 = parse("profile-99 { @a = count(); }").unwrap();
    assert!(run(&s99, &empty_looks(), None, &unknown_cfg).is_err());
    let swild = parse("profile-* { @a = count(); }").unwrap();
    assert!(run(&swild, &empty_looks(), None, &unknown_cfg).is_ok());
}

#[test]
fn high_kernel_address_literal_and_optional_trailing_semicolon() {
    let script =
        parse("profile-99 /arg0 >= 0xffff800000001000 && caller > 0/ { @a = count() }").unwrap();
    let mut looks = empty_looks();
    looks.seen.push(kernel_look(
        1000,
        0,
        1,
        State::InTheKernel,
        &[0xffff_8000_0000_2000, 0xffff_8000_0000_3000],
    ));
    let out = run(&script, &looks, None, &RunConfig::default()).unwrap();
    assert_eq!(out.tables[0].rows.get(&AggKey(vec![])), Some(&1));
}

// =========================================================================
// Rule 2 & P0 #7: Cut stacks, caller on cut stack, provenance, output limit
// =========================================================================

#[test]
fn cut_stacks_are_marked_counted_and_caller_errors_instead_of_zero() {
    let script = parse("profile-99 { @s[stack()] = count(); }").unwrap();
    let (_, names) = names_from(CODE_AT, &[("spin", 0, 0x10)]);
    let mut looks = empty_looks();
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

    let out = run(&script, &looks, Some(&names), &RunConfig::default()).unwrap();
    assert_eq!(out.cut_stacks, 1);
    // Whole and cut stacks MUST NOT merge into one row.
    assert_eq!(out.tables[0].rows.len(), 2);
    assert!(out.to_text().contains("cut stacks: 1 of 2 samples"));
    assert!(out.to_text().contains("<cut: too deep>"));
    let json: serde_json::Value = serde_json::from_str(&out.to_json()).unwrap();
    assert_eq!(json["cut_stacks"], 1);
    assert_eq!(json["samples"]["total"], 2);
    assert_eq!(json["samples"]["profile"], 2);

    // `caller` on a 1-frame cut stack aborts that clause with an error instead of returning 0.
    let caller_script = parse("profile-99 { @c[caller] = count(); }").unwrap();
    let cout = run(&caller_script, &looks, Some(&names), &RunConfig::default()).unwrap();
    assert_eq!(cout.errors.len(), 1);
    assert!(cout.errors[0].contains("caller unknown: stack was cut"));
    assert!(cout.to_text().contains("error: "));
    // Only the whole-stack sample (genuinely 0 caller) was counted.
    assert_eq!(
        cout.tables[0].rows.get(&AggKey(vec![KeyPart::Uint(0)])),
        Some(&1)
    );
}

#[test]
fn printf_output_byte_limit_truncates_and_reports() {
    let script = parse("profile-99 { printf(\"0123456789\"); }").unwrap();
    let mut looks = empty_looks();
    for i in 0..10u64 {
        looks
            .seen
            .push(kernel_look(i * 1000, 0, 1, State::InTheKernel, &[CODE_AT]));
    }
    let cfg = RunConfig {
        max_output_bytes: ByteLimit(25),
        ..RunConfig::default()
    };
    let out = run(&script, &looks, None, &cfg).unwrap();
    assert!(out.output_truncated);
    assert_eq!(out.prints.concat().len(), 20);
    assert!(out.to_text().contains("printf output truncated"));
    let json: serde_json::Value = serde_json::from_str(&out.to_json()).unwrap();
    assert_eq!(json["output_truncated"], true);
}

// =========================================================================
// Rule 3: Before-against-after diff (true share, noise rule, two halves)
// =========================================================================

#[test]
fn diff_filtered_script_uses_all_samples_of_kind_and_detects_shrink() {
    let script =
        parse("profile-99 /func(arg0) == \"lock_wait\"/ { @w[func(arg0)] = count(); }").unwrap();
    // Kernel A: lock_wait at CODE_AT, other at CODE_AT+0x100
    let (id_a, names_a) = names_from(CODE_AT, &[("lock_wait", 0, 0x80), ("other", 0x100, 0x80)]);
    let mut before = Looks::new(id_a, hz_1ghz());
    // 75 lock_wait + 25 other = 100 CPU samples (75.00% waiting)
    for i in 0..100u64 {
        let va = if i < 75 { CODE_AT } else { CODE_AT + 0x100 };
        before
            .seen
            .push(kernel_look(i * 10_000_000, 0, 1, State::InTheKernel, &[va]));
    }

    // Kernel B: completely different base address! 100 lock_wait + 400 other = 500 samples (20.00% waiting)
    let base_b = CODE_AT + 0x2000;
    let (id_b, names_b) = names_from(base_b, &[("lock_wait", 0, 0x80), ("other", 0x100, 0x80)]);
    let mut after = Looks::new(id_b, hz_1ghz());
    for i in 0..500u64 {
        let va = if i < 100 { base_b } else { base_b + 0x100 };
        after
            .seen
            .push(kernel_look(i * 10_000_000, 0, 1, State::InTheKernel, &[va]));
    }

    let d = diff(
        &script,
        (&before, Some(&names_a)),
        (&after, Some(&names_b)),
        &RunConfig::default(),
    )
    .unwrap();
    let row = &d.tables[0].rows[0];
    assert_eq!(row.before_count, 75);
    assert_eq!(row.after_count, 100);
    // Count rose 75 -> 100, yet share fell 75.00% -> 20.00%: MUST be Shrank!
    assert_eq!(row.before_share, BasisPoints(7500));
    assert_eq!(row.after_share, BasisPoints(2000));
    assert_eq!(row.delta_share, DeltaBasisPoints(-5500));
    assert_eq!(row.direction, Direction::Shrank);
}

#[test]
fn diff_two_halves_of_one_run_is_within_noise() {
    let script = parse("profile-99 { @fn[func(arg0)] = count(); }").unwrap();
    let (id, names) = names_from(CODE_AT, &[("hot", 0, 0x80), ("cold", 0x100, 0x80)]);

    // Deterministic synthetic run of 200 samples (~30% hot, ~70% cold) split into two halves.
    let mut seed: u64 = 0x1234_5678_9abc_def0;
    let mut half1 = Looks::new(id, hz_1ghz());
    let mut half2 = Looks::new(id, hz_1ghz());
    for i in 0..200u64 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let is_hot = (seed >> 33) % 10 < 3;
        let va = if is_hot { CODE_AT } else { CODE_AT + 0x100 };
        let look = kernel_look(i * 10_000_000, 0, 1, State::InTheKernel, &[va]);
        if i < 100 {
            half1.seen.push(look);
        } else {
            half2.seen.push(look);
        }
    }

    let d = diff(
        &script,
        (&half1, Some(&names)),
        (&half2, Some(&names)),
        &RunConfig::default(),
    )
    .unwrap();
    for row in &d.tables[0].rows {
        assert!(
            matches!(row.direction, Direction::Noise | Direction::Same),
            "two halves of one run should be within noise, got {:?} for {:?}",
            row.direction,
            row.key
        );
    }

    // Small counts (3/10 vs 4/10) must explicitly be marked "smaller than the noise".
    let mut small1 = Looks::new(id, hz_1ghz());
    let mut small2 = Looks::new(id, hz_1ghz());
    for i in 0..10u64 {
        small1.seen.push(kernel_look(
            i * 1000,
            0,
            1,
            State::InTheKernel,
            &[if i < 3 { CODE_AT } else { CODE_AT + 0x100 }],
        ));
        small2.seen.push(kernel_look(
            i * 1000,
            0,
            1,
            State::InTheKernel,
            &[if i < 4 { CODE_AT } else { CODE_AT + 0x100 }],
        ));
    }
    let sd = diff(
        &script,
        (&small1, Some(&names)),
        (&small2, Some(&names)),
        &RunConfig::default(),
    )
    .unwrap();
    assert!(sd.to_text().contains("smaller than the noise"));
    let json: serde_json::Value = serde_json::from_str(&sd.to_json()).unwrap();
    assert_eq!(
        json["tables"][0]["rows"][0]["direction"],
        "smaller than the noise"
    );
}

#[test]
fn diff_refuses_raw_addresses_across_different_kernels() {
    let script = parse("profile-99 { @a[arg0] = count(); }").unwrap();
    let before = Looks::new(KernelId([1u8; 32]), hz_1ghz());
    let after = Looks::new(KernelId([2u8; 32]), hz_1ghz());
    let err = diff(
        &script,
        (&before, None),
        (&after, None),
        &RunConfig::default(),
    )
    .expect_err("diff across different kernels on raw arg0 must be refused");
    assert!(matches!(err, RuntimeError::Refused(_)));
    assert!(err.to_string().contains("raw address"));
}

// =========================================================================
// Remaining missed mistakes from #5455's independent review
// =========================================================================

#[test]
fn stack_depth_limit_is_honored() {
    let script = parse("profile-99 { @s[stack(1)] = count(); }").unwrap();
    let (id, names) = names_from(CODE_AT, &[("a", 0, 0x10), ("b", 0x20, 0x10)]);
    let mut looks = Looks::new(id, hz_1ghz());
    looks.seen.push(kernel_look(
        1000,
        0,
        1,
        State::InTheKernel,
        &[CODE_AT, CODE_AT + 0x20],
    ));
    let out = run(&script, &looks, Some(&names), &RunConfig::default()).unwrap();
    let key = AggKey(vec![KeyPart::Stack(vec!["a".to_owned()])]);
    assert_eq!(out.tables[0].rows.get(&key), Some(&1));
}

#[test]
fn diff_keeps_first_run_only_keys_and_dropped_counts() {
    let script = parse("profile-99 { @c[cpu] = count(); }").unwrap();
    let mut before = empty_looks();
    for cpu in 0..4u32 {
        before.seen.push(kernel_look(
            u64::from(cpu) * 1000,
            cpu,
            1,
            State::InTheKernel,
            &[CODE_AT],
        ));
    }
    let after = empty_looks();
    let cfg = RunConfig {
        max_table_rows: RowLimit(2),
        ..RunConfig::default()
    };
    let d = diff(&script, (&before, None), (&after, None), &cfg).unwrap();
    assert_eq!(d.tables[0].rows.len(), 2, "must retain keys from first run");
    assert_eq!(d.tables[0].before_dropped, 2, "must report dropped keys");
    assert!(d.to_text().contains("dropped updates in @c: before=2"));
}

#[test]
fn lost_breakdown_separates_moved_from_too_many_and_late_from_not_running() {
    let script = parse("profile-99 { @a = count(); }").unwrap();
    let mut looks = empty_looks();
    looks.lost.push(Lost {
        asked: Ticks(100),
        why: Why::Moved(KernelThread(7)),
    });
    looks.lost.push(Lost {
        asked: Ticks(200),
        why: Why::TooManyThreads,
    });
    looks.lost.push(Lost {
        asked: Ticks(300),
        why: Why::Cpu(CpuId(0), Missed::Late),
    });
    looks.lost.push(Lost {
        asked: Ticks(400),
        why: Why::Cpu(CpuId(1), Missed::NotRunning),
    });
    let out = run(&script, &looks, None, &RunConfig::default()).unwrap();
    assert_eq!(out.lost.moved, 1);
    assert_eq!(out.lost.too_many_threads, 1);
    assert_eq!(out.lost.cpu_late, 1);
    assert_eq!(out.lost.cpu_not_running, 1);
    let json: serde_json::Value = serde_json::from_str(&out.to_json()).unwrap();
    assert_eq!(json["lost"]["moved"], 1);
    assert_eq!(json["lost"]["too_many_threads"], 1);
    assert_eq!(json["lost"]["cpu_late"], 1);
    assert_eq!(json["lost"]["cpu_not_running"], 1);
}

#[test]
fn timeout_runs_end_and_sets_json_timed_out() {
    let script = parse("profile-99 { @a = count(); } END { printf(\"ended\\n\"); }").unwrap();
    let mut looks = empty_looks();
    looks
        .seen
        .push(kernel_look(0, 0, 1, State::InTheKernel, &[CODE_AT]));
    looks.seen.push(kernel_look(
        61_000_000_000,
        0,
        1,
        State::InTheKernel,
        &[CODE_AT],
    ));
    let out = run(&script, &looks, None, &RunConfig::default()).unwrap();
    assert!(out.timed_out);
    assert_eq!(out.prints.concat(), "ended\n");
    let json: serde_json::Value = serde_json::from_str(&out.to_json()).unwrap();
    assert_eq!(json["timed_out"], true);
}

#[test]
fn in_the_kernel_without_thread_is_not_idle() {
    let script = parse("profile-99 /idle/ { @i = count(); }").unwrap();
    let mut looks = empty_looks();
    looks.seen.push(make_look(
        1000,
        Some(0),
        None,
        State::InTheKernel,
        Stack::NONE,
    ));
    let out = run(&script, &looks, None, &RunConfig::default()).unwrap();
    assert!(out.tables.is_empty());
}

#[test]
fn tick_1ms_and_multiple_distinct_ticks_all_fire() {
    let script = parse("tick-1ms { @ms = count(); } tick-2ms { @two = count(); }").unwrap();
    let mut looks = empty_looks();
    looks
        .seen
        .push(kernel_look(0, 0, 1, State::InTheKernel, &[CODE_AT]));
    looks.seen.push(kernel_look(
        4_500_000, // 4.5 ms -> tick-1ms fires 4 times, tick-2ms fires 2 times
        0,
        1,
        State::InTheKernel,
        &[CODE_AT],
    ));
    let out = run(&script, &looks, None, &RunConfig::default()).unwrap();
    assert_eq!(out.tables[0].rows.get(&AggKey(vec![])), Some(&4));
    assert_eq!(out.tables[1].rows.get(&AggKey(vec![])), Some(&2));
}

#[test]
fn timestamp_is_monotonic_across_begin_samples_tick_and_end() {
    let script = parse(
        "BEGIN { printf(\"B=%u\\n\", timestamp); }\nprofile-99 { printf(\"P=%u\\n\", timestamp); }\ntick-1s { printf(\"T=%u\\n\", timestamp); }\nEND { printf(\"E=%u\\n\", timestamp); }",
    )
    .unwrap();
    let mut looks = empty_looks();
    looks.seen.push(kernel_look(
        5_000_000_000,
        0,
        1,
        State::InTheKernel,
        &[CODE_AT],
    ));
    looks.seen.push(kernel_look(
        6_500_000_000,
        0,
        1,
        State::InTheKernel,
        &[CODE_AT],
    ));
    let out = run(&script, &looks, None, &RunConfig::default()).unwrap();
    assert_eq!(
        out.prints.concat(),
        "B=5000000000\nP=5000000000\nT=6000000000\nP=6500000000\nE=6500000000\n"
    );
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
fn kept_scripts_run_and_extract_func_literals() {
    // 1. lock-waiters.d
    let lock_script = parse(&read_kept_script("lock-waiters.d")).unwrap();
    let lits = func_name_literals(&lock_script);
    assert!(lits.contains("wait"));

    let (id, names) = names_from(CODE_AT, &[("wait", 0, 0x40), ("sys_open", 0x100, 0x40)]);
    let mut looks = Looks::new(id, hz_1ghz());
    looks.seen.push(kernel_look(
        1000,
        0,
        1,
        State::InTheKernel,
        &[CODE_AT, CODE_AT + 0x100],
    ));
    let out = run(&lock_script, &looks, Some(&names), &RunConfig::default()).unwrap();
    let key = AggKey(vec![KeyPart::Stack(vec![
        "wait".to_owned(),
        "sys_open".to_owned(),
    ])]);
    assert_eq!(out.tables[0].rows.get(&key), Some(&1));

    // Leading-frame stripping leaves the caller on top and records what was stripped.
    let stripped_cfg = RunConfig {
        strip_leading_frames: vec!["wait".to_owned()],
        ..RunConfig::default()
    };
    let sout = run(&lock_script, &looks, Some(&names), &stripped_cfg).unwrap();
    assert_eq!(
        sout.tables[0]
            .rows
            .get(&AggKey(vec![KeyPart::Stack(vec!["sys_open".to_owned()])])),
        Some(&1)
    );
    assert!(sout.to_text().contains("stripped leading frames: wait"));

    // 2. thread-waits.d
    let wait_script = parse(&read_kept_script("thread-waits.d")).unwrap();
    let mut wlooks = Looks::new(id, hz_1ghz());
    wlooks
        .seen
        .push(kernel_look(1000, 0, 2, State::Sleeps, &[CODE_AT + 0x100]));
    wlooks
        .seen
        .push(kernel_look(2000, 0, 3, State::Ready, &[CODE_AT + 0x100]));
    let wout = run(&wait_script, &wlooks, Some(&names), &RunConfig::default()).unwrap();
    assert_eq!(wout.tables[0].rows.len(), 1);
    assert_eq!(
        wout.tables[0]
            .rows
            .get(&AggKey(vec![KeyPart::Stack(vec!["sys_open".to_owned()])])),
        Some(&1)
    );

    // 3. cpu-idle.d
    let idle_script = parse(&read_kept_script("cpu-idle.d")).unwrap();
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
    let iout = run(&idle_script, &ilooks, None, &RunConfig::default()).unwrap();
    assert_eq!(
        iout.tables[0].rows.get(&AggKey(vec![KeyPart::Int(0)])),
        Some(&1)
    );
    assert_eq!(
        iout.tables[0].rows.get(&AggKey(vec![KeyPart::Int(2)])),
        Some(&2)
    );
    assert_eq!(
        iout.tables[0].rows.get(&AggKey(vec![KeyPart::Int(1)])),
        None
    );
}

// =========================================================================
// Single catalog table: one-row custom provider parses, fires, and prints help
// =========================================================================

#[test]
fn custom_provider_takes_one_table_row_and_fires_end_to_end() {
    const LOCK_FIELDS: &[FieldDesc] = &[
        FieldDesc {
            name: "lock_name",
            ty: DType::Str,
            availability: Availability::Known,
            doc: "name of the kernel lock",
        },
        FieldDesc {
            name: "owner_tid",
            ty: DType::Int64,
            availability: Availability::Known,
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
    assert!(parse(src).is_err());

    let catalog = Catalog::with_extra(EXTRA);
    let parsed = parse_with_catalog(src, &catalog, Limits::default()).unwrap();
    assert_eq!(
        parsed.clauses[0].probes,
        vec![ProbeSpec::Custom {
            provider: "locks".to_owned(),
            name: "held".to_owned(),
        }]
    );

    // Running without custom events must refuse upfront (never silently empty).
    assert!(run(&parsed, &empty_looks(), None, &RunConfig::default()).is_err());

    // Running with custom events fires, filters on typed fields, and aggregates!
    let ev1 = CustomEvent {
        provider: "locks".to_owned(),
        place: "held".to_owned(),
        timestamp: DurationNs(1000),
        fields: BTreeMap::from([
            ("lock_name".to_owned(), FieldValue::Str("kernel".to_owned())),
            ("owner_tid".to_owned(), FieldValue::Int(42)),
        ]),
    };
    let ev2 = CustomEvent {
        provider: "locks".to_owned(),
        place: "held".to_owned(),
        timestamp: DurationNs(2000),
        fields: BTreeMap::from([
            ("lock_name".to_owned(), FieldValue::Str("other".to_owned())),
            ("owner_tid".to_owned(), FieldValue::Int(99)),
        ]),
    };
    let out = run_with_custom_events(
        &parsed,
        &empty_looks(),
        None,
        &[ev1, ev2],
        &RunConfig::default(),
    )
    .unwrap();
    assert_eq!(out.tables[0].rows.len(), 1);
    assert_eq!(
        out.tables[0].rows.get(&AggKey(vec![
            KeyPart::Str("kernel".to_owned()),
            KeyPart::Int(42)
        ])),
        Some(&1)
    );

    // Help text is generated from the same single table.
    let help = catalog.help();
    assert!(help.contains("locks:::held"));
    assert!(help.contains("lock_name (string)"));
    assert!(help.contains("owner_tid (int64_t)"));
}

// =========================================================================
// Parser safety: random, truncated, unary depth, token/clause/node limits
// =========================================================================

#[test]
fn parser_limits_and_random_truncated_inputs() {
    let sample = "profile:::profile-99, threads:::waits-99 /cpu >= 0 && (func(arg0) == \"a\" || !0)/ { @t[stack(), cpu] = count(); printf(\"%d %s\\n\", cpu, probename); exit(0); }";
    let chars: Vec<char> = sample.chars().collect();
    for cut in 0..=chars.len() {
        let prefix: String = chars[..cut].iter().collect();
        let _ = parse(&prefix);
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
            s.push(alphabet[idx]);
        }
        let _ = parse(&s);
    }

    // Long flat sum (500 terms) must be refused before running, never stack overflow.
    let long_sum = format!(
        "BEGIN {{ printf(\"%d\", {}); exit(0); }}",
        vec!["1"; 500].join("+")
    );
    assert!(parse(&long_sum).is_err());

    // Deep unary `!` and `-` must be refused.
    let deep_not = format!("BEGIN {{ printf(\"%d\", {}1); exit(0); }}", "!".repeat(60));
    assert!(parse(&deep_not).is_err());
    let deep_neg = format!("BEGIN {{ printf(\"%d\", {}1); exit(0); }}", "-".repeat(60));
    assert!(parse(&deep_neg).is_err());

    // Token limit.
    let many_tokens = format!("BEGIN {{ {} }}", ";".repeat(9000));
    assert!(parse(&many_tokens).is_err());

    // Clause limit.
    let many_clauses = "BEGIN { @a = count(); }\n".repeat(150);
    assert!(parse(&many_clauses).is_err());

    // Length limit.
    let huge = " ".repeat(70 * 1024);
    assert!(parse(&huge).is_err());
}
