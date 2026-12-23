//! Guards the single fenced sender for the x2APIC interrupt command register (`0x830`).
//!
//! Hardware reordering of a bare `WRMSR` to `0x830` past prior stores is too rare to reproduce
//! reliably in a runtime test, so this checks the source invariant directly.

use std::{fs, path::Path};

fn walk_sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            walk_sources(&path, out);
        } else if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("rs" | "s" | "S")
        ) {
            let rel = path.display().to_string();
            let text = fs::read_to_string(&path).expect("read source file");
            out.push((rel, text));
        }
    }
}

fn code_lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        .collect()
}

#[test]
fn only_send_writes_x2apic_command_register_with_fence() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk_sources(&src_dir, &mut files);

    let mut icr_consts = Vec::new();
    let mut send_writes = Vec::new();
    let mut interrupts_text = None;

    for (path, text) in &files {
        if path.ends_with("cpu/interrupts.rs") {
            interrupts_text = Some(text.as_str());
        }
        for line in code_lines(text) {
            if line.contains("0x830") {
                icr_consts.push((path.as_str(), line));
            }
            if line.contains("write_msr(SEND") {
                send_writes.push((path.as_str(), line));
            }
        }
    }

    assert_eq!(
        icr_consts.len(),
        1,
        "0x830 appeared outside SEND: {icr_consts:?}"
    );
    assert!(
        icr_consts[0].0.ends_with("cpu/interrupts.rs")
            && icr_consts[0].1 == "const SEND: u32 = 0x830;",
        "unexpected 0x830 definition: {icr_consts:?}"
    );
    assert_eq!(
        send_writes.len(),
        1,
        "write_msr(SEND, ...) must appear in one sender only: {send_writes:?}"
    );
    assert!(
        send_writes[0].0.ends_with("cpu/interrupts.rs"),
        "write_msr(SEND, ...) must live in cpu/interrupts.rs: {send_writes:?}"
    );

    let interrupts = interrupts_text.expect("cpu/interrupts.rs present");
    let fn_start = interrupts
        .find("fn send(value: u64)")
        .expect("fn send present");
    let body = &interrupts[fn_start..];
    let fn_end = body.find("\n}").expect("fn send closing brace");
    let send_body = &body[..fn_end];
    let fence_pos = send_body
        .find("mfence; lfence")
        .expect("mfence; lfence required inside fn send");
    let write_pos = send_body
        .find("write_msr(SEND, value)")
        .expect("write_msr(SEND, value) required inside fn send");
    assert!(
        fence_pos < write_pos,
        "mfence; lfence must precede write_msr(SEND, value)"
    );
}
