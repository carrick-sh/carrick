//! Production CLI witnesses for the VM-free soft x86 CPL0 carrier (#1486).
//!
//! Runs the production `carrick run --vcpu soft` binary without `/dev/kvm`,
//! matching the native Linux x86_64 oracle on the exact same ELF.
#![cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    feature = "platform-linux"
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use assert_cmd::Command;

fn append_tar(builder: &mut tar::Builder<&mut Vec<u8>>, name: &str, bytes: &[u8]) {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, name, bytes).unwrap();
}

fn empty_image_archive() -> Vec<u8> {
    let mut layer = Vec::new();
    {
        let mut tar = tar::Builder::new(&mut layer);
        append_tar(&mut tar, ".keep", b"");
        tar.finish().unwrap();
    }
    let config = br#"{"architecture":"amd64","os":"linux","config":{"Cmd":["/hello"]}}"#;
    let manifest =
        br#"[{"Config":"config.json","RepoTags":["x86-soft-hello:latest"],"Layers":["layer.tar"]}]"#;
    let mut archive = Vec::new();
    {
        let mut tar = tar::Builder::new(&mut archive);
        append_tar(&mut tar, "manifest.json", manifest);
        append_tar(&mut tar, "config.json", config);
        append_tar(&mut tar, "layer.tar", &layer);
        tar.finish().unwrap();
    }
    archive
}

fn compile_fixture(fixture: &str, elf: &std::path::Path, extra_flags: &[&str]) {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(15))
        .args(["-nostdlib", "-static", "-no-pie"])
        .args(extra_flags)
        .arg("-o")
        .arg(elf)
        .arg(&source)
        .output()
        .expect("compile x86 fixture");
    assert!(
        compile.status.success(),
        "compile x86 fixture {}: cc status: {}; stdout: {}; stderr: {}",
        source.display(),
        compile.status,
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr)
    );
}

fn compile_assembly(fixture: &str, elf: &std::path::Path) {
    compile_fixture(fixture, elf, &[]);
}

#[test]
fn static_hello_matches_native_without_kvm() {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("hello");
    compile_assembly("x86_hello.S", &elf);

    let native = Command::new(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run native x86 Linux oracle");
    assert_eq!(native.stdout, b"hello\n");
    assert!(native.stderr.is_empty());
    assert_eq!(native.status.code(), Some(7));

    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let load = Command::new(&cli)
        .timeout(Duration::from_secs(10))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local image");
    assert!(
        load.status.success(),
        "load stderr: {}",
        String::from_utf8_lossy(&load.stderr)
    );

    let run = Command::new(&cli)
        .current_dir(dir.path())
        .env_remove("CARRICK_EL1_CENSUS")
        .env_remove("CARRICK_VCPU")
        .timeout(Duration::from_secs(60))
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "x86-soft-hello-test")
        .args([
            "run",
            "--platform",
            "linux/amd64",
            "--vcpu",
            "soft",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-soft-hello:latest",
        ])
        .output()
        .expect("run mounted x86 ELF through carrick --vcpu soft");
    assert_eq!(
        run.stdout,
        native.stdout,
        "status: {:?}; stderr: {}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        run.status.code(),
        native.status.code(),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        run.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    let observed = Command::new(&cli)
        .current_dir(dir.path())
        .env_remove("CARRICK_EL1_CENSUS")
        .env_remove("CARRICK_VCPU")
        .timeout(Duration::from_secs(60))
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "x86-soft-hello-receipt-test")
        .args([
            "run",
            "--json",
            "--platform",
            "linux/amd64",
            "--vcpu",
            "soft",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-soft-hello:latest",
        ])
        .output()
        .expect("observe soft CPL0 run receipt");
    assert_eq!(
        observed.status.code(),
        native.status.code(),
        "stdout: {}; stderr: {}",
        String::from_utf8_lossy(&observed.stdout),
        String::from_utf8_lossy(&observed.stderr)
    );
    let envelope = observed
        .stdout
        .strip_prefix(b"hello\n")
        .expect("guest stdout before JSON receipt");
    let json: serde_json::Value = serde_json::from_slice(envelope).expect("run JSON receipt");
    let witness = &json["report"]["execution_witness"];
    assert_eq!(witness["backend"], "soft-x86-cpl0", "report: {json}");
    assert!(
        witness["guest_entries"].as_u64().is_some_and(|n| n >= 2),
        "soft run must record guest entries: {json}"
    );
    assert_eq!(
        witness["host_forwards"], 1,
        "only write crosses host dispatch; exit uses the owned root receipt"
    );
}

/// An unserved syscall under `--vcpu soft` returns a prompt typed `-ENOSYS`
/// refusal counted in `ring_refused_syscalls`, never a hang (#1486).
#[test]
fn unserved_syscall_is_typed_refusal_not_hang_under_soft_vcpu() {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("unrouted-syscall");
    compile_fixture(
        "x86_unrouted_syscall_counted.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );

    let native = Command::new(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run native x86 unrouted syscall oracle");
    assert_eq!(native.status.code(), Some(7));
    assert_eq!(native.stdout, b"U\n");
    assert!(native.stderr.is_empty());

    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let load = Command::new(&cli)
        .timeout(Duration::from_secs(10))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local image");
    assert!(
        load.status.success(),
        "load stderr: {}",
        String::from_utf8_lossy(&load.stderr)
    );

    let observed = Command::new(&cli)
        .current_dir(dir.path())
        .env_remove("CARRICK_EL1_CENSUS")
        .env_remove("CARRICK_VCPU")
        .timeout(Duration::from_secs(60))
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "x86-soft-unserved-syscall-test")
        .args([
            "run",
            "--json",
            "--platform",
            "linux/amd64",
            "--vcpu",
            "soft",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-soft-hello:latest",
        ])
        .output()
        .expect("run unserved syscall fixture through carrick --vcpu soft");
    assert_eq!(
        observed.status.code(),
        native.status.code(),
        "stdout: {}; stderr: {}",
        String::from_utf8_lossy(&observed.stdout),
        String::from_utf8_lossy(&observed.stderr)
    );
    assert!(
        observed.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&observed.stderr)
    );
    let envelope = observed
        .stdout
        .strip_prefix(b"U\n")
        .expect("guest output before JSON receipt");
    let json: serde_json::Value = serde_json::from_slice(envelope).expect("run JSON receipt");
    let witness = &json["report"]["execution_witness"];
    assert_eq!(witness["backend"], "soft-x86-cpl0", "report: {json}");
    let rows = json["report"]["ring_refused_syscalls"]
        .as_array()
        .unwrap_or_else(|| panic!("no ring refusals in the report: {}", json["report"]));
    assert!(
        rows.iter().any(|row| row["native"] == 512
            && row["name"] == "unknown"
            && row["caller"] == "root"
            && row["count"] == 2),
        "two tuxcalls must appear as one root ring-refusal row of count 2: {rows:?}"
    );
    let summary = &json["report"]["summary"];
    assert_eq!(
        summary["distinct_ring_refused_syscalls"],
        rows.len(),
        "{summary}"
    );
    assert_eq!(
        summary["ring_refused_invocations"].as_u64(),
        Some(2),
        "{summary}"
    );
}

/// The address of `symbol` in the static ELF at `elf`, from `nm`.
fn symbol_address(elf: &std::path::Path, symbol: &str) -> u64 {
    let nm = Command::new("nm")
        .timeout(Duration::from_secs(10))
        .arg(elf)
        .output()
        .expect("run nm");
    assert!(nm.status.success(), "nm {}", elf.display());
    String::from_utf8_lossy(&nm.stdout)
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let address = fields.next()?;
            (fields.nth(1)? == symbol).then(|| u64::from_str_radix(address, 16).ok())?
        })
        .unwrap_or_else(|| panic!("{symbol} not in {}", elf.display()))
}

/// #3935: a production soft x86 vCPU dropped at the end of a `carrick run
/// --vcpu soft` appends its slow-path census to the file
/// `CARRICK_SOFT_CENSUS` names (the `Drop for SoftCpuBackend` sink), with the
/// complex-step DIV under its class, privilege and exact site (sites are kept
/// only because `SoftCpuBackend::new` saw the variable), and `carrick debug
/// soft-census` ranks that file.
#[test]
fn dropped_soft_vcpu_writes_its_slow_path_census() {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("census");
    compile_assembly("x86_soft_census.S", &elf);
    let div = symbol_address(&elf, "census_div");

    let native = Command::new(&elf)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run native x86 census oracle");
    assert_eq!(native.status.code(), Some(2));

    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let load = Command::new(&cli)
        .timeout(Duration::from_secs(10))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local image");
    assert!(
        load.status.success(),
        "load stderr: {}",
        String::from_utf8_lossy(&load.stderr)
    );

    let census = dir.path().join("census.records");
    let run = Command::new(&cli)
        .current_dir(dir.path())
        .env_remove("CARRICK_EL1_CENSUS")
        .env_remove("CARRICK_VCPU")
        .timeout(Duration::from_secs(60))
        .env("CARRICK_HOME", &home)
        .env("CARRICK_RUN_ID", "x86-soft-census-test")
        .env("CARRICK_SOFT_CENSUS", &census)
        .args([
            "run",
            "--platform",
            "linux/amd64",
            "--vcpu",
            "soft",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-soft-hello:latest",
        ])
        .output()
        .expect("run census fixture through carrick --vcpu soft");
    assert_eq!(
        run.status.code(),
        native.status.code(),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    let text = std::fs::read_to_string(&census).expect("the dropped vCPU wrote its census");
    let lines: Vec<_> = text.lines().collect();
    assert!(
        lines
            .iter()
            .all(|l| l.starts_with("SOFTCENSUS1|isa=x86|vcpu=")),
        "{text}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("|work|blocks|") && !l.ends_with("|blocks|0")),
        "no block work counted: {text}"
    );
    assert!(
        lines.iter().any(|l| l.ends_with("|class|user|divide|3")),
        "the three user DIVs under their class: {text}"
    );
    let site = format!("|site|user|divide|{div:#x}|");
    let div_sites: Vec<_> = lines.iter().filter(|l| l.contains(&site)).collect();
    assert_eq!(div_sites.len(), 1, "one DIV site at {div:#x}: {text}");
    assert!(div_sites[0].ends_with("|3|div"), "{text}");

    let ranked = Command::new(&cli)
        .timeout(Duration::from_secs(10))
        .args(["debug", "soft-census"])
        .arg(&census)
        .output()
        .expect("run carrick debug soft-census");
    assert!(
        ranked.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ranked.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&ranked.stdout).expect("census JSON");
    let isa = &report["isas"][0];
    assert_eq!(isa["isa"], "x86", "{report}");
    assert!(
        isa["classes"].as_array().is_some_and(|rows| rows
            .iter()
            .any(|row| row["privilege"] == "user"
                && row["class"] == "divide"
                && row["count"] == 3)),
        "{report}"
    );
    // The gate refuses the same census once a 0% budget is set.
    let gated = Command::new(&cli)
        .timeout(Duration::from_secs(10))
        .args(["debug", "soft-census", "--max-class-share", "0"])
        .arg(&census)
        .output()
        .expect("run carrick debug soft-census gate");
    assert!(!gated.status.success());
    assert!(
        String::from_utf8_lossy(&gated.stderr).contains("x86/user/divide="),
        "stderr: {}",
        String::from_utf8_lossy(&gated.stderr)
    );
}

/// #3955 / #2547 (L5c): two live soft x86 vCPUs agree on `CLOCK_MONOTONIC`
/// through the production `carrick run --vcpu soft` binary.
///
/// The guest spawns a sibling thread with `CARRICK_EXPOSED_CPUS=2`, verifies
/// both vCPU 0 and vCPU 1 (CPUID APIC IDs 0 and 1) executed turns, burns
/// more than `CHAIN_QUANTUM` blocks asymmetrically on vCPU 0 before handing
/// the turn to vCPU 1, and asserts zero per-CPU or cross-CPU `CLOCK_MONOTONIC`
/// regression.
#[test]
fn two_soft_vcpus_agree_on_clock_monotonic_matching_native() {
    let dir = tempfile::tempdir().unwrap();
    let elf = dir.path().join("clock-monotonic-two-vcpus");
    compile_fixture(
        "x86_clock_monotonic_two_vcpus.c",
        &elf,
        &[
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
        ],
    );

    let native = Command::new(&elf)
        .timeout(Duration::from_secs(10))
        .output()
        .expect("run native x86 CLOCK_MONOTONIC oracle");
    assert_eq!(native.status.code(), Some(7), "native oracle");
    assert_eq!(native.stdout, b"clock=ok\n", "native oracle");
    assert!(native.stderr.is_empty(), "native oracle stderr");

    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let load = Command::new(&cli)
        .timeout(Duration::from_secs(10))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local image");
    assert!(
        load.status.success(),
        "load stderr: {}",
        String::from_utf8_lossy(&load.stderr)
    );

    let observed = Command::new(&cli)
        .current_dir(dir.path())
        .env_remove("CARRICK_EL1_CENSUS")
        .env_remove("CARRICK_VCPU")
        .timeout(Duration::from_secs(60))
        .env("CARRICK_HOME", &home)
        .env("CARRICK_EXPOSED_CPUS", "2")
        .env("CARRICK_RUN_ID", "x86-soft-clock-monotonic-two-vcpus-test")
        .args([
            "run",
            "--json",
            "--platform",
            "linux/amd64",
            "--vcpu",
            "soft",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-soft-hello:latest",
            "/hello",
            "--2",
        ])
        .output()
        .expect("run two-vCPU CLOCK_MONOTONIC control through carrick --vcpu soft");
    assert_eq!(
        observed.status.code(),
        native.status.code(),
        "98: cross-vCPU CLOCK_MONOTONIC step back; 97: per-CPU step back; \
         93: did not run on both vCPU 0 and vCPU 1; stdout: {}; stderr: {}",
        String::from_utf8_lossy(&observed.stdout),
        String::from_utf8_lossy(&observed.stderr)
    );
    assert!(
        observed.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&observed.stderr)
    );
    let envelope = observed
        .stdout
        .strip_prefix(native.stdout.as_slice())
        .unwrap_or_else(|| {
            panic!(
                "guest stdout did not match native oracle: {:?}",
                String::from_utf8_lossy(&observed.stdout)
            )
        });
    let json: serde_json::Value = serde_json::from_slice(envelope).expect("run JSON receipt");
    let witness = &json["report"]["execution_witness"];
    assert_eq!(witness["backend"], "soft-x86-cpl0", "report: {json}");
}

struct SoftCostRowSpec<'a> {
    name: &'a str,
    define: &'a str,
    iterations: Option<u64>,
    extra_defines: &'a [&'a str],
    enforcing_gate_args: &'a [&'a str],
    report_only_red_args: &'a [&'a str],
}

fn run_soft_cost_row(
    cli: &std::path::Path,
    home: &std::path::Path,
    dir: &std::path::Path,
    spec: &SoftCostRowSpec<'_>,
) -> serde_json::Value {
    let elf = dir.join(spec.name);
    let mut flags = vec![
        "-O1".to_owned(),
        "-fno-stack-protector".to_owned(),
        "-fno-asynchronous-unwind-tables".to_owned(),
        format!("-D{}", spec.define),
    ];
    if let Some(n) = spec.iterations {
        flags.push(format!("-DN={n}"));
    }
    for def in spec.extra_defines {
        flags.push((*def).to_owned());
    }
    let flag_refs: Vec<&str> = flags.iter().map(String::as_str).collect();
    compile_fixture("x86_soft_cost_rows.c", &elf, &flag_refs);

    let native = Command::new(&elf)
        .timeout(Duration::from_secs(30))
        .output()
        .unwrap_or_else(|e| panic!("run native {} oracle: {e}", spec.name));
    assert_eq!(
        native.status.code(),
        Some(7),
        "{} native oracle exited {:?}; stderr: {}",
        spec.name,
        native.status,
        String::from_utf8_lossy(&native.stderr)
    );

    let census = dir.join(format!("{}.records", spec.name));
    let run = Command::new(cli)
        .current_dir(dir)
        .env_remove("CARRICK_EL1_CENSUS")
        .env_remove("CARRICK_VCPU")
        .timeout(Duration::from_secs(180))
        .env("CARRICK_HOME", home)
        .env("CARRICK_RUN_ID", format!("x86-soft-cost-{}", spec.name))
        .env("CARRICK_SOFT_CENSUS", &census)
        .args([
            "run",
            "--platform",
            "linux/amd64",
            "--vcpu",
            "soft",
            "--pull",
            "never",
            "--volume",
            &format!("{}:/hello:ro", elf.display()),
            "x86-soft-hello:latest",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run {} under carrick --vcpu soft: {e}", spec.name));
    assert_eq!(
        run.status.code(),
        Some(7),
        "{} soft run exited {:?}; stdout: {}; stderr: {}",
        spec.name,
        run.status,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    let report = if !spec.enforcing_gate_args.is_empty() {
        let enforcing = Command::new(cli)
            .timeout(Duration::from_secs(10))
            .args(["debug", "soft-census"])
            .args(spec.enforcing_gate_args)
            .arg(&census)
            .output()
            .unwrap_or_else(|e| panic!("run enforcing soft-census for {}: {e}", spec.name));
        assert!(
            enforcing.status.success(),
            "{} enforcing soft-census failed: stdout={} stderr={}",
            spec.name,
            String::from_utf8_lossy(&enforcing.stdout),
            String::from_utf8_lossy(&enforcing.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&enforcing.stdout)
            .unwrap_or_else(|e| panic!("parse enforcing soft-census JSON for {}: {e}", spec.name));
        assert_eq!(parsed["isas"][0]["isa"], "x86", "{parsed}");
        assert_eq!(parsed["gate"]["mode"], "enforcing", "{parsed}");
        assert_eq!(parsed["gate"]["verdict"], "green", "{parsed}");
        parsed
    } else {
        let report_only = Command::new(cli)
            .timeout(Duration::from_secs(10))
            .args(["debug", "soft-census", "--report-only"])
            .args(spec.report_only_red_args)
            .arg(&census)
            .output()
            .unwrap_or_else(|e| panic!("run report-only soft-census for {}: {e}", spec.name));
        assert!(
            report_only.status.success(),
            "{} report-only soft-census failed: {}",
            spec.name,
            String::from_utf8_lossy(&report_only.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&report_only.stdout)
            .unwrap_or_else(|e| panic!("parse soft-census JSON for {}: {e}", spec.name));
        assert_eq!(parsed["isas"][0]["isa"], "x86", "{parsed}");
        assert_eq!(parsed["gate"]["mode"], "report_only", "{parsed}");
        if spec.report_only_red_args.is_empty() {
            assert_eq!(
                parsed["gate"]["verdict"], "green",
                "{} has no bound claim and should report green: {parsed}",
                spec.name
            );
        }
        parsed
    };

    if !spec.report_only_red_args.is_empty() {
        let report_only = Command::new(cli)
            .timeout(Duration::from_secs(10))
            .args(["debug", "soft-census", "--report-only"])
            .args(spec.report_only_red_args)
            .arg(&census)
            .output()
            .unwrap_or_else(|e| panic!("run report-only soft-census for {}: {e}", spec.name));
        assert!(
            report_only.status.success(),
            "{} report-only soft-census failed: {}",
            spec.name,
            String::from_utf8_lossy(&report_only.stderr)
        );
        let red_report: serde_json::Value = serde_json::from_slice(&report_only.stdout)
            .unwrap_or_else(|e| panic!("parse soft-census JSON for {}: {e}", spec.name));
        assert_eq!(
            red_report["gate"]["verdict"], "red",
            "{} indirect-branch bounds stay report-only red until slices 4-5: {red_report}",
            spec.name
        );
        let enforcing_red = Command::new(cli)
            .timeout(Duration::from_secs(10))
            .args(["debug", "soft-census"])
            .args(spec.report_only_red_args)
            .arg(&census)
            .output()
            .unwrap_or_else(|e| panic!("run enforcing soft-census for {}: {e}", spec.name));
        assert!(
            !enforcing_red.status.success(),
            "{} enforcing soft-census must reject the still-red slice 4-5 bounds: stdout={} stderr={}",
            spec.name,
            String::from_utf8_lossy(&enforcing_red.stdout),
            String::from_utf8_lossy(&enforcing_red.stderr)
        );
    }

    report
}

/// #3863 slices 1 and 3 (Seam C2): the cost fixture rows from
/// `docs/design/soft-x86-indirect-branch.md` run through production
/// `carrick run --vcpu soft` with `CARRICK_SOFT_CENSUS` and prove their loop
/// ran via oracle exit status 7. Slice 3 enforces `link_drops` and
/// `links_written` on `syscall-loop`, `fault-loop`, `timer-loop`, and
/// `idle-loop` (`link_drops - link_drops{tlb} <= 100`); `cflow_resolutions`
/// and `dispatches` remain report-only red until slices 4–5.
#[test]
fn soft_x86_cost_fixture_rows_report_red_until_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("image.tar");
    std::fs::write(&archive, empty_image_archive()).unwrap();
    let cli = assert_cmd::cargo::cargo_bin("carrick");
    let home = dir.path().join("home");
    let load = Command::new(&cli)
        .timeout(Duration::from_secs(10))
        .env("CARRICK_HOME", &home)
        .args(["load", "--input", archive.to_str().unwrap()])
        .output()
        .expect("load local image");
    assert!(
        load.status.success(),
        "load stderr: {}",
        String::from_utf8_lossy(&load.stderr)
    );

    let specs = [
        SoftCostRowSpec {
            name: "fib-switch",
            define: "ROW_FIB_SWITCH",
            iterations: None,
            extra_defines: &[],
            // Measured CPL0 boot + ELF load baseline: 3,818 links (+5% ceil = 4,009).
            enforcing_gate_args: &["--max-work-count", "links_written=4009"],
            report_only_red_args: &[
                "--max-work-share",
                "cflow_resolutions=1",
                "--max-work-share",
                "dispatches=5",
            ],
        },
        SoftCostRowSpec {
            name: "syscall-loop",
            define: "ROW_SYSCALL",
            iterations: Some(100_000),
            extra_defines: &[],
            // Measured boot + warm-up: 4,076 links (+5% ceil = 4,280); zero-slope checked below.
            enforcing_gate_args: &[
                "--max-work-count",
                "link_drops=100",
                "--max-work-count",
                "links_written=4280",
            ],
            report_only_red_args: &["--max-work-share", "cflow_resolutions=1"],
        },
        SoftCostRowSpec {
            name: "fault-loop",
            define: "ROW_FAULT",
            iterations: Some(10_000),
            extra_defines: &["-DREQUIRE_RF"],
            // Measured boot + warm-up: 7,037 links (+5% ceil = 7,389); zero-slope checked below.
            enforcing_gate_args: &[
                "--max-work-count",
                "link_drops=100",
                "--max-work-count",
                "links_written=7389",
            ],
            report_only_red_args: &["--max-work-share", "cflow_resolutions=1"],
        },
        SoftCostRowSpec {
            name: "timer-loop",
            define: "ROW_TIMER",
            iterations: Some(10_000),
            extra_defines: &[],
            // Measured boot + warm-up: 5,388 links (+5% ceil = 5,658); zero-slope checked below.
            enforcing_gate_args: &[
                "--max-work-count",
                "link_drops=100",
                "--max-work-count",
                "links_written=5658",
            ],
            report_only_red_args: &[],
        },
        SoftCostRowSpec {
            name: "idle-loop",
            define: "ROW_IDLE",
            iterations: Some(10_000),
            extra_defines: &[],
            enforcing_gate_args: &["--max-work-count", "link_drops-link_drops{tlb}=100"],
            report_only_red_args: &[],
        },
        SoftCostRowSpec {
            name: "demand-fault-loop",
            define: "ROW_DEMAND_FAULT",
            iterations: Some(1_024),
            extra_defines: &[],
            enforcing_gate_args: &[],
            report_only_red_args: &[],
        },
    ];

    for spec in &specs {
        let report = run_soft_cost_row(&cli, &home, dir.path(), spec);
        let work = &report["isas"][0]["work"];
        let count = |k: &str| {
            work[k]
                .as_u64()
                .unwrap_or_else(|| panic!("{} missing work counter {k}: {report}", spec.name))
        };
        assert!(count("blocks") > 0, "{}: {report}", spec.name);
        match spec.name {
            "fib-switch" => {
                assert!(count("links_written") <= 4_009, "{report}");
                assert!(count("cflow_returns") > 10_000, "{report}");
                assert!(count("cflow_indirect_calls") > 10_000, "{report}");
                assert!(count("cflow_indirect_jumps") >= 20_000, "{report}");
            }
            "syscall-loop" => {
                assert!(count("link_drops") <= 100, "{report}");
                assert!(count("link_drops{tlb}") < 100, "{report}");
                assert!(count("links_written") <= 4_280, "{report}");
                assert_eq!(count("link_drops{mode}"), 0, "{report}");
                assert_eq!(count("link_drops{step}"), 0, "{report}");
                // Strictly stronger two-point zero-slope check: links_written
                // and link_drops must not grow between E=1,000 and E=100,000.
                let warm = run_soft_cost_row(
                    &cli,
                    &home,
                    dir.path(),
                    &SoftCostRowSpec {
                        name: "syscall-loop-1k",
                        define: "ROW_SYSCALL",
                        iterations: Some(1_000),
                        extra_defines: &[],
                        enforcing_gate_args: spec.enforcing_gate_args,
                        report_only_red_args: &[],
                    },
                );
                assert_eq!(
                    count("links_written"),
                    warm["isas"][0]["work"]["links_written"].as_u64().unwrap(),
                    "syscall-loop must write zero new links across 99,000 extra exits"
                );
                assert_eq!(
                    count("link_drops"),
                    warm["isas"][0]["work"]["link_drops"].as_u64().unwrap(),
                    "syscall-loop must drop zero links across 99,000 extra exits"
                );
                assert_eq!(
                    count("link_drops{tlb}"),
                    warm["isas"][0]["work"]["link_drops{tlb}"].as_u64().unwrap(),
                    "syscall-loop must trigger zero extra TLB link drops across 99,000 extra exits"
                );
            }
            "fault-loop" => {
                assert!(count("link_drops") <= 100, "{report}");
                assert!(count("links_written") <= 7_389, "{report}");
                assert_eq!(count("link_drops{mode}"), 0, "{report}");
                assert_eq!(count("link_drops{step}"), 0, "{report}");
                assert!(count("stepping_launches") >= 20_000, "{report}");
                let warm = run_soft_cost_row(
                    &cli,
                    &home,
                    dir.path(),
                    &SoftCostRowSpec {
                        name: "fault-loop-1k",
                        define: "ROW_FAULT",
                        iterations: Some(1_000),
                        extra_defines: &["-DREQUIRE_RF"],
                        enforcing_gate_args: spec.enforcing_gate_args,
                        report_only_red_args: &[],
                    },
                );
                assert_eq!(
                    count("links_written"),
                    warm["isas"][0]["work"]["links_written"].as_u64().unwrap(),
                    "fault-loop must write zero new links across 9,000 extra RF faults"
                );
                assert_eq!(
                    count("link_drops"),
                    warm["isas"][0]["work"]["link_drops"].as_u64().unwrap(),
                    "fault-loop must drop zero links across 9,000 extra RF faults"
                );
            }
            "timer-loop" => {
                assert!(count("link_drops") <= 100, "{report}");
                assert!(count("links_written") <= 5_658, "{report}");
                assert_eq!(count("link_drops{mode}"), 0, "{report}");
                assert_eq!(count("link_drops{step}"), 0, "{report}");
                let warm = run_soft_cost_row(
                    &cli,
                    &home,
                    dir.path(),
                    &SoftCostRowSpec {
                        name: "timer-loop-1k",
                        define: "ROW_TIMER",
                        iterations: Some(1_000),
                        extra_defines: &[],
                        enforcing_gate_args: spec.enforcing_gate_args,
                        report_only_red_args: &[],
                    },
                );
                assert_eq!(
                    count("links_written"),
                    warm["isas"][0]["work"]["links_written"].as_u64().unwrap(),
                    "timer-loop must write zero new links across 9,000 extra timer signals"
                );
                assert_eq!(
                    count("link_drops"),
                    warm["isas"][0]["work"]["link_drops"].as_u64().unwrap(),
                    "timer-loop must drop zero links across 9,000 extra timer signals"
                );
            }
            "idle-loop" => {
                let drops = count("link_drops");
                let tlb = count("link_drops{tlb}");
                assert!(tlb >= 50_000, "CR3 flushes still occur: {report}");
                assert!(
                    drops.saturating_sub(tlb) <= 100,
                    "no drop without a flush: {report}"
                );
                assert_eq!(count("link_drops{mode}"), 0, "{report}");
                assert_eq!(count("link_drops{step}"), 0, "{report}");
                assert!(count("stepping_launches") >= 50_000, "{report}");
            }
            "demand-fault-loop" => {
                assert!(count("link_drops") > 0, "{report}");
            }
            other => panic!("unexpected row {other}"),
        }
    }
}
