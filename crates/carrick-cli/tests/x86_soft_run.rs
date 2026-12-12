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
