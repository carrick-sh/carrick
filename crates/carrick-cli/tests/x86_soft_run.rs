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

fn compile_assembly(fixture: &str, elf: &std::path::Path) {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let compile = Command::new("cc")
        .timeout(Duration::from_secs(15))
        .args(["-nostdlib", "-static", "-no-pie", "-o"])
        .arg(elf)
        .arg(&source)
        .output()
        .expect("compile x86 assembly fixture");
    assert!(
        compile.status.success(),
        "compile x86 assembly fixture {}: cc status: {}; stdout: {}; stderr: {}",
        source.display(),
        compile.status,
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr)
    );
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
