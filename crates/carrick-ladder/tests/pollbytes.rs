//! A trial, to be thrown away: what this machine builds from `pollevent`'s source.
#[test]
fn what_is_built_here() {
    use carrick_ladder::{early, programs, programs::TargetArch};
    use std::process::Command;
    let arch = TargetArch::X86_64;
    let spec = early::all()
        .find(|spec| spec.name == "pollevent")
        .expect("ours");
    let committed = programs::committed_bytes(spec, arch).expect("committed");
    let sh = |line: &str| {
        let out = Command::new("sh").args(["-c", line]).output().expect("sh");
        println!(
            "TRIAL $ {line}\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    sh("nproc; env | grep -i 'cargo\\|rust'; rustc -vV; pwd; lscpu | head -20");
    for n in 0..4 {
        let dir = std::env::temp_dir().join(format!("pollbytes{n}"));
        std::fs::create_dir_all(&dir).expect("a folder");
        if n > 1 {
            // SAFETY: it is the only test here.
            unsafe { std::env::set_var("CARGO_BUILD_JOBS", "1") }
        }
        let built = programs::build(spec, arch, &dir).expect("it builds");
        println!(
            "TRIAL build {n}: {} bytes, committed {}, same {}",
            built.len(),
            committed.len(),
            built == committed
        );
        let file = dir.join("pollevent");
        std::fs::write(&file, &built).expect("written");
        sh(&format!("sha256sum {}", file.display()));
        if n == 0 {
            sh(&format!(
                "xz -9e -c {} | base64 -w 200 | sed 's/^/B64 /'",
                file.display()
            ));
        }
    }
    panic!("show it");
}
