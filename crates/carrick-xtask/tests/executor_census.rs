//! Production-entry witnesses for `carrick-xtask executor-census` (#3950 / #3948 L0).
//!
//! Drives the real `carrick-xtask` binary against a synthetic known-answer
//! workspace tree (exact line counts, module-tree test stripping, all four
//! structural families, `--base` net moves/deletions, policy completeness,
//! admission lifecycle, and `lint-source` integration).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use carrick_xtask::executor_census::CombinedJsonReport;
use std::fs;
use std::path::Path;
use std::process::Command;

const POLICY_REL: &str = "scripts/migrate/executor-census-policy.json";
const MOVES_REL: &str = "scripts/migrate/authority-moves.json";

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.root().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, content).expect("write fixture file");
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .current_dir(self.root())
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .expect("utf8")
            .trim()
            .to_owned()
    }

    fn init_and_commit(&self, message: &str) -> String {
        self.git(&["init", "-q"]);
        self.commit(message)
    }

    fn commit(&self, message: &str) -> String {
        self.git(&["add", "."]);
        self.git(&["commit", "-q", "--allow-empty", "-m", message]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn xtask(&self, args: &[&str]) -> (bool, String, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
            .arg("--root")
            .arg(self.root())
            .args(args)
            .env_remove("CARRICK_AUTHORITY_BASE")
            .output()
            .expect("spawn carrick-xtask");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

/// Build a synthetic tree whose exact production line counts and structural
/// counts are computed by hand below so any classifier bug turns the test red.
fn build_known_answer_fixture() -> Fixture {
    let f = Fixture::new();

    // 1. Shared lowering file (crates/carrick-runtime/src/forward.rs):
    //    6 production lines; contains a DispatchOutcome match that MUST be
    //    excluded because the file is in `shared_lowering_files`.
    f.write(
        "crates/carrick-runtime/src/forward.rs",
        "pub enum DispatchOutcome { Returned(u64), Exit(i32) }\n\
         pub fn serve_neutral(o: DispatchOutcome) -> u64 {\n\
             match o {\n\
                 DispatchOutcome::Returned(v) => v,\n\
                 DispatchOutcome::Exit(_) => 0,\n\
             }\n\
         }\n",
    );

    // 2. Shared CarrierExecutor file (crates/carrick-runtime/src/carrier.rs):
    //    5 production lines; implements PersistentExecutor for CarrierExecutor
    //    which MUST NOT count as a per-backend service loop.
    f.write(
        "crates/carrick-runtime/src/carrier.rs",
        "pub trait PersistentExecutor { fn step(&mut self); }\n\
         pub trait IsaExitService { fn service_loaded_stop(&mut self); fn service_idle_stop(&mut self); }\n\
         pub struct CarrierExecutor;\n\
         impl PersistentExecutor for CarrierExecutor {\n\
             fn step(&mut self) {}\n\
         }\n",
    );

    // 3. HVF runtime file (crates/carrick-runtime/src/hvf_loop.rs):
    //    14 production lines + 7 inline #[cfg(test)] lines (excluded).
    //    Structural hits:
    //      - 1 dispatch_outcome_match (match)
    //      - 1 service_loop_entry (impl PersistentExecutor for LegacyHvfExecutor)
    //      - 1 service_loop_entry (policy_named: run_legacy_wrapper)
    //    Inline test contains a DispatchOutcome match + IsaExitService impl that MUST be ignored.
    f.write(
        "crates/carrick-runtime/src/hvf_loop.rs",
        "use crate::forward::DispatchOutcome;\n\
         use crate::carrier::PersistentExecutor;\n\
         pub struct LegacyHvfExecutor;\n\
         impl PersistentExecutor for LegacyHvfExecutor {\n\
             fn step(&mut self) {}\n\
         }\n\
         pub fn route_hvf(o: DispatchOutcome) -> u64 {\n\
             match o {\n\
                 DispatchOutcome::Returned(v) => v,\n\
                 DispatchOutcome::Exit(_) => 1,\n\
             }\n\
         }\n\
         pub fn run_legacy_wrapper() {}\n\
         #[cfg(test)]\n\
         mod tests {\n\
             use super::*;\n\
             struct FakeSvc;\n\
             impl crate::carrier::IsaExitService for FakeSvc { fn service_loaded_stop(&mut self) {} fn service_idle_stop(&mut self) {} }\n\
             fn t(o: DispatchOutcome) -> bool { matches!(o, DispatchOutcome::Exit(_)) }\n\
         }\n",
    );

    // 4. Soft A64 service file (crates/carrick-runtime/src/soft_a64.rs):
    //    20 production lines (lines 1..=10, 14..=23) + 3 test lines inside impl (lines 11..=13).
    //    impl IsaExitService spans lines 7..=16 (10 total lines - 3 test lines = 7 production lines).
    //    Structural hits:
    //      - 2 dispatch_outcome_match (if let + let else)
    //      - 1 isa_exit_service_impl (SoftSvc, 7 production lines)
    //      - 2 service_loop_entry (SoftSvc::service_loaded_stop, SoftSvc::service_idle_stop)
    f.write(
        "crates/carrick-runtime/src/soft_a64.rs",
        "use crate::carrier::IsaExitService;\n\
         use crate::forward::DispatchOutcome;\n\
         pub struct SoftSvc;\n\
         impl IsaExitService for SoftSvc {\n\
             fn service_loaded_stop(&mut self) {}\n\
             fn service_idle_stop(&mut self) {}\n\
             #[cfg(test)]\n\
             fn test_only_helper(&self) {\n\
                 let _ = 1;\n\
             }\n\
         }\n\
         pub fn soft_dispatch(o: DispatchOutcome) -> u64 {\n\
             if let DispatchOutcome::Returned(v) = o {\n\
                 return v;\n\
             }\n\
             let DispatchOutcome::Exit(code) = o else {\n\
                 return 0;\n\
             };\n\
             code as u64\n\
         }\n",
    );

    // 5. x86 CPL0 service file (crates/carrick-runtime/src/cpl0.rs):
    //    12 production lines.
    //    Uses a renamed alias (`use crate::forward::DispatchOutcome as Outcome;`)
    //    and `matches!(o, Outcome::Exit(_))` to prove alias evasion is caught.
    //    impl IsaExitService spans lines 4..=7 -> 4 production lines.
    //    Structural hits:
    //      - 1 dispatch_outcome_match (matches_macro via alias)
    //      - 1 isa_exit_service_impl (Cpl0Svc, 4 production lines)
    //      - 2 service_loop_entry (Cpl0Svc::service_loaded_stop, Cpl0Svc::service_idle_stop)
    f.write(
        "crates/carrick-runtime/src/cpl0.rs",
        "use crate::carrier::IsaExitService;\n\
         use crate::forward::DispatchOutcome as Outcome;\n\
         pub struct Cpl0Svc;\n\
         impl IsaExitService for Cpl0Svc {\n\
             fn service_loaded_stop(&mut self) {}\n\
             fn service_idle_stop(&mut self) {}\n\
         }\n\
         pub fn is_exit(o: Outcome) -> bool {\n\
             matches!(o, Outcome::Exit(_))\n\
         }\n",
    );

    // 6. External test modules in carrick-runtime (MUST contribute 0 lines & 0 hits):
    f.write(
        "crates/carrick-runtime/src/ext_tests.rs",
        "use crate::forward::DispatchOutcome;\n\
         pub fn should_be_ignored(o: DispatchOutcome) -> bool { matches!(o, DispatchOutcome::Exit(_)) }\n",
    );
    f.write(
        "crates/carrick-runtime/src/loom_tests.rs",
        "pub fn loom_only() {}\n",
    );
    f.write(
        "crates/carrick-runtime/src/file_level_test.rs",
        "#![cfg(test)]\n\
         pub fn file_test_only() {}\n",
    );
    f.write(
        "crates/carrick-runtime/src/lib.rs",
        "pub mod carrier;\n\
         pub mod cpl0;\n\
         pub mod forward;\n\
         pub mod hvf_loop;\n\
         pub mod soft_a64;\n\
         #[cfg(test)]\n\
         mod ext_tests;\n\
         #[cfg(all(test, feature = \"loom\"))]\n\
         mod loom_tests;\n\
         mod file_level_test;\n",
    );
    // Integration test under tests/ (Cargo test target, MUST contribute 0 lines & 0 hits).
    f.write("crates/carrick-runtime/tests/integ.rs", "fn integ() {}\n");

    // 7. HVF VMM crate: memory_owner + probe_bin + mechanics.
    f.write(
        "crates/carrick-vmm-hvf/src/lib.rs",
        "pub mod cow;\n\
         pub mod stage2;\n",
    );
    f.write(
        "crates/carrick-vmm-hvf/src/cow.rs",
        "// memory owner\n\
         pub fn cow_step() {}\n\
         pub fn cow_finish() {}\n",
    );
    f.write(
        "crates/carrick-vmm-hvf/src/stage2.rs",
        "pub fn map_stage2() {}\n",
    );
    // Probe binary: MUST NOT count as carrier_bypass_entry because it is in probe_binary_files.
    f.write(
        "crates/carrick-vmm-hvf/src/bin/hvf_probe.rs",
        "fn run_probe() {}\n\
         fn main() { run_probe(); }\n",
    );

    // 8. Soft A64 host crate with a public bypass API.
    f.write(
        "crates/carrick-softcpu-aarch64-host/src/lib.rs",
        "pub fn run_single_process_inner() {}\n\
         pub fn run_single_process() { run_single_process_inner(); }\n",
    );

    // 9. KVM ARM crate: SyscallTrap impl (MUST NOT count) + run_elf_kvm loop (counts as 1 service_loop_entry + 1 carrier_bypass_entry).
    f.write(
        "crates/carrick-vmm-kvm/src/lib.rs",
        "pub trait SyscallTrap { fn next_syscall(&mut self) -> Option<u64>; }\n\
         pub struct ArmTrap;\n\
         impl SyscallTrap for ArmTrap {\n\
             fn next_syscall(&mut self) -> Option<u64> { None }\n\
         }\n\
         pub struct Wrapper(ArmTrap);\n\
         impl SyscallTrap for Wrapper {\n\
             fn next_syscall(&mut self) -> Option<u64> { self.0.next_syscall() }\n\
         }\n\
         pub fn run_elf_kvm(t: &mut ArmTrap) -> i32 {\n\
             while t.next_syscall().is_some() {}\n\
             0\n\
         }\n",
    );

    // 10. bhyve standalone binary: live cfg main (counts 1) + unsupported-host stub main (MUST NOT count).
    f.write(
        "crates/carrick-vmm-bhyve/src/lib.rs",
        "pub fn run_elf_bhyve() -> i32 { 0 }\n",
    );
    f.write(
        "crates/carrick-vmm-bhyve/src/main.rs",
        "#[cfg(all(target_os = \"freebsd\", target_arch = \"x86_64\"))]\n\
         fn main() {\n\
             std::process::exit(carrick_vmm_bhyve::run_elf_bhyve());\n\
         }\n\
         #[cfg(not(all(target_os = \"freebsd\", target_arch = \"x86_64\")))]\n\
         fn main() {\n\
             std::process::exit(1);\n\
         }\n",
    );

    // 11. Non-executor crate (carrick-kernel): contains a DispatchOutcome match that MUST be ignored.
    f.write(
        "crates/carrick-kernel/src/lib.rs",
        "pub enum DispatchOutcome { Returned(u64) }\n\
         pub fn kernel_check(o: DispatchOutcome) -> bool { matches!(o, DispatchOutcome::Returned(_)) }\n",
    );

    // Policy file covering every production file explicitly.
    f.write(
        POLICY_REL,
        r#"{
  "schema": 1,
  "tracked_roots": [
    "crates/carrick-runtime/src",
    "crates/carrick-vmm-hvf/src",
    "crates/carrick-softcpu-aarch64-host/src",
    "crates/carrick-vmm-kvm/src",
    "crates/carrick-vmm-bhyve/src"
  ],
  "non_executor_crates": [
    "carrick-kernel"
  ],
  "shared_lowering_files": [
    "crates/carrick-runtime/src/forward.rs"
  ],
  "probe_binary_files": [
    "crates/carrick-vmm-hvf/src/bin/hvf_probe.rs"
  ],
  "module_rules": [
    {
      "prefix": "crates/carrick-vmm-hvf/src/bin",
      "backend": "hvf",
      "role": "r12_host_control_debug",
      "kind": "probe_bin",
      "target_kind": "probe_bin"
    }
  ],
  "file_rules": [
    { "path": "crates/carrick-runtime/src/lib.rs", "backend": "shared", "role": "r10_carrier_topology", "kind": "shared", "target_kind": "lib" },
    { "path": "crates/carrick-runtime/src/forward.rs", "backend": "shared", "role": "r2_syscall_routing", "kind": "shared", "target_kind": "lib" },
    { "path": "crates/carrick-runtime/src/carrier.rs", "backend": "shared", "role": "r1_run_loop", "kind": "shared", "target_kind": "lib" },
    { "path": "crates/carrick-runtime/src/hvf_loop.rs", "backend": "hvf", "role": "r1_run_loop", "kind": "duplicate", "target_kind": "lib" },
    { "path": "crates/carrick-runtime/src/soft_a64.rs", "backend": "soft_a64", "role": "r1_run_loop", "kind": "duplicate", "target_kind": "lib" },
    { "path": "crates/carrick-runtime/src/cpl0.rs", "backend": "x86_cpl0", "role": "r1_run_loop", "kind": "duplicate", "target_kind": "lib" },
    { "path": "crates/carrick-vmm-hvf/src/lib.rs", "backend": "hvf", "role": "r10_carrier_topology", "kind": "mechanics", "target_kind": "lib" },
    { "path": "crates/carrick-vmm-hvf/src/cow.rs", "backend": "hvf", "role": "r4_owner_memory", "kind": "memory_owner", "target_kind": "lib" },
    { "path": "crates/carrick-vmm-hvf/src/stage2.rs", "backend": "hvf", "role": "r14_residency_deferred", "kind": "mechanics", "target_kind": "lib" },
    { "path": "crates/carrick-softcpu-aarch64-host/src/lib.rs", "backend": "soft_a64", "role": "r1_run_loop", "kind": "duplicate", "target_kind": "lib" },
    { "path": "crates/carrick-vmm-kvm/src/lib.rs", "backend": "kvm_arm", "role": "r1_run_loop", "kind": "duplicate", "target_kind": "lib" },
    { "path": "crates/carrick-vmm-bhyve/src/lib.rs", "backend": "bhyve", "role": "r1_run_loop", "kind": "duplicate", "target_kind": "lib" },
    { "path": "crates/carrick-vmm-bhyve/src/main.rs", "backend": "bhyve", "role": "r10_carrier_topology", "kind": "duplicate", "target_kind": "bin" }
  ],
  "named_service_loop_entries": [
    { "path": "crates/carrick-runtime/src/hvf_loop.rs", "symbol": "run_legacy_wrapper", "backend": "hvf" }
  ],
  "carrier_bypass_entries": [
    { "path": "crates/carrick-vmm-kvm/src/lib.rs", "symbol": "run_elf_kvm", "kind": "public_api", "backend": "kvm_arm" },
    { "path": "crates/carrick-vmm-bhyve/src/lib.rs", "symbol": "run_elf_bhyve", "kind": "public_api", "backend": "bhyve" },
    { "path": "crates/carrick-vmm-bhyve/src/main.rs", "symbol": "main[x86_64]", "kind": "standalone_binary", "backend": "bhyve", "cfg_target_arch": "x86_64" },
    { "path": "crates/carrick-softcpu-aarch64-host/src/lib.rs", "symbol": "run_single_process", "kind": "public_api", "backend": "soft_a64" }
  ]
}
"#,
    );

    f.write(
        MOVES_REL,
        r#"{ "schema": 1, "executor_census_admissions": [] }"#,
    );

    f
}

#[test]
fn known_answer_fixture_reproduces_exact_counts() {
    let f = build_known_answer_fixture();
    f.init_and_commit("known-answer baseline");
    let (ok, stdout, stderr) = f.xtask(&["executor-census", "--json"]);
    assert!(ok, "stdout: {stdout}\nstderr: {stderr}");

    let report: CombinedJsonReport = serde_json::from_str(&stdout).expect("parse json");
    let head = &report.head;

    // Exact production line counts by file:
    // shared:
    //   lib.rs = 10 lines (4 #[cfg(test)] lines stripped -> 6 production lines)
    //   forward.rs = 7 production lines
    //   carrier.rs = 6 production lines
    //   => shared total = 19
    // hvf:
    //   hvf_loop.rs = 13 production lines (7 inline test lines stripped)
    //   vmm-hvf/lib.rs = 2 production lines
    //   vmm-hvf/cow.rs = 3 production lines (memory_owner)
    //   vmm-hvf/stage2.rs = 1 production line (mechanics)
    //   vmm-hvf/bin/hvf_probe.rs = 2 production lines (probe_bin)
    //   => hvf total = 21
    // soft_a64:
    //   soft_a64.rs = 16 production lines (4 test lines stripped: #[cfg(test)] fn test_only_helper { ... })
    //   softcpu-aarch64-host/lib.rs = 2 production lines
    //   => soft_a64 total = 18
    // x86_cpl0:
    //   cpl0.rs = 10 production lines
    // kvm_arm:
    //   vmm-kvm/lib.rs = 13 production lines
    // bhyve:
    //   vmm-bhyve/lib.rs = 1 production line
    //   vmm-bhyve/main.rs = 8 production lines
    //   => bhyve total = 9
    assert_eq!(head.shared_production_lines, 19);
    assert_eq!(head.backend_specific_production_lines, 71);
    assert_eq!(head.total_production_lines, 90);

    assert_eq!(head.lines_by_backend.get("shared").copied(), Some(19));
    assert_eq!(head.lines_by_backend.get("hvf").copied(), Some(21));
    assert_eq!(head.lines_by_backend.get("soft_a64").copied(), Some(18));
    assert_eq!(head.lines_by_backend.get("x86_cpl0").copied(), Some(10));
    assert_eq!(head.lines_by_backend.get("kvm_arm").copied(), Some(13));
    assert_eq!(head.lines_by_backend.get("bhyve").copied(), Some(9));

    // Verify kind breakdown on hvf.
    let hvf_kinds = head
        .lines_by_backend_and_kind
        .get("hvf")
        .expect("hvf kinds");
    assert_eq!(hvf_kinds.get("duplicate").copied(), Some(13));
    assert_eq!(hvf_kinds.get("mechanics").copied(), Some(3));
    assert_eq!(hvf_kinds.get("memory_owner").copied(), Some(3));
    assert_eq!(hvf_kinds.get("probe_bin").copied(), Some(2));

    // Verify role breakdown on hvf (including critique's R12 and R14).
    let hvf_roles = head
        .lines_by_backend_and_role
        .get("hvf")
        .expect("hvf roles");
    assert_eq!(hvf_roles.get("r1_run_loop").copied(), Some(13));
    assert_eq!(hvf_roles.get("r4_owner_memory").copied(), Some(3));
    assert_eq!(hvf_roles.get("r10_carrier_topology").copied(), Some(2));
    assert_eq!(hvf_roles.get("r12_host_control_debug").copied(), Some(2));
    assert_eq!(hvf_roles.get("r14_residency_deferred").copied(), Some(1));

    // Verify exact structural counts.
    let s = &head.structural;
    assert_eq!(s.totals.get("dispatch_outcome_match").copied(), Some(4));
    assert_eq!(s.totals.get("isa_exit_service_impl").copied(), Some(2));
    assert_eq!(s.totals.get("service_loop_entry").copied(), Some(7));
    assert_eq!(s.totals.get("carrier_bypass_entry").copied(), Some(4));

    // Per-backend structural counts.
    let dom = s
        .counts_by_backend
        .get("dispatch_outcome_match")
        .expect("dispatch_outcome_match");
    assert_eq!(dom.get("hvf").copied(), Some(1));
    assert_eq!(dom.get("soft_a64").copied(), Some(2));
    assert_eq!(dom.get("x86_cpl0").copied(), Some(1));
    assert_eq!(dom.get("shared").copied(), None);

    // Exact IsaExitService implementors and their production line sizes
    // (sorted by file: cpl0.rs::Cpl0Svc = 4 lines; soft_a64.rs::SoftSvc = 8 total - 4 test = 4 lines).
    assert_eq!(s.isa_exit_service_impls.len(), 2);
    assert_eq!(s.isa_exit_service_impls[0].self_ty, "Cpl0Svc");
    assert_eq!(s.isa_exit_service_impls[0].production_lines, 4);
    assert_eq!(s.isa_exit_service_impls[1].self_ty, "SoftSvc");
    assert_eq!(s.isa_exit_service_impls[1].production_lines, 4);
    assert_eq!(s.isa_exit_service_total_lines, 8);
}

#[test]
fn base_comparison_reports_net_moves_and_deletions_and_raw_loc_is_not_ratcheted() {
    let f = build_known_answer_fixture();
    let base = f.init_and_commit("base");

    // 1. Move hvf stage2.rs -> shared stage2_shared.rs via git mv (tests net moves).
    f.git(&[
        "mv",
        "crates/carrick-vmm-hvf/src/stage2.rs",
        "crates/carrick-runtime/src/stage2_shared.rs",
    ]);
    f.git(&["rm", "crates/carrick-vmm-hvf/src/cow.rs"]);
    f.write("crates/carrick-vmm-hvf/src/lib.rs", "");
    f.write(
        "crates/carrick-runtime/src/lib.rs",
        "pub mod carrier;\n\
         pub mod cpl0;\n\
         pub mod forward;\n\
         pub mod hvf_loop;\n\
         pub mod soft_a64;\n\
         pub mod stage2_shared;\n\
         #[cfg(test)]\n\
         mod ext_tests;\n\
         #[cfg(all(test, feature = \"loom\"))]\n\
         mod loom_tests;\n\
         mod file_level_test;\n",
    );
    // 2. Delete the x86_cpl0 IsaExitService impl and DispatchOutcome match,
    //    AND grow raw production lines in cpl0.rs by adding 15 comment lines
    //    (proves raw LOC growth is trend-only and NEVER fails --check).
    f.write(
        "crates/carrick-runtime/src/cpl0.rs",
        "// 1\n// 2\n// 3\n// 4\n// 5\n// 6\n// 7\n// 8\n// 9\n// 10\n// 11\n// 12\n// 13\n// 14\n// 15\n\
         pub struct Cpl0Svc;\n\
         pub fn no_longer_matches() -> bool { false }\n",
    );
    // Update policy for the moved file.
    let policy = fs::read_to_string(f.root().join(POLICY_REL)).expect("read policy");
    let updated_policy = policy.replace(
        r#"{ "path": "crates/carrick-vmm-hvf/src/stage2.rs", "backend": "hvf", "role": "r14_residency_deferred", "kind": "mechanics", "target_kind": "lib" }"#,
        r#"{ "path": "crates/carrick-runtime/src/stage2_shared.rs", "backend": "shared", "role": "r14_residency_deferred", "kind": "shared", "target_kind": "lib" }"#,
    );
    f.write(POLICY_REL, &updated_policy);
    edit_policy(&f, |policy| {
        policy["file_rules"]
            .as_array_mut()
            .unwrap()
            .retain(|rule| rule["path"] != "crates/carrick-vmm-hvf/src/cow.rs");
    });
    f.commit("move stage2 to shared, delete cow, retire cpl0 service, grow raw loc");

    // Ratchet --check must PASS even though cpl0.rs grew in raw lines.
    let (ok, stdout, stderr) = f.xtask(&["executor-census", "--check", "--base", &base]);
    assert!(ok, "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("executor-census PR-base ratchet passed"),
        "stdout: {stdout}"
    );

    // JSON delta must report the exact move into shared and structural drops.
    let (ok, stdout, stderr) = f.xtask(&["executor-census", "--json", "--base", &base]);
    assert!(ok, "stdout: {stdout}\nstderr: {stderr}");
    let combined: CombinedJsonReport = serde_json::from_str(&stdout).expect("parse json");
    let delta = combined.delta.expect("delta present");

    assert_eq!(delta.moved_files.len(), 1);
    assert_eq!(
        delta.moved_files[0].from_path,
        "crates/carrick-vmm-hvf/src/stage2.rs"
    );
    assert_eq!(
        delta.moved_files[0].to_path,
        "crates/carrick-runtime/src/stage2_shared.rs"
    );
    assert_eq!(delta.lines_moved_to_shared, 1);
    assert_eq!(delta.deleted_files_count, 1);
    assert_eq!(delta.deleted_files_lines, 3);
    assert_eq!(delta.added_files_count, 0);
    assert_eq!(delta.added_files_lines, 0);
    // CPL0 grows by seven lines, HVF loses the three-line file and its two
    // module declarations, and runtime adds the module declaration for the
    // moved line. The one moved line changes backend without changing total.
    assert_eq!(delta.total_production_lines_delta, 3);
    assert_eq!(delta.backend_specific_lines_delta, 1);
    assert_eq!(delta.shared_lines_delta, 2);
    assert_eq!(
        delta
            .structural_deltas
            .get("dispatch_outcome_match")
            .copied(),
        Some(-1)
    );
    assert_eq!(
        delta
            .structural_deltas
            .get("isa_exit_service_impl")
            .copied(),
        Some(-1)
    );
    assert_eq!(
        delta.structural_deltas.get("service_loop_entry").copied(),
        Some(-2)
    );
    assert_eq!(delta.backend_deltas.get("x86_cpl0").copied(), Some(7));
}

fn edit_policy(f: &Fixture, edit: impl FnOnce(&mut serde_json::Value)) {
    let source = fs::read_to_string(f.root().join(POLICY_REL)).unwrap();
    let mut policy = serde_json::from_str(&source).unwrap();
    edit(&mut policy);
    f.write(POLICY_REL, &serde_json::to_string_pretty(&policy).unwrap());
}

fn expect_policy_retreat(f: &Fixture, base: &str, family: &str, subject: &str) {
    let (ok, stdout, stderr) = f.xtask(&["executor-census", "--check", "--base", base]);
    assert!(!ok, "expected {family} {subject} to fail: {stdout}");
    assert!(
        stderr.contains(&format!(
            "{family} {subject}: removed live coverage without admission"
        )),
        "stderr: {stderr}"
    );
}

#[test]
fn live_named_service_loop_cannot_be_traded_for_another_loop() {
    let f = build_known_answer_fixture();
    let base = f.init_and_commit("base");
    let path = "crates/carrick-runtime/src/hvf_loop.rs";
    let source = fs::read_to_string(f.root().join(path)).unwrap();
    edit_policy(&f, |policy| {
        policy["named_service_loop_entries"] = serde_json::json!([]);
    });
    f.write(
        path,
        &format!("{source}\npub fn smuggled_new_loop(t: &mut Trap) {{ while t.next_syscall().is_some() {{}} }}\n"),
    );
    f.commit("hide a live policy entry to add a loop");
    let subject = "crates/carrick-runtime/src/hvf_loop.rs::run_legacy_wrapper";
    expect_policy_retreat(&f, &base, "named_service_loop_entry", subject);

    // Changing the rule's backend also loses the original backend's count.
    // The policy-retreat diagnostic must be present even if the new backend
    // is already rejected by its own count ceiling.
    let dropped_entry_policy = fs::read_to_string(f.root().join(POLICY_REL)).unwrap();
    edit_policy(&f, |policy| {
        policy["named_service_loop_entries"] = serde_json::json!([{
            "path": path, "symbol": "run_legacy_wrapper", "backend": "shared"
        }]);
    });
    expect_policy_retreat(&f, &base, "named_service_loop_entry", subject);
    f.write(POLICY_REL, &dropped_entry_policy);

    // Keep the new loop but remove the old one from the code. The resulting
    // count is a real one-for-one replacement.
    f.write(
        path,
        &source.replace(
            "pub fn run_legacy_wrapper() {}",
            "pub fn smuggled_new_loop(t: &mut Trap) { while t.next_syscall().is_some() {} }",
        ),
    );
    let (ok, stdout, stderr) = f.xtask(&["executor-census", "--check", "--base", &base]);
    assert!(ok, "stdout: {stdout}\nstderr: {stderr}");
}

#[test]
fn live_named_carrier_bypass_cannot_be_dropped() {
    let f = build_known_answer_fixture();
    let base = f.init_and_commit("base");
    edit_policy(&f, |policy| {
        policy["carrier_bypass_entries"]
            .as_array_mut()
            .unwrap()
            .retain(|rule| rule["symbol"] != "run_elf_kvm" && rule["symbol"] != "main[x86_64]");
    });
    f.commit("hide live public API and standalone binary entries");
    let api = "crates/carrick-vmm-kvm/src/lib.rs::run_elf_kvm";
    let main = "crates/carrick-vmm-bhyve/src/main.rs::main[x86_64]";
    for subject in [api, main] {
        expect_policy_retreat(&f, &base, "named_carrier_bypass_entry", subject);
    }

    f.git(&["rm", "crates/carrick-vmm-bhyve/src/main.rs"]);
    f.write("crates/carrick-vmm-kvm/src/lib.rs", "pub struct ArmTrap;\n");
    let (ok, stdout, stderr) = f.xtask(&["executor-census", "--check", "--base", &base]);
    assert!(ok, "stdout: {stdout}\nstderr: {stderr}");
}

#[test]
fn duplicate_carrier_bypass_key_cannot_override_a_live_rule() {
    let f = build_known_answer_fixture();
    let base = f.init_and_commit("base");
    edit_policy(&f, |policy| {
        let rules = policy["carrier_bypass_entries"].as_array_mut().unwrap();
        let mut override_rule = rules[0].clone();
        override_rule["backend"] = serde_json::json!("bhyve");
        override_rule["cfg_target_arch"] = serde_json::json!("x86_64");
        // Drop the genuine bhyve API from the source and policy below to make
        // room for the first rule to replace the kvm_arm API's counted backend.
        rules.remove(1);
        rules.insert(0, override_rule);
    });
    f.write("crates/carrick-vmm-bhyve/src/lib.rs", "");
    f.commit("take over a carrier bypass key with a different arch field");
    let (ok, stdout, stderr) = f.xtask(&["executor-census", "--check", "--base", &base]);
    assert!(!ok, "expected duplicate bypass key to fail: {stdout}");
    assert!(
        stderr.contains(
            "duplicate carrier_bypass_entries entry crates/carrick-vmm-kvm/src/lib.rs::run_elf_kvm"
        ),
        "stderr: {stderr}"
    );
}

#[test]
fn live_tracked_root_cannot_be_dropped_with_its_entries() {
    let f = build_known_answer_fixture();
    let root = "crates/carrick-vmm-bhyve/src";
    let base = f.init_and_commit("base");
    edit_policy(&f, |policy| {
        policy["tracked_roots"]
            .as_array_mut()
            .unwrap()
            .retain(|entry| entry != root);
        policy["carrier_bypass_entries"]
            .as_array_mut()
            .unwrap()
            .retain(|rule| !rule["path"].as_str().unwrap().starts_with(root));
    });
    f.commit("hide a backend by dropping its root and entries");
    expect_policy_retreat(&f, &base, "tracked_root", root);

    // Excluding the crate entirely must still leave its removed entries
    // visible to the liveness check, even though its normal scan is skipped.
    let dropped_root_policy = fs::read_to_string(f.root().join(POLICY_REL)).unwrap();
    edit_policy(&f, |policy| {
        policy["non_executor_crates"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!("carrick-vmm-bhyve"));
    });
    for subject in [
        "crates/carrick-vmm-bhyve/src/lib.rs::run_elf_bhyve",
        "crates/carrick-vmm-bhyve/src/main.rs::main[x86_64]",
    ] {
        expect_policy_retreat(&f, &base, "named_carrier_bypass_entry", subject);
    }
    f.write(POLICY_REL, &dropped_root_policy);

    let admission = |family: &str, subject: &str| {
        serde_json::json!({
            "family": family, "subject": subject, "ceiling": 1,
            "reason": "temporary coverage exception during migration", "issue": 3948,
        })
    };
    f.write(MOVES_REL, &serde_json::json!({
        "schema": 1,
        "executor_census_admissions": [
            admission("tracked_root", root),
            admission("named_carrier_bypass_entry", "crates/carrick-vmm-bhyve/src/lib.rs::run_elf_bhyve"),
            admission("named_carrier_bypass_entry", "crates/carrick-vmm-bhyve/src/main.rs::main[x86_64]"),
        ]
    }).to_string());
    let (ok, stdout, stderr) = f.xtask(&["executor-census", "--check", "--base", &base]);
    assert!(ok, "fresh admissions should pass: {stdout}\n{stderr}");

    // With no admissions, removing the source alongside the policy still passes.
    f.write(
        MOVES_REL,
        r#"{ "schema": 1, "executor_census_admissions": [] }"#,
    );
    f.git(&["rm", "-r", root]);
    let (ok, stdout, stderr) = f.xtask(&["executor-census", "--check", "--base", &base]);
    assert!(ok, "deleted root should pass: {stdout}\n{stderr}");
}

#[test]
fn live_backend_main_cannot_be_reclassified_out_of_the_census() {
    let f = build_known_answer_fixture();
    let main_path = "crates/carrick-vmm-bhyve/src/main.rs";
    edit_policy(&f, |policy| {
        // Leave the standalone main to the automatic detector.
        policy["carrier_bypass_entries"]
            .as_array_mut()
            .unwrap()
            .retain(|rule| rule["path"] != main_path);
    });
    let base = f.init_and_commit("base");
    edit_policy(&f, |policy| {
        let rule = policy["file_rules"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|rule| rule["path"] == main_path)
            .unwrap();
        rule["backend"] = serde_json::json!("shared");
    });
    f.commit("hide the backend main by reclassifying its file");
    expect_policy_retreat(&f, &base, "structural_backend", main_path);

    f.write(main_path, "fn main() { std::process::exit(1); }\n");
    let (ok, stdout, stderr) = f.xtask(&["executor-census", "--check", "--base", &base]);
    assert!(ok, "retired main should pass: {stdout}\n{stderr}");
}

#[test]
fn ratchet_rejects_unadmitted_rises_policy_evasions_and_enforces_admissions() {
    let f = build_known_answer_fixture();
    let base = f.init_and_commit("base");
    // Advance HEAD so comparison_base(root, Some(base)) compares base..HEAD+worktree.
    f.commit("branch start");

    // Case 1: Adding a DispatchOutcome match in hvf fails --check.
    let orig_hvf = fs::read_to_string(f.root().join("crates/carrick-runtime/src/hvf_loop.rs"))
        .expect("read hvf_loop");
    f.write(
        "crates/carrick-runtime/src/hvf_loop.rs",
        &format!(
            "{orig_hvf}\npub fn extra_match(o: DispatchOutcome) -> bool {{ matches!(o, DispatchOutcome::Exit(_)) }}\n"
        ),
    );
    let (ok, _out, err) = f.xtask(&["executor-census", "--check", "--base", &base]);
    assert!(!ok, "expected failure on extra DispatchOutcome match");
    assert!(
        err.contains("dispatch_outcome_match hvf: 1 -> 2"),
        "stderr: {err}"
    );

    // Case 2: Valid fresh admission (with ceiling headroom 3 for rise 1 -> 2) allows the rise.
    f.write(
        MOVES_REL,
        r#"{
  "schema": 1,
  "executor_census_admissions": [
    {
      "family": "dispatch_outcome_match",
      "subject": "hvf",
      "ceiling": 3,
      "reason": "temporary bridge during migration",
      "issue": 3948
    }
  ]
}"#,
    );
    let (ok, stdout, stderr) = f.xtask(&["executor-census", "--check", "--base", &base]);
    assert!(
        ok,
        "valid admission should pass:\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Commit the admitted rise; on the next commit the inherited admission is SPENT.
    let mid = f.commit("admitted rise to 2");
    f.commit("after admitted rise");
    f.write(
        "crates/carrick-runtime/src/hvf_loop.rs",
        &format!(
            "{orig_hvf}\npub fn extra_match(o: DispatchOutcome) -> bool {{ matches!(o, DispatchOutcome::Exit(_)) }}\n\
             pub fn third_match(o: DispatchOutcome) -> bool {{ matches!(o, DispatchOutcome::Returned(_)) }}\n"
        ),
    );
    let (ok, _out, err) = f.xtask(&["executor-census", "--check", "--base", &mid]);
    assert!(!ok, "inherited admission must be spent");
    assert!(
        err.contains("dispatch_outcome_match hvf: 2 -> 3"),
        "stderr: {err}"
    );

    // Restore hvf_loop to mid; a stale fresh admission must fail closed.
    f.write(
        "crates/carrick-runtime/src/hvf_loop.rs",
        &format!(
            "{orig_hvf}\npub fn extra_match(o: DispatchOutcome) -> bool {{ matches!(o, DispatchOutcome::Exit(_)) }}\n"
        ),
    );
    f.write(
        MOVES_REL,
        r#"{
  "schema": 1,
  "executor_census_admissions": [
    {
      "family": "dispatch_outcome_match",
      "subject": "hvf",
      "ceiling": 3,
      "reason": "temporary bridge during migration",
      "issue": 3948
    },
    {
      "family": "isa_exit_service_impl",
      "subject": "soft_a64",
      "ceiling": 1,
      "reason": "admits nothing",
      "issue": 3948
    }
  ]
}"#,
    );
    let (ok, _out, err) = f.xtask(&["executor-census", "--check", "--base", &mid]);
    assert!(!ok, "stale admission must fail");
    assert!(
        err.contains("stale executor_census_admissions"),
        "stderr: {err}"
    );

    // Empty reason or zero issue must fail.
    f.write(
        MOVES_REL,
        r#"{
  "schema": 1,
  "executor_census_admissions": [
    {
      "family": "dispatch_outcome_match",
      "subject": "hvf",
      "ceiling": 3,
      "reason": "temporary bridge during migration",
      "issue": 3948
    },
    {
      "family": "service_loop_entry",
      "subject": "hvf",
      "ceiling": 3,
      "reason": "   ",
      "issue": 3948
    }
  ]
}"#,
    );
    let (ok, _out, err) = f.xtask(&["executor-census", "--check", "--base", &mid]);
    assert!(!ok, "blank reason must fail");
    assert!(err.contains("lacks a reason"), "stderr: {err}");

    // Reset moves to mid state.
    f.write(
        MOVES_REL,
        r#"{
  "schema": 1,
  "executor_census_admissions": [
    {
      "family": "dispatch_outcome_match",
      "subject": "hvf",
      "ceiling": 3,
      "reason": "temporary bridge during migration",
      "issue": 3948
    }
  ]
}"#,
    );

    // Case 3: Dodging dispatch_outcome_match by adding hvf_loop.rs to shared_lowering_files
    //         (or adding to non_executor_crates / probe_binary_files) MUST fail the policy-exemption ratchet.
    let orig_policy = fs::read_to_string(f.root().join(POLICY_REL)).expect("read policy");
    let dodged_policy = orig_policy.replacen(
        r#""crates/carrick-runtime/src/forward.rs""#,
        r#""crates/carrick-runtime/src/forward.rs", "crates/carrick-runtime/src/hvf_loop.rs""#,
        1,
    );
    f.write(POLICY_REL, &dodged_policy);
    let (ok, _out, err) = f.xtask(&["executor-census", "--check", "--base", &mid]);
    assert!(
        !ok,
        "adding shared_lowering_files without admission must fail"
    );
    assert!(
        err.contains("shared_lowering_file crates/carrick-runtime/src/hvf_loop.rs"),
        "stderr: {err}"
    );

    let dodged_crate = orig_policy.replacen(
        r#""carrick-kernel""#,
        r#""carrick-kernel", "carrick-vmm-hvf""#,
        1,
    );
    f.write(POLICY_REL, &dodged_crate);
    let (ok, _out, err) = f.xtask(&["executor-census", "--check", "--base", &mid]);
    assert!(
        !ok,
        "adding non_executor_crates without admission must fail"
    );
    assert!(
        err.contains("non_executor_crate carrick-vmm-hvf"),
        "stderr: {err}"
    );

    let dodged_probe = orig_policy
        .replacen(
            r#""crates/carrick-vmm-hvf/src/bin/hvf_probe.rs""#,
            r#""crates/carrick-vmm-hvf/src/bin/hvf_probe.rs", "crates/carrick-vmm-bhyve/src/main.rs""#,
            1,
        )
        .replacen(
            r#"    { "path": "crates/carrick-vmm-bhyve/src/main.rs", "symbol": "main[x86_64]", "kind": "standalone_binary", "backend": "bhyve", "cfg_target_arch": "x86_64" },"#,
            "",
            1,
        );
    f.write(POLICY_REL, &dodged_probe);
    let (ok, _out, err) = f.xtask(&["executor-census", "--check", "--base", &mid]);
    assert!(!ok, "adding probe_binary_files without admission must fail");
    assert!(
        err.contains("probe_binary_file crates/carrick-vmm-bhyve/src/main.rs"),
        "stderr: {err}"
    );
    f.write(POLICY_REL, &orig_policy);

    // Case 4: Unclassified production file in a tracked root MUST fail closed.
    f.write(
        "crates/carrick-vmm-hvf/src/unlisted.rs",
        "pub fn sneaked_in() {}\n",
    );
    let (ok, _out, err) = f.xtask(&["executor-census", "--check", "--base", &mid]);
    assert!(!ok, "unclassified tracked file must fail closed");
    assert!(
        err.contains("unclassified production file(s)")
            && err.contains("crates/carrick-vmm-hvf/src/unlisted.rs"),
        "stderr: {err}"
    );
    fs::remove_file(f.root().join("crates/carrick-vmm-hvf/src/unlisted.rs")).expect("remove");

    // Case 5: Adding a new IsaExitService impl fails --check.
    let orig_cpl0 =
        fs::read_to_string(f.root().join("crates/carrick-runtime/src/cpl0.rs")).expect("read cpl0");
    f.write(
        "crates/carrick-runtime/src/cpl0.rs",
        &format!(
            "{orig_cpl0}\npub struct SecondCpl0Svc;\nimpl IsaExitService for SecondCpl0Svc {{ fn service_loaded_stop(&mut self) {{}} fn service_idle_stop(&mut self) {{}} }}\n"
        ),
    );
    let (ok, _out, err) = f.xtask(&["executor-census", "--check", "--base", &mid]);
    assert!(!ok, "new IsaExitService impl must fail");
    assert!(
        err.contains("isa_exit_service_impl x86_cpl0: 1 -> 2")
            && err.contains("service_loop_entry x86_cpl0: 2 -> 4"),
        "stderr: {err}"
    );
    f.write("crates/carrick-runtime/src/cpl0.rs", &orig_cpl0);

    // Case 5b: the one `service_stop` entry (#4070) counts as an ISA stop
    // entry beside the two per-seat names it replaced, so a third entry on
    // the same impl raises the count past its base.
    assert!(
        orig_cpl0.contains("fn service_idle_stop(&mut self) {}\n"),
        "fixture: {orig_cpl0}"
    );
    f.write(
        "crates/carrick-runtime/src/cpl0.rs",
        &orig_cpl0.replace(
            "fn service_idle_stop(&mut self) {}\n",
            "fn service_idle_stop(&mut self) {}\nfn service_stop(&mut self) {}\n",
        ),
    );
    let (ok, _out, err) = f.xtask(&["executor-census", "--check", "--base", &mid]);
    assert!(
        !ok,
        "a service_stop entry beside the per-seat entries must fail"
    );
    assert!(
        err.contains("service_loop_entry x86_cpl0: 2 -> 3"),
        "stderr: {err}"
    );
    f.write("crates/carrick-runtime/src/cpl0.rs", &orig_cpl0);

    // Case 6: Adding a new public bypass API fails --check.
    let orig_soft = fs::read_to_string(
        f.root()
            .join("crates/carrick-softcpu-aarch64-host/src/lib.rs"),
    )
    .expect("read soft");
    f.write(
        "crates/carrick-softcpu-aarch64-host/src/lib.rs",
        &format!("{orig_soft}\npub fn run_second_bypass() {{ run_single_process_inner(); }}\n"),
    );
    let (ok, _out, err) = f.xtask(&["executor-census", "--check", "--base", &mid]);
    assert!(!ok, "new public bypass API must fail");
    assert!(
        err.contains("carrier_bypass_entry soft_a64: 1 -> 2"),
        "stderr: {err}"
    );
    f.write("crates/carrick-softcpu-aarch64-host/src/lib.rs", &orig_soft);

    // Case 7: Deleting a named_service_loop_entries symbol without retiring its policy entry fails closed.
    let without_wrapper =
        fs::read_to_string(f.root().join("crates/carrick-runtime/src/hvf_loop.rs"))
            .expect("read")
            .replace("pub fn run_legacy_wrapper() {}", "");
    f.write("crates/carrick-runtime/src/hvf_loop.rs", &without_wrapper);
    let (ok, _out, err) = f.xtask(&["executor-census", "--check", "--base", &mid]);
    assert!(!ok, "stale named_service_loop_entries must fail");
    assert!(
        err.contains("stale named_service_loop_entries item: crates/carrick-runtime/src/hvf_loop.rs::run_legacy_wrapper"),
        "stderr: {err}"
    );
}

#[test]
fn lint_source_reports_executor_census_failure_on_unadmitted_rise() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let copy = Fixture::new();
    let files = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(&repo_root)
        .output()
        .expect("git ls-files");
    assert!(files.status.success());
    let listed = String::from_utf8(files.stdout).expect("utf8");
    for rel in listed.split('\0').filter(|p| !p.is_empty()) {
        if rel.starts_with("docs/ci/patches/") {
            continue;
        }
        let src = repo_root.join(rel);
        let dst = copy.root().join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        if src
            .symlink_metadata()
            .expect("meta")
            .file_type()
            .is_symlink()
        {
            std::os::unix::fs::symlink(fs::read_link(&src).expect("readlink"), &dst)
                .expect("symlink");
        } else {
            fs::copy(&src, &dst).expect("copy");
        }
    }
    // Also copy the new policy file if not yet tracked by git ls-files.
    let policy_src = repo_root.join(POLICY_REL);
    let policy_dst = copy.root().join(POLICY_REL);
    if !policy_dst.exists() && policy_src.exists() {
        if let Some(parent) = policy_dst.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::copy(&policy_src, &policy_dst).expect("copy policy");
    }

    let base = copy.init_and_commit("base");
    copy.git(&["update-ref", "refs/remotes/origin/main", &base]);

    // Read the live baseline soft_a64 dispatch_outcome_match count so future
    // layers that lower it still verify the exact N -> N+1 rise.
    let (ok, before_json, before_err) = copy.xtask(&["executor-census", "--json"]);
    assert!(
        ok,
        "before census failed:\nstdout: {before_json}\nstderr: {before_err}"
    );
    let before_report: CombinedJsonReport =
        serde_json::from_str(&before_json).expect("parse before census json");
    let before_soft_matches = before_report
        .head
        .structural
        .counts_by_backend
        .get("dispatch_outcome_match")
        .and_then(|m| m.get("soft_a64"))
        .copied()
        .unwrap_or(0);

    // Add an unadmitted DispatchOutcome match to soft_a64.rs and commit.
    let target = copy
        .root()
        .join("crates/carrick-runtime/src/vcpu_loop/executor/carrier/soft_a64.rs");
    // Append at file scope so the probe stays unconditional regardless of
    // which platforms enable the carrier's test modules.
    let mut injected = fs::read_to_string(&target).expect("read soft_a64.rs");
    injected.push_str(
        "\n#[allow(dead_code)]\nfn unadmitted_census_probe(o: &carrick_kernel::dispatch::DispatchOutcome) -> bool {\n    matches!(o, carrick_kernel::dispatch::DispatchOutcome::SchedulerYield)\n}\n",
    );
    fs::write(&target, injected).expect("write soft_a64.rs");
    copy.commit("add unadmitted DispatchOutcome match");

    let out = Command::new(env!("CARGO_BIN_EXE_carrick-xtask"))
        .arg("--root")
        .arg(copy.root())
        .arg("lint-source")
        .env("CARRICK_AUTHORITY_BASE", &base)
        .env("CARRICK_PROBE_COVERAGE_BASE", &base)
        .env("CARRICK_NEUTRAL_DEBT_LOADS", "0")
        .output()
        .expect("spawn lint-source");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("lint-source: executor-census --check: FAIL"),
        "expected executor-census --check FAIL in lint-source:\nstdout: {stdout}\nstderr: {stderr}"
    );
    let expected_rise = format!(
        "dispatch_outcome_match soft_a64: {before_soft_matches} -> {}",
        before_soft_matches + 1
    );
    assert!(
        stdout.contains(&expected_rise),
        "expected exact rise diagnostic {expected_rise:?}:\nstdout: {stdout}"
    );
}
