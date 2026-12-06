//! Conformance LANE: WHERE a suite's `carrick run` is executed. It never selects
//! an execution backend — carrick has exactly one (HVPatch) and defaults to it,
//! so no lane passes `--exec-backend`.
//!
//! `Hvf` is the single local macOS lane: the signed binary on this host, running
//! AArch64 guests on `Hypervisor.framework`. It is the default and it owns the
//! shared baseline (`scripts/conformance/baseline.jsonl`).
//!
//! The remaining lanes are the cross-platform bring-up lanes. `Kvm` wraps the
//! SAME carrick argv as `limactl shell <vm> -- env … <carrick-in-guest> run …`,
//! rewriting the `localhost` conformance-registry host to the lima gateway so
//! the guest can pull from the mac registry. `KvmLocal` runs a platform-linux
//! carrick binary directly on a Linux host with `/dev/kvm`. `BhyveLocal` and
//! `NvmmLocal` do the same for platform-freebsd/platform-netbsd carrick binaries
//! on hosts with `/dev/vmm` or `/dev/nvmm`. Those three run x86_64 guests and so
//! request `--platform linux/amd64`.

use crate::engine::carrick_argv;
use crate::manifest::Suite;

/// How to reach the mac conformance registry from inside the lima guest, plus
/// the in-guest carrick binary path and the VM name.
#[derive(Clone, Debug)]
pub struct LimaConfig {
    /// lima VM name (e.g. "carrick").
    pub vm: String,
    /// Host that the lima guest resolves to the mac (e.g. "host.lima.internal").
    pub gateway: String,
    /// Multiplier applied to each suite's `timeout_s` for CARRICK runs on this
    /// lane (docker oracles keep the unscaled budget — they are not nested).
    /// Nested KVM roughly doubles toolchain-heavy suites (go-build straddled
    /// its 180 s budget: pass / timeout-then-recover / double-timeout across
    /// three otherwise-green tiers), and a flaky deadline is a flaky GATE.
    pub timeout_scale: f64,
}

/// Direct Linux/KVM lane configuration. The timeout scale is kept separate from
/// Lima: a native x86_64 KVM host should be faster than nested Lima by default,
/// but the operator can still stretch deadlines for loaded hosts.
#[derive(Clone, Debug)]
pub struct LocalKvmConfig {
    pub timeout_scale: f64,
}

/// Direct FreeBSD/bhyve lane configuration. It is separate from KVM because the
/// preflight and timeout cleanup are VMM-specific, even though both lanes run
/// x86_64 Linux containers and therefore share the amd64 OCI platform.
#[derive(Clone, Debug)]
pub struct LocalBhyveConfig {
    pub timeout_scale: f64,
}

/// Direct NetBSD/NVMM lane configuration. Kept VMM-specific so preflight and
/// timeout cleanup do not grow ambiguous BSD conditionals.
#[derive(Clone, Debug)]
pub struct LocalNvmmConfig {
    pub timeout_scale: f64,
}

/// Direct Linux/arm64 soft AArch64 lane configuration (`carrick debug soft-run`).
/// Runs AArch64 guests through the production EL1 image and kernel dispatcher
/// on a Linux arm64 host (no `/dev/kvm`, no HVF).
#[derive(Clone, Debug)]
pub struct LocalSoftA64Config {
    pub timeout_scale: f64,
}

/// Direct Linux/x86_64 soft x86 CPL0 lane configuration (`carrick run --vcpu soft`).
/// Runs x86_64 guests through the production CPL0 image and soft x86 CPU on a
/// Linux x86_64 host (no `/dev/kvm` required).
#[derive(Clone, Debug)]
pub struct LocalSoftX86Config {
    pub timeout_scale: f64,
}

pub use crate::argv::DockerPlatform;

/// The selected lane. `Hvf` is the single local macOS lane; `Kvm` carries the
/// lima wiring.
#[derive(Clone, Debug)]
pub enum Lane {
    Hvf,
    Kvm(LimaConfig),
    KvmLocal(LocalKvmConfig),
    BhyveLocal(LocalBhyveConfig),
    NvmmLocal(LocalNvmmConfig),
    SoftA64(LocalSoftA64Config),
    SoftX86(LocalSoftX86Config),
}

impl Lane {
    /// These carriers publish mapped refusal counters at teardown. The BSD
    /// engine lanes have no census transport yet; their absence is coverage
    /// debt, not a new workload verdict.
    pub fn emits_syscall_census(&self) -> bool {
        matches!(
            self,
            Self::Hvf | Self::Kvm(_) | Self::KvmLocal(_) | Self::SoftA64(_) | Self::SoftX86(_)
        )
    }

    pub fn is_lima_kvm(&self) -> bool {
        matches!(self, Lane::Kvm(_))
    }

    pub fn needs_local_registry_env(&self) -> bool {
        matches!(
            self,
            Lane::Hvf
                | Lane::KvmLocal(_)
                | Lane::BhyveLocal(_)
                | Lane::NvmmLocal(_)
                | Lane::SoftA64(_)
                | Lane::SoftX86(_)
        )
    }

    pub fn docker_platform(&self) -> DockerPlatform {
        match self {
            Lane::Hvf | Lane::Kvm(_) | Lane::SoftA64(_) => DockerPlatform::LinuxArm64,
            Lane::KvmLocal(_) | Lane::BhyveLocal(_) | Lane::NvmmLocal(_) | Lane::SoftX86(_) => {
                DockerPlatform::LinuxAmd64
            }
        }
    }

    /// The carrick-run deadline for a suite on this lane: `timeout_s` as-is on
    /// Hvf (the manifest budget is written for it), scaled by the selected
    /// bring-up lane's `timeout_scale`. Docker oracles always use the unscaled
    /// `timeout_s`.
    pub fn scaled_timeout(&self, timeout_s: u64) -> u64 {
        match self {
            Lane::Hvf => timeout_s,
            Lane::Kvm(cfg) => (timeout_s as f64 * cfg.timeout_scale).ceil() as u64,
            Lane::KvmLocal(cfg) => (timeout_s as f64 * cfg.timeout_scale).ceil() as u64,
            Lane::BhyveLocal(cfg) => (timeout_s as f64 * cfg.timeout_scale).ceil() as u64,
            Lane::NvmmLocal(cfg) => (timeout_s as f64 * cfg.timeout_scale).ceil() as u64,
            Lane::SoftA64(cfg) => (timeout_s as f64 * cfg.timeout_scale).ceil() as u64,
            Lane::SoftX86(cfg) => (timeout_s as f64 * cfg.timeout_scale).ceil() as u64,
        }
    }
}

/// Rewrite the registry HOST component of an OCI image reference from `from`
/// (e.g. "localhost") to `to` (e.g. "host.lima.internal"), preserving the port,
/// path, and tag. A reference's first `/`-separated component is a registry host
/// iff it contains a `.` or `:` or equals "localhost" (the OCI/distribution
/// rule). We only rewrite when that host component's hostname == `from`.
pub fn rewrite_registry_host(image: &str, from: &str, to: &str) -> String {
    let (head, rest) = match image.split_once('/') {
        Some((h, r)) => (h, Some(r)),
        None => (image, None), // bare name, no registry host
    };
    let looks_like_host = head.contains('.') || head.contains(':') || head == "localhost";
    if !looks_like_host {
        return image.to_string();
    }
    let (host, port) = match head.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (head, None),
    };
    if host != from {
        return image.to_string();
    }
    let new_head = match port {
        Some(p) => format!("{to}:{p}"),
        None => to.to_string(),
    };
    match rest {
        Some(r) => format!("{new_head}/{r}"),
        None => new_head,
    }
}

/// Build the FULL OS-level argv to execute one suite's `carrick run` on `lane`.
/// `carrick_bin` is the local binary path for Hvf, or the IN-GUEST path for Kvm.
/// A run-scoped directory inside the Lima VM, never a host-local path.
pub(crate) fn lima_census_directory(run_id: &str) -> String {
    format!("/tmp/carrick-census-{run_id}")
}

pub fn carrick_invocation_argv(
    suite: &Suite,
    carrick_bin: &str,
    run_id: &str,
    lane: &Lane,
) -> Vec<String> {
    let base = carrick_argv(suite, carrick_bin, run_id); // [carrick_bin, "run", …flags…, image, …cmd]
    match lane {
        Lane::Hvf => base,
        Lane::SoftA64(_) => crate::argv::soft_a64_dry_run_argv(suite, carrick_bin),
        Lane::KvmLocal(_) | Lane::BhyveLocal(_) | Lane::NvmmLocal(_) => {
            carrick_argv_with_platform(base, &suite.image, DockerPlatform::LinuxAmd64)
        }
        Lane::SoftX86(_) => {
            let with_platform =
                carrick_argv_with_platform(base, &suite.image, DockerPlatform::LinuxAmd64);
            carrick_argv_with_vcpu(with_platform, &suite.image, "soft")
        }
        Lane::Kvm(cfg) => {
            // Build the inner command: `env CARRICK_INSECURE_REGISTRIES=<host>
            // <carrick-in-guest> run … <rewritten image> … <cmd>`. The env is
            // carried INTO the guest (limactl shell does not forward host env);
            // the image-ref registry host is rewritten localhost->gateway.
            let mut inner: Vec<String> = vec![
                "env".into(),
                format!("CARRICK_EL1_CENSUS={}", lima_census_directory(run_id)),
            ];
            if let Some(host) = suite.registry_host() {
                let host = rewrite_registry_host(host, "localhost", &cfg.gateway);
                inner.push(format!("CARRICK_INSECURE_REGISTRIES={host}"));
            }
            inner.extend(base.into_iter().map(|tok| {
                if tok == suite.image {
                    rewrite_registry_host(&tok, "localhost", &cfg.gateway)
                } else {
                    tok
                }
            }));
            // /dev/kvm needs the `kvm` group ACTIVE in the guest; `limactl shell`
            // does not activate it (the guest user is a member but kvm is not the
            // active group), so wrap the inner command in `sg kvm -c '<argv>'` —
            // matching scripts/kvm-smoke-lima.sh. Shell-quote each token so sg's
            // shell reconstructs the EXACT argv: the guest cmd contains shell
            // metacharacters (`&&`, quotes, redirects, the go-build heredoc).
            let argv_str = inner
                .iter()
                .map(|t| shell_quote(t))
                .collect::<Vec<_>>()
                .join(" ");
            // GUEST-SIDE self-cleanup, so a wedged run cannot leak guest
            // processes even if the harness itself dies (a mac-side kill cannot
            // reach into the guest):
            //  - `timeout -k 10 <suite timeout + 10>` group-kills the run 10 s
            //    AFTER the harness's own deadline (the mac-side kill stays the
            //    authoritative TIMEOUT verdict; this is the backstop).
            //  - carrick ESCAPES its process group (it manages guest pgids), so
            //    a group-kill alone strands it: follow with a SCOPED pkill. On
            //    Linux carrick never rewrites argv (proctitle.rs is macOS-only)
            //    and fork children/in-place execve keep the spawn argv, so
            //    `^<carrick-bin> run --name <run-id> ` matches EXACTLY this
            //    run's whole host-process tree. The `^` anchor keeps the pattern
            //    from matching the wrapper shell (whose -c script embeds the
            //    same text); the trailing space keeps run-id prefixes apart
            //    (conf-1-2 vs conf-1-20). `exit $rc` preserves carrick's exit
            //    code for verdict parsing on the non-timeout path.
            let kill_pattern = format!("^{carrick_bin} run --name {run_id} ");
            let script = format!(
                "timeout -k 10 {} {argv_str}; rc=$?; pkill -9 -f {} >/dev/null 2>&1; exit $rc",
                lane.scaled_timeout(suite.timeout_s) + 10,
                shell_quote(&kill_pattern),
            );
            vec![
                "limactl".to_string(),
                "shell".to_string(),
                cfg.vm.clone(),
                "--".to_string(),
                "sg".to_string(),
                "kvm".to_string(),
                "-c".to_string(),
                script,
            ]
        }
    }
}

fn carrick_argv_with_platform(
    mut argv: Vec<String>,
    image: &str,
    platform: DockerPlatform,
) -> Vec<String> {
    if let Some(i) = argv.iter().position(|tok| tok == "--platform")
        && let Some(value) = argv.get_mut(i + 1)
    {
        *value = platform.as_str().to_string();
        return argv;
    }
    let image_idx = argv
        .iter()
        .position(|tok| tok == image)
        .unwrap_or(argv.len());
    argv.splice(
        image_idx..image_idx,
        ["--platform".to_string(), platform.as_str().to_string()],
    );
    argv
}

fn carrick_argv_with_vcpu(mut argv: Vec<String>, image: &str, vcpu: &str) -> Vec<String> {
    if let Some(i) = argv.iter().position(|tok| tok == "--vcpu")
        && let Some(value) = argv.get_mut(i + 1)
    {
        *value = vcpu.to_string();
        return argv;
    }
    let image_idx = argv
        .iter()
        .position(|tok| tok == image)
        .unwrap_or(argv.len());
    argv.splice(
        image_idx..image_idx,
        ["--vcpu".to_string(), vcpu.to_string()],
    );
    argv
}

/// POSIX shell single-quote: a bareword of safe chars is returned as-is; anything
/// else is wrapped in `'…'` with embedded `'` escaped as `'\''`. Used to rebuild
/// the exact in-guest argv inside `sg kvm -c '<argv>'`.
fn shell_quote(s: &str) -> String {
    let safe = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/=:,@+".contains(&b));
    if safe {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// Map the lane CLI strings to a `Lane`. The Lima and direct local x86_64 lanes
/// keep independent timeout scales so one bring-up lane cannot weaken another
/// host backend's deadlines. Every accepted spelling is enumerated explicitly:
/// a typo must fail rather than silently selecting the local macOS lane.
pub fn lane_from_args(
    lane: &str,
    lima_vm: &str,
    lima_gateway: &str,
    lima_timeout_scale: f64,
    local_timeout_scale: f64,
) -> Result<Lane, String> {
    match lane {
        "hvf" => Ok(Lane::Hvf),
        "kvm" => Ok(Lane::Kvm(LimaConfig {
            vm: lima_vm.to_string(),
            gateway: lima_gateway.to_string(),
            timeout_scale: lima_timeout_scale,
        })),
        "kvm-local" | "linux-kvm" => Ok(Lane::KvmLocal(LocalKvmConfig {
            timeout_scale: local_timeout_scale,
        })),
        "bhyve-local" | "freebsd-bhyve" => Ok(Lane::BhyveLocal(LocalBhyveConfig {
            timeout_scale: local_timeout_scale,
        })),
        "nvmm-local" | "netbsd-nvmm" => Ok(Lane::NvmmLocal(LocalNvmmConfig {
            timeout_scale: local_timeout_scale,
        })),
        "soft-a64" | "soft-aarch64" => Ok(Lane::SoftA64(LocalSoftA64Config {
            timeout_scale: local_timeout_scale,
        })),
        "soft-x86" | "soft-x86_64" => Ok(Lane::SoftX86(LocalSoftX86Config {
            timeout_scale: local_timeout_scale,
        })),
        _ => Err(format!(
            "unrecognized lane {lane:?}; expected hvf, kvm, kvm-local, linux-kvm, bhyve-local, freebsd-bhyve, nvmm-local, netbsd-nvmm, soft-a64, soft-aarch64, soft-x86, or soft-x86_64"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo_suite() -> Suite {
        // Minimal suite: image + a one-token cmd; default (empty) flags/env.
        Suite::for_test("localhost:5005/carrick-go-conformance:1.24", &["true"])
    }

    /// Carrick has exactly ONE execution backend and defaults to it, and
    /// `ExecBackendRequest` hard-errors on every retired spelling ("native",
    /// "vmm", "hvf"). A lane that injects `--exec-backend` therefore cannot be
    /// right — it is either redundant or it kills the run at argument parsing,
    /// which is exactly how `just conformance` came to launch nothing at all.
    /// Every lane's argv is checked against this.
    fn assert_no_backend_selection(argv: &[String]) {
        assert!(
            !argv.iter().any(|argument| argument == "--exec-backend"),
            "no lane may select an execution backend: {argv:?}"
        );
    }

    #[test]
    fn rewrite_localhost_registry_host_in_image_ref() {
        // The conformance images live at localhost:5005/... on the mac; from the
        // lima guest the mac is reachable as host.lima.internal, so the image-ref
        // host and the insecure-registry env must be rewritten.
        assert_eq!(
            rewrite_registry_host(
                "localhost:5005/carrick-go-conformance:1.24",
                "localhost",
                "host.lima.internal"
            ),
            "host.lima.internal:5005/carrick-go-conformance:1.24"
        );
        // Only the leading host[:port] component is rewritten, and only when it
        // matches `from` exactly — a path/tag containing "localhost" is untouched.
        assert_eq!(
            rewrite_registry_host(
                "docker.io/library/busybox:latest",
                "localhost",
                "host.lima.internal"
            ),
            "docker.io/library/busybox:latest"
        );
        assert_eq!(
            rewrite_registry_host("localhost:5050/x", "localhost", "host.lima.internal"),
            "host.lima.internal:5050/x"
        );
        // A bare image (no registry host) is untouched.
        assert_eq!(
            rewrite_registry_host("busybox", "localhost", "host.lima.internal"),
            "busybox"
        );
    }

    #[test]
    fn hvf_invocation_is_the_local_carrick_argv() {
        let s = demo_suite();
        let argv = carrick_invocation_argv(&s, "target/release/carrick", "conf-1-2", &Lane::Hvf);
        // Hvf: run the local binary directly — argv[0] is the carrick bin, then
        // `run --name … <image> <cmd>` (no lima envelope, no host rewrite).
        assert_eq!(argv[0], "target/release/carrick");
        assert_eq!(argv[1], "run");
        assert!(argv.contains(&"localhost:5005/carrick-go-conformance:1.24".to_string()));
        assert!(!argv.contains(&"limactl".to_string()));
        assert_no_backend_selection(&argv);
    }

    /// Unknown spellings must never quietly select the local HVF lane: a typo
    /// changes the measured environment and invalidates the result.
    #[test]
    fn unknown_lane_does_not_fall_back_to_hvf() {
        assert!(lane_from_args("bogus", "carrick", "host.lima.internal", 2.0, 1.0).is_err());
        assert!(lane_from_args("hvpatch", "carrick", "host.lima.internal", 2.0, 1.0).is_err());
    }

    #[test]
    fn accepted_lane_spellings_are_explicit() {
        for spelling in [
            "hvf",
            "kvm",
            "kvm-local",
            "linux-kvm",
            "bhyve-local",
            "freebsd-bhyve",
            "nvmm-local",
            "netbsd-nvmm",
        ] {
            let lane = lane_from_args(spelling, "carrick", "host.lima.internal", 2.0, 1.0)
                .unwrap_or_else(|error| panic!("{spelling:?} rejected: {error}"));
            assert!(
                matches!(
                    lane,
                    Lane::Hvf
                        | Lane::Kvm(_)
                        | Lane::KvmLocal(_)
                        | Lane::BhyveLocal(_)
                        | Lane::NvmmLocal(_)
                ),
                "{spelling:?} must resolve to an explicitly accepted lane"
            );
        }
    }

    #[test]
    fn kvm_invocation_wraps_in_limactl_with_rewrite_and_registry_env() {
        let s = demo_suite();
        let lane = Lane::Kvm(LimaConfig {
            vm: "carrick".into(),
            gateway: "host.lima.internal".into(),
            timeout_scale: 1.0,
        });
        let argv = carrick_invocation_argv(
            &s,
            "/home/user/carrick/target/release/carrick",
            "conf-1-2",
            &lane,
        );
        // Kvm: limactl shell <vm> -- sg kvm -c '<shell-quoted: env …=host.lima.internal:5005 <carrick> run … <rewritten image> …>'
        assert_eq!(
            argv[0..7],
            ["limactl", "shell", "carrick", "--", "sg", "kvm", "-c"].map(String::from)
        );
        assert_eq!(argv.len(), 8, "the sg command string is one final arg");
        let inner = &argv[7]; // the single shell-string `sg kvm -c` runs
        assert!(inner.contains("CARRICK_INSECURE_REGISTRIES=host.lima.internal:5005"));
        assert!(inner.contains("CARRICK_EL1_CENSUS=/tmp/carrick-census-conf-1-2"));
        assert!(inner.contains("/home/user/carrick/target/release/carrick"));
        assert!(inner.contains(" run "));
        assert!(!inner.contains("--exec-backend"), "{inner}");
        // image-ref host rewritten to the gateway, un-rewritten host absent:
        assert!(inner.contains("host.lima.internal:5005/carrick-go-conformance:1.24"));
        assert!(!inner.contains("localhost:5005/carrick-go-conformance:1.24"));
        // Guest-side self-cleanup envelope: the run is bounded by a guest
        // `timeout` 10 s past the suite deadline (for_test timeout_s=1 -> 11),
        // and a SCOPED pkill reaps group escapees (carrick manages guest pgids)
        // even if the harness dies. `exit $rc` preserves carrick's exit code.
        assert!(
            inner.starts_with("timeout -k 10 11 "),
            "guest timeout prefix: {inner}"
        );
        assert!(inner.contains("; rc=$?; pkill -9 -f "));
        // The kill pattern is ^-anchored to the carrick bin (so it can never
        // match the wrapper shell, whose -c script embeds the same text) and
        // ends at the run-id token (prefix safety: conf-1-2 vs conf-1-20).
        assert!(
            inner.contains("'^/home/user/carrick/target/release/carrick run --name conf-1-2 '")
        );
        assert!(inner.ends_with("; exit $rc"));
    }

    #[test]
    fn kvm_local_invocation_runs_carrick_directly() {
        let s = demo_suite();
        let lane = Lane::KvmLocal(LocalKvmConfig { timeout_scale: 1.0 });
        let argv = carrick_invocation_argv(&s, "/root/ct/release/carrick", "conf-1-2", &lane);

        assert_eq!(argv[0], "/root/ct/release/carrick");
        assert_eq!(argv[1], "run");
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "--platform" && w[1] == "linux/amd64"),
            "kvm-local carrick side must request the amd64 OCI platform: {argv:?}"
        );
        assert!(argv.contains(&"localhost:5005/carrick-go-conformance:1.24".to_string()));
        assert!(!argv.contains(&"limactl".to_string()));
        assert_no_backend_selection(&argv);
    }

    #[test]
    fn bhyve_local_invocation_runs_carrick_directly_as_amd64() {
        let s = demo_suite();
        let lane = lane_from_args("bhyve-local", "carrick", "host.lima.internal", 2.0, 1.5)
            .unwrap_or_else(|error| panic!("bhyve-local rejected: {error}"));
        let argv = carrick_invocation_argv(&s, "/root/ct/release/carrick", "conf-1-2", &lane);

        assert_eq!(lane.docker_platform(), DockerPlatform::LinuxAmd64);
        assert_eq!(lane.scaled_timeout(s.timeout_s), 2);
        assert_eq!(argv[0], "/root/ct/release/carrick");
        assert_eq!(argv[1], "run");
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "--platform" && w[1] == "linux/amd64"),
            "bhyve-local carrick side must request the amd64 OCI platform: {argv:?}"
        );
        assert!(argv.contains(&"localhost:5005/carrick-go-conformance:1.24".to_string()));
        assert!(!argv.contains(&"limactl".to_string()));
        assert_no_backend_selection(&argv);
    }

    #[test]
    fn nvmm_local_invocation_runs_carrick_directly_as_amd64() {
        let s = demo_suite();
        let lane = lane_from_args("nvmm-local", "carrick", "host.lima.internal", 2.0, 1.5)
            .unwrap_or_else(|error| panic!("nvmm-local rejected: {error}"));
        let argv = carrick_invocation_argv(&s, "/root/ct/release/carrick", "conf-1-2", &lane);

        assert_eq!(lane.docker_platform(), DockerPlatform::LinuxAmd64);
        assert_eq!(lane.scaled_timeout(s.timeout_s), 2);
        assert_eq!(argv[0], "/root/ct/release/carrick");
        assert_eq!(argv[1], "run");
        assert!(
            argv.windows(2)
                .any(|w| w[0] == "--platform" && w[1] == "linux/amd64"),
            "nvmm-local carrick side must request the amd64 OCI platform: {argv:?}"
        );
        assert!(argv.contains(&"localhost:5005/carrick-go-conformance:1.24".to_string()));
        assert!(!argv.contains(&"limactl".to_string()));
        assert_no_backend_selection(&argv);
    }

    #[test]
    fn shell_quote_handles_barewords_and_metachars() {
        assert_eq!(shell_quote("simple"), "simple");
        assert_eq!(shell_quote("/usr/local/go/bin"), "/usr/local/go/bin");
        assert_eq!(shell_quote("a b && c"), "'a b && c'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn lane_from_args_builds_kvm_with_defaults() {
        assert!(matches!(
            lane_from_args("hvf", "carrick", "host.lima.internal", 2.0, 1.0),
            Ok(Lane::Hvf)
        ));
        match lane_from_args("kvm", "carrick", "host.lima.internal", 2.0, 1.0) {
            Ok(Lane::Kvm(cfg)) => {
                assert_eq!(cfg.vm, "carrick");
                assert_eq!(cfg.gateway, "host.lima.internal");
                assert_eq!(cfg.timeout_scale, 2.0);
            }
            _ => panic!("expected Kvm"),
        }
        match lane_from_args("kvm-local", "carrick", "host.lima.internal", 3.0, 1.0) {
            Ok(Lane::KvmLocal(cfg)) => assert_eq!(cfg.timeout_scale, 1.0),
            _ => panic!("expected KvmLocal"),
        }
        match lane_from_args("kvm-local", "carrick", "host.lima.internal", 3.0, 1.5) {
            Ok(Lane::KvmLocal(cfg)) => assert_eq!(cfg.timeout_scale, 1.5),
            _ => panic!("expected KvmLocal"),
        }
    }

    #[test]
    fn kvm_timeout_scale_stretches_carrick_deadlines_only() {
        // The lane scale applies to the carrick deadline (run_one + the
        // in-band guest `timeout` prefix); Hvf and docker stay unscaled.
        let s = demo_suite(); // timeout_s = 1
        let lane = Lane::Kvm(LimaConfig {
            vm: "carrick".into(),
            gateway: "host.lima.internal".into(),
            timeout_scale: 2.0,
        });
        assert_eq!(lane.scaled_timeout(s.timeout_s), 2);
        assert_eq!(Lane::Hvf.scaled_timeout(s.timeout_s), 1);
        let argv = carrick_invocation_argv(&s, "/x/carrick", "conf-1-2", &lane);
        // guest in-band timeout = scaled deadline + 10 = 12.
        assert!(
            argv[7].starts_with("timeout -k 10 12 "),
            "scaled guest timeout prefix: {}",
            argv[7]
        );
    }

    /// The local macOS lane adds NOTHING to the plain suite argv: no backend
    /// selection, no page profile, no platform. Whatever `carrick run` does by
    /// default is exactly what the gate measures.
    #[test]
    fn hvf_lane_argv_is_the_bare_suite_argv() {
        let s = demo_suite();
        let plain = crate::engine::carrick_argv(&s, "target/release/carrick", "conf-1-2");
        let lane_argv =
            carrick_invocation_argv(&s, "target/release/carrick", "conf-1-2", &Lane::Hvf);
        assert_eq!(plain, lane_argv);
    }

    #[test]
    fn soft_a64_lane_parses_uses_arm64_oracle_and_emits_census() {
        for name in ["soft-a64", "soft-aarch64"] {
            let lane = lane_from_args(name, "carrick", "host.lima.internal", 2.0, 1.5)
                .expect("soft-a64 lane parses");
            assert_eq!(lane.docker_platform(), DockerPlatform::LinuxArm64);
            assert!(lane.emits_syscall_census());
            assert!(lane.needs_local_registry_env());
            assert_eq!(lane.scaled_timeout(10), 15);
            let argv = carrick_invocation_argv(&demo_suite(), "/bin/carrick", "sb-1-c00", &lane);
            assert_no_backend_selection(&argv);
            assert_eq!(&argv[0..3], &["/bin/carrick", "debug", "soft-run"]);
        }
    }

    #[test]
    fn soft_x86_lane_parses_uses_amd64_oracle_injects_vcpu_soft_and_emits_census() {
        for name in ["soft-x86", "soft-x86_64"] {
            let lane = lane_from_args(name, "carrick", "host.lima.internal", 2.0, 2.0)
                .expect("soft-x86 lane parses");
            assert_eq!(lane.docker_platform(), DockerPlatform::LinuxAmd64);
            assert!(lane.emits_syscall_census());
            assert!(lane.needs_local_registry_env());
            assert_eq!(lane.scaled_timeout(10), 20);
            let suite = demo_suite();
            let argv = carrick_invocation_argv(&suite, "/bin/carrick", "sb-1-c00", &lane);
            assert_no_backend_selection(&argv);
            assert_eq!(&argv[0..2], &["/bin/carrick", "run"]);
            assert!(
                argv.windows(2).any(|w| w == ["--platform", "linux/amd64"]),
                "soft-x86 carrick argv must request linux/amd64: {argv:?}"
            );
            assert!(
                argv.windows(2).any(|w| w == ["--vcpu", "soft"]),
                "soft-x86 carrick argv must select --vcpu soft: {argv:?}"
            );
            let img_pos = argv
                .iter()
                .position(|tok| tok == &suite.image)
                .expect("image token present");
            let vcpu_pos = argv
                .iter()
                .position(|tok| tok == "--vcpu")
                .expect("--vcpu present");
            assert!(
                vcpu_pos < img_pos,
                "--vcpu soft must precede image token: {argv:?}"
            );
        }
    }

    #[test]
    fn soft_a64_argv_wires_rootfs_el1_workdir_merged_env_and_entrypoint() {
        let suite: Suite = toml::from_str(
            r#"
name = "node-app-smoke"
ecosystem = "node"
image = "localhost:5005/carrick-nodejs-conformance@sha256:0000000000000000000000000000000000000000000000000000000000000000"
cmd = ["--runner", "docker", "--suite", "app-smoke"]
verdict = "tap"
tier = "smoke"
weight = "heavy"
timeout_s = 180
workdir = "/opt/work"

[[env]]
key = "SHARED"
val = "suite"

[[env_carrick]]
key = "SHARED"
val = "carrick-wins"
"#,
        )
        .expect("parse suite");
        let rootfs = crate::native::NativeRootfs {
            root: std::path::PathBuf::from("/tmp/exported-root"),
            image_digest: "sha256:deadbeef".into(),
            env: vec![
                "PATH=/opt/nodejs-conformance/bin:/usr/bin".into(),
                "SHARED=image".into(),
                "FROM_IMAGE=1".into(),
            ],
            entrypoint: vec!["/usr/local/bin/nodejs-conformance".into()],
            cmd: vec!["--help".into()],
            workdir: Some("/opt/nodejs-conformance".into()),
            ..Default::default()
        };
        let argv = crate::argv::soft_a64_argv(
            &suite,
            "/bin/carrick",
            &rootfs,
            std::path::Path::new("/tmp/carrick-el1"),
        );
        assert_no_backend_selection(&argv);
        assert_eq!(&argv[0..3], &["/bin/carrick", "debug", "soft-run"]);
        assert!(
            argv.windows(2)
                .any(|w| w == ["--rootfs", "/tmp/exported-root"])
        );
        assert!(
            argv.windows(2)
                .any(|w| w == ["--el1-elf", "/tmp/carrick-el1"])
        );
        assert!(argv.windows(2).any(|w| w == ["--workdir", "/opt/work"]));
        assert!(
            argv.windows(2)
                .any(|w| w == ["--env", "PATH=/opt/nodejs-conformance/bin:/usr/bin"])
        );
        assert!(argv.windows(2).any(|w| w == ["--env", "FROM_IMAGE=1"]));
        assert!(
            argv.windows(2)
                .any(|w| w == ["--env", "SHARED=carrick-wins"])
        );
        assert!(
            !argv
                .iter()
                .any(|tok| tok == "SHARED=image" || tok == "SHARED=suite"),
            "env override must deduplicate earlier keys: {argv:?}"
        );
        let sep = argv
            .iter()
            .position(|tok| tok == "--")
            .expect("argv separator");
        assert_eq!(
            &argv[sep + 1..],
            &[
                "/usr/local/bin/nodejs-conformance",
                "--runner",
                "docker",
                "--suite",
                "app-smoke",
            ]
        );
    }

    #[test]
    fn load_rootfs_map_accepts_valid_and_rejects_invalid_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        std::fs::create_dir(&root).expect("mkdir root");
        let map_path = dir.path().join("map.json");
        let valid = serde_json::json!({
            "localhost:5050/cpython-test@sha256:aaaa": {
                "root": root,
                "image_digest": "sha256:aaaa",
                "env": ["PATH=/usr/local/bin:/usr/bin"],
                "entrypoint": [],
                "cmd": ["python3"],
                "workdir": "/"
            }
        });
        std::fs::write(&map_path, serde_json::to_vec(&valid).expect("json")).expect("write");
        let loaded = crate::native::load_rootfs_map(&map_path).expect("load valid map");
        assert_eq!(loaded.len(), 1);

        let bad_digest = serde_json::json!({
            "localhost:5050/cpython-test@sha256:aaaa": {
                "root": root,
                "image_digest": "not-sha256",
                "env": [],
                "entrypoint": [],
                "cmd": [],
                "workdir": null
            }
        });
        std::fs::write(&map_path, serde_json::to_vec(&bad_digest).expect("json")).expect("write");
        assert!(crate::native::load_rootfs_map(&map_path).is_err());
    }
}

/// Linux oracle execution authority, independent of the Carrick execution lane.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    clap::ValueEnum,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum OracleBackend {
    #[default]
    Docker,
    Native,
}

impl OracleBackend {
    pub fn validate_host(self, lane: &Lane, os: &str, arch: &str) -> Result<(), String> {
        if self == Self::Native
            && (!matches!(lane, Lane::KvmLocal(_)) || os != "linux" || arch != "x86_64")
        {
            return Err("--oracle native requires --lane kvm-local on native x86_64 Linux".into());
        }
        Ok(())
    }

    pub fn cache_path(self) -> &'static str {
        match self {
            Self::Docker => "scripts/conformance/oracle-cache.jsonl",
            Self::Native => "scripts/conformance/oracle-cache.native-amd64.jsonl",
        }
    }
}
