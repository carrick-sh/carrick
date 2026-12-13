//! KVM x86 carrier topology witness: a real guest boots on `/dev/kvm`, so
//! this target runs only in the `kvm` test lane (`just test-kvm`, which
//! requires a read-write `/dev/kvm`), never in the hosted unit shards.
#![cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    feature = "platform-linux"
))]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use camino::Utf8PathBuf;
use carrick_kernel::kernel::container::LaunchContext;
use carrick_runtime::{CarrierRuntime, Runtime};
use carrick_spec::{
    BackendCapabilities, ExecBackendRequest, FsBackendKind, InitialIdentity, NetworkNamespaceSpec,
    PidMode, RunSpec, StdioMode,
};
use wait_timeout::ChildExt;

fn hvpatch_run_spec() -> RunSpec {
    RunSpec {
        arm_ring_first: Default::default(),
        process: carrick_spec::ProcessSpec {
            executable: "/bin/sh".to_string(),
            argv: vec!["/bin/sh".to_string()],
            envp: Vec::new(),
            cwd: Some(Utf8PathBuf::from("/")),
            tty: false,
            stdio: StdioMode::Inherit,
            uid: carrick_abi::NsUid::ROOT,
            gid: carrick_abi::NsGid::ROOT,
            initial_identity: InitialIdentity::Resolved,
            pid: PidMode::Host,
        },
        mounts: carrick_spec::MountSpec {
            rootfs_layers: Vec::new(),
            fs_backend: FsBackendKind::Host,
            mounts: Vec::new(),
        },
        network: carrick_spec::NetworkSpec {
            namespace: NetworkNamespaceSpec::default(),
            extra_hosts: Vec::new(),
            hostname: None,
        },
        resources: carrick_spec::ResourceSpec {
            max_traps: 100,
            debug_state_path: None,
        },
        security: carrick_spec::SecuritySpec {
            seccomp_policy: carrick_spec::SeccompPolicy::ContainerDefault,
            cap_add: Vec::new(),
        },
        platform: BackendCapabilities::current().host_isa,
        exec_backend: ExecBackendRequest::HvPatch,
        vcpu: carrick_spec::VcpuBackendRequest::Hardware,
    }
}

#[test]
fn kvm_guest_keeps_topology_allocated_before_exposure_changes() {
    const CHILD: &str = "CARRICK_KVM_TOPOLOGY_CHILD";
    if std::env::var(CHILD).as_deref() != Ok("1") {
        let current = std::thread::current();
        let name = current.name().expect("named test thread");
        let mut child =
            std::process::Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", name, "--nocapture"])
                .env(CHILD, "1")
                .env("RUST_TEST_THREADS", "1")
                .env("CARRICK_EXPOSED_CPUS", "1")
                .env("CARRICK_RUN_ID", "s1-kvm-runtime-topology")
                .spawn()
                .expect("isolated KVM topology witness");
        let status = child
            .wait_timeout(std::time::Duration::from_secs(30))
            .expect("wait for KVM topology witness")
            .unwrap_or_else(|| {
                let _ = child.kill();
                panic!("KVM topology witness exceeded 30 seconds")
            });
        assert!(status.success(), "KVM topology witness: {status}");
        return;
    }

    let dir = tempfile::tempdir().expect("fixture directory");
    let source = dir.path().join("topology.c");
    let elf = dir.path().join("topology");
    std::fs::write(
        &source,
        "#define _GNU_SOURCE\n#include <sys/syscall.h>\n#include <unistd.h>\nint main(void) { unsigned long mask = 0; if (syscall(SYS_sched_getaffinity, 0, sizeof mask, &mask) < 0) return 80; char out[2] = {mask == 1 ? '1' : '2', '\\n'}; return write(1, out, 2) == 2 ? 0 : 81; }\n",
    )
    .expect("write fixture");
    let compile = std::process::Command::new("cc")
        .args(["-static", "-O2", "-o"])
        .arg(&elf)
        .arg(&source)
        .output()
        .expect("compile static fixture");
    assert!(
        compile.status.success(),
        "fixture compiler: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let carrier = CarrierRuntime::new_explicit().expect("allocate carrier");
    assert_eq!(carrier.guest_cpu_count(), 1);
    // SAFETY: this exact-test child has one libtest worker; the compiler
    // child has exited, and CarrierRuntime allocation starts no threads.
    unsafe { std::env::set_var("CARRICK_EXPOSED_CPUS", "2") };
    let mut spec = hvpatch_run_spec();
    // The guest root is a fresh container root, so the host fixture
    // directory is bind-mounted in; a bare host path exits 127 (#3598).
    spec.mounts.mounts.push(carrick_spec::Mount {
        source: Utf8PathBuf::from_path_buf(dir.path().to_path_buf())
            .expect("UTF-8 fixture directory"),
        target: Utf8PathBuf::from("/fixture"),
        readonly: true,
    });
    spec.process.executable = "/fixture/topology".to_string();
    spec.process.argv = vec![spec.process.executable.clone()];
    spec.process.stdio = StdioMode::Captured;
    spec.process.pid = PidMode::Private;
    let launch =
        LaunchContext::from_process_env().expect("a foreground launch context needs no env");
    let result =
        Runtime::execute_on(&carrier, &spec, launch).expect("run guest through production carrier");
    assert_eq!(result.exit_code, 0, "guest stderr: {:?}", result.stderr);
    assert_eq!(result.stdout, b"1\n");
}

/// Two carriers run one after the other in ONE host process, the first with
/// one exposed CPU and the second with two, and each guest's
/// `sched_getaffinity` reports its own carrier's count (#3635). The count is
/// owned by each carrier's kernel; on a process-global count the second
/// carrier's publication aborts the process (`conflicting guest cpu count
/// published`) or its guest reads the first carrier's count.
#[test]
fn kvm_sequential_carriers_each_expose_their_own_cpu_count() {
    const CHILD: &str = "CARRICK_KVM_SEQUENTIAL_TOPOLOGY_CHILD";
    if std::env::var(CHILD).as_deref() != Ok("1") {
        let current = std::thread::current();
        let name = current.name().expect("named test thread");
        let mut child =
            std::process::Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", name, "--nocapture"])
                .env(CHILD, "1")
                .env("RUST_TEST_THREADS", "1")
                .env("CARRICK_EXPOSED_CPUS", "1")
                .env("CARRICK_RUN_ID", "3635-kvm-sequential-topology")
                .spawn()
                .expect("isolated sequential KVM topology witness");
        let status = child
            .wait_timeout(std::time::Duration::from_secs(120))
            .expect("wait for sequential KVM topology witness")
            .unwrap_or_else(|| {
                let _ = child.kill();
                panic!("sequential KVM topology witness exceeded 120 seconds")
            });
        assert!(
            status.success(),
            "sequential KVM topology witness: {status}"
        );
        return;
    }

    let dir = tempfile::tempdir().expect("fixture directory");
    let elf = compile_affinity_count_fixture(dir.path());
    let run = |carrier: &CarrierRuntime| {
        let mut spec = hvpatch_run_spec();
        spec.mounts.mounts.push(carrick_spec::Mount {
            source: Utf8PathBuf::from_path_buf(dir.path().to_path_buf())
                .expect("UTF-8 fixture directory"),
            target: Utf8PathBuf::from("/fixture"),
            readonly: true,
        });
        spec.process.executable = format!("/fixture/{elf}");
        spec.process.argv = vec![spec.process.executable.clone()];
        spec.process.stdio = StdioMode::Captured;
        spec.process.pid = PidMode::Private;
        let launch =
            LaunchContext::from_process_env().expect("a foreground launch context needs no env");
        let result = Runtime::execute_on(carrier, &spec, launch)
            .expect("run guest through production KVM carrier");
        assert_eq!(result.exit_code, 0, "guest stderr: {:?}", result.stderr);
        String::from_utf8(result.stdout).expect("UTF-8 guest output")
    };

    let first = CarrierRuntime::new_explicit().expect("allocate the one-CPU carrier");
    assert_eq!(first.guest_cpu_count(), 1);
    assert_eq!(
        run(&first),
        "cpus=1 setcpu2=refused\n",
        "the first carrier's guest sees one CPU"
    );
    first.shutdown_wait().expect("retire the first carrier");
    drop(first);

    // SAFETY: this exact-test child has one libtest worker; the compiler
    // child has exited and the first carrier has been shut down.
    unsafe { std::env::set_var("CARRICK_EXPOSED_CPUS", "2") };
    let second = CarrierRuntime::new_explicit().expect("allocate the two-CPU carrier");
    assert_eq!(
        second.guest_cpu_count(),
        2,
        "the witness needs a host with at least two CPUs"
    );
    assert_eq!(
        run(&second),
        "cpus=2 setcpu2=refused\n",
        "the second carrier's guest sees its own two CPUs, not the first carrier's one"
    );
    second.shutdown_wait().expect("retire the second carrier");
}

/// A static guest that prints how many CPUs `sched_getaffinity` allows, and
/// whether `sched_setaffinity` accepts CPU 2, which neither carrier has.
/// (`/sys/devices/system/cpu/online` is not served on the x86 ring yet: its
/// open is a counted ENOSYS there, so the guest reads affinity only.)
fn compile_affinity_count_fixture(dir: &std::path::Path) -> &'static str {
    const NAME: &str = "affinity-count";
    let source = dir.join("affinity-count.c");
    std::fs::write(
        &source,
        "#define _GNU_SOURCE\n#include <stdio.h>\n#include <sys/syscall.h>\n#include <unistd.h>\nint main(void) { unsigned long mask = 0; if (syscall(SYS_sched_getaffinity, 0, sizeof mask, &mask) < 0) return 80; unsigned long cpu2 = 1UL << 2; long set = syscall(SYS_sched_setaffinity, 0, sizeof cpu2, &cpu2); char out[48]; int len = snprintf(out, sizeof out, \"cpus=%d setcpu2=%s\\n\", __builtin_popcountl(mask), set == 0 ? \"ok\" : \"refused\"); return write(1, out, len) == len ? 0 : 81; }\n",
    )
    .expect("write fixture");
    let compile = std::process::Command::new("cc")
        .args(["-static", "-O2", "-o"])
        .arg(dir.join(NAME))
        .arg(&source)
        .output()
        .expect("compile static fixture");
    assert!(
        compile.status.success(),
        "fixture compiler: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    NAME
}

#[path = "support/forward_progress.rs"]
mod forward_progress;

/// #4034 K1/K3 initial site: CPU B completes forwards while CPU A is inside
/// the stdout sink reached by its first dispatch (`write(1)`).
#[test]
fn kvm_initial_sink_admits_peer_forward() {
    forward_progress::initial_sink_admits_peer_forward(
        hvpatch_run_spec(),
        forward_progress::StdoutCrossing::Syscall,
        "4034-kvm-initial-sink",
    );
}

/// #4034 K1/K3 initial site through the host-object write doorbell
/// (`write(dup(1))`).
#[test]
fn kvm_initial_doorbell_sink_admits_peer_forward() {
    forward_progress::initial_sink_admits_peer_forward(
        hvpatch_run_spec(),
        forward_progress::StdoutCrossing::Doorbell,
        "4034-kvm-initial-doorbell-sink",
    );
}

/// #4034 K3 at the native host-file service: a `writev(1)` crosses as a
/// host-file `Write` record, and its sink runs after the dispatcher drops.
#[test]
fn kvm_host_file_writev_sink_admits_peer_forward() {
    forward_progress::initial_sink_admits_peer_forward(
        hvpatch_run_spec(),
        forward_progress::StdoutCrossing::Writev,
        "4034-kvm-host-file-writev-sink",
    );
}
