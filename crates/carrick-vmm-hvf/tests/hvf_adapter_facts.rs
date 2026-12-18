//! Hypervisor.framework facts the HVF cutover rests on (#3956, program #3948
//! layer L7a). Run ONLY through the signed runner:
//! `just test-hvf-adapter-facts` (scripts/test-signed.sh).
//!
//! Each test drives a raw HVF VM, deliberately bypassing Carrick's kick, IRQ
//! and admission adapters, and asserts one fact. A false fact turns its test
//! red; every test also prints `HVF_FACT ...` lines with the raw observations
//! (return codes, exit reasons, registers, timings) so the design note in
//! `docs/design/hvf-adapter-facts-l7a.md` can quote them.
//!
//! - **Owed kick.** `hv_vcpus_exit` sent while the vCPU is outside
//!   `hv_vcpu_run` stays pending: the next run returns `CANCELED` before any
//!   guest instruction retires. It is consumed by that one return, several
//!   kicks coalesce into it, and a kick racing a guest exit is never lost.
//! - **Affinity.** A vCPU's run and destroy are bound to the thread that
//!   created it: from another thread both return `HV_NO_DEVICE`
//!   (`0xfae94006`, "no VM or vCPU was available"). Register get and set are
//!   NOT refused off-thread (m4 round 2), so HVF itself does not stop an
//!   unsynchronised register access; Carrick's types must.
//!   `hv_vcpus_exit` works from any thread. `applevisor::vcpu::Vcpu` is
//!   `!Send` (checked at compile time below).
//! - **Capacity release.** A VM's vCPU capacity is exhausted with a
//!   return code, and the owner thread's `hv_vcpu_destroy` returns it
//!   synchronously: a create right after the destroy succeeds with no wait.
//! - **A waiting guest.** A guest `wfi` with nothing pending does not spin the
//!   host CPU. With the in-kernel GIC HVF parks it inside the run until a
//!   kick; without the GIC HVF traps it to the host.
//!
//! The contract mirrors `trap_engine_hvf.rs`: every test is `#[ignore]`d so a
//! bare `cargo test` never selects it; `HV_DENIED` is a failure, never a skip;
//! each test re-executes this executable for exactly itself in a fresh child
//! (one VM per process) under a watchdog that kills and reaps a run that
//! never returns, without sending a recovery kick that would change the
//! answer being measured.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use applevisor_sys as hv;
use std::ffi::c_void;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const CHILD: &str = "CARRICK_HVF_ADAPTER_FACT_CHILD";
const GPA: u64 = 0x10000;
const SIZE: usize = 0x4000;
const HV_SUCCESS: hv::hv_return_t = 0;
const HV_NO_RESOURCES: hv::hv_return_t = hv::hv_error_t::HV_NO_RESOURCES as hv::hv_return_t;
/// `HV_NO_DEVICE`: "no VM or vCPU was available" (Hypervisor.framework
/// `hv_error.h`, mirrored by applevisor-sys `hv_error_t`).
const HV_NO_DEVICE: hv::hv_return_t = hv::hv_error_t::HV_NO_DEVICE as hv::hv_return_t;
/// EL1h with DAIF masked; translation stays off, so VA == IPA.
const EL1H_DAIF_MASKED: u64 = 0x3c5;
/// Iterations of the counting loop before its `hvc #1`.
const SPIN: u64 = 1 << 20;
/// ESR_EL2.EC for an `hvc` from AArch64, and for a trapped WFI/WFE.
const EC_HVC64: u64 = 0x16;
const EC_WFX: u64 = 0x01;

// AArch64 encodings (Arm ARM, A64 base instructions).
const HVC0: u32 = 0xd400_0002; // hvc #0
const HVC1: u32 = 0xd400_0022; // hvc #1
const HVC2: u32 = 0xd400_0042; // hvc #2
const ADD_X0_1: u32 = 0x9100_0400; // add x0, x0, #1
const CMP_X0_X2: u32 = 0xeb02_001f; // subs xzr, x0, x2
const BNE_BACK_2: u32 = 0x54ff_ffc1; // b.ne .-8
const B_BACK_1: u32 = 0x17ff_ffff; // b .-4
const WFI: u32 = 0xd503_207f; // wfi

/// `hvc #0` at entry (one completed run), then a counting loop from
/// `GPA + 4` that leaves through `hvc #1` once `x0 == x2`.
const COUNT_LOOP: [u32; 6] = [HVC0, ADD_X0_1, CMP_X0_X2, BNE_BACK_2, HVC1, B_BACK_1];
/// `hvc #0` forever: every run returns at once with an HVC exit.
const HVC_LOOP: [u32; 2] = [HVC0, B_BACK_1];
/// `wfi`, then `hvc #2` if the wait ever completes.
const WFI_THEN_HVC: [u32; 3] = [WFI, HVC2, B_BACK_1];

// `applevisor::vcpu::Vcpu` must stay `!Send`: the vCPU is thread-bound, so a
// wrapper that let it cross threads would compile into a refused HVF call.
// If the type ever became `Send`, both impls below would apply and this
// constant would fail to compile (ambiguous impl).
#[allow(dead_code)]
trait AmbiguousIfSend<A> {
    fn some_item() {}
}
impl<T: ?Sized> AmbiguousIfSend<()> for T {}
impl<T: ?Sized + Send> AmbiguousIfSend<u8> for T {}
const _: fn() = || {
    let _ = <applevisor::vcpu::Vcpu as AmbiguousIfSend<_>>::some_item;
};

/// Run `body` in a fresh child process (one VM per process), bounded by
/// `limit`. A child that outlives the bound is killed and reaped, and the
/// fact fails: a run that never returns is itself the observation.
fn isolated(name: &str, limit: Duration, body: fn()) {
    if std::env::var_os(CHILD).is_some() {
        // Register the provider so `dtrace -n 'carrick*:::vcpu-kick'` can
        // watch a fact child, as it can any carrick process.
        carrick_vmm_hvf::probes::register_dtrace_probes()
            .expect("register the carrick USDT provider");
        body();
        return;
    }
    let mut child = Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--ignored",
            "--exact",
            name,
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn the signed fact child");
    let pid = i32::try_from(child.id()).expect("child pid");
    let mut stdout = child.stdout.take().expect("child stdout");
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = std::io::Read::read_to_string(&mut stdout, &mut text);
        text
    });
    let (done_tx, done_rx) = mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let _ = done_tx.send(child.wait());
    });
    let (status, timed_out) = match done_rx.recv_timeout(limit) {
        Ok(status) => (status.expect("wait for the fact child"), false),
        Err(_) => {
            // SAFETY: our own unreaped child; its pid cannot be reused yet.
            let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
            let status = done_rx
                .recv_timeout(Duration::from_secs(10))
                .unwrap_or_else(|error| panic!("reap after SIGKILL rc={rc}: {error}"))
                .expect("wait for the killed fact child");
            (status, true)
        }
    };
    waiter.join().expect("waiter");
    let output = reader.join().expect("reader");
    print!("{output}");
    assert!(
        !timed_out,
        "HVF_FACT TIMEOUT test={name} limit={limit:?}: a bounded run never returned"
    );
    assert!(status.success(), "{name}: fact child failed ({status})");
    assert!(
        output.contains("test result: ok. 1 passed"),
        "{name}: the child did not report exactly one passed test"
    );
}

/// One process's VM with one page of guest code at `GPA`.
struct RawVm {
    memory: *mut c_void,
}

impl RawVm {
    /// Create the VM (with an in-kernel GICv3 when `gic`), and map `code`.
    ///
    /// # Safety
    /// One VM per process: call once, from a fresh fact child.
    unsafe fn new(code: &[u32], gic: bool) -> Self {
        unsafe {
            let rc = hv::hv_vm_create(std::ptr::null_mut());
            assert_eq!(
                rc, HV_SUCCESS,
                "hv_vm_create rc={rc:#x} (HV_DENIED 0xfae94007 means this executable is \
                 unsigned: run it through scripts/test-signed.sh; never a skip)"
            );
            if gic {
                let config = hv::hv_gic_config_create();
                assert!(!config.is_null(), "hv_gic_config_create");
                assert_eq!(
                    hv::hv_gic_config_set_distributor_base(
                        config,
                        carrick_mem::memory::LINUX_GIC_DISTRIBUTOR_BASE
                    ),
                    HV_SUCCESS
                );
                assert_eq!(
                    hv::hv_gic_config_set_redistributor_base(
                        config,
                        carrick_mem::memory::LINUX_GIC_REDISTRIBUTOR_BASE
                    ),
                    HV_SUCCESS
                );
                let rc = hv::hv_gic_create(config);
                hv::os_release(config);
                assert_eq!(rc, HV_SUCCESS, "hv_gic_create rc={rc:#x}");
            }
            let memory = libc::mmap(
                std::ptr::null_mut(),
                SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_ANON | libc::MAP_PRIVATE,
                -1,
                0,
            );
            assert_ne!(memory, libc::MAP_FAILED);
            for (index, word) in code.iter().enumerate() {
                memory.cast::<u32>().add(index).write(*word);
            }
            assert_eq!(
                hv::hv_vm_map(
                    memory,
                    GPA,
                    SIZE,
                    hv::HV_MEMORY_READ | hv::HV_MEMORY_WRITE | hv::HV_MEMORY_EXEC,
                ),
                HV_SUCCESS
            );
            Self { memory }
        }
    }

    /// # Safety
    /// Every vCPU of this VM is already destroyed on its owner thread.
    unsafe fn destroy(self) {
        unsafe {
            assert_eq!(hv::hv_vm_unmap(GPA, SIZE), HV_SUCCESS);
            assert_eq!(libc::munmap(self.memory, SIZE), 0);
            assert_eq!(hv::hv_vm_destroy(), HV_SUCCESS);
        }
    }
}

/// A vCPU on the calling (owner) thread, parked at `GPA` in EL1h.
struct Cpu {
    id: hv::hv_vcpu_t,
    exit: *const hv::hv_vcpu_exit_t,
}

/// What one `hv_vcpu_run` returned, read on the owner thread.
#[derive(Debug, Clone, Copy)]
struct Stop {
    reason: hv::hv_exit_reason_t,
    ec: u64,
    imm: u64,
    pc: u64,
    x0: u64,
    elapsed: Duration,
}

impl Cpu {
    fn create() -> Self {
        let mut id = 0;
        let mut exit = std::ptr::null();
        // SAFETY: out-pointers are valid; the VM exists in this process.
        let rc = unsafe { hv::hv_vcpu_create(&mut id, &mut exit, std::ptr::null_mut()) };
        assert_eq!(rc, HV_SUCCESS, "hv_vcpu_create rc={rc:#x}");
        let cpu = Self { id, exit };
        cpu.set(hv::hv_reg_t::PC, GPA);
        cpu.set(hv::hv_reg_t::CPSR, EL1H_DAIF_MASKED);
        cpu.set(hv::hv_reg_t::X0, 0);
        cpu
    }

    fn set(&self, reg: hv::hv_reg_t, value: u64) {
        // SAFETY: owner-thread register write of a live vCPU.
        let rc = unsafe { hv::hv_vcpu_set_reg(self.id, reg, value) };
        assert_eq!(rc, HV_SUCCESS, "hv_vcpu_set_reg({reg:?}) rc={rc:#x}");
    }

    fn get(&self, reg: hv::hv_reg_t) -> u64 {
        let mut value = 0;
        // SAFETY: owner-thread register read of a live vCPU.
        let rc = unsafe { hv::hv_vcpu_get_reg(self.id, reg, &mut value) };
        assert_eq!(rc, HV_SUCCESS, "hv_vcpu_get_reg({reg:?}) rc={rc:#x}");
        value
    }

    fn run(&self) -> Stop {
        let start = Instant::now();
        // SAFETY: owner-thread run of a live vCPU.
        let rc = unsafe { hv::hv_vcpu_run(self.id) };
        let elapsed = start.elapsed();
        assert_eq!(rc, HV_SUCCESS, "hv_vcpu_run rc={rc:#x}");
        // SAFETY: HVF owns `exit` for the vCPU's lifetime and fills it on return.
        let exit = unsafe { *self.exit };
        Stop {
            reason: exit.reason,
            ec: exit.exception.syndrome >> 26,
            imm: exit.exception.syndrome & 0xffff,
            pc: self.get(hv::hv_reg_t::PC),
            x0: self.get(hv::hv_reg_t::X0),
            elapsed,
        }
    }

    fn destroy(self) {
        // SAFETY: owner-thread destroy; no run is in flight.
        let rc = unsafe { hv::hv_vcpu_destroy(self.id) };
        assert_eq!(rc, HV_SUCCESS, "hv_vcpu_destroy rc={rc:#x}");
    }
}

/// Kick through `hv_vcpus_exit` and record it on Carrick's `vcpu-kick` USDT
/// probe, exactly as `VcpuKickHandle::kick` does. That call site is also what
/// links the `carrick` provider (`__dof_carrick`) into this executable, which
/// test-signed's identity check requires of every signed test binary.
fn kick(id: hv::hv_vcpu_t) -> hv::hv_return_t {
    // SAFETY: `hv_vcpus_exit` reads one id; a stale id is HV_BAD_ARGUMENT.
    let rc = unsafe { hv::hv_vcpus_exit(&id, 1) };
    carrick_vmm_hvf::probes::vcpu_kick(id, 1, rc);
    rc
}

/// Kick from a different thread and wait for the call to return, so the kick
/// is complete before the caller continues.
fn kick_from_another_thread(id: hv::hv_vcpu_t) -> hv::hv_return_t {
    std::thread::spawn(move || kick(id))
        .join()
        .expect("kicker thread")
}

fn assert_hvc(stop: Stop, imm: u64, what: &str) {
    assert_eq!(
        stop.reason,
        hv::hv_exit_reason_t::EXCEPTION,
        "{what}: {stop:?}"
    );
    assert_eq!(stop.ec, EC_HVC64, "{what}: {stop:?}");
    assert_eq!(stop.imm, imm, "{what}: {stop:?}");
}

fn thread_cpu_ns() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid out-pointer; CLOCK_THREAD_CPUTIME_ID is the caller's thread.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut now) };
    assert_eq!(rc, 0);
    u64::try_from(now.tv_sec).unwrap() * 1_000_000_000 + u64::try_from(now.tv_nsec).unwrap()
}

/// `kicks` kicks while the vCPU is outside `hv_vcpu_run`, from the owner
/// thread or another one. The next run must return CANCELED at the PC the
/// host set, with the counter untouched; the run after it must reach the
/// loop's `hvc #1` with the full count, so the kicks were owed exactly once.
fn owed_kick(kicks: usize, from_owner: bool) {
    // SAFETY: fresh fact child, one VM, one owner-thread vCPU.
    let vm = unsafe { RawVm::new(&COUNT_LOOP, false) };
    let cpu = Cpu::create();
    cpu.set(hv::hv_reg_t::X2, SPIN);
    let first = cpu.run();
    println!(
        "HVF_FACT hvc_exit pc_after_hvc={:#x} hvc_at={GPA:#x} {first:?}",
        first.pc
    );
    assert_hvc(first, 0, "the entry hvc completes one run");
    cpu.set(hv::hv_reg_t::PC, GPA + 4);
    for _ in 0..kicks {
        let rc = if from_owner {
            kick(cpu.id)
        } else {
            kick_from_another_thread(cpu.id)
        };
        assert_eq!(rc, HV_SUCCESS, "hv_vcpus_exit outside the run");
    }
    let owed = cpu.run();
    println!("HVF_FACT owed_kick kicks={kicks} from_owner={from_owner} next_run={owed:?}");
    assert_eq!(
        owed.reason,
        hv::hv_exit_reason_t::CANCELED,
        "a kick sent while the vCPU was outside hv_vcpu_run was lost: {owed:?}"
    );
    assert_eq!(owed.x0, 0, "the owed exit retired guest instructions first");
    assert_eq!(owed.pc, GPA + 4, "the owed exit moved the PC");
    let after = cpu.run();
    println!(
        "HVF_FACT owed_kick_consumed kicks={kicks} from_owner={from_owner} run_after={after:?}"
    );
    assert_hvc(after, 1, "the owed kick is consumed by one return");
    assert_eq!(
        after.x0, SPIN,
        "the run after the owed exit ran the whole loop"
    );
    cpu.destroy();
    // SAFETY: the only vCPU was destroyed on this thread.
    unsafe { vm.destroy() };
}

#[test]
#[ignore = "requires signed HVF execution through just test-hvf-adapter-facts"]
fn hvf_fact_kick_outside_run_is_owed_to_the_next_run() {
    isolated(
        "hvf_fact_kick_outside_run_is_owed_to_the_next_run",
        Duration::from_secs(10),
        || owed_kick(1, false),
    );
}

#[test]
#[ignore = "requires signed HVF execution through just test-hvf-adapter-facts"]
fn hvf_fact_owed_kicks_coalesce_into_one_exit() {
    isolated(
        "hvf_fact_owed_kicks_coalesce_into_one_exit",
        Duration::from_secs(10),
        || owed_kick(3, false),
    );
}

#[test]
#[ignore = "requires signed HVF execution through just test-hvf-adapter-facts"]
fn hvf_fact_owner_thread_self_kick_is_owed() {
    isolated(
        "hvf_fact_owner_thread_self_kick_is_owed",
        Duration::from_secs(10),
        || owed_kick(1, true),
    );
}

/// A guest that exits on every instruction pair, and a kicker that sends one
/// kick at a time and waits (bounded) for the CANCELED it owes. Kicks land in
/// the run, at the HVC exit and between runs; none may be lost, and each is
/// answered by exactly one CANCELED.
#[test]
#[ignore = "requires signed HVF execution through just test-hvf-adapter-facts"]
fn hvf_fact_kicks_racing_guest_exits_are_never_lost() {
    isolated(
        "hvf_fact_kicks_racing_guest_exits_are_never_lost",
        Duration::from_secs(60),
        || {
            const KICKS: u64 = 2000;
            // SAFETY: fresh fact child, one VM, one owner-thread vCPU.
            let vm = unsafe { RawVm::new(&HVC_LOOP, false) };
            let cpu = Cpu::create();
            let id = cpu.id;
            let stop = Arc::new(AtomicBool::new(false));
            let kicker_stop = Arc::clone(&stop);
            let (canceled_tx, canceled_rx) = mpsc::channel::<()>();
            let kicker = std::thread::spawn(move || {
                let mut issued = 0_u64;
                let mut lost = 0_u64;
                let mut worst = Duration::ZERO;
                for _ in 0..KICKS {
                    issued += 1;
                    let sent = Instant::now();
                    assert_eq!(kick(id), HV_SUCCESS);
                    match canceled_rx.recv_timeout(Duration::from_millis(500)) {
                        Ok(()) => worst = worst.max(sent.elapsed()),
                        Err(_) => {
                            lost += 1;
                            break;
                        }
                    }
                }
                kicker_stop.store(true, Ordering::SeqCst);
                assert_eq!(kick(id), HV_SUCCESS, "the closing kick");
                (issued, lost, worst)
            });
            let (mut canceled, mut hvc) = (0_u64, 0_u64);
            loop {
                let stop_seen = cpu.run();
                match stop_seen.reason {
                    hv::hv_exit_reason_t::CANCELED => {
                        canceled += 1;
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let _ = canceled_tx.send(());
                    }
                    hv::hv_exit_reason_t::EXCEPTION => {
                        assert_hvc(stop_seen, 0, "the loop's hvc");
                        hvc += 1;
                        cpu.set(hv::hv_reg_t::PC, GPA);
                    }
                    other => panic!("unexpected exit {other:?}: {stop_seen:?}"),
                }
            }
            let (issued, lost, worst) = kicker.join().expect("kicker");
            println!(
                "HVF_FACT racing_kicks issued={issued} lost={lost} canceled={canceled} \
                 hvc_exits={hvc} worst_kick_to_cancel={worst:?}"
            );
            assert_eq!(lost, 0, "a kick racing guest exits was lost");
            // One CANCELED per acknowledged kick, plus the closing kick's.
            assert_eq!(canceled, issued + 1, "a kick was answered more than once");
            cpu.destroy();
            // SAFETY: the only vCPU was destroyed on this thread.
            unsafe { vm.destroy() };
        },
    );
}

/// The affinity contract HVF enforces, as observed on m4 (round 2): a
/// foreign thread's `hv_vcpu_run` and `hv_vcpu_destroy` return
/// `HV_NO_DEVICE`, while its `hv_vcpu_get_reg` and `hv_vcpu_set_reg` succeed
/// and `hv_vcpus_exit` works. Red if HVF starts refusing register access,
/// starts accepting a foreign run or destroy, or refuses a foreign kick.
#[test]
#[ignore = "requires signed HVF execution through just test-hvf-adapter-facts"]
fn hvf_fact_vcpu_run_and_destroy_are_thread_bound_but_registers_are_not() {
    isolated(
        "hvf_fact_vcpu_run_and_destroy_are_thread_bound_but_registers_are_not",
        Duration::from_secs(10),
        || {
            // SAFETY: fresh fact child, one VM, one owner-thread vCPU.
            let vm = unsafe { RawVm::new(&HVC_LOOP, false) };
            let cpu = Cpu::create();
            cpu.set(hv::hv_reg_t::X0, 0x5a5a);
            let id = cpu.id;
            let foreign = std::thread::spawn(move || {
                let mut value = 0_u64;
                // SAFETY: each call names a live vCPU this thread does not
                // own; which ones HVF refuses is the fact under test. The
                // vCPU is stopped, so the register calls race nothing here.
                unsafe {
                    let get = hv::hv_vcpu_get_reg(id, hv::hv_reg_t::X0, &mut value);
                    let set = hv::hv_vcpu_set_reg(id, hv::hv_reg_t::X0, 7);
                    let run = hv::hv_vcpu_run(id);
                    let destroy = hv::hv_vcpu_destroy(id);
                    let exit = hv::hv_vcpus_exit(&id, 1);
                    (get, value, set, run, destroy, exit)
                }
            })
            .join()
            .expect("foreign thread");
            let (get, read, set, run, destroy, exit) = foreign;
            let owner_x0 = cpu.get(hv::hv_reg_t::X0);
            println!(
                "HVF_FACT foreign_thread get_reg={get:#x} read_x0={read:#x} set_reg={set:#x} \
                 owner_x0_after_foreign_set={owner_x0:#x} run={run:#x} destroy={destroy:#x} \
                 vcpus_exit={exit:#x}"
            );
            assert_eq!(get, HV_SUCCESS, "HVF now refuses a foreign register read");
            assert_eq!(
                read, 0x5a5a,
                "the foreign read did not see the owner's register value"
            );
            assert_eq!(set, HV_SUCCESS, "HVF now refuses a foreign register write");
            assert_eq!(
                owner_x0, 7,
                "the foreign register write did not reach the owner's vCPU"
            );
            assert_eq!(run, HV_NO_DEVICE, "a foreign hv_vcpu_run was not refused");
            assert_eq!(
                destroy, HV_NO_DEVICE,
                "a foreign hv_vcpu_destroy was not refused"
            );
            assert_eq!(exit, HV_SUCCESS, "hv_vcpus_exit must work from any thread");
            // The foreign kick is owed to the owner's next run, and the
            // refused destroy left the vCPU whole for its owner.
            let owed = cpu.run();
            println!("HVF_FACT foreign_thread owner_next_run={owed:?}");
            assert_eq!(owed.reason, hv::hv_exit_reason_t::CANCELED);
            cpu.destroy();
            // SAFETY: the only vCPU was destroyed on this thread.
            unsafe { vm.destroy() };
        },
    );
}

/// Exhaust one VM's vCPU capacity, then free one slot with its owner's
/// `hv_vcpu_destroy`: a create right after the destroy must succeed.
#[test]
#[ignore = "requires signed HVF execution through just test-hvf-adapter-facts"]
fn hvf_fact_vcpu_capacity_returns_when_its_owner_destroys_it() {
    isolated(
        "hvf_fact_vcpu_capacity_returns_when_its_owner_destroys_it",
        Duration::from_secs(30),
        || {
            let mut max = 0_u32;
            // SAFETY: valid out-pointer.
            assert_eq!(
                unsafe { hv::hv_vm_get_max_vcpu_count(&mut max) },
                HV_SUCCESS
            );
            // SAFETY: fresh fact child, one VM.
            let vm = unsafe { RawVm::new(&HVC_LOOP, false) };
            // Each holder creates a vCPU on its own thread, reports the rc,
            // then waits for a release order and destroys it on that thread.
            let spawn_holder = || {
                let (rc_tx, rc_rx) = mpsc::channel();
                let (release_tx, release_rx) = mpsc::channel::<()>();
                let join = std::thread::spawn(move || {
                    let mut id = 0;
                    let mut exit = std::ptr::null();
                    // SAFETY: out-pointers valid; the VM exists.
                    let rc =
                        unsafe { hv::hv_vcpu_create(&mut id, &mut exit, std::ptr::null_mut()) };
                    rc_tx.send(rc).expect("report create rc");
                    if rc != HV_SUCCESS {
                        return None;
                    }
                    release_rx.recv().expect("release order");
                    // SAFETY: owner-thread destroy of the vCPU created above.
                    Some(unsafe { hv::hv_vcpu_destroy(id) })
                });
                let rc = rc_rx.recv().expect("create rc");
                (rc, release_tx, join)
            };
            let mut holders = Vec::new();
            let mut refused = None;
            for _ in 0..=max {
                let (rc, release, join) = spawn_holder();
                if rc == HV_SUCCESS {
                    holders.push((release, join));
                } else {
                    assert!(join.join().expect("refused holder").is_none());
                    refused = Some(rc);
                    break;
                }
            }
            println!(
                "HVF_FACT vcpu_capacity max_vcpu_count={max} created={} refused_rc={refused:#x?}",
                holders.len()
            );
            let refused = refused.expect("vCPU creation never refused past the reported max");
            assert_eq!(
                holders.len(),
                usize::try_from(max).unwrap(),
                "the VM refused vCPU creation before its reported maximum"
            );
            assert_eq!(
                refused, HV_NO_RESOURCES,
                "vCPU creation past the maximum was not refused with HV_NO_RESOURCES"
            );
            let (release, join) = holders.remove(0);
            release.send(()).expect("release the first holder");
            let destroyed = join.join().expect("first holder").expect("created");
            assert_eq!(destroyed, HV_SUCCESS, "owner-thread hv_vcpu_destroy");
            // No wait, no retry: capacity must already be back.
            let (after, release_after, join_after) = spawn_holder();
            println!(
                "HVF_FACT vcpu_capacity refused_rc={refused:#x} after_owner_destroy_rc={after:#x} \
                 no_resources={}",
                refused == HV_NO_RESOURCES
            );
            assert_eq!(
                after, HV_SUCCESS,
                "capacity did not return with hv_vcpu_destroy"
            );
            release_after.send(()).expect("release the replacement");
            assert_eq!(join_after.join().expect("replacement"), Some(HV_SUCCESS));
            for (release, join) in holders {
                release.send(()).expect("release holder");
                assert_eq!(join.join().expect("holder"), Some(HV_SUCCESS));
            }
            // SAFETY: every vCPU was destroyed on its own thread.
            unsafe { vm.destroy() };
        },
    );
}

/// A guest `wfi` with nothing pending, with or without the in-kernel GIC.
/// Asserts how HVF handles it (observed on m4 rounds 2 and 3): with the GIC
/// it parks inside the run until a kick ends the run, without the GIC it
/// traps to the host at once. Either way the host CPU is not spun.
fn wfi_wait(gic: bool) {
    const HOLD: Duration = Duration::from_millis(300);
    // SAFETY: fresh fact child, one VM, one owner-thread vCPU.
    let vm = unsafe { RawVm::new(&WFI_THEN_HVC, gic) };
    let cpu = Cpu::create();
    let id = cpu.id;
    let kicker = std::thread::spawn(move || {
        std::thread::sleep(HOLD);
        kick(id)
    });
    let cpu_before = thread_cpu_ns();
    let stop = cpu.run();
    let cpu_ns = thread_cpu_ns() - cpu_before;
    let kick_rc = kicker.join().expect("kicker");
    let class = match (stop.reason, stop.ec) {
        (hv::hv_exit_reason_t::EXCEPTION, EC_WFX) => "traps-to-host",
        (hv::hv_exit_reason_t::EXCEPTION, EC_HVC64) => "completes-in-guest",
        (hv::hv_exit_reason_t::CANCELED, _) => "parks-until-kick",
        _ => "other",
    };
    println!(
        "HVF_FACT wfi gic={gic} class={class} run_elapsed={:?} thread_cpu_ns={cpu_ns} \
         kick_rc={kick_rc:#x} {stop:?}",
        stop.elapsed
    );
    let expected = if gic {
        "parks-until-kick"
    } else {
        "traps-to-host"
    };
    assert_eq!(class, expected, "gic={gic}: unexpected wfi exit {stop:?}");
    if gic {
        // Parked until the kick: the run lasted about HOLD, not less.
        assert!(
            stop.elapsed >= HOLD / 2,
            "the parked wfi ended before the kick: {stop:?}"
        );
    }
    // Whatever HVF does with the WFI, it must not burn the host CPU: a
    // waiting guest's capacity is released to the host while it waits.
    let elapsed_ns = u64::try_from(stop.elapsed.as_nanos()).unwrap();
    assert!(
        cpu_ns <= elapsed_ns / 4 + 5_000_000,
        "the waiting guest spun the host CPU: {cpu_ns} ns of {elapsed_ns} ns"
    );
    cpu.destroy();
    // SAFETY: the only vCPU was destroyed on this thread.
    unsafe { vm.destroy() };
}

#[test]
#[ignore = "requires signed HVF execution through just test-hvf-adapter-facts"]
fn hvf_fact_guest_wfi_does_not_spin_the_host_without_gic() {
    isolated(
        "hvf_fact_guest_wfi_does_not_spin_the_host_without_gic",
        Duration::from_secs(10),
        || wfi_wait(false),
    );
}

#[test]
#[ignore = "requires signed HVF execution through just test-hvf-adapter-facts"]
fn hvf_fact_guest_wfi_does_not_spin_the_host_with_gic() {
    isolated(
        "hvf_fact_guest_wfi_does_not_spin_the_host_with_gic",
        Duration::from_secs(10),
        || wfi_wait(true),
    );
}
