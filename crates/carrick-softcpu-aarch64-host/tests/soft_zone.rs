//! The soft AArch64 carrier's in-guest zone (#2645 slice B): the carrier
//! enables the zone for its lifetime, registers its root executor, occupies
//! and publishes its vCPU slot and BINDs the root's address space, so the
//! production EL1 image (`CARRICK_A64_ELF`) serves private futex waits in the
//! ring and parks its idle vCPU until the virtual timer or a kick.
//!
//! Slice C admits the root itself: the carrier binds the kernel's births to
//! the zone's issuers and publishes the root's own namespace PID, so EL1
//! admits a root process owner on the first call, serves its process calls
//! (`set_tid_address`, `prlimit64`, `exit_group`) in the ring, and ends the
//! run through the native root-exit crossing.
//!
//! The guests are raw A64 words in a static ELF, run on the native arm64
//! [`HostBlockRunner`] through the production soft entry
//! (`common::run_pool`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use carrick_hal::GuestVmBackend as _;
use carrick_softcpu_aarch64_host::{
    HostBlockRunner, SoftProcessRun, SoftSingleProcessConfig, sample_el1_served,
};

const CODE_VA: u64 = 0x0040_0000;
const DATA_VA: u64 = 0x0040_1000;

/// The futex word (32 bits, initially 0).
const WORD_OFFSET: u64 = 0x00;
/// A relative `struct timespec` for the timed wait.
const TIMEOUT_OFFSET: u64 = 0x10;

const NR_FUTEX: u16 = 98;
const NR_EXIT_GROUP: u16 = 94;
const NR_SET_TID_ADDRESS: u16 = 96;
const NR_GETTID: u16 = 178;
const NR_PRLIMIT64: u16 = 261;
const NR_RT_SIGACTION: u16 = 134;
const NR_RT_SIGRETURN: u16 = 139;
const NR_KILL: u16 = 129;
const NR_GETPID: u16 = 172;
/// `SA_RESTORER`: the handler returns through `sa_restorer`.
const SA_RESTORER: u64 = 0x0400_0000;
/// Where the caught handler stores the signal number it was given.
const CAUGHT_OFFSET: u64 = 0xe0;
const RLIMIT_STACK: u16 = 3;
const SIGUSR1: u16 = 10;
const SIG_IGN: u64 = 1;
const LINUX_EFAULT: i32 = 14;
const LINUX_EINVAL: i32 = 22;
/// The root's `clear_child_tid` word.
const CLEAR_TID_OFFSET: u64 = 0x20;
/// A `struct rlimit` the ring copies the old limit out to.
const RLIMIT_OFFSET: u64 = 0x40;
/// A `struct sigaction` naming a caught handler.
const SIGACTION_OFFSET: u64 = 0x80;
/// A `struct sigaction` ignoring the signal.
const IGNORE_OFFSET: u64 = 0xa0;
/// A `struct sigaction` the ring copies the old action out to.
const OLD_SIGACTION_OFFSET: u64 = 0xc0;
const FUTEX_WAIT_PRIVATE: u16 = 128;
const LINUX_ETIMEDOUT: i32 = 110;

/// The timed wait's relative timeout: long against the soft EL1's idle path
/// on a cold translation cache, so the vCPU parks before it expires.
const TIMED_WAIT: Duration = Duration::from_secs(1);
/// A wait the witness ends with a wake, never its timeout.
const LONG_WAIT: Duration = Duration::from_secs(60);
/// How long a host thread waits for the guest's vCPU to park.
const PARK_DEADLINE: Duration = Duration::from_secs(120);

const A64_SVC_0: u32 = 0xd400_0001;
const A64_NOP: u32 = 0xd503_201f;

/// C6.2.226 MOVZ (64-bit): `movz xd, #imm16, lsl #(16 * hw)`.
const fn movz(rd: u32, imm16: u16, hw: u32) -> u32 {
    0xd280_0000 | (hw << 21) | ((imm16 as u32) << 5) | rd
}

/// C6.2.225 MOVK (64-bit): `movk xd, #imm16, lsl #(16 * hw)`.
const fn movk(rd: u32, imm16: u16, hw: u32) -> u32 {
    0xf280_0000 | (hw << 21) | ((imm16 as u32) << 5) | rd
}

/// `mov xd, #value` for a value below 2^32.
fn mov32(rd: u32, value: u64) -> [u32; 2] {
    assert!(value >> 32 == 0);
    [movz(rd, value as u16, 0), movk(rd, (value >> 16) as u16, 1)]
}

/// C6.2.231 NEG (shifted register): `neg xd, xm` (`sub xd, xzr, xm`).
const fn neg(rd: u32, rm: u32) -> u32 {
    0xcb00_0000 | (rm << 16) | (31 << 5) | rd
}

/// C6.2.205 MOV (register): `mov xd, xm` (`orr xd, xzr, xm`).
const fn mov(rd: u32, rm: u32) -> u32 {
    0xaa00_0000 | (rm << 16) | (31 << 5) | rd
}

/// C6.2.240 ORR (shifted register): `orr xd, xn, xm`.
const fn orr(rd: u32, rn: u32, rm: u32) -> u32 {
    0xaa00_0000 | (rm << 16) | (rn << 5) | rd
}

/// C6.2.4 ADD (shifted register): `add xd, xn, xm`.
const fn add(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8b00_0000 | (rm << 16) | (rn << 5) | rd
}

/// C6.2.308 SUB (shifted register): `sub xd, xn, xm`.
const fn sub(rd: u32, rn: u32, rm: u32) -> u32 {
    0xcb00_0000 | (rm << 16) | (rn << 5) | rd
}

/// C6.2.2 ADD (immediate): `add xd, xn, #imm12`.
const fn add_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
    0x9100_0000 | (imm12 << 10) | (rn << 5) | rd
}

/// C6.2.306 SUB (immediate): `sub xd, xn, #imm12`.
const fn sub_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
    0xd100_0000 | (imm12 << 10) | (rn << 5) | rd
}

/// C6.2.200 LSR (immediate): `lsr xd, xn, #shift` (`ubfm xd, xn, #shift, #63`).
const fn lsr(rd: u32, rn: u32, shift: u32) -> u32 {
    0xd340_fc00 | (shift << 16) | (rn << 5) | rd
}

/// C6.2.170 LDR (immediate, unsigned offset): `ldr xt, [xn, #offset]`.
const fn ldr(rt: u32, rn: u32, offset: u32) -> u32 {
    0xf940_0000 | ((offset / 8) << 10) | (rn << 5) | rt
}

/// C6.2.333 STR (immediate, unsigned offset): `str xt, [xn, #offset]`.
const fn str_imm(rt: u32, rn: u32, offset: u32) -> u32 {
    0xf900_0000 | ((offset / 8) << 10) | (rn << 5) | rt
}

/// C6.2.254 RET: `ret` (to x30).
const A64_RET: u32 = 0xd65f_03c0;

/// A static ELF: one page of code at [`CODE_VA`], one RW page at [`DATA_VA`].
fn build_elf(code_words: &[u32], data_init: &[(u64, &[u8])]) -> Vec<u8> {
    let mut elf = vec![0u8; 0x3000];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&CODE_VA.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    let phdr = |buf: &mut [u8], base: usize, flags: u32, offset: u64, vaddr: u64| {
        buf[base..base + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&offset.to_le_bytes());
        buf[base + 16..base + 24].copy_from_slice(&vaddr.to_le_bytes());
        buf[base + 24..base + 32].copy_from_slice(&vaddr.to_le_bytes());
        buf[base + 32..base + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[base + 40..base + 48].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[base + 48..base + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };
    phdr(&mut elf, 64, 5, 0x1000, CODE_VA); // PF_R | PF_X
    phdr(&mut elf, 120, 6, 0x2000, DATA_VA); // PF_R | PF_W
    assert!(code_words.len() <= 0x1000 / 4);
    for i in 0..0x1000 / 4 {
        let at = 0x1000 + i * 4;
        let word = code_words.get(i).copied().unwrap_or(A64_NOP);
        elf[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    for &(offset, bytes) in data_init {
        let at = 0x2000 + offset as usize;
        elf[at..at + bytes.len()].copy_from_slice(bytes);
    }
    elf
}

fn timespec(duration: Duration) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&duration.as_secs().to_le_bytes());
    bytes[8..].copy_from_slice(&u64::from(duration.subsec_nanos()).to_le_bytes());
    bytes
}

static SOFT_CARRIER_TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock_soft_carrier_test() -> std::sync::MutexGuard<'static, ()> {
    SOFT_CARRIER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn production_el1() -> Vec<u8> {
    std::fs::read(std::env::var_os("CARRICK_A64_ELF").expect("set CARRICK_A64_ELF"))
        .expect("read the production EL1 ELF")
}

/// The zone's scheduler counters of a run's carrier, read through its EL1
/// region after the run.
fn zone_counters(run: &SoftProcessRun<HostBlockRunner>) -> (u64, u64, u64) {
    use carrick_el1_abi::{EL1_REGION_BASE, EL1_REGION_SIZE, EL1_ZONE_OFFSET, ZoneTables};
    let region = run
        .engine
        .backend()
        .host_ptr(EL1_REGION_BASE, EL1_REGION_SIZE as usize)
        .expect("the carrier's EL1 region stays mapped with its engine");
    // SAFETY: the engine keeps its EL1 region mapped; the zone tables are an
    // aligned ABI record inside it, made of atomics.
    let zone = unsafe { &*(region.add(EL1_ZONE_OFFSET as usize).cast::<ZoneTables>()) };
    let read = |counter: &std::sync::atomic::AtomicU64| counter.load(Ordering::Acquire);
    (
        read(&zone.counters.el1_wfi_entries),
        read(&zone.counters.el1_idle_entries),
        read(&zone.counters.el1_idle_exits),
    )
}

/// What a host thread does once the guest's only thread is parked in the
/// zone and its vCPU waits in WFI.
type WhileParked = Box<dyn FnOnce() + Send>;

/// Run `elf` on the production soft entry, timing the run from its first
/// guest instruction. With `while_parked`, a second live thread, on the
/// host, runs it once the vCPU first parks in WFI.
fn run(
    elf: &[u8],
    path: &str,
    while_parked: Option<WhileParked>,
) -> (SoftProcessRun<HostBlockRunner>, Duration) {
    run_in(elf, path, None, while_parked)
}

/// [`run`] over `rootfs` as the guest's root directory.
fn run_in(
    elf: &[u8],
    path: &str,
    rootfs: Option<&std::path::Path>,
    while_parked: Option<WhileParked>,
) -> (SoftProcessRun<HostBlockRunner>, Duration) {
    let el1 = production_el1();
    let mut config = SoftSingleProcessConfig::new(elf, path);
    config.el1_elf_override = Some(&el1);
    config.rootfs_dir = rootfs;
    let started = Arc::new(Mutex::new(None));
    let started_in_setup = Arc::clone(&started);
    let host_thread = Arc::new(Mutex::new(None));
    let host_thread_in_setup = Arc::clone(&host_thread);
    let run = common::run_pool(
        &config,
        HostBlockRunner::new().expect("native arm64 block runner"),
        move |_engine| {
            if let Some(action) = while_parked {
                let zone = carrick_el1_abi::zone_tables().ok_or("the carrier has no zone")?;
                *host_thread_in_setup.lock().unwrap() = Some(std::thread::spawn(move || {
                    let deadline = Instant::now() + PARK_DEADLINE;
                    while zone.counters.el1_wfi_entries.load(Ordering::Acquire) == 0 {
                        assert!(Instant::now() < deadline, "the vCPU never parked in WFI");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    action();
                }));
            }
            *started_in_setup.lock().unwrap() = Some(Instant::now());
            Ok(())
        },
    )
    .expect("the guest must run to exit on the production soft entry");
    if let Some(thread) = host_thread.lock().unwrap().take() {
        thread.join().expect("the host thread ran to completion");
    }
    let started = started.lock().unwrap().expect("setup ran");
    (run, started.elapsed())
}

/// `futex(FUTEX_WAIT_PRIVATE, &word, 0, &timeout)`, then `exit_group` with
/// the negated result: ETIMEDOUT exits 110, a wake exits 0.
fn timed_wait_elf(timeout: Duration) -> Vec<u8> {
    let mut code = Vec::new();
    code.extend(mov32(0, DATA_VA + WORD_OFFSET));
    code.push(movz(1, FUTEX_WAIT_PRIVATE, 0));
    code.push(movz(2, 0, 0));
    code.extend(mov32(3, DATA_VA + TIMEOUT_OFFSET));
    code.push(movz(8, NR_FUTEX, 0));
    code.push(A64_SVC_0);
    code.push(neg(0, 0));
    code.push(movz(8, NR_EXIT_GROUP, 0));
    code.push(A64_SVC_0);
    build_elf(&code, &[(TIMEOUT_OFFSET, &timespec(timeout))])
}

/// A private futex wait with a relative timeout on the root's only thread:
/// the EL1 ring parks the thread in the zone, the idle vCPU parks in WFI
/// until the virtual timer, and the wait returns `ETIMEDOUT`, without the
/// call ever reaching the host.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_zone_private_futex_timed_wait_expires_on_the_virtual_timer() {
    let _carrier_lock = lock_soft_carrier_test();
    let (run, elapsed) = run(&timed_wait_elf(TIMED_WAIT), "/futex-timed-wait", None);
    let (wfis, idle_entries, idle_exits) = zone_counters(&run);
    println!(
        "timed futex wait: exit={} elapsed={elapsed:?} census={:?} served={:?} idle_parks={} wfis={wfis} idle_entries={idle_entries} idle_exits={idle_exits}",
        run.exit_code,
        run.reply_census,
        sample_el1_served(&run.engine),
        run.engine.vcpu().idle_parks()
    );
    assert_eq!(run.exit_code, LINUX_ETIMEDOUT, "the wait must time out");
    assert!(
        elapsed >= TIMED_WAIT,
        "the wait returned after {elapsed:?}, before its {TIMED_WAIT:?} timeout"
    );
    assert_root_served_in_ring(&run, &[NR_FUTEX, NR_EXIT_GROUP]);
    assert!(
        run.engine.vcpu().idle_parks() >= 1 && wfis >= 1,
        "the idle vCPU must park in WFI for the virtual timer"
    );
    assert_eq!(idle_exits, 0, "nothing owed the host an idle exit");
}

/// A kick of the parked vCPU's slot from a second live thread, on the host,
/// while the root's only thread waits in the zone: the vCPU leaves its WFI
/// park, EL1 leaves the idle loop for the host work, and the soft runner
/// serves the idle exit and returns the vCPU to the idle entry, where the
/// parked wait still expires on the virtual timer. The wait is neither ended
/// early nor redispatched: one futex return, ETIMEDOUT, at or after the
/// deadline.
///
/// After the idle exit, EL1 re-enters the idle loop with the wait still
/// parked. What it does there depends on when the kick's round trip ends
/// against the deadline, and every outcome is correct, so none is asserted
/// (#3208): before it, a second WFI and a second host park; near it, a
/// second WFI that finds the timer already pending and retires without a
/// park; after it, the re-entered loop expires the wait before any WFI.
/// The guest sees the same single ETIMEDOUT at its deadline each time.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_zone_kicked_idle_exit_returns_to_the_parked_timed_wait() {
    let _carrier_lock = lock_soft_carrier_test();
    let kick: WhileParked = Box::new(|| {
        carrick_kernel::el1_zone::kick_slot(carrick_el1_abi::SlotId::new(0));
    });
    let (run, elapsed) = run(
        &timed_wait_elf(TIMED_WAIT),
        "/futex-kicked-wait",
        Some(kick),
    );
    let (wfis, idle_entries, idle_exits) = zone_counters(&run);
    println!(
        "kicked timed futex wait: exit={} elapsed={elapsed:?} census={:?} served={:?} idle_parks={} wfis={wfis} idle_entries={idle_entries} idle_exits={idle_exits}",
        run.exit_code,
        run.reply_census,
        sample_el1_served(&run.engine),
        run.engine.vcpu().idle_parks()
    );
    assert_eq!(
        run.exit_code, LINUX_ETIMEDOUT,
        "a kick must not end the wait"
    );
    assert!(
        elapsed >= TIMED_WAIT,
        "the wait returned after {elapsed:?}, before its {TIMED_WAIT:?} timeout"
    );
    assert_root_served_in_ring(&run, &[NR_FUTEX, NR_EXIT_GROUP]);
    assert!(
        idle_exits >= 1,
        "the kick's host work must leave the idle loop"
    );
    assert!(
        wfis >= 1 && idle_entries >= 2,
        "the vCPU must wait in WFI on the parked wait, and return to the idle \
         entry after serving the idle exit"
    );
}

/// A futex wait/wake across the zone: the root's only thread waits in the
/// EL1 ring on a private futex with a long timeout, and a second live
/// thread, on the host, wakes it through the production zone queue (the
/// host half of a FUTEX_WAKE). The wake reaches the parked vCPU, which runs
/// the woken thread, and the wait returns 0 long before its timeout.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_zone_host_futex_wake_reaches_the_parked_ring_waiter() {
    let _carrier_lock = lock_soft_carrier_test();
    let woken = Arc::new(Mutex::new(None));
    let woken_by_host = Arc::clone(&woken);
    let wake: WhileParked = Box::new(move || {
        let zone = carrick_el1_abi::zone_tables().expect("the carrier's zone");
        let mm = carrick_kernel::kernel::MmId::from_raw_u64(
            zone.slot(carrick_el1_abi::SlotId::new(0)).mm(),
        )
        .expect("slot 0 runs the root's address space");
        let queue = carrick_kernel::el1_zone::FutexQueueAuthority::of_mm(mm)
            .zone()
            .expect("the root's private futexes live in the zone");
        let key = carrick_personality_linux::sched::MmFutexKey::private(
            carrick_guest_arch::UserVa::new(DATA_VA + WORD_OFFSET),
        )
        .expect("an aligned futex word");
        use carrick_softcpu_aarch64_host::SoftKickHandle;
        let before = SoftKickHandle::requests_on_current_thread();
        let wake = queue.wake(key, u32::MAX, 1);
        let after = SoftKickHandle::requests_on_current_thread();
        carrick_kernel::el1_zone::hand_back(&wake.handed);
        assert!(
            after.0 > before.0,
            "the futex wake must request a reschedule"
        );
        assert_eq!(
            after.1, before.1,
            "the futex wake issued a raw cancellation"
        );
        assert!(after.2 > before.2, "the futex wake must notify WFI");
        *woken_by_host.lock().unwrap() = Some(wake.count);
    });
    let (run, elapsed) = run(
        &timed_wait_elf(LONG_WAIT),
        "/futex-cross-zone-wake",
        Some(wake),
    );
    let (wfis, idle_entries, idle_exits) = zone_counters(&run);
    println!(
        "cross-zone futex wake: exit={} elapsed={elapsed:?} woken={:?} census={:?} served={:?} idle_parks={} wfis={wfis} idle_entries={idle_entries} idle_exits={idle_exits}",
        run.exit_code,
        woken.lock().unwrap(),
        run.reply_census,
        sample_el1_served(&run.engine),
        run.engine.vcpu().idle_parks()
    );
    assert_eq!(
        *woken.lock().unwrap(),
        Some(1),
        "the host wake found the waiter"
    );
    assert_eq!(run.exit_code, 0, "the woken wait returns 0");
    // A placement wakes WFI through the scheduler SGI. Turning that same
    // request into host work as well strands a returning owner (#4208).
    let reschedules = run
        .engine
        .backend()
        .with_el1_counters(|c| {
            c.irq_taken[carrick_el1_abi::GIC_RESCHED_INTID as usize].load(Ordering::Acquire)
        })
        .expect("retained EL1 counters");
    assert!(
        run.engine.vcpu().checked_reschedule_within_run(),
        "the running seat must recheck scheduler debt before reentry"
    );
    assert!(reschedules > 0, "the host wake must reach EL1");
    assert!(
        elapsed < LONG_WAIT,
        "the wake must end the wait before its {LONG_WAIT:?} timeout ({elapsed:?})"
    );
    assert_root_served_in_ring(&run, &[NR_FUTEX, NR_EXIT_GROUP]);
}

/// The ring served each of `calls` once, and nothing reached the host or
/// was refused: the root's process owner answered them all.
fn assert_root_served_in_ring(run: &SoftProcessRun<HostBlockRunner>, calls: &[u16]) {
    let served = sample_el1_served(&run.engine);
    for &nr in calls {
        assert!(
            served
                .iter()
                .any(|&(served_nr, _, count)| served_nr == u64::from(nr) && count == 1),
            "syscall {nr} must be served once in the ring: {served:?}"
        );
    }
    assert_eq!(run.counted_enosys, Vec::new(), "nothing is refused");
    assert_eq!(
        run.reply_census.kernel_dispatched, 0,
        "no call reaches the host: {:?}",
        run.reply_census
    );
}

/// `exit_group` of `code` computed into x0.
fn exit_with_x0(code: &mut Vec<u32>) {
    code.push(movz(8, NR_EXIT_GROUP, 0));
    code.push(A64_SVC_0);
}

/// `prlimit64(0, resource, NULL, old)` with the result in x19.
fn prlimit_query(code: &mut Vec<u32>, resource: u16, old: u64) {
    code.push(movz(0, 0, 0));
    code.push(movz(1, resource, 0));
    code.push(movz(2, 0, 0));
    code.extend(mov32(3, old));
    code.push(movz(8, NR_PRLIMIT64, 0));
    code.push(A64_SVC_0);
    code.push(mov(19, 0));
}

const NR_BRK: u16 = 214;

/// C6.2.69 CMP (shifted register): `cmp xn, xm` (`xm` 31 is `xzr`).
const fn cmp(rn: u32, rm: u32) -> u32 {
    0xeb00_001f | (rm << 16) | (rn << 5)
}

/// C6.2.70 CSET: `cset xd, ne` (CSINC xd, xzr, xzr, eq).
const fn cset_ne(rd: u32) -> u32 {
    0x9a9f_07e0 | rd
}

/// Shift `bit` (0 or 1) into the low end of the x23 mismatch mask.
fn push_mismatch(code: &mut Vec<u32>, bit: u32) {
    code.push(add(23, 23, 23));
    code.push(add(23, 23, bit));
}

/// The soft root's delegated break shrinks and grows again (#3118): its
/// root decides each move, and the released page's bytes are scrubbed
/// where they live, so the regrown page reads 0 as on Linux (brk(2)).
/// The root grows its break 2 pages from `brk(0)`, dirties the second, shrinks
/// it to 1 page, grows it back to 2 and loads the regrown page. Exits a
/// mask: bit 3 the first growth, bit 2 the shrink, bit 1 the regrowth (each
/// set iff it did not return the asked-for break), bit 0 the load (set iff
/// it is not 0). 0 iff each move returned its break and the page reads 0.
///
/// Red while the soft carrier cannot scrub a delegated retirement: the
/// shrink fails its backing maintenance and the run ends in a fatal.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_brk_shrink_scrubs_the_released_page_for_its_regrowth() {
    let _carrier_lock = lock_soft_carrier_test();
    let mut code = Vec::new();
    code.extend(mov32(10, 0x1000));
    code.extend(mov32(11, 0x2000));
    // x19 = brk(0)
    code.push(movz(0, 0, 0));
    code.push(movz(8, NR_BRK, 0));
    code.push(A64_SVC_0);
    code.push(mov(19, 0));
    code.push(add(12, 19, 10));
    code.push(add(13, 19, 11));
    // x20 = brk(x19 + 2 pages)
    code.push(mov(0, 13));
    code.push(movz(8, NR_BRK, 0));
    code.push(A64_SVC_0);
    code.push(mov(20, 0));
    // Dirty the second page, then x21 = brk(x19 + 1 page).
    code.push(movz(9, 0x5a, 0));
    code.push(str_imm(9, 12, 0));
    code.push(mov(0, 12));
    code.push(movz(8, NR_BRK, 0));
    code.push(A64_SVC_0);
    code.push(mov(21, 0));
    // x22 = brk(x19 + 2 pages); x24 = the regrown page's first word.
    code.push(mov(0, 13));
    code.push(movz(8, NR_BRK, 0));
    code.push(A64_SVC_0);
    code.push(mov(22, 0));
    code.push(ldr(24, 12, 0));
    code.push(movz(23, 0, 0));
    for (got, want) in [(20, 13), (21, 12), (22, 13), (24, 31)] {
        code.push(cmp(got, want));
        code.push(cset_ne(14));
        push_mismatch(&mut code, 14);
    }
    code.push(mov(0, 23));
    exit_with_x0(&mut code);
    let (run, _) = run(&build_elf(&code, &[]), "/brk-shrink", None);
    println!(
        "brk shrink: exit={} fault={:?} census={:?} counted_enosys={:?}",
        run.exit_code, run.terminating_fault, run.reply_census, run.counted_enosys
    );
    assert_eq!(run.terminating_fault, None, "every break page is served");
    assert_eq!(run.counted_enosys, Vec::new(), "nothing is refused");
    assert_eq!(
        run.exit_code, 0,
        "each break move returned its break and the regrown page reads 0"
    );
}

/// The root's first call, `set_tid_address`, returns its own TID: the ring
/// admits the root process owner and answers in the ring, and the TID it
/// returns is positive and the one `gettid` reports. Exits
/// `set_tid_address() - gettid() + (set_tid_address() < 0)`: 0 iff they
/// agree on a positive TID.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_set_tid_address_returns_its_own_tid_in_ring() {
    let _carrier_lock = lock_soft_carrier_test();
    let mut code = Vec::new();
    code.extend(mov32(0, DATA_VA + CLEAR_TID_OFFSET));
    code.push(movz(8, NR_SET_TID_ADDRESS, 0));
    code.push(A64_SVC_0);
    code.push(mov(19, 0));
    code.push(movz(8, NR_GETTID, 0));
    code.push(A64_SVC_0);
    code.push(sub(0, 19, 0));
    code.push(lsr(20, 19, 63));
    code.push(add(0, 0, 20));
    exit_with_x0(&mut code);
    let (run, _) = run(&build_elf(&code, &[]), "/set-tid-address", None);
    println!(
        "set_tid_address: exit={} census={:?} served={:?} counted_enosys={:?}",
        run.exit_code,
        run.reply_census,
        sample_el1_served(&run.engine),
        run.counted_enosys
    );
    assert_eq!(run.exit_code, 0, "set_tid_address returns the caller's TID");
    assert_root_served_in_ring(&run, &[NR_SET_TID_ADDRESS, NR_EXIT_GROUP]);
}

const NR_GETPPID: u16 = 173;

/// #3339 on ARM: the soft root is PID 1 of its namespace, as Docker's
/// entrypoint and the init of `unshare --user --map-root-user --pid --fork`
/// are, so `getpid` is 1, `getppid` 0 and `gettid` 1 (the oracle writes
/// `1 0 1`). One run per call, each exiting with the call's raw return, so a
/// wrong answer reads as the value the root saw rather than as a mask, and no
/// register has to survive a `svc`. `exit_group` keeps only the low byte, so
/// a return above 255 exits 255 instead (a host-pid 257 must not read as 1).
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_is_pid_1_of_its_namespace() {
    let _carrier_lock = lock_soft_carrier_test();
    let mut seen = Vec::new();
    for (nr, name) in [
        (NR_GETPID, "getpid"),
        (NR_GETPPID, "getppid"),
        (NR_GETTID, "gettid"),
    ] {
        let mut code = vec![
            movz(8, nr, 0),
            A64_SVC_0,
            // x0 |= -(x0 >> 8 != 0): any return above 255 exits 255.
            lsr(1, 0, 8),
            cmp(1, 31),
            cset_ne(2),
            neg(3, 2),
            orr(0, 0, 3),
        ];
        exit_with_x0(&mut code);
        let (run, _) = run(&build_elf(&code, &[]), "/pid-1", None);
        println!(
            "pid view {name}: exit={} fault={:?} census={:?} served={:?} counted_enosys={:?}",
            run.exit_code,
            run.terminating_fault,
            run.reply_census,
            sample_el1_served(&run.engine),
            run.counted_enosys
        );
        assert_eq!(run.terminating_fault, None, "{name} exits cleanly");
        assert_root_served_in_ring(&run, &[nr, NR_EXIT_GROUP]);
        seen.push(run.exit_code);
    }
    assert_eq!(seen, [1, 0, 1], "getpid, getppid, gettid of the soft root");
}

/// `prlimit64` queries the root's `RLIMIT_STACK` in the ring and copies it
/// out: the launch's 8 MiB soft limit and an unlimited hard limit, the same
/// limits the host kernel's root task starts with. Exits
/// `ret + (rlim_cur >> 20) - 8 + (rlim_max + 1)`: 0 iff the call succeeded
/// and copied out exactly those limits.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_prlimit64_copies_out_the_stack_limit_in_ring() {
    let _carrier_lock = lock_soft_carrier_test();
    let mut code = Vec::new();
    code.extend(mov32(9, DATA_VA + RLIMIT_OFFSET));
    prlimit_query(&mut code, RLIMIT_STACK, DATA_VA + RLIMIT_OFFSET);
    code.push(ldr(20, 9, 0));
    code.push(ldr(21, 9, 8));
    code.push(lsr(20, 20, 20));
    code.push(sub_imm(20, 20, 8));
    code.push(add_imm(21, 21, 1));
    code.push(add(0, 19, 20));
    code.push(add(0, 0, 21));
    exit_with_x0(&mut code);
    let (run, _) = run(&build_elf(&code, &[]), "/prlimit-stack", None);
    println!(
        "prlimit64 RLIMIT_STACK: exit={} census={:?} served={:?} counted_enosys={:?}",
        run.exit_code,
        run.reply_census,
        sample_el1_served(&run.engine),
        run.counted_enosys
    );
    assert_eq!(
        run.exit_code, 0,
        "prlimit64 copies out 8 MiB / RLIM_INFINITY for RLIMIT_STACK"
    );
    assert_root_served_in_ring(&run, &[NR_PRLIMIT64, NR_EXIT_GROUP]);
}

/// The ring refuses a `prlimit64` of an unknown resource with `EINVAL` and
/// an unmapped output pointer with `EFAULT`, as Linux does.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_prlimit64_refuses_a_bad_resource_and_a_bad_pointer_in_ring() {
    let _carrier_lock = lock_soft_carrier_test();
    for (resource, old, errno, path) in [
        (
            999,
            DATA_VA + RLIMIT_OFFSET,
            LINUX_EINVAL,
            "/prlimit-einval",
        ),
        (RLIMIT_STACK, 0x10, LINUX_EFAULT, "/prlimit-efault"),
    ] {
        let mut code = Vec::new();
        prlimit_query(&mut code, resource, old);
        code.push(neg(0, 19));
        exit_with_x0(&mut code);
        let (run, _) = run(&build_elf(&code, &[]), path, None);
        println!(
            "prlimit64({resource}, {old:#x}): exit={} census={:?} served={:?} counted_enosys={:?}",
            run.exit_code,
            run.reply_census,
            sample_el1_served(&run.engine),
            run.counted_enosys
        );
        assert_eq!(run.exit_code, errno, "{path}");
        assert_root_served_in_ring(&run, &[NR_PRLIMIT64, NR_EXIT_GROUP]);
    }
}

/// The root's `exit_group` is the ring's: its status crosses to the host
/// through the native root exit, and the run ends with it in full.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_exit_group_status_crosses_the_native_root_exit() {
    let _carrier_lock = lock_soft_carrier_test();
    let mut code = vec![movz(0, 7, 0)];
    exit_with_x0(&mut code);
    let (run, _) = run(&build_elf(&code, &[]), "/exit-seven", None);
    println!(
        "exit_group(7): exit={} census={:?} served={:?}",
        run.exit_code,
        run.reply_census,
        sample_el1_served(&run.engine)
    );
    assert_eq!(run.exit_code, 7);
    assert_root_served_in_ring(&run, &[NR_EXIT_GROUP]);
}

/// The soft root's MM is admitted, so its owner can publish a caught
/// signal's frame, and the ring accepts a handler
/// (`soft_root_delivers_a_caught_sigusr1_and_returns_through_rt_sigreturn`
/// proves it is delivered). It also serves an ignore and a query that
/// reads the ignore back, all in the ring. Exits
/// `handler + ignore + query + (old - SIG_IGN)`: 0 iff all three calls
/// returned 0 and the query read back the ignore.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_rt_sigaction_serves_a_handler_an_ignore_and_a_query_in_ring() {
    let _carrier_lock = lock_soft_carrier_test();
    let mut handler = [0u8; 32];
    handler[..8].copy_from_slice(&(CODE_VA + 0x800).to_le_bytes());
    let mut ignore = [0u8; 32];
    ignore[..8].copy_from_slice(&SIG_IGN.to_le_bytes());
    let mut code = Vec::new();
    for (act, old, result) in [
        (Some(SIGACTION_OFFSET), None, 19),
        (Some(IGNORE_OFFSET), None, 20),
        (None, Some(OLD_SIGACTION_OFFSET), 21),
    ] {
        code.push(movz(0, SIGUSR1, 0));
        match act {
            Some(offset) => code.extend(mov32(1, DATA_VA + offset)),
            None => code.push(movz(1, 0, 0)),
        }
        match old {
            Some(offset) => code.extend(mov32(2, DATA_VA + offset)),
            None => code.push(movz(2, 0, 0)),
        }
        code.push(movz(3, 8, 0));
        code.push(movz(8, NR_RT_SIGACTION, 0));
        code.push(A64_SVC_0);
        code.push(mov(result, 0));
    }
    code.extend(mov32(9, DATA_VA + OLD_SIGACTION_OFFSET));
    code.push(ldr(22, 9, 0));
    code.push(sub_imm(22, 22, SIG_IGN as u32));
    code.push(mov(0, 19));
    code.push(add(0, 0, 20));
    code.push(add(0, 0, 21));
    code.push(add(0, 0, 22));
    exit_with_x0(&mut code);
    let (run, _) = run(
        &build_elf(
            &code,
            &[(SIGACTION_OFFSET, &handler), (IGNORE_OFFSET, &ignore)],
        ),
        "/rt-sigaction",
        None,
    );
    let served = sample_el1_served(&run.engine);
    println!(
        "rt_sigaction: exit={} census={:?} served={served:?} counted_enosys={:?}",
        run.exit_code, run.reply_census, run.counted_enosys
    );
    assert_eq!(
        run.exit_code, 0,
        "the handler is accepted; the ignore is installed and read back"
    );
    assert_eq!(run.counted_enosys, Vec::new(), "nothing is refused");
    assert!(
        served
            .iter()
            .any(|&(nr, _, count)| nr == u64::from(NR_RT_SIGACTION) && count == 3),
        "the ring serves the handler, the ignore and the query: {served:?}"
    );
    assert_eq!(
        run.reply_census.kernel_dispatched, 0,
        "no disposition reaches the host's table: {:?}",
        run.reply_census
    );
}

/// The soft root catches a signal it sends itself (#2814): it installs a
/// `SIGUSR1` handler with `SA_RESTORER`, runs `kill(getpid(), SIGUSR1)`, the
/// ring builds the handler's frame on the user stack, the handler stores the
/// signal number it was given, and `rt_sigreturn` through the restorer
/// resumes the interrupted `kill` with its result. Exits
/// `(caught - SIGUSR1) + sigaction + kill`: 0 iff the handler was accepted,
/// ran once with `SIGUSR1`, and both calls returned 0.
///
/// Red while the soft root's MM is not portal-admitted: the handler is
/// refused `ENOSYS`, and the signal's default action ends the process.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_delivers_a_caught_sigusr1_and_returns_through_rt_sigreturn() {
    let _carrier_lock = lock_soft_carrier_test();
    const HANDLER_WORD: usize = 0x800 / 4;
    const RESTORER_WORD: usize = 0xc00 / 4;
    let mut action = [0u8; 32];
    action[..8].copy_from_slice(&(CODE_VA + 0x800).to_le_bytes());
    action[8..16].copy_from_slice(&SA_RESTORER.to_le_bytes());
    action[16..24].copy_from_slice(&(CODE_VA + 0xc00).to_le_bytes());
    let mut code = Vec::new();
    code.push(movz(0, SIGUSR1, 0));
    code.extend(mov32(1, DATA_VA + SIGACTION_OFFSET));
    code.push(movz(2, 0, 0));
    code.push(movz(3, 8, 0));
    code.push(movz(8, NR_RT_SIGACTION, 0));
    code.push(A64_SVC_0);
    code.push(mov(19, 0));
    code.push(movz(8, NR_GETPID, 0));
    code.push(A64_SVC_0);
    code.push(movz(1, SIGUSR1, 0));
    code.push(movz(8, NR_KILL, 0));
    code.push(A64_SVC_0);
    code.push(mov(20, 0));
    code.extend(mov32(9, DATA_VA + CAUGHT_OFFSET));
    code.push(ldr(21, 9, 0));
    code.push(sub_imm(0, 21, u32::from(SIGUSR1)));
    code.push(add(0, 0, 19));
    code.push(add(0, 0, 20));
    exit_with_x0(&mut code);
    assert!(code.len() <= HANDLER_WORD);
    code.resize(HANDLER_WORD, A64_NOP);
    // The handler: store x0 (the signal number), return to the restorer.
    code.extend(mov32(9, DATA_VA + CAUGHT_OFFSET));
    code.push(str_imm(0, 9, 0));
    code.push(A64_RET);
    code.resize(RESTORER_WORD, A64_NOP);
    code.push(movz(8, NR_RT_SIGRETURN, 0));
    code.push(A64_SVC_0);
    let (run, _) = run(
        &build_elf(&code, &[(SIGACTION_OFFSET, &action)]),
        "/caught-sigusr1",
        None,
    );
    let served = sample_el1_served(&run.engine);
    println!(
        "caught SIGUSR1: exit={} census={:?} served={served:?} counted_enosys={:?}",
        run.exit_code, run.reply_census, run.counted_enosys
    );
    assert_eq!(
        run.counted_enosys,
        Vec::new(),
        "the handler is accepted, not refused"
    );
    assert_eq!(
        run.exit_code, 0,
        "the handler ran with SIGUSR1 and kill and rt_sigaction returned 0"
    );
    for nr in [NR_RT_SIGACTION, NR_KILL, NR_RT_SIGRETURN] {
        assert!(
            served
                .iter()
                .any(|&(served_nr, _, count)| served_nr == u64::from(nr) && count == 1),
            "syscall {nr} is served once in the ring: {served:?}"
        );
    }
}

const NR_OPENAT: u16 = 56;
const NR_MMAP: u16 = 222;
/// Where the witness keeps the `/data` path it opens.
const PATH_OFFSET: u64 = 0x100;
/// What `/data` holds at byte 8, read through the private file mapping.
const FILE_WORD: u64 = 35;
/// What the code at byte 0 of `/data` returns in x0.
const FILE_CODE_RESULT: u16 = 7;

/// C6.2.35 BLR: `blr xn`.
const fn blr(rn: u32) -> u32 {
    0xd63f_0000 | (rn << 5)
}

/// The soft root maps a private file page and both reads it and runs code
/// from it: `openat("/data")`, `mmap(NULL, 4096, PROT_READ | PROT_EXEC,
/// MAP_PRIVATE, fd, 0)`, `ldr` the word at byte 8, then `blr` to byte 0,
/// which returns 7. Exits `7 + 35` = 42 iff the page was served with the
/// file's bytes, for a data read and an instruction fetch.
///
/// A delegated root's private file pages are served only through its
/// owner's frame grant, so a soft carrier that admits its root must serve
/// that grant (#1236 step 1b): admitting without it turns every lazy file
/// page into a failed run.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_serves_a_private_file_page_for_a_read_and_a_fetch() {
    let _carrier_lock = lock_soft_carrier_test();
    let rootfs = tempfile::tempdir().expect("create the /data rootfs");
    let mut page = vec![0u8; 0x1000];
    page[0..4].copy_from_slice(&movz(0, FILE_CODE_RESULT, 0).to_le_bytes());
    page[4..8].copy_from_slice(&A64_RET.to_le_bytes());
    page[8..16].copy_from_slice(&FILE_WORD.to_le_bytes());
    std::fs::write(rootfs.path().join("data"), &page).expect("write /data");
    let mut code = Vec::new();
    code.push(movz(0, 100, 0));
    code.push(neg(0, 0));
    code.extend(mov32(1, DATA_VA + PATH_OFFSET));
    code.push(movz(2, 0, 0));
    code.push(movz(3, 0, 0));
    code.push(movz(8, NR_OPENAT, 0));
    code.push(A64_SVC_0);
    code.push(mov(20, 0));
    code.push(movz(0, 0, 0));
    code.push(movz(1, 0x1000, 0));
    code.push(movz(2, 5, 0));
    code.push(movz(3, 2, 0));
    code.push(mov(4, 20));
    code.push(movz(5, 0, 0));
    code.push(movz(8, NR_MMAP, 0));
    code.push(A64_SVC_0);
    code.push(mov(19, 0));
    code.push(ldr(21, 19, 8));
    code.push(blr(19));
    code.push(add(0, 0, 21));
    exit_with_x0(&mut code);
    let (run, _) = run_in(
        &build_elf(&code, &[(PATH_OFFSET, b"/data\0")]),
        "/private-file",
        Some(rootfs.path()),
        None,
    );
    println!(
        "private file page: exit={} fault={:?} census={:?} counted_enosys={:?} vmas={:?}",
        run.exit_code, run.terminating_fault, run.reply_census, run.counted_enosys, run.vmas
    );
    assert_eq!(run.terminating_fault, None, "the file page is served");
    assert_eq!(
        run.exit_code,
        i32::from(FILE_CODE_RESULT) + FILE_WORD as i32,
        "the read and the fetch both saw the file's bytes"
    );
}

const NR_MUNMAP: u16 = 215;
const NR_MREMAP: u16 = 216;
const NR_MPROTECT: u16 = 226;
const NR_MADVISE: u16 = 233;

/// The soft root's private file row through its edits, on the production
/// EL1 image: the soft carrier serves no owner frame grant, so the row stays
/// host-owned, and EL1 hands each edit of it to the host. The root maps a
/// 4-page `/data` `MAP_PRIVATE` read-write, where page `i` begins with the
/// word `1 << i`, then:
/// - dirties page 0 and `madvise(MADV_DONTNEED)`s it: the load sees 1 again;
/// - `mprotect`s page 1 to `PROT_NONE` and back to `PROT_READ | PROT_WRITE`:
///   it loads 2, and the row is one mapping again (a range spanning split
///   mappings is EFAULT to `mremap`, as on Linux);
/// - grows the 3 pages to 4 in place with `mremap` (no `MREMAP_MAYMOVE`):
///   page 2 of the grown row still loads 4;
/// - maps anonymous memory `MAP_FIXED` over page 1: it loads 0;
/// - `munmap`s the grown page 3.
///
/// It exits with the sum of every call's result (each 0, the grown row's
/// address minus the row's, and the fixed map's address minus its target)
/// and every load: 7 iff each edit behaved as on Linux.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_private_file_row_survives_its_edits_on_the_host() {
    let _carrier_lock = lock_soft_carrier_test();
    let rootfs = tempfile::tempdir().expect("create the /data rootfs");
    let mut file = vec![0u8; 4 * 0x1000];
    for index in 0..4usize {
        file[index * 0x1000..index * 0x1000 + 8].copy_from_slice(&(1u64 << index).to_le_bytes());
    }
    std::fs::write(rootfs.path().join("data"), &file).expect("write /data");
    let mut code = Vec::new();
    // x20 = openat(AT_FDCWD, "/data", O_RDONLY, 0)
    code.push(movz(0, 100, 0));
    code.push(neg(0, 0));
    code.extend(mov32(1, DATA_VA + PATH_OFFSET));
    code.push(movz(2, 0, 0));
    code.push(movz(3, 0, 0));
    code.push(movz(8, NR_OPENAT, 0));
    code.push(A64_SVC_0);
    code.push(mov(20, 0));
    // x19 = mmap(NULL, 3 pages, PROT_READ | PROT_WRITE, MAP_PRIVATE, x20, 0)
    code.push(movz(0, 0, 0));
    code.extend(mov32(1, 0x3000));
    code.push(movz(2, 3, 0));
    code.push(movz(3, 2, 0));
    code.push(mov(4, 20));
    code.push(movz(5, 0, 0));
    code.push(movz(8, NR_MMAP, 0));
    code.push(A64_SVC_0);
    code.push(mov(19, 0));
    // x10 = one page
    code.extend(mov32(10, 0x1000));
    // Dirty page 0, then x23 = madvise(x19, page, MADV_DONTNEED) + [x19].
    code.push(movz(9, 0x40, 0));
    code.push(str_imm(9, 19, 0));
    code.push(mov(0, 19));
    code.push(mov(1, 10));
    code.push(movz(2, 4, 0));
    code.push(movz(8, NR_MADVISE, 0));
    code.push(A64_SVC_0);
    code.push(mov(23, 0));
    code.push(ldr(9, 19, 0));
    code.push(add(23, 23, 9));
    // mprotect(x19 + page, page, PROT_NONE), then PROT_READ | PROT_WRITE;
    // load page 1.
    for prot in [0, 3] {
        code.push(add(0, 19, 10));
        code.push(mov(1, 10));
        code.push(movz(2, prot, 0));
        code.push(movz(8, NR_MPROTECT, 0));
        code.push(A64_SVC_0);
        code.push(add(23, 23, 0));
    }
    code.push(ldr(9, 19, 0x1000));
    code.push(add(23, 23, 9));
    // x22 = mremap(x19, 3 pages, 4 pages, 0), in place; load its page 2.
    code.push(mov(0, 19));
    code.extend(mov32(1, 0x3000));
    code.extend(mov32(2, 0x4000));
    code.push(movz(3, 0, 0));
    code.push(movz(8, NR_MREMAP, 0));
    code.push(A64_SVC_0);
    code.push(mov(22, 0));
    code.push(sub(0, 0, 19));
    code.push(add(23, 23, 0));
    code.push(ldr(9, 22, 0x2000));
    code.push(add(23, 23, 9));
    // mmap(x22 + page, page, RW, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
    // -1, 0) must return its target; the page then loads 0.
    code.push(add(0, 22, 10));
    code.push(mov(1, 10));
    code.push(movz(2, 3, 0));
    code.push(movz(3, 0x32, 0));
    code.push(movz(4, 1, 0));
    code.push(neg(4, 4));
    code.push(movz(5, 0, 0));
    code.push(movz(8, NR_MMAP, 0));
    code.push(A64_SVC_0);
    code.push(sub(0, 0, 22));
    code.push(sub(0, 0, 10));
    code.push(add(23, 23, 0));
    code.push(ldr(9, 22, 0x1000));
    code.push(add(23, 23, 9));
    // munmap(x22 + 3 pages, page)
    code.extend(mov32(11, 0x3000));
    code.push(add(0, 22, 11));
    code.push(mov(1, 10));
    code.push(movz(8, NR_MUNMAP, 0));
    code.push(A64_SVC_0);
    code.push(add(23, 23, 0));
    code.push(mov(0, 23));
    exit_with_x0(&mut code);
    let (run, _) = run_in(
        &build_elf(&code, &[(PATH_OFFSET, b"/data\0")]),
        "/private-file-edits",
        Some(rootfs.path()),
        None,
    );
    println!(
        "private file edits: exit={} fault={:?} census={:?} counted_enosys={:?} vmas={:?}",
        run.exit_code, run.terminating_fault, run.reply_census, run.counted_enosys, run.vmas
    );
    assert_eq!(
        run.terminating_fault, None,
        "every page of the row is served"
    );
    assert_eq!(
        run.exit_code, 7,
        "every edit returned 0 and every load saw the file's (or the new anonymous) bytes"
    );
}

/// C6.2.70 CSET: `cset xd, eq` (CSINC xd, xzr, xzr, ne).
const fn cset_eq(rd: u32) -> u32 {
    0x9a9f_17e0 | rd
}

/// `mmap(NULL, len_reg, PROT_READ | PROT_WRITE, MAP_PRIVATE |
/// MAP_ANONYMOUS, -1, 0)`, the result in x0.
fn mmap_anonymous(code: &mut Vec<u32>, len_reg: u32) {
    code.push(movz(0, 0, 0));
    code.push(mov(1, len_reg));
    code.push(movz(2, 3, 0));
    code.push(movz(3, 0x22, 0));
    code.push(movz(4, 1, 0));
    code.push(neg(4, 4));
    code.push(movz(5, 0, 0));
    code.push(movz(8, NR_MMAP, 0));
    code.push(A64_SVC_0);
}

/// `mremap(old, old_len, new_len, flags)`, the result in x0.
fn mremap(code: &mut Vec<u32>, old: u32, old_len: u32, new_len: u32, flags: u16) {
    code.push(mov(0, old));
    code.push(mov(1, old_len));
    code.push(mov(2, new_len));
    code.push(movz(3, flags, 0));
    code.push(movz(4, 0, 0));
    code.push(movz(8, NR_MREMAP, 0));
    code.push(A64_SVC_0);
}

/// `mremap` of the soft root's private anonymous rows, as Linux serves it
/// (#3152): a written one-page row grows to three pages in place (its byte
/// kept, the new pages 0 and writable), shrinks back at the same address,
/// and an untouched page with its own next page in the way grows to two
/// pages with `MREMAP_MAYMOVE` at a new address that reads 0. Exits a mask,
/// one bit per check (most significant first): the in-place address, the
/// kept byte, the extension's 0, the shrink's address, a moved address, a
/// non-error move, the moved extension's 0. 0 iff every shape is Linux's.
///
/// The ARM run root keeps its host `mremap` venue (#3152 routes the ring's
/// decoder only for ring-only MMs and native children), so this pins the
/// soft root's shapes across the shared validator's move.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_mremap_grows_shrinks_and_moves_anonymous_rows_as_linux() {
    let _carrier_lock = lock_soft_carrier_test();
    let mut code = Vec::new();
    code.extend(mov32(10, 0x1000));
    code.extend(mov32(11, 0x2000));
    code.extend(mov32(12, 0x3000));
    code.extend(mov32(13, 0x4000));
    // x19 = a four-page row; free its top three pages for in-place growth.
    mmap_anonymous(&mut code, 13);
    code.push(mov(19, 0));
    code.push(add(0, 19, 10));
    code.push(mov(1, 12));
    code.push(movz(8, NR_MUNMAP, 0));
    code.push(A64_SVC_0);
    code.push(movz(9, 0x5a, 0));
    code.push(str_imm(9, 19, 0));
    // x20 = mremap(x19, 1 page, 3 pages, 0); x21 = its byte; x22 = page 2.
    mremap(&mut code, 19, 10, 12, 0);
    code.push(mov(20, 0));
    code.push(ldr(21, 19, 0));
    code.push(add(14, 19, 11));
    code.push(ldr(22, 14, 0));
    code.push(str_imm(9, 14, 0));
    // x24 = mremap(x19, 3 pages, 1 page, 0).
    mremap(&mut code, 19, 12, 10, 0);
    code.push(mov(24, 0));
    // x25 = an untouched two-page row; x26 = mremap(x25, 1 page, 2 pages,
    // MREMAP_MAYMOVE), blocked in place by x25's own second page.
    mmap_anonymous(&mut code, 11);
    code.push(mov(25, 0));
    mremap(&mut code, 25, 10, 11, 1);
    code.push(mov(26, 0));
    code.push(add(14, 26, 10));
    code.push(ldr(27, 14, 0));
    code.push(str_imm(9, 14, 0));
    code.push(movz(28, 0x5a, 0));
    code.push(movz(23, 0, 0));
    for (got, want) in [(20, 19), (21, 28), (22, 31), (24, 19)] {
        code.push(cmp(got, want));
        code.push(cset_ne(15));
        push_mismatch(&mut code, 15);
    }
    code.push(cmp(26, 25));
    code.push(cset_eq(15));
    push_mismatch(&mut code, 15);
    code.push(lsr(15, 26, 63));
    push_mismatch(&mut code, 15);
    code.push(cmp(27, 31));
    code.push(cset_ne(15));
    push_mismatch(&mut code, 15);
    code.push(mov(0, 23));
    exit_with_x0(&mut code);
    let (run, _) = run(&build_elf(&code, &[]), "/mremap-anonymous", None);
    println!(
        "mremap anonymous: exit={} fault={:?} census={:?} counted_enosys={:?}",
        run.exit_code, run.terminating_fault, run.reply_census, run.counted_enosys
    );
    assert_eq!(run.terminating_fault, None, "every row page is served");
    assert_eq!(run.counted_enosys, Vec::new(), "nothing is refused");
    assert_eq!(
        run.exit_code, 0,
        "each mremap returned Linux's address and every page its bytes"
    );
}

/// C6.2.53 CBNZ (64-bit): `cbnz xt, #rel_words * 4`.
const fn cbnz(rt: u32, rel_words: i32) -> u32 {
    0xb500_0000 | (((rel_words as u32) & 0x7_ffff) << 5) | rt
}

/// The calls each round of [`ring_syscall_loop`] makes.
const RING_CALLS_PER_ROUND: u64 = 2;

/// `rounds` of getppid() and rt_sigprocmask(SIG_SETMASK, NULL, old, 8), then
/// `exit_group`: 0 iff every call succeeded, 1 if getppid failed, 2 if
/// rt_sigprocmask did. It branches only within itself. `ppid` is what
/// getppid() must return.
fn ring_syscall_loop(rounds: u16, ppid: u32) -> Vec<u32> {
    const NR_RT_SIGPROCMASK: u16 = 135;
    let mut code = Vec::new();
    code.push(movz(19, rounds, 0)); // x19 = loop counter
    code.extend(mov32(20, DATA_VA + 0x10)); // x20 = old_mask buffer
    let loop_head = code.len();
    code.push(movz(8, NR_GETPPID, 0));
    code.push(A64_SVC_0);
    code.push(sub_imm(0, 0, ppid));
    let br_fail_getppid = code.len();
    code.push(A64_NOP); // patched to cbnz x0, fail_getppid
    code.push(movz(0, 2, 0)); // SIG_SETMASK
    code.push(movz(1, 0, 0)); // set = NULL
    code.push(mov(2, 20)); // oldset = DATA_VA + 0x10
    code.push(movz(3, 8, 0)); // sigsetsize = 8
    code.push(movz(8, NR_RT_SIGPROCMASK, 0));
    code.push(A64_SVC_0);
    let br_fail_sigprocmask = code.len();
    code.push(A64_NOP); // patched to cbnz x0, fail_sigprocmask
    code.push(sub_imm(19, 19, 1));
    let rel = (loop_head as i32) - (code.len() as i32);
    code.push(cbnz(19, rel));
    code.push(movz(0, 0, 0));
    exit_with_x0(&mut code);

    let fail_getppid = code.len();
    code.push(movz(0, 1, 0));
    exit_with_x0(&mut code);

    let fail_sigprocmask = code.len();
    code.push(movz(0, 2, 0));
    exit_with_x0(&mut code);

    code[br_fail_getppid] = cbnz(0, (fail_getppid as i32) - (br_fail_getppid as i32));
    code[br_fail_sigprocmask] = cbnz(0, (fail_sigprocmask as i32) - (br_fail_sigprocmask as i32));
    code
}

/// One run of a [`ring_syscall_loop`] program.
struct RingCallPoint {
    rounds: u16,
    dispatch: u64,
    syscall_return: u64,
    kernel_dispatched: u64,
}

/// Run `program` at three loop lengths. Each further ring call may enter the
/// shared process runtime once, whichever thread makes it.
fn ring_calls_enter_the_process_once(
    path: &str,
    program: impl Fn(u16) -> Vec<u32>,
) -> Vec<RingCallPoint> {
    use carrick_el1_abi::ProcessEntrySite;
    use carrick_softcpu_aarch64_host::sample_el1_process_entries;

    let points: Vec<_> = [64_u16, 256, 1024]
        .into_iter()
        .map(|rounds| {
            let (run, _) = run(&build_elf(&program(rounds), &[]), path, None);
            let entries = sample_el1_process_entries(&run.engine);
            let point = RingCallPoint {
                rounds,
                dispatch: entries[ProcessEntrySite::Dispatch as usize],
                syscall_return: entries[ProcessEntrySite::SyscallReturn as usize],
                kernel_dispatched: run.reply_census.kernel_dispatched,
            };
            println!(
                "{path} rounds={rounds} syscalls={} dispatch_entries={} syscall_return_entries={} irq_return_entries={} census={:?}",
                u64::from(rounds) * RING_CALLS_PER_ROUND,
                point.dispatch,
                point.syscall_return,
                entries[ProcessEntrySite::IrqReturn as usize],
                run.reply_census
            );
            assert_eq!(run.exit_code, 0, "loop must exit cleanly");
            assert_eq!(run.terminating_fault, None, "no fault during ring loop");
            point
        })
        .collect();

    let base = &points[0];
    for point in &points[1..] {
        let syscalls = u64::from(point.rounds - base.rounds) * RING_CALLS_PER_ROUND;
        let dispatch_delta = point
            .dispatch
            .checked_sub(base.dispatch)
            .expect("dispatch entries must not decrease");
        let return_delta = point
            .syscall_return
            .checked_sub(base.syscall_return)
            .expect("syscall-return entries must not decrease");
        assert!(
            dispatch_delta >= syscalls,
            "IncompleteMeasurement: {dispatch_delta} more dispatch entries for {syscalls} more ring \
             syscalls; the ARM census did not observe the served calls"
        );
        assert!(
            dispatch_delta + return_delta <= syscalls,
            "WorkBudgetExceeded: {} more process entries ({dispatch_delta} dispatch, {return_delta} \
             syscall return) for {syscalls} more ring syscalls (budget {syscalls})",
            dispatch_delta + return_delta
        );
    }
    points
}

/// Hosted ARM64 soft-a64 twin of x86's
/// `serial_host_native_root_ring_syscall_enters_the_process_once` (#3270):
/// a syscall the production ARM EL1 ring serves, with no signal or terminal
/// work owed at its return, enters the shared Linux process runtime once (at
/// `ProcessEntrySite::Dispatch`) and never at `ProcessEntrySite::SyscallReturn`.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_ring_syscall_enters_the_process_once() {
    let _carrier_lock = lock_soft_carrier_test();
    for point in ring_calls_enter_the_process_once("/ring-syscall-cost", |rounds| {
        ring_syscall_loop(rounds, 0)
    }) {
        let RingCallPoint {
            rounds,
            syscall_return,
            kernel_dispatched,
            ..
        } = point;
        assert_eq!(kernel_dispatched, 0, "every call must stay in the EL1 ring");
        assert_eq!(
            syscall_return, 0,
            "WorkBudgetExceeded: {syscall_return} syscall-return process entries at {rounds} rounds; \
             a return that owes no signal or terminal work must not enter the process"
        );
    }
}

/// #4340: a fork child has the root's budget. The ring owns the child, so the
/// ring's answer completes each call. A return that crossed to the host would
/// carry nothing for the host to publish and enter the process again.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_fork_child_ring_syscall_enters_the_process_once() {
    const NR_CLONE: u16 = 220;
    const NR_WAIT4: u16 = 260;
    const SIGCHLD: u16 = 17;
    const STATUS_OFFSET: u64 = 0x40;

    let _carrier_lock = lock_soft_carrier_test();
    ring_calls_enter_the_process_once("/fork-child-ring-syscall-cost", |rounds| {
        // clone(SIGCHLD, 0, 0, 0, 0): the child runs the loop, whose parent
        // is the namespace's PID 1.
        let mut code = vec![movz(0, SIGCHLD, 0)];
        code.extend((1..5).map(|argument| movz(argument, 0, 0)));
        code.push(movz(8, NR_CLONE, 0));
        code.push(A64_SVC_0);
        let child = ring_syscall_loop(rounds, 1);
        code.push(cbnz(0, child.len() as i32 + 1));
        code.extend(child);
        // Parent: wait4(child, &status, 0, NULL), then exit with the child's
        // status. A failed wait leaves the word 0xffff, which exits 255.
        code.extend(mov32(9, DATA_VA + STATUS_OFFSET));
        code.push(movz(10, 0xffff, 0));
        code.push(str_imm(10, 9, 0));
        code.push(mov(1, 9));
        code.push(movz(2, 0, 0));
        code.push(movz(3, 0, 0));
        code.push(movz(8, NR_WAIT4, 0));
        code.push(A64_SVC_0);
        code.extend(mov32(9, DATA_VA + STATUS_OFFSET));
        code.push(ldr(0, 9, 0));
        code.push(lsr(0, 0, 8));
        exit_with_x0(&mut code);
        code
    });
}

/// Host `SIGTERM` delivered through `kill(getpid(), SIGTERM)` interrupts a
/// guest spinning in EL0, enters EL1 via `enter_native_signal_checkpoint_el0`,
/// runs the guest's `SIGTERM` handler (printing `T` to stdout), and lets the
/// guest exit 0 (#3323, #3297).
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_zone_host_sigterm_interrupts_spinning_root_and_runs_handler() {
    let _carrier_lock = lock_soft_carrier_test();
    const SIGTERM: u16 = 15;
    const NR_WRITE: u16 = 64;
    const NR_GETPID: u16 = 172;
    const T_BYTE_OFFSET: u64 = 0x110;
    const HANDLER_WORD: usize = 0x800 / 4;
    const RESTORER_WORD: usize = 0xc00 / 4;
    let mut action = [0u8; 32];
    action[..8].copy_from_slice(&(CODE_VA + 0x800).to_le_bytes());
    action[8..16].copy_from_slice(&SA_RESTORER.to_le_bytes());
    action[16..24].copy_from_slice(&(CODE_VA + 0xc00).to_le_bytes());

    let mut code = Vec::new();
    // rt_sigaction(SIGTERM, &action, NULL, 8)
    code.push(movz(0, SIGTERM, 0));
    code.extend(mov32(1, DATA_VA + SIGACTION_OFFSET));
    code.push(movz(2, 0, 0));
    code.push(movz(3, 8, 0));
    code.push(movz(8, NR_RT_SIGACTION, 0));
    code.push(A64_SVC_0);
    // getpid() marks that rt_sigaction completed before the host sends SIGTERM.
    code.push(movz(8, NR_GETPID, 0));
    code.push(A64_SVC_0);
    // Spin in EL0 until the SIGTERM handler writes CAUGHT_OFFSET.
    code.extend(mov32(9, DATA_VA + CAUGHT_OFFSET));
    let loop_idx = code.len();
    code.push(ldr(21, 9, 0));
    code.push(0xf100_02bf); // cmp x21, #0
    let branch_idx = code.len();
    let rel = (loop_idx as isize - branch_idx as isize) as i32;
    let imm19 = ((rel as u32) & 0x7_ffff) << 5;
    code.push(0x5400_0000 | imm19); // b.eq loop_idx
    code.push(sub_imm(0, 21, u32::from(SIGTERM)));
    exit_with_x0(&mut code);
    assert!(code.len() <= HANDLER_WORD);
    code.resize(HANDLER_WORD, A64_NOP);
    // Handler: write(1, "T", 1), store x0 into CAUGHT_OFFSET, return to restorer.
    code.push(mov(19, 0));
    code.push(mov(20, 30)); // save LR across SVC
    code.push(movz(0, 1, 0));
    code.extend(mov32(1, DATA_VA + T_BYTE_OFFSET));
    code.push(movz(2, 1, 0));
    code.push(movz(8, NR_WRITE, 0));
    code.push(A64_SVC_0);
    code.extend(mov32(9, DATA_VA + CAUGHT_OFFSET));
    code.push(str_imm(19, 9, 0));
    code.push(mov(30, 20));
    code.push(A64_RET);
    code.resize(RESTORER_WORD, A64_NOP);
    code.push(movz(8, NR_RT_SIGRETURN, 0));
    code.push(A64_SVC_0);

    struct JoinGuard {
        abort: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for JoinGuard {
        fn drop(&mut self) {
            self.abort.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take()
                && let Err(payload) = handle.join()
                && !std::thread::panicking()
            {
                std::panic::resume_unwind(payload);
            }
        }
    }

    let elf = build_elf(&code, &[(SIGACTION_OFFSET, &action), (T_BYTE_OFFSET, b"T")]);
    let el1 = production_el1();
    let mut config = SoftSingleProcessConfig::new(&elf, "/host-sigterm-spin");
    config.el1_elf_override = Some(&el1);
    let abort = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let abort_in_setup = Arc::clone(&abort);
    let mut guard = JoinGuard {
        abort,
        handle: None,
    };
    let host_thread = Arc::new(Mutex::new(None));
    let host_thread_in_setup = Arc::clone(&host_thread);
    let mut census = None;
    use carrick_runtime::vcpu_loop::executor::carrier::soft_a64::{RootLaunch, run_soft_a64_root};
    let projection = Arc::new(Mutex::new(Vec::new()));
    let projection_at_entry = Arc::clone(&projection);
    let run_res = run_soft_a64_root(
        &config,
        RootLaunch::for_test(
            HostBlockRunner::new().expect("native arm64 block runner"),
            |engine| {
                let retained = engine
                    .vm()
                    .retained_metadata()
                    .map_err(|e| format!("retain soft EL1 metadata: {e}"))?;
                census = Some(retained.clone());
                *host_thread_in_setup.lock().unwrap() = Some(std::thread::spawn(move || {
                    let deadline = Instant::now() + PARK_DEADLINE;
                    while retained.el1_counters().served[usize::from(NR_GETPID)]
                        .load(Ordering::Acquire)
                        == 0
                    {
                        if abort_in_setup.load(Ordering::Acquire) {
                            return;
                        }
                        assert!(
                            Instant::now() < deadline,
                            "guest never completed rt_sigaction + getpid"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    // SAFETY: sending SIGTERM to self while SoftSignalGlue pump is bound.
                    unsafe {
                        assert_eq!(libc::kill(libc::getpid(), libc::SIGTERM), 0);
                    }
                }));
                Ok(())
            },
        )
        .with_signal_hook(move |_, context, publish| {
            let slot = context.thread().control_slot();
            let pending = slot.pending().load().0;
            let blocked = slot.blocked().0;
            let result = publish();
            let mut observed = projection_at_entry.lock().unwrap();
            if observed.len() < 16 {
                observed.push((
                    pending,
                    blocked,
                    carrick_el1_abi::signal_ingress_host()
                        .map(|queue| (queue.drain_generation(), queue.is_empty())),
                ));
            }
            result
        }),
    )
    .map(|(run, metrics)| {
        assert!(metrics.executor_entries > 0);
        run
    });
    guard.handle = host_thread.lock().unwrap().take();
    drop(guard);
    let run = run_res.unwrap_or_else(|error| {
        let observed = census.map(|metadata| {
            let counts = metadata.el1_counters();
            let getpid = usize::from(NR_GETPID);
            let queue = metadata.signal_ingress();
            (
                counts.served[getpid].load(Ordering::Acquire),
                counts.forwarded[getpid].load(Ordering::Acquire),
                queue.drain_generation(),
                queue.is_empty(),
                counts
                    .irq_taken
                    .each_ref()
                    .map(|irq| irq.load(Ordering::Acquire)),
            )
        });
        panic!(
            "spinning root must exit after host SIGTERM handler: {error}\
             \n(getpid served, forwarded, signal drains, empty, IRQs) = {observed:?}\
             \nentry (pending, blocked, ingress) = {:?}",
            *projection.lock().unwrap()
        );
    });
    carrick_signal_linux::clear_proc_pending();
    carrick_signal_linux::clear_thread_pending();
    assert_eq!(run.terminating_fault, None);
    assert_eq!(run.counted_enosys, Vec::new());
    assert_eq!(run.stdout, b"T", "SIGTERM handler must write T");
    assert_eq!(run.exit_code, 0, "SIGTERM handler must run and exit 0");
}

/// PID 1 with `SIG_DFL` ignores host `SIGTERM`, `SIGINT`, `SIGHUP`, and `SIGQUIT`,
/// proven by `SharedSignalIngressQueue::drain_generation` advancing for all four
/// while the guest remains parked in untimed `FUTEX_WAIT`, before a cross-zone
/// futex wake finds the waiter (`woken == 1`) and lets it exit 0 (#3323, #3297, #3321).
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_zone_pid1_sigterm_sig_dfl_is_ignored_and_root_exits_zero() {
    let _carrier_lock = lock_soft_carrier_test();
    const FUTEX_WORD_OFFSET: u64 = 0x100;

    let mut code = Vec::new();
    // Leave HUP/INT/QUIT/TERM at SIG_DFL and park in untimed FUTEX_WAIT_PRIVATE.
    code.extend(mov32(0, DATA_VA + FUTEX_WORD_OFFSET));
    code.push(movz(1, FUTEX_WAIT_PRIVATE, 0));
    code.push(movz(2, 0, 0));
    code.push(movz(3, 0, 0));
    code.push(movz(4, 0, 0));
    code.push(movz(5, 0, 0));
    code.push(movz(8, NR_FUTEX, 0));
    code.push(A64_SVC_0);
    // Cross-zone wake returns 0; exit with x0.
    exit_with_x0(&mut code);

    struct JoinGuard {
        abort: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for JoinGuard {
        fn drop(&mut self) {
            self.abort.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take()
                && let Err(payload) = handle.join()
                && !std::thread::panicking()
            {
                std::panic::resume_unwind(payload);
            }
        }
    }

    let elf = build_elf(&code, &[]);
    let el1 = production_el1();
    let mut config = SoftSingleProcessConfig::new(&elf, "/pid1-sig-dfl");
    config.el1_elf_override = Some(&el1);
    let abort = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let abort_in_setup = Arc::clone(&abort);
    let mut guard = JoinGuard {
        abort,
        handle: None,
    };
    let host_thread = Arc::new(Mutex::new(None));
    let host_thread_in_setup = Arc::clone(&host_thread);
    let woken = Arc::new(Mutex::new(None));
    let woken_in_setup = Arc::clone(&woken);
    let run_res = common::run_pool(
        &config,
        HostBlockRunner::new().expect("native arm64 block runner"),
        move |engine| {
            let retained = engine
                .vm()
                .retained_metadata()
                .map_err(|e| format!("retain soft EL1 metadata: {e}"))?;
            *host_thread_in_setup.lock().unwrap() = Some(std::thread::spawn(move || {
                let deadline = Instant::now() + PARK_DEADLINE;
                while retained
                    .zone_tables()
                    .counters
                    .el1_wfi_entries
                    .load(Ordering::Acquire)
                    == 0
                {
                    if abort_in_setup.load(Ordering::Acquire) {
                        return;
                    }
                    assert!(Instant::now() < deadline, "the vCPU never parked in WFI");
                    std::thread::sleep(Duration::from_millis(1));
                }
                struct WakeOnExit {
                    retained: carrick_softcpu_aarch64_host::SoftRetainedMetadata,
                    woken: Arc<Mutex<Option<u32>>>,
                }
                impl Drop for WakeOnExit {
                    fn drop(&mut self) {
                        let zone = self.retained.zone_tables();
                        if let Some(mm) = carrick_kernel::kernel::MmId::from_raw_u64(
                            zone.slot(carrick_el1_abi::SlotId::new(0)).mm(),
                        ) && let Some(queue) =
                            carrick_kernel::el1_zone::FutexQueueAuthority::of_mm(mm).zone()
                            && let Some(key) = carrick_personality_linux::sched::MmFutexKey::private(
                                carrick_guest_arch::UserVa::new(DATA_VA + FUTEX_WORD_OFFSET),
                            )
                        {
                            let wake = queue.wake(key, u32::MAX, 1);
                            carrick_kernel::el1_zone::hand_back(&wake.handed);
                            *self.woken.lock().unwrap() = Some(wake.count);
                        }
                    }
                }
                let _wake = WakeOnExit {
                    retained: retained.clone(),
                    woken: Arc::clone(&woken_in_setup),
                };
                let queue = retained.signal_ingress();
                for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
                    let before = queue.drain_generation();
                    // SAFETY: sending signal to self while SoftSignalGlue pump is bound.
                    unsafe {
                        assert_eq!(libc::kill(libc::getpid(), sig), 0);
                    }
                    let sig_deadline = Instant::now() + Duration::from_secs(10);
                    while queue.drain_generation() == before {
                        if abort_in_setup.load(Ordering::Acquire) {
                            return;
                        }
                        assert!(
                            Instant::now() < sig_deadline,
                            "signal {sig} was not drained by EL1 ingress"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            }));
            Ok(())
        },
    );
    guard.handle = host_thread.lock().unwrap().take();
    drop(guard);
    let run = run_res.expect("PID 1 must stay parked through all 4 SIG_DFL signals and exit 0");
    carrick_signal_linux::clear_proc_pending();
    carrick_signal_linux::clear_thread_pending();
    assert_eq!(
        *woken.lock().unwrap(),
        Some(1),
        "PID 1 must still be parked in futex after all 4 SIG_DFL signals"
    );
    assert_eq!(run.terminating_fault, None);
    assert_eq!(run.counted_enosys, Vec::new());
    assert_eq!(
        run.exit_code, 0,
        "PID 1 SIG_DFL HUP/INT/QUIT/TERM must stay parked until futex wake returns 0"
    );
}

/// #3380 soft AArch64 production-entry witness: a host `SIGTERM` sent via
/// `kill(getpid(), SIGTERM)` kicks a ring-bound root spinning in ring-served
/// Snapshot of the two EL1 counters that observe one `pending_host_work`
/// recovery across an odd `zone_record` seqlock window (#4127):
/// - `futex_fwd`: `FUTEX_WAKE_PRIVATE` declined at `dispatch.rs` for owed return
///   work when the guest re-entered EL0 directly (`ret == None`).
/// - `irq_host_work`: `EL0_SIGNAL_HOOK` served-path late-work check bouncing to
///   `EL0_IRQ_HOOK` (`Sched::finish_interrupt`) when the guest re-entered via
///   `NativeSignalCheckpoint` (`ret == Some(_)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OddWindowRecoverySample {
    futex_fwd: u64,
    irq_host_work: u64,
}

impl OddWindowRecoverySample {
    fn from_counters(counters: &carrick_el1_abi::Counters) -> Self {
        Self {
            futex_fwd: counters.forwarded[usize::from(NR_FUTEX)].load(Ordering::Acquire),
            irq_host_work: counters.exit_reasons
                [carrick_el1_abi::El1ExitReason::InterruptHostWork as usize]
                .load(Ordering::Acquire),
        }
    }

    fn delta_since(self, earlier: Self) -> (u64, u64) {
        (
            self.futex_fwd - earlier.futex_fwd,
            self.irq_host_work - earlier.irq_host_work,
        )
    }
}

/// Snapshot captured at the `PreEntry` immediately following a forced odd
/// `zone_record` seqlock window (#4127).
#[derive(Clone, Copy, Debug)]
struct OddWindowRecoveryBoundary {
    pending_before_publish: bool,
    pending_after_publish: bool,
    pending_host_work_at_boundary: bool,
    post_sample: OddWindowRecoverySample,
}

fn host_process_signal_pending() -> bool {
    carrick_signal_linux::has_process_pending()
}

fn clear_host_signal_pending() {
    carrick_signal_linux::clear_proc_pending();
    carrick_signal_linux::clear_thread_pending();
}

impl OddWindowRecoveryBoundary {
    fn capture<E>(
        publish: &mut dyn FnMut() -> Result<(), E>,
        counters: &carrick_el1_abi::Counters,
    ) -> (Self, Result<(), E>) {
        let pending_before_publish = host_process_signal_pending();
        let pending_host_work_at_boundary =
            carrick_el1_abi::peek_pending_host_work(carrick_el1_abi::SlotId::new(0));
        let result = publish();
        let pending_after_publish = host_process_signal_pending();
        let post_sample = OddWindowRecoverySample::from_counters(counters);
        (
            Self {
                pending_before_publish,
                pending_after_publish,
                pending_host_work_at_boundary,
                post_sample,
            },
            result,
        )
    }
}

fn withhold_pending_sigterm_in_odd_window<E>(
    ctx: &carrick_kernel::kernel::KernelContext,
    publish: &mut dyn FnMut() -> Result<(), E>,
    require_before: bool,
    context: &str,
) -> Result<(), E> {
    let control = ctx.thread().control_slot();
    control.with_zone_record_seqlock_odd_for_test(|| {
        assert!(control.zone_record().is_none());
        if require_before {
            assert!(
                host_process_signal_pending(),
                "{context}: expected pending SIGTERM before odd-window publish"
            );
        }
        let result = publish();
        assert!(
            host_process_signal_pending(),
            "{context}: odd seqlock must withhold SIGTERM"
        );
        result
    })
}

/// Send a real host `SIGTERM` through `SoftSignalGlue` and wait for the pump
/// thread to finish its drain pass so its one-shot kick is already queued
/// before the deterministic odd-window witnesses proceed past setup (#4127).
fn send_sigterm_and_drain_pump_pass() {
    #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"))]
    {
        let passes_before = carrick_hal::signal_pump::pump_passes();
        // SAFETY: sending SIGTERM to self while SoftSignalGlue pump is bound.
        unsafe {
            assert_eq!(libc::kill(libc::getpid(), libc::SIGTERM), 0);
        }
        let deadline = Instant::now() + PARK_DEADLINE;
        while carrick_hal::signal_pump::pump_passes() <= passes_before {
            assert!(
                Instant::now() < deadline,
                "signal pump did not complete its drain pass for SIGTERM"
            );
            std::thread::yield_now();
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "netbsd")))]
    {
        panic!("soft A64 host-signal pump witness requires a POSIX signal-pump host");
    }
}

/// `FUTEX_WAKE_PRIVATE` (`ReturnVenue::InZone`, zero host exits unless
/// `pending_host_work` is set or kicked). When the one-shot pump kick lands
/// while `ThreadControlSlot::bind_zone_record`'s seqlock is odd (`zone_record()`
/// returns `None`), `entering_loaded` marks `pending_host_work` on
/// `SOFT_ZONE_SLOT` so the guest bounces back to the host exactly once — either
/// via `EL0_SIGNAL_HOOK` -> `EL0_IRQ_HOOK` (`InterruptHostWork`, when the kick
/// interrupted an in-ring `FUTEX_WAKE_PRIVATE` and returned through
/// `NativeSignalCheckpoint`) or via `FUTEX_WAKE_PRIVATE` `owed_return_work`
/// forward (when the kick stopped EL0 directly) — publishes the pending
/// `SIGTERM` on the immediately following `PreEntry`, delivers it exactly once
/// (writing `T`, signum 15, handler count 1), and exits 0 (#3728, #4127).
///
/// The pool publishes at the loaded entry boundary, including the entry
/// following a forwarded syscall. Force the odd window around both the
/// target lookup and publication. A hit must carry a pending signal at
/// this boundary and leave it pending throughout the window (#3728).
///
/// Removing the pending-work mark from `SoftA64ExitService::entering_loaded`
/// spends the one-shot kick and leaves the guest spinning in the ring.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_zone_host_sigterm_during_odd_zone_record_window_reaches_ring_bound_root() {
    use carrick_runtime::vcpu_loop::executor::carrier::soft_a64::{
        RootLaunch, SoftSignalPublishSite, run_soft_a64_root,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    let _carrier_lock = lock_soft_carrier_test();
    const SIGTERM: u16 = 15;
    const NR_WRITE: u16 = 64;
    const FUTEX_WAKE_PRIVATE: u16 = 129;
    const T_BYTE_OFFSET: u64 = 0x110;
    const HANDLER_WORD: usize = 0x800 / 4;
    const RESTORER_WORD: usize = 0xc00 / 4;

    let mut action = [0u8; 32];
    action[..8].copy_from_slice(&(CODE_VA + 0x800).to_le_bytes());
    action[8..16].copy_from_slice(&SA_RESTORER.to_le_bytes());
    action[16..24].copy_from_slice(&(CODE_VA + 0xc00).to_le_bytes());

    let mut code = Vec::new();
    // rt_sigaction(SIGTERM, &action, NULL, 8)
    code.push(movz(0, SIGTERM, 0));
    code.extend(mov32(1, DATA_VA + SIGACTION_OFFSET));
    code.push(movz(2, 0, 0));
    code.push(movz(3, 8, 0));
    code.push(movz(8, NR_RT_SIGACTION, 0));
    code.push(A64_SVC_0);
    // Spin in ring-served FUTEX_WAKE_PRIVATE until the SIGTERM handler writes
    // CAUGHT_OFFSET. FUTEX_WAKE_PRIVATE has ReturnVenue::InZone so it never
    // exits to the host unless pending_host_work is marked or a kick lands.
    let loop_idx = code.len();
    code.extend(mov32(0, DATA_VA + WORD_OFFSET));
    code.push(movz(1, FUTEX_WAKE_PRIVATE, 0));
    code.push(movz(2, 1, 0));
    code.push(movz(3, 0, 0));
    code.push(movz(4, 0, 0));
    code.push(movz(5, 0, 0));
    code.push(movz(8, NR_FUTEX, 0));
    code.push(A64_SVC_0);
    code.extend(mov32(9, DATA_VA + CAUGHT_OFFSET));
    code.push(ldr(21, 9, 0));
    code.push(0xf100_02bf); // cmp x21, #0
    let branch_idx = code.len();
    let rel = (loop_idx as isize - branch_idx as isize) as i32;
    let imm19 = ((rel as u32) & 0x7_ffff) << 5;
    code.push(0x5400_0000 | imm19); // b.eq loop_idx
    // Exit 0 iff signum == SIGTERM and handler ran exactly once.
    code.push(ldr(22, 9, 8));
    code.push(sub_imm(0, 21, u32::from(SIGTERM)));
    code.push(sub_imm(22, 22, 1));
    code.push(orr(0, 0, 22));
    exit_with_x0(&mut code);
    assert!(code.len() <= HANDLER_WORD);
    code.resize(HANDLER_WORD, A64_NOP);
    // Handler: write(1, "T", 1), store x0 into CAUGHT_OFFSET, increment
    // CAUGHT_OFFSET+8, return to restorer.
    code.push(mov(19, 0));
    code.push(mov(20, 30)); // save LR across SVC
    code.push(movz(0, 1, 0));
    code.extend(mov32(1, DATA_VA + T_BYTE_OFFSET));
    code.push(movz(2, 1, 0));
    code.push(movz(8, NR_WRITE, 0));
    code.push(A64_SVC_0);
    code.extend(mov32(9, DATA_VA + CAUGHT_OFFSET));
    code.push(str_imm(19, 9, 0));
    code.push(ldr(22, 9, 8));
    code.push(add_imm(22, 22, 1));
    code.push(str_imm(22, 9, 8));
    code.push(mov(30, 20));
    code.push(A64_RET);
    code.resize(RESTORER_WORD, A64_NOP);
    code.push(movz(8, NR_RT_SIGRETURN, 0));
    code.push(A64_SVC_0);

    struct JoinGuard {
        abort: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for JoinGuard {
        fn drop(&mut self) {
            self.abort.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take()
                && let Err(payload) = handle.join()
                && !std::thread::panicking()
            {
                std::panic::resume_unwind(payload);
            }
        }
    }

    let elf = build_elf(&code, &[(SIGACTION_OFFSET, &action), (T_BYTE_OFFSET, b"T")]);
    let el1 = production_el1();
    let mut config = SoftSingleProcessConfig::new(&elf, "/host-sigterm-odd-seqlock");
    config.el1_elf_override = Some(&el1);

    let abort = Arc::new(AtomicBool::new(false));
    let abort_in_setup = Arc::clone(&abort);
    let mut guard = JoinGuard {
        abort,
        handle: None,
    };
    let host_thread = Arc::new(Mutex::new(None));
    let host_thread_in_setup = Arc::clone(&host_thread);
    let retained_meta = Arc::new(Mutex::new(None));
    let retained_in_setup = Arc::clone(&retained_meta);
    let retained_in_hook = Arc::clone(&retained_meta);
    let arm_odd_window = Arc::new(AtomicBool::new(false));
    let arm_in_setup = Arc::clone(&arm_odd_window);
    let arm_in_hook = Arc::clone(&arm_odd_window);
    let awaiting_recovery = Arc::new(AtomicBool::new(false));
    let awaiting_in_hook = Arc::clone(&awaiting_recovery);
    let recovered = Arc::new(AtomicBool::new(false));
    let recovered_in_hook = Arc::clone(&recovered);
    let pre_recovery_sample = Arc::new(Mutex::new(None::<OddWindowRecoverySample>));
    let pre_sample_in_hook = Arc::clone(&pre_recovery_sample);
    let recovery_boundary = Arc::new(Mutex::new(None::<OddWindowRecoveryBoundary>));
    let recovery_boundary_in_hook = Arc::clone(&recovery_boundary);
    let leaked_pending_work = Arc::new(AtomicUsize::new(0));
    let leaked_in_hook = Arc::clone(&leaked_pending_work);
    let odd_window_hits = Arc::new(AtomicUsize::new(0));
    let hits_in_hook = Arc::clone(&odd_window_hits);
    #[allow(dead_code, reason = "read through Debug in the population tally")]
    #[derive(Debug)]
    struct OddWindowEvent {
        site: SoftSignalPublishSite,
        native_signal_owner: bool,
        pending_at_hook_entry: bool,
        pending_in_window: bool,
        pending_after_publish: bool,
    }
    let odd_window_events = Arc::new(Mutex::new(Vec::<OddWindowEvent>::new()));
    let events_in_hook = Arc::clone(&odd_window_events);

    let run_res = run_soft_a64_root(
        &config,
        RootLaunch::for_test(
            HostBlockRunner::new().expect("native arm64 block runner"),
            move |engine| {
                // Generous headroom for the passing path (boot + rt_sigaction +
                // futex loop + handler + exit), while turning an unrecovered
                // ring-only spin into a prompt deterministic failure on mutants.
                engine.vcpu_mut().set_block_bound(100_000, 50);
                let retained = engine
                    .vm()
                    .retained_metadata()
                    .map_err(|e| format!("retain soft EL1 metadata: {e}"))?;
                *retained_in_setup.lock().unwrap() = Some(retained.clone());
                *host_thread_in_setup.lock().unwrap() = Some(std::thread::spawn(move || {
                    let deadline = Instant::now() + PARK_DEADLINE;
                    while retained.el1_counters().served[usize::from(NR_FUTEX)]
                        .load(Ordering::Acquire)
                        == 0
                    {
                        if abort_in_setup.load(Ordering::Acquire) {
                            return;
                        }
                        assert!(
                            Instant::now() < deadline,
                            "guest never entered the ring-served FUTEX_WAKE_PRIVATE loop"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    arm_in_setup.store(true, Ordering::Release);
                    // SAFETY: sending SIGTERM to self while SoftSignalGlue pump is bound.
                    unsafe {
                        assert_eq!(libc::kill(libc::getpid(), libc::SIGTERM), 0);
                    }
                }));
                Ok(())
            },
        )
        .with_signal_hook(move |site, ctx, publish| {
            // Keep forcing the odd window until the signal is present
            // during publication, even if it arrives after hook entry.
            let control = ctx.thread().control_slot();
            if site == SoftSignalPublishSite::PreEntry
                && awaiting_in_hook.swap(false, Ordering::AcqRel)
            {
                let retained = retained_in_hook
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("retained EL1 metadata available at recovery boundary");
                let (boundary, result) =
                    OddWindowRecoveryBoundary::capture(publish, retained.el1_counters());
                *recovery_boundary_in_hook.lock().unwrap() = Some(boundary);
                recovered_in_hook.store(true, Ordering::Release);
                return result;
            }
            if site == SoftSignalPublishSite::PreEntry && recovered_in_hook.load(Ordering::Acquire)
            {
                if carrick_el1_abi::peek_pending_host_work(carrick_el1_abi::SlotId::new(0)) {
                    leaked_in_hook.fetch_add(1, Ordering::AcqRel);
                }
                return publish();
            }
            if !arm_in_hook.load(Ordering::Acquire) {
                return publish();
            }
            let pending_at_hook_entry = host_process_signal_pending();
            if !control.native_signal_owner() {
                // Not the path under test; record it when it could carry the
                // SIGTERM so a miss names its path instead of a bare 0.
                if pending_at_hook_entry {
                    events_in_hook.lock().unwrap().push(OddWindowEvent {
                        site,
                        native_signal_owner: false,
                        pending_at_hook_entry,
                        pending_in_window: false,
                        pending_after_publish: false,
                    });
                }
                return publish();
            }
            assert!(
                control.zone_record().is_some(),
                "ring-bound root must have a bound zone_record before the forced odd window"
            );
            let result = control.with_zone_record_seqlock_odd_for_test(|| {
                assert!(
                    control.zone_record().is_none(),
                    "odd seqlock must hide zone_record during publish_ingress"
                );
                let pending_in_window = host_process_signal_pending();
                let result = publish();
                let pending_after_publish = host_process_signal_pending();
                if pending_in_window {
                    if site != SoftSignalPublishSite::SyscallCompletion {
                        let pre = retained_in_hook
                            .lock()
                            .unwrap()
                            .as_ref()
                            .map(|r| OddWindowRecoverySample::from_counters(r.el1_counters()))
                            .expect("retained EL1 metadata available at odd-window hit");
                        *pre_sample_in_hook.lock().unwrap() = Some(pre);
                        arm_in_hook.store(false, Ordering::Release);
                        awaiting_in_hook.store(true, Ordering::Release);
                        hits_in_hook.fetch_add(1, Ordering::AcqRel);
                    }
                    events_in_hook.lock().unwrap().push(OddWindowEvent {
                        site,
                        native_signal_owner: true,
                        pending_at_hook_entry,
                        pending_in_window,
                        pending_after_publish,
                    });
                }
                result
            });
            assert!(
                control.zone_record().is_some(),
                "zone_record must be visible again after the odd seqlock finishes"
            );
            result
        }),
    )
    .map(|(run, metrics)| {
        assert!(metrics.executor_entries > 0);
        run
    });
    guard.handle = host_thread.lock().unwrap().take();
    drop(guard);
    clear_host_signal_pending();
    let events = std::mem::take(&mut *odd_window_events.lock().unwrap());
    // One line per run, so a population of runs can be tallied by the site
    // that carried the SIGTERM and by whether #3704's pre-window predicate
    // (`native_signal_owner() && has_process_pending()` at hook entry) would
    // have seen it (#3728).
    println!("soft odd-seqlock SIGTERM window events: {events:?}");
    assert_eq!(
        odd_window_hits.load(Ordering::Acquire),
        1,
        "forced odd-seqlock window must have carried the pending SIGTERM exactly once: {events:?}"
    );
    let hit = events
        .iter()
        .find(|event| {
            event.pending_in_window && event.site != SoftSignalPublishSite::SyscallCompletion
        })
        .expect("the hit records its entry-boundary event");
    assert!(
        hit.native_signal_owner,
        "the hit is a native-owner window: {hit:?}"
    );
    for event in events.iter().filter(|event| event.pending_in_window) {
        assert!(
            event.pending_after_publish,
            "a publish inside the odd window has no ring target and must leave the SIGTERM pending: {event:?}"
        );
    }
    let run = run_res.expect(
        "ring-bound root must receive host SIGTERM after an odd zone_record seqlock window",
    );
    let pre = pre_recovery_sample
        .lock()
        .unwrap()
        .expect("odd-window hit recorded pre-recovery counters");
    let boundary = recovery_boundary
        .lock()
        .unwrap()
        .expect("recovery PreEntry ran immediately after odd-window hit");
    let final_sample = retained_meta
        .lock()
        .unwrap()
        .as_ref()
        .map(|r| OddWindowRecoverySample::from_counters(r.el1_counters()))
        .expect("retained EL1 metadata available after run");
    let (recovery_futex_fwd, recovery_irq_host_work) = boundary.post_sample.delta_since(pre);
    let (post_futex_fwd, post_irq_host_work) = final_sample.delta_since(boundary.post_sample);
    println!(
        "soft odd-seqlock SIGTERM: exit={} stdout={:?} census={:?} recovery_delta=(futex_fwd={recovery_futex_fwd}, irq_host_work={recovery_irq_host_work}) post_delta=(futex_fwd={post_futex_fwd}, irq_host_work={post_irq_host_work}) counted_enosys={:?}",
        run.exit_code, run.stdout, run.reply_census, run.counted_enosys
    );
    assert_eq!(run.terminating_fault, None);
    assert_eq!(run.counted_enosys, Vec::new());
    assert!(
        boundary.pending_before_publish,
        "host SIGTERM must still be pending entering the recovery PreEntry: {boundary:?}"
    );
    assert!(
        !boundary.pending_after_publish,
        "recovery PreEntry must publish host SIGTERM into ring ingress: {boundary:?}"
    );
    assert!(
        !boundary.pending_host_work_at_boundary,
        "pending_host_work must be settled before the recovery PreEntry: {boundary:?}"
    );
    assert_eq!(
        recovery_futex_fwd + recovery_irq_host_work,
        1,
        "pending_host_work must be served exactly once across the odd-window recovery boundary (never dropped, never doubled): pre={pre:?} boundary={boundary:?} census={:?}",
        run.reply_census
    );
    assert_eq!(
        post_futex_fwd, 0,
        "no additional FUTEX_WAKE_PRIVATE forward may occur after odd-window recovery: boundary={boundary:?} final={final_sample:?} census={:?}",
        run.reply_census
    );
    // When recovery exited through a forwarded FUTEX_WAKE_PRIVATE, the recovery
    // PreEntry still has `pending_syscall_return().is_some()`, so
    // `soft_native_signal_checkpoint` (#3368) sends exactly one `VcpuKick`
    // (`InterruptHostWork` delta == 1) to surface at the EL0 return boundary
    // and deliver SIGTERM. When recovery exited through `EL0_SIGNAL_HOOK` ->
    // `InterruptHostWork`, the recovery PreEntry is already at EL0 so zero
    // further `InterruptHostWork` bounces occur.
    assert_eq!(
        post_irq_host_work, recovery_futex_fwd,
        "post-recovery InterruptHostWork must match the exact #3368 return-boundary kick (1 after futex-forward recovery, 0 after EL0 bounce recovery): pre={pre:?} boundary={boundary:?} final={final_sample:?} census={:?}",
        run.reply_census
    );
    assert_eq!(
        leaked_pending_work.load(Ordering::Acquire),
        0,
        "pending_host_work must stay cleared on every PreEntry after recovery"
    );
    assert_eq!(run.stdout, b"T", "SIGTERM handler must write T once");
    assert_eq!(
        run.exit_code, 0,
        "SIGTERM handler must run once with signum 15 and exit 0"
    );
}

/// Deterministic #4127 edge witness (Edge A — `EL0_SIGNAL_HOOK` bounce):
/// a ring-bound root completes a host-dispatched `write(1, "R", 1)` (arming
/// `NativeSignalCheckpoint` with `ret = Some(1)`) and then enters a **pure EL0
/// spin** (zero further syscalls). The host `SIGTERM` pump kick is spent before
/// `write("R")`, and the odd `zone_record` seqlock window is held on the exact
/// `PreEntry` returning from `write("R")`.
///
/// `entering_loaded` must mark `pending_host_work`, `EL0_SIGNAL_HOOK`'s
/// served-path late-work check must bounce once through `EL0_IRQ_HOOK`
/// (`InterruptHostWork` delta == 1, `FUTEX_WAKE_PRIVATE` forward delta == 0),
/// the immediately following `PreEntry` must publish `SIGTERM` with
/// `pending_host_work` cleared (never doubled over the rest of the run), and
/// the handler must run once (`stdout == b"ART"`, `exit_code == 0`).
///
/// Killed by M1 (drop `mark_pending_host_work` -> EL0 spin exhausts budget),
/// M2 (double/unsettled `pending_host_work` -> extra post-recovery bounce or
/// leaked bit), and M3 (skip `EL0_SIGNAL_HOOK` late-work check -> EL0 spin
/// exhausts budget).
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_zone_host_sigterm_odd_window_on_syscall_return_recovers_via_interrupt_host_work() {
    use carrick_runtime::vcpu_loop::executor::carrier::soft_a64::{
        RootLaunch, SoftSignalPublishSite, run_soft_a64_root,
    };
    use std::sync::atomic::AtomicUsize;

    let _carrier_lock = lock_soft_carrier_test();
    const SIGTERM: u16 = 15;
    const NR_WRITE: u16 = 64;
    const A_BYTE_OFFSET: u64 = 0x100;
    const R_BYTE_OFFSET: u64 = 0x108;
    const T_BYTE_OFFSET: u64 = 0x110;
    const HANDLER_WORD: usize = 0x800 / 4;
    const RESTORER_WORD: usize = 0xc00 / 4;

    let mut action = [0u8; 32];
    action[..8].copy_from_slice(&(CODE_VA + 0x800).to_le_bytes());
    action[8..16].copy_from_slice(&SA_RESTORER.to_le_bytes());
    action[16..24].copy_from_slice(&(CODE_VA + 0xc00).to_le_bytes());

    let mut code = Vec::new();
    // rt_sigaction(SIGTERM, &action, NULL, 8)
    code.push(movz(0, SIGTERM, 0));
    code.extend(mov32(1, DATA_VA + SIGACTION_OFFSET));
    code.push(movz(2, 0, 0));
    code.push(movz(3, 8, 0));
    code.push(movz(8, NR_RT_SIGACTION, 0));
    code.push(A64_SVC_0);
    // write(1, "A", 1): lets the hook send SIGTERM and consume the one-shot
    // pump kick before write("R") runs.
    code.push(movz(0, 1, 0));
    code.extend(mov32(1, DATA_VA + A_BYTE_OFFSET));
    code.push(movz(2, 1, 0));
    code.push(movz(8, NR_WRITE, 0));
    code.push(A64_SVC_0);
    // write(1, "R", 1): arms NativeSignalCheckpoint right before pure EL0 spin.
    code.push(movz(0, 1, 0));
    code.extend(mov32(1, DATA_VA + R_BYTE_OFFSET));
    code.push(movz(2, 1, 0));
    code.push(movz(8, NR_WRITE, 0));
    code.push(A64_SVC_0);
    // Pure EL0 spin (zero syscalls) until SIGTERM handler stores CAUGHT_OFFSET.
    code.extend(mov32(9, DATA_VA + CAUGHT_OFFSET));
    let loop_idx = code.len();
    code.push(ldr(21, 9, 0));
    code.push(0xf100_02bf); // cmp x21, #0
    let branch_idx = code.len();
    let rel = (loop_idx as isize - branch_idx as isize) as i32;
    let imm19 = ((rel as u32) & 0x7_ffff) << 5;
    code.push(0x5400_0000 | imm19); // b.eq loop_idx
    code.push(ldr(22, 9, 8));
    code.push(sub_imm(0, 21, u32::from(SIGTERM)));
    code.push(sub_imm(22, 22, 1));
    code.push(orr(0, 0, 22));
    exit_with_x0(&mut code);
    assert!(code.len() <= HANDLER_WORD);
    code.resize(HANDLER_WORD, A64_NOP);
    // Handler: write(1, "T", 1), record signum and increment count.
    code.push(mov(19, 0));
    code.push(mov(20, 30));
    code.push(movz(0, 1, 0));
    code.extend(mov32(1, DATA_VA + T_BYTE_OFFSET));
    code.push(movz(2, 1, 0));
    code.push(movz(8, NR_WRITE, 0));
    code.push(A64_SVC_0);
    code.extend(mov32(9, DATA_VA + CAUGHT_OFFSET));
    code.push(str_imm(19, 9, 0));
    code.push(ldr(22, 9, 8));
    code.push(add_imm(22, 22, 1));
    code.push(str_imm(22, 9, 8));
    code.push(mov(30, 20));
    code.push(A64_RET);
    code.resize(RESTORER_WORD, A64_NOP);
    code.push(movz(8, NR_RT_SIGRETURN, 0));
    code.push(A64_SVC_0);

    let elf = build_elf(
        &code,
        &[
            (SIGACTION_OFFSET, &action),
            (A_BYTE_OFFSET, b"A"),
            (R_BYTE_OFFSET, b"R"),
            (T_BYTE_OFFSET, b"T"),
        ],
    );
    let el1 = production_el1();
    let mut config = SoftSingleProcessConfig::new(&elf, "/host-sigterm-odd-bounce-edge");
    config.el1_elf_override = Some(&el1);

    let retained_meta = Arc::new(Mutex::new(None));
    let retained_in_setup = Arc::clone(&retained_meta);
    let retained_in_hook = Arc::clone(&retained_meta);
    // Phases:
    // 0: before write("A") completes
    // 1: SIGTERM sent and pump pass drained after write("A"); odd window held
    //    until write("R") completes (consuming the one-shot pump kick)
    // 2: odd window forced on write("R") return PreEntry; awaiting recovery
    // 3: recovery PreEntry published SIGTERM; monitoring for any duplicate work
    let phase = Arc::new(AtomicUsize::new(0));
    let phase_in_hook = Arc::clone(&phase);
    let pre_recovery = Arc::new(Mutex::new(None::<OddWindowRecoverySample>));
    let pre_in_hook = Arc::clone(&pre_recovery);
    let recovery_boundary = Arc::new(Mutex::new(None::<OddWindowRecoveryBoundary>));
    let boundary_in_hook = Arc::clone(&recovery_boundary);
    let leaked_pending_work = Arc::new(AtomicUsize::new(0));
    let leaked_in_hook = Arc::clone(&leaked_pending_work);

    let run_res = run_soft_a64_root(
        &config,
        RootLaunch::for_test(
            HostBlockRunner::new().expect("native arm64 block runner"),
            move |engine| {
                engine.vcpu_mut().set_block_bound(100_000, 50);
                let retained = engine
                    .vm()
                    .retained_metadata()
                    .map_err(|e| format!("retain soft EL1 metadata: {e}"))?;
                *retained_in_setup.lock().unwrap() = Some(retained);
                Ok(())
            },
        )
        .with_signal_hook(move |site, ctx, publish| {
            if site != SoftSignalPublishSite::PreEntry {
                return publish();
            }
            let retained = retained_in_hook
                .lock()
                .unwrap()
                .clone()
                .expect("retained EL1 metadata available");
            let writes_forwarded =
                retained.el1_counters().forwarded[usize::from(NR_WRITE)].load(Ordering::Acquire);
            let control = ctx.thread().control_slot();
            match phase_in_hook.load(Ordering::Acquire) {
                0 => {
                    if writes_forwarded < 1 {
                        return publish();
                    }
                    send_sigterm_and_drain_pump_pass();
                    phase_in_hook.store(1, Ordering::Release);
                    withhold_pending_sigterm_in_odd_window(
                        ctx,
                        publish,
                        false,
                        "bounce edge write(\"A\")",
                    )
                }
                1 => {
                    if writes_forwarded < 2 {
                        return withhold_pending_sigterm_in_odd_window(
                            ctx,
                            publish,
                            false,
                            "bounce edge before write(\"R\")",
                        );
                    }
                    // First PreEntry after write("R") completed: NativeSignalCheckpoint
                    // is armed and the one-shot pump kick is already spent.
                    assert!(control.native_signal_owner());
                    assert!(control.zone_record().is_some());
                    let sample = OddWindowRecoverySample::from_counters(retained.el1_counters());
                    *pre_in_hook.lock().unwrap() = Some(sample);
                    phase_in_hook.store(2, Ordering::Release);
                    withhold_pending_sigterm_in_odd_window(
                        ctx,
                        publish,
                        true,
                        "bounce edge write(\"R\") return",
                    )
                }
                2 => {
                    let (boundary, res) =
                        OddWindowRecoveryBoundary::capture(publish, retained.el1_counters());
                    *boundary_in_hook.lock().unwrap() = Some(boundary);
                    phase_in_hook.store(3, Ordering::Release);
                    res
                }
                _ => {
                    if carrick_el1_abi::peek_pending_host_work(carrick_el1_abi::SlotId::new(0)) {
                        leaked_in_hook.fetch_add(1, Ordering::AcqRel);
                    }
                    publish()
                }
            }
        }),
    )
    .map(|(run, metrics)| {
        assert!(metrics.executor_entries > 0);
        run
    });
    clear_host_signal_pending();
    let run = run_res.expect(
        "pure EL0 spin after write(\"R\") must recover from odd seqlock via InterruptHostWork bounce",
    );
    assert_eq!(
        phase.load(Ordering::Acquire),
        3,
        "bounce edge witness must traverse all phases through recovery"
    );
    let pre = pre_recovery
        .lock()
        .unwrap()
        .expect("pre-recovery sample recorded");
    let boundary = recovery_boundary
        .lock()
        .unwrap()
        .expect("recovery boundary recorded");
    let final_sample = retained_meta
        .lock()
        .unwrap()
        .as_ref()
        .map(|r| OddWindowRecoverySample::from_counters(r.el1_counters()))
        .expect("retained EL1 metadata available after run");
    let (recovery_futex_fwd, recovery_irq_host_work) = boundary.post_sample.delta_since(pre);
    let (post_futex_fwd, post_irq_host_work) = final_sample.delta_since(boundary.post_sample);
    println!(
        "soft odd-seqlock bounce edge: exit={} stdout={:?} census={:?} recovery_delta=(futex_fwd={recovery_futex_fwd}, irq_host_work={recovery_irq_host_work}) post_delta=(futex_fwd={post_futex_fwd}, irq_host_work={post_irq_host_work})",
        run.exit_code, run.stdout, run.reply_census
    );
    assert_eq!(run.terminating_fault, None);
    assert_eq!(run.counted_enosys, Vec::new());
    assert!(boundary.pending_before_publish);
    assert!(!boundary.pending_after_publish);
    assert!(!boundary.pending_host_work_at_boundary);
    assert_eq!(
        recovery_irq_host_work, 1,
        "syscall-return odd window must recover via exactly one InterruptHostWork bounce: pre={pre:?} boundary={boundary:?}"
    );
    assert_eq!(
        recovery_futex_fwd, 0,
        "pure EL0 spin must not use futex forward: pre={pre:?} boundary={boundary:?}"
    );
    assert_eq!(
        post_futex_fwd + post_irq_host_work,
        0,
        "pending_host_work must not fire again after bounce recovery: boundary={boundary:?} final={final_sample:?}"
    );
    assert_eq!(leaked_pending_work.load(Ordering::Acquire), 0);
    assert_eq!(run.stdout, b"ART");
    assert_eq!(run.exit_code, 0);
}

/// Deterministic #4127 edge witness (Edge B — `FUTEX_WAKE_PRIVATE` forward):
/// a ring-bound root completes `write(1, "R", 1)` and enters a ring-served
/// `FUTEX_WAKE_PRIVATE` loop. After consuming the one-shot pump kick before
/// `write("R")`, the hook holds the odd seqlock on the first `PreEntry` after
/// `write("R")` (letting `EL0_SIGNAL_HOOK` finish `write("R")` and bounce to
/// `ret = None` right at loop entry), then forces the measured odd `zone_record`
/// window on the second `PreEntry` (direct EL0 resume with `ret = None`).
///
/// `entering_loaded` must mark `pending_host_kick` (not owed return work), so
/// the guest's next `FUTEX_WAKE_PRIVATE` completes in ring (`ring_completed == 2`
/// across `rt_sigaction` and `futex`) and leaves via the kick boundary
/// (`futex_fwd` delta == 0, `InterruptHostWork` delta == 0); the immediately
/// following `PreEntry` must publish `SIGTERM` with `pending_host_work` cleared
/// (never doubled over the rest of the run), and the handler must run once
/// (`stdout == b"ART"`, `exit_code == 0`).
///
/// Killed by M1 (drop `mark_pending_host_kick` -> futex loop exhausts budget)
/// and M2 (double/unsettled `pending_host_work` -> extra post-recovery work or
/// leaked bit). `has_owed_return_work` decline in `dispatch.rs` is checked by
/// M4 against `soft_root_wait4_under_pending_host_work_reruns_in_ring`.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_zone_host_sigterm_odd_window_at_el0_recovers_via_futex_forward() {
    use carrick_runtime::vcpu_loop::executor::carrier::soft_a64::{
        RootLaunch, SoftSignalPublishSite, run_soft_a64_root,
    };
    use std::sync::atomic::AtomicUsize;

    let _carrier_lock = lock_soft_carrier_test();
    const SIGTERM: u16 = 15;
    const NR_WRITE: u16 = 64;
    const FUTEX_WAKE_PRIVATE: u16 = 129;
    const A_BYTE_OFFSET: u64 = 0x100;
    const R_BYTE_OFFSET: u64 = 0x108;
    const T_BYTE_OFFSET: u64 = 0x110;
    const HANDLER_WORD: usize = 0x800 / 4;
    const RESTORER_WORD: usize = 0xc00 / 4;

    let mut action = [0u8; 32];
    action[..8].copy_from_slice(&(CODE_VA + 0x800).to_le_bytes());
    action[8..16].copy_from_slice(&SA_RESTORER.to_le_bytes());
    action[16..24].copy_from_slice(&(CODE_VA + 0xc00).to_le_bytes());

    let mut code = Vec::new();
    // rt_sigaction(SIGTERM, &action, NULL, 8)
    code.push(movz(0, SIGTERM, 0));
    code.extend(mov32(1, DATA_VA + SIGACTION_OFFSET));
    code.push(movz(2, 0, 0));
    code.push(movz(3, 8, 0));
    code.push(movz(8, NR_RT_SIGACTION, 0));
    code.push(A64_SVC_0);
    // write(1, "A", 1) + write(1, "R", 1): consume one-shot pump kick before
    // write("R"), then land deterministically at the futex loop with ret = None.
    code.push(movz(0, 1, 0));
    code.extend(mov32(1, DATA_VA + A_BYTE_OFFSET));
    code.push(movz(2, 1, 0));
    code.push(movz(8, NR_WRITE, 0));
    code.push(A64_SVC_0);
    code.push(movz(0, 1, 0));
    code.extend(mov32(1, DATA_VA + R_BYTE_OFFSET));
    code.push(movz(2, 1, 0));
    code.push(movz(8, NR_WRITE, 0));
    code.push(A64_SVC_0);
    // Ring-served FUTEX_WAKE_PRIVATE loop until handler writes CAUGHT_OFFSET.
    let loop_idx = code.len();
    code.extend(mov32(0, DATA_VA + WORD_OFFSET));
    code.push(movz(1, FUTEX_WAKE_PRIVATE, 0));
    code.push(movz(2, 1, 0));
    code.push(movz(3, 0, 0));
    code.push(movz(4, 0, 0));
    code.push(movz(5, 0, 0));
    code.push(movz(8, NR_FUTEX, 0));
    code.push(A64_SVC_0);
    code.extend(mov32(9, DATA_VA + CAUGHT_OFFSET));
    code.push(ldr(21, 9, 0));
    code.push(0xf100_02bf); // cmp x21, #0
    let branch_idx = code.len();
    let rel = (loop_idx as isize - branch_idx as isize) as i32;
    let imm19 = ((rel as u32) & 0x7_ffff) << 5;
    code.push(0x5400_0000 | imm19); // b.eq loop_idx
    code.push(ldr(22, 9, 8));
    code.push(sub_imm(0, 21, u32::from(SIGTERM)));
    code.push(sub_imm(22, 22, 1));
    code.push(orr(0, 0, 22));
    exit_with_x0(&mut code);
    assert!(code.len() <= HANDLER_WORD);
    code.resize(HANDLER_WORD, A64_NOP);
    // Handler: write(1, "T", 1), record signum and increment count.
    code.push(mov(19, 0));
    code.push(mov(20, 30));
    code.push(movz(0, 1, 0));
    code.extend(mov32(1, DATA_VA + T_BYTE_OFFSET));
    code.push(movz(2, 1, 0));
    code.push(movz(8, NR_WRITE, 0));
    code.push(A64_SVC_0);
    code.extend(mov32(9, DATA_VA + CAUGHT_OFFSET));
    code.push(str_imm(19, 9, 0));
    code.push(ldr(22, 9, 8));
    code.push(add_imm(22, 22, 1));
    code.push(str_imm(22, 9, 8));
    code.push(mov(30, 20));
    code.push(A64_RET);
    code.resize(RESTORER_WORD, A64_NOP);
    code.push(movz(8, NR_RT_SIGRETURN, 0));
    code.push(A64_SVC_0);

    let elf = build_elf(
        &code,
        &[
            (SIGACTION_OFFSET, &action),
            (A_BYTE_OFFSET, b"A"),
            (R_BYTE_OFFSET, b"R"),
            (T_BYTE_OFFSET, b"T"),
        ],
    );
    let el1 = production_el1();
    let mut config = SoftSingleProcessConfig::new(&elf, "/host-sigterm-odd-futex-edge");
    config.el1_elf_override = Some(&el1);

    let retained_meta = Arc::new(Mutex::new(None));
    let retained_in_setup = Arc::clone(&retained_meta);
    let retained_in_hook = Arc::clone(&retained_meta);
    // Phases:
    // 0: before write("A") completes
    // 1: SIGTERM sent + pump drained after write("A"); hold odd window until write("R") completes
    // 2: first PreEntry after write("R") (NativeSignalCheckpoint) — hold odd window so
    //    EL0_SIGNAL_HOOK completes write("R") and bounces to direct EL0 resume (ret = None)
    // 3: second PreEntry after write("R") (direct EL0 entry right at futex loop) —
    //    record pre_recovery and hold odd window one final time
    // 4: recovery PreEntry after FUTEX_WAKE_PRIVATE forward; publish SIGTERM
    // 5: monitoring remainder of run for zero duplicate host work
    let phase = Arc::new(AtomicUsize::new(0));
    let phase_in_hook = Arc::clone(&phase);
    let pre_recovery = Arc::new(Mutex::new(None::<OddWindowRecoverySample>));
    let pre_in_hook = Arc::clone(&pre_recovery);
    let recovery_boundary = Arc::new(Mutex::new(None::<OddWindowRecoveryBoundary>));
    let boundary_in_hook = Arc::clone(&recovery_boundary);
    let leaked_pending_work = Arc::new(AtomicUsize::new(0));
    let leaked_in_hook = Arc::clone(&leaked_pending_work);

    let run_res = run_soft_a64_root(
        &config,
        RootLaunch::for_test(
            HostBlockRunner::new().expect("native arm64 block runner"),
            move |engine| {
                engine.vcpu_mut().set_block_bound(100_000, 50);
                let retained = engine
                    .vm()
                    .retained_metadata()
                    .map_err(|e| format!("retain soft EL1 metadata: {e}"))?;
                *retained_in_setup.lock().unwrap() = Some(retained);
                Ok(())
            },
        )
        .with_signal_hook(move |site, ctx, publish| {
            if site != SoftSignalPublishSite::PreEntry {
                return publish();
            }
            let retained = retained_in_hook
                .lock()
                .unwrap()
                .clone()
                .expect("retained EL1 metadata available");
            let writes_forwarded =
                retained.el1_counters().forwarded[usize::from(NR_WRITE)].load(Ordering::Acquire);
            let control = ctx.thread().control_slot();
            match phase_in_hook.load(Ordering::Acquire) {
                0 => {
                    if writes_forwarded < 1 {
                        return publish();
                    }
                    send_sigterm_and_drain_pump_pass();
                    phase_in_hook.store(1, Ordering::Release);
                    withhold_pending_sigterm_in_odd_window(
                        ctx,
                        publish,
                        false,
                        "futex edge write(\"A\")",
                    )
                }
                1 => {
                    if writes_forwarded < 2 {
                        return withhold_pending_sigterm_in_odd_window(
                            ctx,
                            publish,
                            false,
                            "futex edge before write(\"R\")",
                        );
                    }
                    // First PreEntry after write("R"): let EL0_SIGNAL_HOOK bounce
                    // once so the next PreEntry resumes directly at EL0 (ret = None).
                    phase_in_hook.store(2, Ordering::Release);
                    withhold_pending_sigterm_in_odd_window(
                        ctx,
                        publish,
                        false,
                        "futex edge write(\"R\") bounce",
                    )
                }
                2 => {
                    // Direct EL0 entry right at the FUTEX_WAKE_PRIVATE loop.
                    assert!(control.native_signal_owner());
                    assert!(control.zone_record().is_some());
                    let sample = OddWindowRecoverySample::from_counters(retained.el1_counters());
                    *pre_in_hook.lock().unwrap() = Some(sample);
                    phase_in_hook.store(3, Ordering::Release);
                    withhold_pending_sigterm_in_odd_window(
                        ctx,
                        publish,
                        true,
                        "futex edge direct EL0 entry",
                    )
                }
                3 => {
                    let (boundary, res) =
                        OddWindowRecoveryBoundary::capture(publish, retained.el1_counters());
                    *boundary_in_hook.lock().unwrap() = Some(boundary);
                    phase_in_hook.store(4, Ordering::Release);
                    res
                }
                _ => {
                    if carrick_el1_abi::peek_pending_host_work(carrick_el1_abi::SlotId::new(0)) {
                        leaked_in_hook.fetch_add(1, Ordering::AcqRel);
                    }
                    publish()
                }
            }
        }),
    )
    .map(|(run, metrics)| {
        assert!(metrics.executor_entries > 0);
        run
    });
    clear_host_signal_pending();
    let run = run_res.expect(
        "FUTEX_WAKE_PRIVATE loop after direct-EL0 odd seqlock must recover via futex forward",
    );
    assert_eq!(
        phase.load(Ordering::Acquire),
        4,
        "futex-forward edge witness must traverse all phases through recovery"
    );
    let pre = pre_recovery
        .lock()
        .unwrap()
        .expect("pre-recovery sample recorded");
    let boundary = recovery_boundary
        .lock()
        .unwrap()
        .expect("recovery boundary recorded");
    let final_sample = retained_meta
        .lock()
        .unwrap()
        .as_ref()
        .map(|r| OddWindowRecoverySample::from_counters(r.el1_counters()))
        .expect("retained EL1 metadata available after run");
    let (recovery_futex_fwd, recovery_irq_host_work) = boundary.post_sample.delta_since(pre);
    let (post_futex_fwd, post_irq_host_work) = final_sample.delta_since(boundary.post_sample);
    println!(
        "soft odd-seqlock futex-forward edge: exit={} stdout={:?} census={:?} recovery_delta=(futex_fwd={recovery_futex_fwd}, irq_host_work={recovery_irq_host_work}) post_delta=(futex_fwd={post_futex_fwd}, irq_host_work={post_irq_host_work})",
        run.exit_code, run.stdout, run.reply_census
    );
    assert_eq!(run.terminating_fault, None);
    assert_eq!(run.counted_enosys, Vec::new());
    assert!(boundary.pending_before_publish);
    assert!(!boundary.pending_after_publish);
    assert!(!boundary.pending_host_work_at_boundary);
    assert_eq!(
        recovery_futex_fwd, 0,
        "direct-EL0 odd window under mark_pending_host_kick must complete FUTEX_WAKE_PRIVATE in ring instead of forwarding: pre={pre:?} boundary={boundary:?}"
    );
    assert_eq!(
        recovery_irq_host_work, 0,
        "direct-EL0 odd window must not use InterruptHostWork bounce: pre={pre:?} boundary={boundary:?}"
    );
    assert_eq!(
        run.reply_census.ring_completed, 2,
        "rt_sigaction and FUTEX_WAKE_PRIVATE must both complete in ring: {:?}",
        run.reply_census
    );
    assert_eq!(
        post_futex_fwd, 0,
        "no additional FUTEX_WAKE_PRIVATE forward may occur after recovery: boundary={boundary:?} final={final_sample:?}"
    );
    // The recovery PreEntry returns from the forwarded FUTEX_WAKE_PRIVATE
    // (`pending_syscall_return().is_some()`), so `soft_native_signal_checkpoint`
    // (#3368) sends exactly one `VcpuKick` (`post_irq_host_work == 1`) to
    // surface at EL0 once the syscall return completes and deliver SIGTERM.
    // Any extra bounce (e.g. from leaking `pending_host_work`) pushes
    // `post_irq_host_work >= 2`.
    assert_eq!(
        post_irq_host_work, 1,
        "futex-forward recovery must take exactly the one #3368 return-boundary kick and no duplicate pending_host_work bounce: boundary={boundary:?} final={final_sample:?}"
    );
    assert_eq!(leaked_pending_work.load(Ordering::Acquire), 0);
    assert_eq!(run.stdout, b"ART");
    assert_eq!(run.exit_code, 0);
}

/// #4078 soft AArch64 production-entry witness: a guest installs a `SIGUSR1`
/// handler with `sa_restorer = 0` (so EL1 points `x30` at the kernel sigreturn
/// trampoline `0x30_0000_0000`, matching Go on arm64), raises `SIGUSR1`, and
/// enters `rt_sigreturn` while `pending_host_work` is armed on slot 0.
///
/// Red on main: EL1 declines `139 (rt_sigreturn)` with `ForwardOriginal`,
/// `soft_a64` capability-refuses it with `-ENOSYS` (`SignalDelivery::DefaultActionOnly`),
/// and EL0 walks off the 16 KiB trampoline page to die with `SIGILL` at `0x3000004000`.
/// Green with the fix: EL1 rewinds onto `svc #0`, settles `pending_host_work`
/// through `ServedBoundary::Completed`, and restores the interrupted context in
/// ring on rerun, exiting 0 with zero counted `ENOSYS`.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_rt_sigreturn_under_pending_host_work_rewinds_and_resumes() {
    use carrick_runtime::vcpu_loop::executor::carrier::soft_a64::{
        RootLaunch, SoftSignalPublishSite, run_soft_a64_root,
    };
    use std::sync::atomic::AtomicUsize;

    let _carrier_lock = lock_soft_carrier_test();
    const NR_WRITE: u16 = 64;
    const NR_GETTID: u16 = 178;
    const H_BYTE_OFFSET: u64 = 0x110;
    const HANDLER_WORD: usize = 0x800 / 4;

    // `sa_flags = 0`, `sa_restorer = 0`: EL1 sets x30 = LINUX_SIGRETURN_TRAMPOLINE_BASE.
    let mut action = [0u8; 32];
    action[..8].copy_from_slice(&(CODE_VA + 0x800).to_le_bytes());

    let mut code = Vec::new();
    // rt_sigaction(SIGUSR1, &action, NULL, 8)
    code.push(movz(0, SIGUSR1, 0));
    code.extend(mov32(1, DATA_VA + SIGACTION_OFFSET));
    code.push(movz(2, 0, 0));
    code.push(movz(3, 8, 0));
    code.push(movz(8, NR_RT_SIGACTION, 0));
    code.push(A64_SVC_0);
    code.push(mov(19, 0));
    // kill(getpid(), SIGUSR1)
    code.push(movz(8, NR_GETPID, 0));
    code.push(A64_SVC_0);
    code.push(movz(1, SIGUSR1, 0));
    code.push(movz(8, NR_KILL, 0));
    code.push(A64_SVC_0);
    code.push(mov(20, 0));
    // After rt_sigreturn resumes: exit (caught - SIGUSR1) + sigaction + kill.
    code.extend(mov32(9, DATA_VA + CAUGHT_OFFSET));
    code.push(ldr(21, 9, 0));
    code.push(sub_imm(0, 21, u32::from(SIGUSR1)));
    code.push(add(0, 0, 19));
    code.push(add(0, 0, 20));
    exit_with_x0(&mut code);
    assert!(code.len() <= HANDLER_WORD);
    code.resize(HANDLER_WORD, A64_NOP);

    // Handler: write(1, "H", 1), record caught signum, then call `gettid()`
    // as the final syscall before `ret` to the kernel sigreturn trampoline.
    // `gettid()` completes in ring via `ServedBoundary::Completed` (`HVC #2`),
    // so gating the `PreEntry` hook on `served[NR_GETTID] >= 1` guarantees no
    // intervening syscall runs before `rt_sigreturn` (139):
    // - Phase 0 -> 1: PreEntry returning from `gettid()` marks pending_host_work,
    //   making `SignalCheck` bounce through `HVC #4` to EL0.
    // - Phase 1 -> 2: PreEntry resuming directly at EL0 right before
    //   `mov x30, x20; ret` marks pending_host_work so `rt_sigreturn` traps
    //   into EL1 with host work owed.
    code.push(mov(19, 0));
    code.push(mov(20, 30)); // save LR (0x30_0000_0000) across handler SVCs
    code.push(movz(0, 1, 0));
    code.extend(mov32(1, DATA_VA + H_BYTE_OFFSET));
    code.push(movz(2, 1, 0));
    code.push(movz(8, NR_WRITE, 0));
    code.push(A64_SVC_0);
    code.extend(mov32(9, DATA_VA + CAUGHT_OFFSET));
    code.push(str_imm(19, 9, 0));
    code.push(movz(8, NR_GETTID, 0));
    code.push(A64_SVC_0);
    code.push(mov(30, 20));
    code.push(A64_RET);

    let elf = build_elf(&code, &[(SIGACTION_OFFSET, &action), (H_BYTE_OFFSET, b"H")]);
    let el1 = production_el1();
    let mut config = SoftSingleProcessConfig::new(&elf, "/rt-sigreturn-owed-work");
    config.el1_elf_override = Some(&el1);

    let el1_counters = Arc::new(Mutex::new(None));
    let el1_counters_in_setup = Arc::clone(&el1_counters);
    let arm_phase = Arc::new(AtomicUsize::new(0));
    let arm_phase_in_hook = Arc::clone(&arm_phase);

    let (run, metrics) = run_soft_a64_root(
        &config,
        RootLaunch::for_test(
            HostBlockRunner::new().expect("native arm64 block runner"),
            move |engine| {
                let retained = engine
                    .vm()
                    .retained_metadata()
                    .map_err(|e| format!("retain soft EL1 metadata: {e}"))?;
                *el1_counters_in_setup.lock().unwrap() = Some(retained);
                Ok(())
            },
        )
        .with_signal_hook(move |site, _ctx, publish| {
            publish()?;
            if site == SoftSignalPublishSite::PreEntry {
                let handler_gettid_served =
                    el1_counters
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_some_and(|retained| {
                            retained.el1_counters().served[usize::from(NR_GETTID)]
                                .load(Ordering::Acquire)
                                >= 1
                        });
                if handler_gettid_served {
                    let phase = arm_phase_in_hook.load(Ordering::Acquire);
                    if phase < 2 {
                        arm_phase_in_hook.store(phase + 1, Ordering::Release);
                        carrick_el1_abi::mark_pending_host_work(0);
                    }
                }
            }
            Ok(())
        }),
    )
    .expect("rt_sigreturn under owed host work must complete cleanly");
    assert!(metrics.executor_entries > 0);
    assert_eq!(
        arm_phase.load(Ordering::Acquire),
        2,
        "witness must have armed pending_host_work on direct EL0 entry before rt_sigreturn"
    );
    let served = sample_el1_served(&run.engine);
    println!(
        "rt_sigreturn under pending_host_work: exit={} stdout={:?} fault={:?} census={:?} served={served:?} counted_enosys={:?}",
        run.exit_code, run.stdout, run.terminating_fault, run.reply_census, run.counted_enosys
    );
    assert_eq!(
        run.terminating_fault, None,
        "must not fault off the sigreturn trampoline at 0x3000004000"
    );
    assert_eq!(
        run.counted_enosys,
        Vec::new(),
        "rt_sigreturn must never be refused with counted ENOSYS"
    );
    // Rewound `rt_sigreturn` settles via `ServedBoundary::RerunAfterWork`
    // (no fake completion), so only `rt_sigaction`, `getpid`, `kill`, and
    // handler `gettid` bump `ring_completed`.
    assert_eq!(
        run.reply_census.ring_completed, 4,
        "rt_sigaction, getpid, kill, and handler gettid must settle via ring_completed (not rewound rt_sigreturn): {:?}",
        run.reply_census
    );
    assert_eq!(run.stdout, b"H");
    assert_eq!(run.exit_code, 0);
    assert!(
        served
            .iter()
            .any(|&(nr, _, count)| nr == u64::from(NR_RT_SIGRETURN) && count == 1),
        "rt_sigreturn must be served once in ring: {served:?}"
    );
}

/// #2941 on soft A64: the root's `exit_group(0x29)` traps into EL1 while its
/// task owes host work. The shared dispatcher declines it before the
/// lifecycle owner runs; that decline rewinds onto `svc #0` and publishes
/// `ServedBoundary::Completed`, so the soft carrier settles the work and the
/// exit reruns in ring: exit 0x29, `exit_group` served once in ring and never
/// forwarded. Red on main: the decline took the host replay
/// (`ForwardOriginal`), counted as a forward of `exit_group`.
///
/// The arming mirrors the `rt_sigreturn` witness above: the first PreEntry
/// mark after the ring-served `getpid` is settled by the return path's
/// signal check; the second lands on the direct EL0 entry right before the
/// exit's `svc #0`.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_exit_group_under_pending_host_work_reruns_in_ring() {
    use carrick_runtime::vcpu_loop::executor::carrier::soft_a64::{
        RootLaunch, SoftSignalPublishSite, run_soft_a64_root,
    };
    use std::sync::atomic::AtomicUsize;

    let _carrier_lock = lock_soft_carrier_test();
    const STATUS: u16 = 0x29;

    let mut code = Vec::new();
    code.push(movz(8, NR_GETPID, 0));
    code.push(A64_SVC_0);
    code.push(movz(0, STATUS, 0));
    exit_with_x0(&mut code);

    let elf = build_elf(&code, &[]);
    let el1 = production_el1();
    let mut config = SoftSingleProcessConfig::new(&elf, "/exit-group-owed-work");
    config.el1_elf_override = Some(&el1);

    let el1_counters = Arc::new(Mutex::new(None));
    let el1_counters_in_setup = Arc::clone(&el1_counters);
    let el1_counters_in_hook = Arc::clone(&el1_counters);
    let arm_phase = Arc::new(AtomicUsize::new(0));
    let arm_phase_in_hook = Arc::clone(&arm_phase);

    let (run, metrics) = run_soft_a64_root(
        &config,
        RootLaunch::for_test(
            HostBlockRunner::new().expect("native arm64 block runner"),
            move |engine| {
                let retained = engine
                    .vm()
                    .retained_metadata()
                    .map_err(|e| format!("retain soft EL1 metadata: {e}"))?;
                *el1_counters_in_setup.lock().unwrap() = Some(retained);
                Ok(())
            },
        )
        .with_signal_hook(move |site, _ctx, publish| {
            publish()?;
            if site == SoftSignalPublishSite::PreEntry {
                let getpid_served =
                    el1_counters_in_hook
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_some_and(|retained| {
                            retained.el1_counters().served[usize::from(NR_GETPID)]
                                .load(Ordering::Acquire)
                                >= 1
                        });
                if getpid_served {
                    let phase = arm_phase_in_hook.load(Ordering::Acquire);
                    if phase < 2 {
                        arm_phase_in_hook.store(phase + 1, Ordering::Release);
                        carrick_el1_abi::mark_pending_host_work(0);
                    }
                }
            }
            Ok(())
        }),
    )
    .expect("exit_group under owed host work must complete cleanly");
    assert!(metrics.executor_entries > 0);
    assert_eq!(
        arm_phase.load(Ordering::Acquire),
        2,
        "witness must have armed pending_host_work on direct EL0 entry before exit_group"
    );
    let retained = el1_counters.lock().unwrap();
    let counters = retained
        .as_ref()
        .expect("retained EL1 counters")
        .el1_counters();
    let forwarded = counters.forwarded[usize::from(NR_EXIT_GROUP)].load(Ordering::Acquire);
    let served = counters.served[usize::from(NR_EXIT_GROUP)].load(Ordering::Acquire);
    println!(
        "exit_group under pending_host_work: exit={} fault={:?} census={:?} served={served} forwarded={forwarded} counted_enosys={:?}",
        run.exit_code, run.terminating_fault, run.reply_census, run.counted_enosys
    );
    assert_eq!(run.terminating_fault, None);
    assert_eq!(run.counted_enosys, Vec::new());
    assert_eq!(
        forwarded, 0,
        "a declined exit_group must never take the host replay"
    );
    assert_eq!(served, 1, "exit_group must be served once in ring on rerun");
    assert_eq!(run.exit_code, i32::from(STATUS));
}

/// #4174 on soft A64: the root's thread `clone(0x003d_0f00, ...)` traps into
/// EL1 while its task owes host work. The shared dispatcher declines it before
/// `serve_clone` runs (`CloneDispatchHostWork`); that decline rewinds onto
/// `svc #0` and publishes `ServedBoundary::Completed`, so the soft carrier
/// settles the work and `clone` reruns in ring. The admitted root owns ring
/// thread stock (#4118), so the rerun births directly: one declined entry,
/// one ring service, and no unmanaged stock demand or host dispatch.
///
/// Red before the fix: EL1 declined `clone(220)` with `ForwardOriginal`,
/// forwarding `DispatchOutcome::CloneThread` to `soft_a64`, which killed the
/// worker (`SnapshotRestoreFailed`) exactly as observed on `cpython-hashlib`
/// (`49912104335`, `49912099221`).
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_thread_clone_under_pending_host_work_reruns_in_ring() {
    use carrick_runtime::vcpu_loop::executor::carrier::soft_a64::{
        RootLaunch, SoftSignalPublishSite, run_soft_a64_root,
    };
    use std::sync::atomic::AtomicUsize;

    let _carrier_lock = lock_soft_carrier_test();
    const NR_CLONE: u16 = 220;
    const NR_EXIT: u16 = 93;
    const NR_SCHED_YIELD: u16 = 124;
    // Exact pthread_create flags observed on cpython-hashlib (#4174).
    const CLONE_FLAGS: u64 = 0x003d_0f00;
    const CHILD_STACK_OFFSET: u64 = 0x0e00;
    const TID_OFFSET: u64 = 0x0200;
    const SENTINEL_OFFSET: u64 = 0x0210;
    const TLS_OFFSET: u64 = 0x0300;
    const SENTINEL_VALUE: u16 = 0x5a;
    const fn cbz(rt: u32, rel_words: i32) -> u32 {
        0xb400_0000 | (((rel_words as u32) & 0x7ffff) << 5) | rt
    }

    let mut code = Vec::new();
    // Touch the RW data page before getpid so TidOutput::capture sees a
    // resident writable mapping when serve_clone reruns in ring.
    code.extend(mov32(9, DATA_VA + TID_OFFSET));
    code.push(str_imm(31, 9, 0));
    // Arm the PreEntry hook on the direct EL0 entry right before clone(220).
    code.push(movz(8, NR_GETPID, 0));
    code.push(A64_SVC_0);
    // clone(CLONE_FLAGS, child_stack, &tid, tls, &tid)
    code.extend(mov32(0, CLONE_FLAGS));
    code.extend(mov32(1, DATA_VA + CHILD_STACK_OFFSET));
    code.extend(mov32(2, DATA_VA + TID_OFFSET));
    code.extend(mov32(3, DATA_VA + TLS_OFFSET));
    code.extend(mov32(4, DATA_VA + TID_OFFSET));
    code.push(movz(8, NR_CLONE, 0));
    code.push(A64_SVC_0);
    let br_child = code.len();
    code.push(A64_NOP); // patched to cbz x0, child

    // Parent: wait until child writes SENTINEL_VALUE to DATA_VA + SENTINEL_OFFSET.
    let spin_label = code.len();
    code.extend(mov32(9, DATA_VA + SENTINEL_OFFSET));
    code.push(ldr(10, 9, 0));
    let br_done = code.len();
    code.push(A64_NOP); // patched to cbnz x10, done
    code.push(movz(8, NR_SCHED_YIELD, 0));
    code.push(A64_SVC_0);
    code.push(movz(11, 1, 0));
    let br_spin = code.len();
    code.push(cbnz(11, (spin_label as i32) - (br_spin as i32)));

    let done_label = code.len();
    code[br_done] = cbnz(10, (done_label as i32) - (br_done as i32));
    code.push(sub_imm(0, 10, u32::from(SENTINEL_VALUE)));
    exit_with_x0(&mut code);

    let child_label = code.len();
    code[br_child] = cbz(0, (child_label as i32) - (br_child as i32));
    code.extend(mov32(9, DATA_VA + SENTINEL_OFFSET));
    code.push(movz(10, SENTINEL_VALUE, 0));
    code.push(str_imm(10, 9, 0));
    code.push(movz(0, 0, 0));
    code.push(movz(8, NR_EXIT, 0));
    code.push(A64_SVC_0);

    let elf = build_elf(&code, &[]);
    let el1 = production_el1();
    let mut config = SoftSingleProcessConfig::new(&elf, "/thread-clone-owed-work");
    config.el1_elf_override = Some(&el1);

    let el1_counters = Arc::new(Mutex::new(None));
    let el1_counters_in_setup = Arc::clone(&el1_counters);
    let el1_counters_in_hook = Arc::clone(&el1_counters);
    let arm_phase = Arc::new(AtomicUsize::new(0));
    let arm_phase_in_hook = Arc::clone(&arm_phase);

    let (run, metrics) = run_soft_a64_root(
        &config,
        RootLaunch::for_test(
            HostBlockRunner::new().expect("native arm64 block runner"),
            move |engine| {
                let retained = engine
                    .vm()
                    .retained_metadata()
                    .map_err(|e| format!("retain soft EL1 metadata: {e}"))?;
                *el1_counters_in_setup.lock().unwrap() = Some(retained);
                Ok(())
            },
        )
        .with_signal_hook(move |site, _ctx, publish| {
            publish()?;
            if site == SoftSignalPublishSite::PreEntry {
                let getpid_served =
                    el1_counters_in_hook
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_some_and(|retained| {
                            retained.el1_counters().served[usize::from(NR_GETPID)]
                                .load(Ordering::Acquire)
                                >= 1
                        });
                if getpid_served {
                    let phase = arm_phase_in_hook.load(Ordering::Acquire);
                    if phase < 2 {
                        arm_phase_in_hook.store(phase + 1, Ordering::Release);
                        carrick_el1_abi::mark_pending_host_work(0);
                    }
                }
            }
            Ok(())
        }),
    )
    .expect("thread clone under owed host work must complete cleanly");
    assert!(metrics.executor_entries > 0);
    assert_eq!(
        arm_phase.load(Ordering::Acquire),
        2,
        "witness must have armed pending_host_work on direct EL0 entry before clone"
    );
    let retained = el1_counters.lock().unwrap();
    let counters = retained
        .as_ref()
        .expect("retained EL1 counters")
        .el1_counters();
    let clone_declines = counters.lifecycle_declines
        [carrick_el1_abi::LifecycleDecline::CloneDispatchHostWork as usize]
        .load(Ordering::Acquire);
    let forwarded = counters.forwarded[usize::from(NR_CLONE)].load(Ordering::Acquire);
    let served = counters.served[usize::from(NR_CLONE)].load(Ordering::Acquire);
    println!(
        "thread clone under pending_host_work: exit={} fault={:?} census={:?} served={served} forwarded={forwarded} clone_declines={clone_declines} counted_enosys={:?}",
        run.exit_code, run.terminating_fault, run.reply_census, run.counted_enosys
    );
    assert_eq!(run.terminating_fault, None);
    assert_eq!(run.counted_enosys, Vec::new());
    assert_eq!(
        clone_declines, 1,
        "one CloneDispatchHostWork decline rewinds the SVC"
    );
    assert_eq!(
        forwarded, 0,
        "a declined thread clone must never take the ForwardOriginal host replay"
    );
    assert_eq!(
        run.reply_census.kernel_dispatched, 0,
        "ring stock needs no host dispatch"
    );
    assert_eq!(run.reply_census.runner_refused, 0);
    assert_eq!(
        served, 1,
        "root ring stock must birth directly on the one rerun after owed work"
    );
    assert_eq!(run.exit_code, 0);
}

/// A root's `wait4` that enters while its task owes host work is settled and
/// rerun in ring. The host holds none of the ring's children: a replay there
/// answered `ECHILD` for a live child (hosted run 51131312384, where the root
/// of `exit_beside_fork.c` lost the wait for its middle process).
///
/// The work is armed at the entry after a call only the host serves, so the
/// next call, `wait4`, is the one that meets it. `scripts/mutants/owed-work-replay.sh`
/// undoes the rerun and must turn this red.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_wait4_under_pending_host_work_reruns_in_ring() {
    use carrick_runtime::vcpu_loop::executor::carrier::soft_a64::{
        RootLaunch, SoftSignalPublishSite, run_soft_a64_root,
    };
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};

    const NR_FACCESSAT: u16 = 48;
    const NR_CLONE: u16 = 220;
    const NR_WAIT4: u16 = 260;
    const SIGCHLD: u16 = 17;
    const STATUS_OFFSET: u64 = 0x40;
    const CHILD_STATUS: u16 = 7;

    let _carrier_lock = lock_soft_carrier_test();
    // clone(SIGCHLD, 0, 0, 0, 0): the child exits at once.
    let mut code = vec![movz(0, SIGCHLD, 0)];
    code.extend((1..5).map(|argument| movz(argument, 0, 0)));
    code.push(movz(8, NR_CLONE, 0));
    code.push(A64_SVC_0);
    let mut child = vec![movz(0, CHILD_STATUS, 0)];
    exit_with_x0(&mut child);
    code.push(cbnz(0, child.len() as i32 + 1));
    code.extend(child);
    code.push(mov(19, 0));
    code.extend(mov32(9, DATA_VA + STATUS_OFFSET));
    code.push(movz(10, 0xffff, 0));
    code.push(str_imm(10, 9, 0));
    // faccessat(0, NULL, 0): EFAULT from the host.
    code.extend((0..4).map(|argument| movz(argument, 0, 0)));
    code.push(movz(8, NR_FACCESSAT, 0));
    code.push(A64_SVC_0);
    // wait4(child, &status, 0, NULL), then exit with the child's status. A
    // failed wait leaves the word 0xffff, which exits 255.
    code.push(mov(0, 19));
    code.extend(mov32(1, DATA_VA + STATUS_OFFSET));
    code.push(movz(2, 0, 0));
    code.push(movz(3, 0, 0));
    code.push(movz(8, NR_WAIT4, 0));
    code.push(A64_SVC_0);
    code.extend(mov32(9, DATA_VA + STATUS_OFFSET));
    code.push(ldr(0, 9, 0));
    code.push(lsr(0, 0, 8));
    exit_with_x0(&mut code);

    let elf = build_elf(&code, &[]);
    let el1 = production_el1();
    let mut config = SoftSingleProcessConfig::new(&elf, "/wait4-owed-work");
    config.el1_elf_override = Some(&el1);

    let el1_counters = Arc::new(Mutex::new(None));
    let el1_counters_in_setup = Arc::clone(&el1_counters);
    let el1_counters_in_hook = Arc::clone(&el1_counters);
    // Two marks mirror the older owed-work witnesses above: the first mark on
    // returning from `faccessat` is consumed by `EL0_SIGNAL_HOOK`'s bounce, so
    // only the second mark on the direct EL0 entry meets `wait4`.
    let arm_phase = Arc::new(AtomicUsize::new(0));
    let arm_phase_in_hook = Arc::clone(&arm_phase);
    let wait4_rerun_seen = Arc::new(AtomicBool::new(false));
    let wait4_rerun_in_hook = Arc::clone(&wait4_rerun_seen);
    let irq_at_phase2 = Arc::new(AtomicU64::new(0));
    let irq_at_phase2_in_hook = Arc::clone(&irq_at_phase2);
    let (run, _metrics) = run_soft_a64_root(
        &config,
        RootLaunch::for_test(
            HostBlockRunner::new().expect("native arm64 block runner"),
            move |engine| {
                let retained = engine
                    .vm()
                    .retained_metadata()
                    .map_err(|e| format!("retain soft EL1 metadata: {e}"))?;
                *el1_counters_in_setup.lock().unwrap() = Some(retained);
                Ok(())
            },
        )
        .with_signal_hook(move |site, _ctx, publish| {
            publish()?;
            if site != SoftSignalPublishSite::PreEntry {
                return Ok(());
            }
            let sample = el1_counters_in_hook
                .lock()
                .unwrap()
                .as_ref()
                .map(|retained| {
                    let c = retained.el1_counters();
                    (
                        c.forwarded[usize::from(NR_FACCESSAT)].load(Ordering::Acquire),
                        c.served[usize::from(NR_WAIT4)].load(Ordering::Acquire),
                        c.forwarded[usize::from(NR_WAIT4)].load(Ordering::Acquire),
                        c.exit_reasons[carrick_el1_abi::El1ExitReason::InterruptHostWork as usize]
                            .load(Ordering::Acquire),
                    )
                });
            let Some((faccessat_fwd, wait4_served, wait4_fwd, irq_host_work)) = sample else {
                return Ok(());
            };
            if faccessat_fwd == 0 {
                return Ok(());
            }
            match arm_phase_in_hook.load(Ordering::Acquire) {
                0 => {
                    arm_phase_in_hook.store(1, Ordering::Release);
                    carrick_el1_abi::mark_pending_host_work(0);
                }
                1 => {
                    irq_at_phase2_in_hook.store(irq_host_work, Ordering::Release);
                    arm_phase_in_hook.store(2, Ordering::Release);
                    carrick_el1_abi::mark_pending_host_work(0);
                }
                2 => {
                    arm_phase_in_hook.store(3, Ordering::Release);
                    let prev_irq = irq_at_phase2_in_hook.load(Ordering::Acquire);
                    if wait4_served == 0 && wait4_fwd == 0 && irq_host_work == prev_irq {
                        wait4_rerun_in_hook.store(true, Ordering::Release);
                    }
                }
                _ => {}
            }
            Ok(())
        }),
    )
    .expect("a wait under owed host work must complete cleanly");
    assert!(
        arm_phase.load(Ordering::Acquire) >= 3,
        "witness must mark pending_host_work on two consecutive entries before wait4 and observe the rerun boundary"
    );
    let retained = el1_counters.lock().unwrap();
    let counters = retained
        .as_ref()
        .expect("retained EL1 counters")
        .el1_counters();
    let forwarded = counters.forwarded[usize::from(NR_WAIT4)].load(Ordering::Acquire);
    let served = counters.served[usize::from(NR_WAIT4)].load(Ordering::Acquire);
    let rerun_seen = wait4_rerun_seen.load(Ordering::Acquire);
    println!(
        "wait4 under pending_host_work: exit={} fault={:?} census={:?} served={served} forwarded={forwarded} rerun_seen={rerun_seen} counted_enosys={:?}",
        run.exit_code, run.terminating_fault, run.reply_census, run.counted_enosys
    );
    assert_eq!(run.terminating_fault, None);
    assert_eq!(run.counted_enosys, Vec::new());
    assert_eq!(
        forwarded, 0,
        "the host must not answer a wait for a ring child"
    );
    assert!(
        rerun_seen,
        "wait4 must be declined before serving and rewound for a rerun (not bounced after serving or forwarded)"
    );
    assert_eq!(
        run.exit_code,
        i32::from(CHILD_STATUS),
        "the root reaps its child"
    );
}

/// `wait4(-4, ...)` under owed host work must report `RerunAfterWork` instead
/// of `Completed`, so the carrier never mistakes `x0 == -4` for `-EINTR` and
/// never steps the PC back onto the instruction before `svc #0`.
#[test]
#[ignore = "requires CARRICK_A64_ELF pointing to the production EL1 ELF (native arm64 host)"]
fn soft_root_wait4_neg_four_under_pending_host_work_does_not_step_back() {
    use carrick_runtime::vcpu_loop::executor::carrier::soft_a64::{
        RootLaunch, SoftSignalPublishSite, run_soft_a64_root,
    };
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};

    const NR_FACCESSAT: u16 = 48;
    const NR_WAIT4: u16 = 260;
    const WNOHANG: u16 = 1;

    let _carrier_lock = lock_soft_carrier_test();
    let mut code = Vec::new();
    // faccessat(0, NULL, 0): EFAULT from the host.
    code.extend((0..4).map(|argument| movz(argument, 0, 0)));
    code.push(movz(8, NR_FACCESSAT, 0));
    code.push(A64_SVC_0);
    // x20 starts at 0; if the carrier erroneously restarts `svc #0` by
    // subtracting 4 from ELR (already at `svc #0`), `add x20, x20, #1` runs
    // twice and the process exits 2 instead of 1.
    code.push(movz(20, 0, 0));
    code.push(0x9280_0060); // mov x0, #-4 (matches -EINTR)
    code.push(movz(1, 0, 0));
    code.push(movz(2, WNOHANG, 0));
    code.push(movz(3, 0, 0));
    code.push(movz(8, NR_WAIT4, 0));
    code.push(add_imm(20, 20, 1));
    code.push(A64_SVC_0);
    code.push(mov(0, 20));
    exit_with_x0(&mut code);

    let elf = build_elf(&code, &[]);
    let el1 = production_el1();
    let mut config = SoftSingleProcessConfig::new(&elf, "/wait4-neg-four-owed-work");
    config.el1_elf_override = Some(&el1);

    let el1_counters = Arc::new(Mutex::new(None));
    let el1_counters_in_setup = Arc::clone(&el1_counters);
    let el1_counters_in_hook = Arc::clone(&el1_counters);
    let arm_phase = Arc::new(AtomicUsize::new(0));
    let arm_phase_in_hook = Arc::clone(&arm_phase);
    let rerun_seen = Arc::new(AtomicBool::new(false));
    let rerun_in_hook = Arc::clone(&rerun_seen);
    let irq_at_phase2 = Arc::new(AtomicU64::new(0));
    let irq_at_phase2_in_hook = Arc::clone(&irq_at_phase2);
    let (run, _metrics) = run_soft_a64_root(
        &config,
        RootLaunch::for_test(
            HostBlockRunner::new().expect("native arm64 block runner"),
            move |engine| {
                let retained = engine
                    .vm()
                    .retained_metadata()
                    .map_err(|e| format!("retain soft EL1 metadata: {e}"))?;
                *el1_counters_in_setup.lock().unwrap() = Some(retained);
                Ok(())
            },
        )
        .with_signal_hook(move |site, _ctx, publish| {
            publish()?;
            if site != SoftSignalPublishSite::PreEntry {
                return Ok(());
            }
            let sample = el1_counters_in_hook
                .lock()
                .unwrap()
                .as_ref()
                .map(|retained| {
                    let c = retained.el1_counters();
                    (
                        c.forwarded[usize::from(NR_FACCESSAT)].load(Ordering::Acquire),
                        c.served[usize::from(NR_WAIT4)].load(Ordering::Acquire),
                        c.forwarded[usize::from(NR_WAIT4)].load(Ordering::Acquire),
                        c.exit_reasons[carrick_el1_abi::El1ExitReason::InterruptHostWork as usize]
                            .load(Ordering::Acquire),
                    )
                });
            let Some((faccessat_fwd, wait4_served, wait4_fwd, irq_host_work)) = sample else {
                return Ok(());
            };
            if faccessat_fwd == 0 {
                return Ok(());
            }
            match arm_phase_in_hook.load(Ordering::Acquire) {
                0 => {
                    arm_phase_in_hook.store(1, Ordering::Release);
                    carrick_el1_abi::mark_pending_host_work(0);
                }
                1 => {
                    irq_at_phase2_in_hook.store(irq_host_work, Ordering::Release);
                    arm_phase_in_hook.store(2, Ordering::Release);
                    carrick_el1_abi::mark_pending_host_work(0);
                }
                2 => {
                    arm_phase_in_hook.store(3, Ordering::Release);
                    let prev_irq = irq_at_phase2_in_hook.load(Ordering::Acquire);
                    if wait4_served == 0 && wait4_fwd == 0 && irq_host_work == prev_irq {
                        rerun_in_hook.store(true, Ordering::Release);
                    }
                }
                _ => {}
            }
            Ok(())
        }),
    )
    .expect("wait4(-4) under owed host work must not step back before svc #0");
    assert!(arm_phase.load(Ordering::Acquire) >= 3);
    assert!(rerun_seen.load(Ordering::Acquire));
    assert_eq!(run.terminating_fault, None);
    assert_eq!(run.counted_enosys, Vec::new());
    assert_eq!(
        run.exit_code, 1,
        "add x20, x20, #1 before svc #0 must execute exactly once"
    );
}
