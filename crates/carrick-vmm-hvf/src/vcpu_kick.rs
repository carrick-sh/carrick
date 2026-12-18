//! Cross-thread vCPU "kick": force a guest thread out of `hv_vcpu_run` so the
//! trap loop can deliver a pending signal promptly, even when the target is
//! spinning in guest userspace (not parked in a host syscall, where the
//! [`crate::io_wait`] self-pipe would wake it).
//!
//! This is the macOS-native realisation of the "interrupt a running vCPU"
//! primitive — Apple's `hv_vcpus_exit(ids, count)` forces the named vCPUs to
//! return from `hv_vcpu_run` with `ExitReason::CANCELED`. It ONLY affects a
//! vCPU that is currently executing the guest; a vCPU sitting in a host syscall
//! (e.g. `kevent`) is unaffected, which is exactly why blocking I/O waits watch
//! the self-pipe instead. The two mechanisms compose: the pipe covers parked
//! threads, the kick covers in-guest threads.
//!
//! Each guest thread publishes a [`VcpuKickHandle`] (a `Send`/`Sync` weak
//! reference to its vCPU) into the shared [`VcpuKicker`] when it starts running
//! and removes it on exit. A signalling thread (running a `tgkill` syscall, or
//! the process-directed signal pump) looks the target up and kicks it.

// The registry bookkeeping (the two maps + SeqCst handshake) now lives in
// carrick_hal::GenericVcpuRegistry (aliased as `VcpuKicker` below); only the
// VcpuKickHandle kick mechanism stays here, so the HashMap/Mutex/ThreadId the
// old struct used are no longer needed.

// ---------------------------------------------------------------------------
// carrick-hal trait impls: VcpuKick + VcpuRegistry
// ---------------------------------------------------------------------------
// These are forwarding impls only.  No behaviour is changed: every method
// delegates to the existing VcpuKickHandle / VcpuKicker methods verbatim.
// The AtomicBool orderings are preserved exactly (SeqCst throughout).
// ---------------------------------------------------------------------------

impl carrick_hal::VcpuKick for VcpuKickHandle {
    #[inline]
    fn kick(&self) {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            if crate::gic::interrupt_model() == crate::gic::InterruptModel::Gic {
                if let Some(slot) = self.mailbox_slot {
                    carrick_el1_abi::mark_pending_host_kick(slot);
                } else {
                    carrick_el1_abi::mark_pending_host_kick_all();
                }
            } else if let Some(slot) = self.mailbox_slot {
                carrick_el1_abi::mark_pending_host_work(slot);
            } else {
                carrick_el1_abi::mark_pending_host_work_all();
            }
        }
        let Some(id) = valid_id(self) else {
            crate::probes::vcpu_kick(0, 0, 0);
            return;
        };
        let rc = kick_ids(&[id]);
        crate::probes::vcpu_kick(id, 1, rc);
    }
}

/// The vCPU a logical guest thread is loaded on RIGHT NOW, owned by the
/// thread's task state so it travels with the thread across executors.
///
/// HVPatch multiplexes many logical guest threads over a bounded pool of
/// executor vCPUs, and the scheduler may reload a thread onto a different
/// executor every quantum. A kick registered once per thread (the registry
/// captures one [`VcpuKickHandle`] at registration) therefore cannot name a
/// fixed vCPU: it must name whichever vCPU the thread currently occupies.
/// Attach publishes the executor's vCPU here, detach clears it, and every
/// kick reads the slot at kick time. An empty slot means the thread is not
/// loaded on any vCPU, so there is nothing in `hv_vcpu_run` to interrupt.
pub struct LiveVcpuSlot {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    inner: parking_lot::Mutex<Option<applevisor::vcpu::VcpuHandle>>,
}

impl LiveVcpuSlot {
    /// A slot that is not loaded on any vCPU yet.
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            inner: parking_lot::Mutex::new(None),
        })
    }

    /// A slot already holding `handle`: for engines whose vCPU never changes
    /// hands (a task that owns its vCPU outright, or a freshly built executor).
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn holding(handle: applevisor::vcpu::VcpuHandle) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            inner: parking_lot::Mutex::new(Some(handle)),
        })
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn publish(&self, handle: applevisor::vcpu::VcpuHandle) {
        *self.inner.lock() = Some(handle);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn clear(&self) {
        *self.inner.lock() = None;
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn current(&self) -> Option<applevisor::vcpu::VcpuHandle> {
        self.inner.lock().clone()
    }
}

/// A `Send`/`Sync` handle to a guest thread's CURRENT vCPU, usable from any
/// thread to kick it. It follows a [`LiveVcpuSlot`], so a handle captured at
/// registration keeps kicking the right vCPU after the scheduler reloads the
/// thread elsewhere. The slot's `applevisor::vcpu::VcpuHandle` holds a `Weak`
/// to the vCPU's liveness guard, so a kick after the vCPU is destroyed is a
/// safe no-op. An inert placeholder off macOS.
#[derive(Clone)]
pub struct VcpuKickHandle {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    slot: std::sync::Arc<LiveVcpuSlot>,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    mailbox_slot: Option<usize>,
}

impl VcpuKickHandle {
    /// A handle pinned to one vCPU that never migrates.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn new(inner: applevisor::vcpu::VcpuHandle) -> Self {
        Self {
            slot: LiveVcpuSlot::holding(inner),
            mailbox_slot: None,
        }
    }

    /// A handle pinned to one vCPU with an associated mailbox slot.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn with_mailbox_slot(inner: applevisor::vcpu::VcpuHandle, mailbox_slot: usize) -> Self {
        Self {
            slot: LiveVcpuSlot::holding(inner),
            mailbox_slot: Some(mailbox_slot),
        }
    }

    /// A handle that kicks whatever vCPU `slot` names at kick time.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn following(slot: std::sync::Arc<LiveVcpuSlot>) -> Self {
        Self {
            slot,
            mailbox_slot: None,
        }
    }

    /// Placeholder constructor for platforms without HVF; the threaded vCPU
    /// path never actually runs there.
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    pub fn placeholder() -> Self {
        Self {}
    }
}

/// The HVF vCPU-kick registry. The bookkeeping (the two maps + the SeqCst Dekker
/// handshake) is the platform-neutral [`carrick_hal::GenericVcpuRegistry`],
/// shared with KVM/bhyve; the only HVF-specific piece is [`VcpuKickHandle`] (the
/// `hv_vcpus_exit` kick mechanism). The old bulk-kick fast path (collecting
/// `raw_vcpu_id`s for ONE `hv_vcpus_exit(ids)`) is dropped: a per-handle kick is
/// behavior-equivalent (each `VcpuKickHandle::kick` issues `hv_vcpus_exit([id])`,
/// forcing the same vCPUs out, at the same infrequent quiesce points), so no
/// duplicated registry logic remains.
pub type VcpuKicker = carrick_hal::GenericVcpuRegistry;

/// Extract the live vCPU id from a handle, or `None` if the vCPU is gone.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn valid_id(h: &VcpuKickHandle) -> Option<u64> {
    let handle = h.slot.current()?;
    handle.is_valid().then(|| handle.id())
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn valid_id(_h: &VcpuKickHandle) -> Option<u64> {
    None
}

/// Force the given vCPU ids out of `hv_vcpu_run`. Errors (e.g. a vCPU destroyed
/// in the race window) are ignored — a stale id yields `HV_BAD_ARGUMENT`, never
/// UB, and the worst case is a missed kick the next syscall boundary catches.
/// The vCPU each syscall-mailbox slot's executor holds, as `id + 1` (0: none),
/// for the EL1 zone's slot kicks: the host reaches a thread EL1 holds on a
/// slot by forcing that slot's vCPU out of the guest.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
static ZONE_SLOT_VCPU: [std::sync::atomic::AtomicU64; 256] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 256];

/// Record that the executor holding mailbox `slot` runs vCPU `vcpu`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn bind_zone_slot_vcpu(slot: usize, vcpu: u64) {
    if let Some(entry) = ZONE_SLOT_VCPU.get(slot) {
        entry.store(vcpu.wrapping_add(1), std::sync::atomic::Ordering::Release);
    }
}

/// Force the vCPU on mailbox `slot` out of the guest (the caller marked the
/// slot's pending host work first).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn kick_zone_slot(slot: usize) {
    let Some(raw) = ZONE_SLOT_VCPU
        .get(slot)
        .map(|entry| entry.load(std::sync::atomic::Ordering::Acquire))
    else {
        return;
    };
    if raw != 0 {
        let rc = kick_ids(&[raw - 1]);
        crate::probes::vcpu_kick(raw - 1, 1, rc);
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn kick_ids(ids: &[u64]) -> i32 {
    if ids.is_empty() {
        return 0;
    }
    // SAFETY: `ids` is a valid slice of `hv_vcpu_t` (u64); `hv_vcpus_exit`
    // reads `count` ids and returns a status we deliberately ignore.
    unsafe { applevisor_sys::hv_vcpus_exit(ids.as_ptr(), ids.len() as u32) }
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn kick_ids(_ids: &[u64]) -> i32 {
    0
}

/// Handle for the process-directed signal pump thread. Dropping or stopping it
/// asks the pump to exit and joins the host thread, which gives the runtime a
/// fork point with no pump thread alive.
pub struct SignalPump {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    running: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Raised by the pump thread (via an exit guard) when its loop ends, so
    /// `stop_inner` can WAIT on the EXIT — not merely send one wake and poll —
    /// and so it can give up and detach rather than `join()` forever.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    exited: std::sync::Arc<ExitSignal>,
    /// Raised after pipe/kqueue installation and the first stable durable-state
    /// reconciliation. Tests and fork/start ordering checks can wait for this
    /// exact boundary instead of sleeping on scheduler timing.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    ready: std::sync::Arc<ExitSignal>,
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    handle: Option<std::thread::JoinHandle<()>>,
}

/// Exit signal the pump thread raises when its loop ends: `flag` for lock-free
/// checks, `mu`/`cv` so `stop_inner` can WAIT for the exit event instead of
/// sleep-polling. The bounded stop path remains useful for orderly controller
/// teardown even though guest fork no longer stops and restarts the host pump.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct ExitSignal {
    flag: std::sync::atomic::AtomicBool,
    mu: std::sync::Mutex<()>,
    cv: std::sync::Condvar,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
impl ExitSignal {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            flag: std::sync::atomic::AtomicBool::new(false),
            mu: std::sync::Mutex::new(()),
            cv: std::sync::Condvar::new(),
        })
    }
    fn raise(&self) {
        self.flag.store(true, std::sync::atomic::Ordering::SeqCst);
        let _g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        self.cv.notify_all();
    }
    fn raised(&self) -> bool {
        self.flag.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn wait_timeout(&self, timeout: std::time::Duration) -> bool {
        if self.raised() {
            return true;
        }
        let guard = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self
            .cv
            .wait_timeout_while(guard, timeout, |_| !self.raised());
        self.raised()
    }
}

impl SignalPump {
    pub fn stop(mut self) {
        self.stop_inner();
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub fn wait_until_ready(&self, timeout: std::time::Duration) -> bool {
        self.ready.wait_timeout(timeout)
    }

    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    pub fn wait_until_ready(&self, _timeout: std::time::Duration) -> bool {
        true
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn stop_inner(&mut self) {
        use std::sync::atomic::Ordering;
        self.running.store(false, Ordering::SeqCst);
        let Some(handle) = self.handle.take() else {
            return;
        };
        // Wake the pump and wait for it to OBSERVE `running == false` and exit.
        //
        // A single wake is NOT enough: a freshly respawned pump (e.g. in a
        // forkserver worker that immediately forks server B) can still be
        // setting up its kqueue/pipe when stop runs, so one wake races and is
        // lost, the pump parks in `kevent` forever, and a plain `join()` hangs —
        // wedging the whole host fork (the CPython forkserver-from-forkserver
        // `test_parent_process` deadlock). So: wake via BOTH the pipe and the
        // EVFILT_USER NOTE_TRIGGER, retry on a short cadence until the pump's
        // exit guard fires, and if it still hasn't exited within a generous
        // bound (truly wedged), DETACH instead of joining forever. A leaked
        // daemon blocked in `kevent` is harmless — the next pump's
        // `pump_install_pipe` closes its pipe, which EOF-wakes it to exit.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            crate::host_signal::wake_signal_pump_all();
            if self.exited.raised() {
                let _ = handle.join();
                return;
            }
            if std::time::Instant::now() >= deadline {
                drop(handle); // detach (does NOT join) — never hang the fork
                return;
            }
            // Event wait: the pump's ExitGuard raises the signal the moment its
            // loop ends, so the common case returns in microseconds. The 10 ms
            // timeout is only the re-wake cadence for the lost-wake race (pump
            // still setting up its kqueue when the first wake fired).
            let g = self.exited.mu.lock().unwrap_or_else(|e| e.into_inner());
            let _ = self
                .exited
                .cv
                .wait_timeout(g, std::time::Duration::from_millis(10));
        }
    }

    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    fn stop_inner(&mut self) {}
}

impl Drop for SignalPump {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Spawn a daemon thread that, whenever a signal is published, forces every
/// registered vCPU out of `hv_vcpu_run`. This delivers a *process-directed*
/// signal (host SIGINT, a cross-process kill) promptly to threads spinning in
/// guest userspace — the case the waiter self-pipe alone can't cover, since a
/// thread in-guest isn't parked in `kevent`. Threads parked in a blocking
/// syscall are still woken by their separate waiter pipe directly; this only
/// adds the in-guest kick. The thread runs until the process exits (no join —
/// it holds only an `Arc` clone of the kicker).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn spawn_signal_pump(
    kicker: std::sync::Arc<dyn carrick_hal::VcpuRegistry>,
    futex: std::sync::Arc<dyn carrick_hal::PlatformFutex>,
) -> SignalPump {
    spawn_signal_pump_inner(kicker, futex, true, None)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn spawn_signal_pump_with_kernel_retry(
    kicker: std::sync::Arc<dyn carrick_hal::VcpuRegistry>,
    futex: std::sync::Arc<dyn carrick_hal::PlatformFutex>,
    retry: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
) -> SignalPump {
    spawn_signal_pump_inner(kicker, futex, true, Some(retry))
}

/// Spawn only the host-signal/xsignal wake half of the macOS pump. The native
/// execution backend owns timer and child-exit delivery on dedicated fallback
/// threads, so registering HVF's kqueue timer/proc producers as well would
/// double-deliver those events. It still needs the pipe-to-kick/futex bridge:
/// Darwin signals do not wake `parking_lot`'s pthread-condvar parker.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub fn spawn_signal_wake_pump(
    kicker: std::sync::Arc<dyn carrick_hal::VcpuRegistry>,
    futex: std::sync::Arc<dyn carrick_hal::PlatformFutex>,
) -> SignalPump {
    spawn_signal_pump_inner(kicker, futex, false, None)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn reconcile_durable_signal_state(
    kicker: &dyn carrick_hal::VcpuRegistry,
    futex: &dyn carrick_hal::PlatformFutex,
) {
    if crate::host_signal::has_process_pending()
        || crate::host_signal::xsig_has_unblocked_for_self(carrick_abi::SigBlockMask::NONE)
    {
        // Process-directed pending state can be consumed by any guest thread.
        // Xsignals remain durable in the shared ring until dispatch drains
        // them, so a replaced/pre-start pipe edge cannot be their authority.
        kicker.kick_all();
        futex.notify_signal_pending();
        // Neither channel above reaches an HVPatch thread parked as a
        // CONTINUATION outside the futex table (wait4's WaitOnHvpatchChild
        // above all): kick_all sees only live vCPU leases and the futex
        // broadcast only enrolled waiters. Route the arrival through the
        // kernel graph's task wake as well, so parked vehicles re-check
        // pending state (the waitrestart SIGALRM-into-blocked-wait4 hang).
        crate::host_signal::invoke_process_signal_wake_hook();
    }
    for tid in crate::host_signal::pending_thread_tids() {
        // Per-thread pending state is equally durable. Reconcile it to the
        // target only, preserving the same wake precision as the event path.
        let tid = carrick_hal::ThreadId::from_wire_key(tid);
        kicker.kick(tid);
        futex.notify_signal_pending_for(tid);
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn reconcile_durable_signal_state_until_stable(
    kicker: &dyn carrick_hal::VcpuRegistry,
    futex: &dyn carrick_hal::PlatformFutex,
) -> u64 {
    loop {
        let before = crate::host_signal::signal_pump_publication_generation();
        reconcile_durable_signal_state(kicker, futex);
        let after = crate::host_signal::signal_pump_publication_generation();
        if before == after {
            return after;
        }
        // A publication raced the snapshot. Reconcile again so returning the
        // observed sequence can never hide state published after our scan.
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn durable_signal_retry_is_owed() -> bool {
    crate::host_signal::has_process_pending()
        || crate::host_signal::xsig_has_unblocked_for_self(carrick_abi::SigBlockMask::NONE)
        || !crate::host_signal::pending_thread_tids().is_empty()
}

/// Retry only the HVF kick half of durable signal delivery, and only for vCPUs
/// still entering or executing guest code. The initial reconciliation already
/// notified futex waiters and carrier continuations; repeating those broad wake
/// paths for an unchanged blocked pending bit turns the pump into a 1 kHz spin.
/// A vCPU still in guest code is the one case where the one-shot
/// `hv_vcpus_exit` may have landed at an EL1 boundary and needs another chance.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn retry_durable_signal_kicks(kicker: &dyn carrick_hal::VcpuRegistry) -> bool {
    if crate::host_signal::has_process_pending()
        || crate::host_signal::xsig_has_unblocked_for_self(carrick_abi::SigBlockMask::NONE)
    {
        return kicker.kick_all_in_guest();
    }

    let mut kicked = false;
    for tid in crate::host_signal::pending_thread_tids() {
        kicked |= kicker.kick_if_in_guest(carrick_hal::ThreadId::from_wire_key(tid));
    }
    kicked
}

/// Handle one fired `EVFILT_TIMER` for interval timer `which`, registered on
/// the pump kqueue as `ident` with arm `generation` in its `udata`.
///
/// The generation check, CPU-timer expiry decision, `publish`, one-shot
/// retirement and any follow-up kevent registration run in ONE slot-gate hold
/// (`itimer::fire_kqueue_if_current`), so the pump is linearizable with
/// `setitimer`: once an arm or disarm returns, an event of the superseded arm
/// can neither publish nor retire the replacement, and a disarm's `EV_DELETE`
/// (issued after its gate hold) always follows any re-registration made here.
/// Only the CPU sample is taken outside the gate.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn handle_itimer_kevent(
    kq: &crate::darwin_kqueue::Kqueue,
    which: usize,
    ident: usize,
    generation: u64,
    sampler: &dyn carrick_timer_core::CpuSampler,
    publish: impl FnOnce(i32),
) {
    let (now_ns, active_vcpus) = if crate::itimer::is_cpu_timer(which) {
        (sampler.total_cpu_ns(), sampler.active_vcpus())
    } else {
        (0, 0)
    };
    let mut published = false;
    let outcome = crate::itimer::fire_kqueue_if_current(
        which,
        generation,
        now_ns,
        active_vcpus,
        || {
            published = true;
            publish(crate::itimer::signum_for(which));
        },
        |rearm| {
            let (flags, data_ns) = match rearm {
                crate::itimer::KqueueRearm::OneShot { delay_ns } => {
                    (libc::EV_ADD | libc::EV_ONESHOT, delay_ns.raw().max(1))
                }
                crate::itimer::KqueueRearm::Periodic { interval_ns } => {
                    (libc::EV_ADD, interval_ns.raw())
                }
            };
            let _ = kq.apply(&[crate::darwin_kqueue::Kevent::timer(
                ident,
                flags,
                i64::try_from(data_ns).unwrap_or(i64::MAX),
            )
            .with_udata_u64(generation)]);
        },
    );
    if outcome == carrick_timer_core::FireOutcome::Retired && !published {
        // A stale late fire from a superseded arm (disarmed, or re-armed onto
        // a fresh ident): delete the dead knote. A one-shot that just
        // delivered was already removed by EV_ONESHOT.
        let _ = kq.apply(&[crate::darwin_kqueue::Kevent::timer(
            ident,
            libc::EV_DELETE,
            0,
        )]);
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn spawn_signal_pump_inner(
    kicker: std::sync::Arc<dyn carrick_hal::VcpuRegistry>,
    futex: std::sync::Arc<dyn carrick_hal::PlatformFutex>,
    monitor_hvf_events: bool,
    kernel_retry: Option<std::sync::Arc<dyn Fn() -> bool + Send + Sync>>,
) -> SignalPump {
    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let exited = ExitSignal::new();
    let ready = ExitSignal::new();
    let thread_running = std::sync::Arc::clone(&running);
    let thread_exited = std::sync::Arc::clone(&exited);
    let thread_ready = std::sync::Arc::clone(&ready);
    let handle = std::thread::Builder::new()
        .name("carrick-signal-pump".to_owned())
        .spawn(move || {
            // Mark the pump EXITED on every return path (incl. the early
            // kqueue/pipe-setup bail-outs below), so `stop_inner` waits on the
            // real exit and never joins a thread that already left.
            struct ExitGuard(std::sync::Arc<ExitSignal>);
            impl Drop for ExitGuard {
                fn drop(&mut self) {
                    self.0.raise();
                }
            }
            let _exit_guard = ExitGuard(thread_exited);
            let Some(kq) = crate::darwin_kqueue::Kqueue::new_internal() else {
                return;
            };
            let kq_fd = kq.raw_fd();
            // Create the wake pipe HERE, after the kqueue is allocated, so the
            // pipe's read fd can never be the kqueue fd (the bug that wedged
            // pump.stop(): the pump armed EVFILT_READ on its own kqueue, so wake
            // bytes were lost). pump_install_pipe also closes any stale/inherited
            // pump pipe via replace_pipe.
            let Some(pipe) = crate::host_signal::pump_install_pipe() else {
                return;
            };
            // Two wake sources, both edge-triggered (EV_CLEAR), and we block
            // with NO timeout so the process genuinely sleeps when idle (a
            // poll would keep it SRUN and confound /proc/<pid>/stat):
            //
            //  * EVFILT_READ on the dedicated pump pipe — woken by a signal
            //    published from a HOST signal handler (async-signal-safe pipe
            //    write), e.g. SIGINT or a cross-process kill. This pipe is not
            //    watched or drained by blocking-I/O waiters.
            //  * EVFILT_USER (ident 0) — woken by `notify_pump` (NOTE_TRIGGER)
            //    from a normal thread, e.g. an interval-timer firing SIGALRM
            //    thousands of times into a guest busy-waiting in userspace.
            //    NOTE_TRIGGER re-fires reliably with EV_CLEAR, so this needs no
            //    pipe drain and no poll. (kevent isn't async-signal-safe, which
            //    is why the handler path uses the pipe instead.)
            let changes = [
                crate::darwin_kqueue::Kevent::read(pipe, libc::EV_ADD | libc::EV_CLEAR),
                crate::darwin_kqueue::Kevent::user(0, libc::EV_ADD | libc::EV_CLEAR),
            ];
            let _ = kq.apply(&changes);
            // Publish the kq so `notify_pump` can NOTE_TRIGGER our EVFILT_USER.
            crate::host_signal::set_pump_kqueue(kq_fd);
            // Arm EVFILT_PROC/NOTE_EXIT for any guest child forked before the
            // pump learned its kqueue, so a fast-exiting child still yields
            // SIGCHLD. New children are armed directly by register_child_exit_watch.
            if monitor_hvf_events {
                crate::host_signal::rearm_child_watches(kq_fd);
            }
            // Per-`which` EVFILT_TIMER ident this pump has registered, so the
            // reconcile below registers each new arm exactly once. A timer must
            // be EV_ADDed FROM THIS pump thread (the one calling kevent): a timer
            // registered by the dispatcher thread while the pump is blocked in
            // kevent() is not monitored by that wait. `setitimer` arms the neutral
            // slot + wakes the pump (EVFILT_USER), and the reconcile here does the
            // actual kqueue registration. Idents are fresh per arm (see
            // itimer::next_ident), so a changed live_ident == a new arm.
            let mut registered_timer_ident = [0usize; crate::itimer::ITIMER_COUNT];
            let mut out = [crate::darwin_kqueue::Kevent::empty()];
            // First-start/restart reconciliation is unconditional: durable
            // state can predate this pump and therefore its local sequence.
            let mut observed_publication =
                reconcile_durable_signal_state_until_stable(kicker.as_ref(), futex.as_ref());
            // A publication gets one unconditional reconciliation. Further
            // retry is useful only while a target remains in guest code; the
            // first timeout below discovers that state without repeatedly
            // waking parked host-side waiters.
            let mut retry_armed = durable_signal_retry_is_owed();
            thread_ready.raise();
            while thread_running.load(std::sync::atomic::Ordering::SeqCst) {
                if let Some(retry) = kernel_retry.as_ref() {
                    retry_armed |= retry();
                }
                // Pipes and kqueue user events are notifications, never the
                // source of truth. Reconcile before the FIRST wait and every
                // subsequent wait so pre-start publication, fork pipe
                // replacement, and coalesced edges all converge on durable
                // process/thread/xsignal state.
                let published = crate::host_signal::signal_pump_publication_generation();
                if published != observed_publication {
                    observed_publication = reconcile_durable_signal_state_until_stable(
                        kicker.as_ref(),
                        futex.as_ref(),
                    );
                    retry_armed |= durable_signal_retry_is_owed();
                }
                // Reconcile registered timers with the armed slots BEFORE waiting,
                // so a just-armed (or re-armed) timer is registered in this
                // thread's kevent context and fires into the wait below. The
                // kevent carries the arm's generation in `udata` so a stale late
                // fire from a superseded arm can be rejected on delivery.
                if monitor_hvf_events {
                    for (which, registered) in registered_timer_ident.iter_mut().enumerate() {
                        let target = if crate::itimer::is_armed(which) {
                            crate::itimer::live_ident(which)
                        } else {
                            0
                        };
                        if target != *registered {
                            if target != 0
                                && let Some(arm) = crate::itimer::current_arm(which)
                            {
                                let _ = kq.apply(&[crate::darwin_kqueue::Kevent::timer(
                                    arm.ident,
                                    arm.flags,
                                    arm.delay_ns,
                                )
                                .with_udata_u64(arm.generation)]);
                            }
                            *registered = target;
                        }
                    }
                }
                // A pending signal whose one delivery kick was swallowed at
                // an EL1 boundary (the sched_yield fast path never VM-exits,
                // and a CANCELED exit at EL1 consumes the one-shot
                // hv_vcpus_exit) is otherwise NEVER retried: the publication
                // generation is unchanged, so this pump blocked forever while
                // the guest's __synccall handshake starved
                // (setidthreadchurn's 45 s livelock). After a publication,
                // briefly arm a short cadence; each timeout retries only vCPUs
                // still reporting in-guest and disarms as soon as none remain.
                // With no viable retry target, block indefinitely as before (a
                // poll would keep an idle process SRUN).
                let retry_timeout = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 1_000_000,
                };
                let timeout = if retry_armed {
                    Some(&retry_timeout)
                } else {
                    None
                };
                let n = match kq.wait(&[], &mut out, timeout) {
                    Ok(n) => n,
                    Err(errno) => {
                        if errno == libc::EINTR {
                            continue;
                        }
                        break;
                    }
                };
                if n == 0 && retry_armed {
                    // A one-shot HVF exit can be swallowed at EL1. Retry only
                    // vCPUs that are still in guest code; once every target is
                    // back in host code, disarm the timeout and genuinely park.
                    let host_retry_owed = retry_durable_signal_kicks(kicker.as_ref());
                    let kernel_retry_owed = kernel_retry.as_ref().is_some_and(|retry| retry());
                    // #3956 census: whether this re-kick is ever reached, and
                    // which owner still owed a retry when it fired.
                    crate::probes::hvf_adapter_site(
                        crate::probes::HvfAdapterSiteEvent::PumpRekickTimeout,
                        u64::from(host_retry_owed),
                        u64::from(kernel_retry_owed),
                    );
                    retry_armed = host_retry_owed || kernel_retry_owed;
                    continue;
                }
                for event in out.iter().take(n) {
                    if event.is_read() {
                        crate::host_signal::drain_pump_pipe();
                        continue;
                    }
                    if !monitor_hvf_events {
                        continue;
                    }
                    if let Some(child_pid) = event.proc_exit_ident() {
                        // A watched guest child exited (NOTE_EXIT) or was already
                        // gone (EV_ERROR on EVFILT_PROC) — either way deliver
                        // SIGCHLD to the forking parent tid. publish_pending_for
                        // marks SIGCHLD (linux signum 17) pending and wakes the
                        // parent's waiter/vCPU; the runtime's delivery cycle then
                        // applies the guest's SIGCHLD disposition (drop on
                        // SIG_IGN / default-ignore, else inject the handler). The
                        // child's exit status is NOT consumed here, so the
                        // guest's wait4 still reaps it via host waitpid.
                        if let Some((parent_tid, exit_signal)) =
                            crate::host_signal::take_child_exit_parent(child_pid)
                        {
                            // A 0 exit_signal (e.g. clone(0)) means the guest
                            // asked for NO exit notification; publishing a
                            // default-ignore SIGCHLD anyway would wrongly
                            // satisfy a sigtimedwait({SIGCHLD}). The wait4/waitid
                            // wake does not depend on this publish (under HVPatch
                            // the kernel graph resolves the logical child wait),
                            // so suppressing it is hang-free and more faithful.
                            if exit_signal != 0 {
                                crate::host_signal::publish_pending_for(parent_tid, exit_signal);
                            }
                        }
                        continue;
                    }
                    if let Some(ident) = event.timer_ident() {
                        if let Some(which) = crate::itimer::which_for_ident(ident) {
                            handle_itimer_kevent(
                                &kq,
                                which,
                                ident,
                                event.udata_u64(),
                                &carrick_hal::timer_delivery::GuestCpuSampler,
                                |signum| {
                                    crate::probes::itimer_fire(signum, 0);
                                    crate::host_signal::publish_process_timer_signal(signum, None);
                                },
                            );
                        }
                        continue;
                    }
                }
                if !thread_running.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
            }
            crate::host_signal::clear_pump_kqueue(kq_fd);
        })
        .ok();
    SignalPump {
        running,
        exited,
        ready,
        handle,
    }
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
pub fn spawn_signal_pump(
    _kicker: std::sync::Arc<dyn carrick_hal::VcpuRegistry>,
    _futex: std::sync::Arc<dyn carrick_hal::PlatformFutex>,
) -> SignalPump {
    SignalPump {}
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
pub fn spawn_signal_wake_pump(
    _kicker: std::sync::Arc<dyn carrick_hal::VcpuRegistry>,
    _futex: std::sync::Arc<dyn carrick_hal::PlatformFutex>,
) -> SignalPump {
    SignalPump {}
}

#[cfg(test)]
mod tests {
    use super::*;
    // VcpuKicker is now the shared GenericVcpuRegistry; its subscribe_register/kick/… are
    // VcpuRegistry trait methods, so bring the trait into scope.
    use carrick_hal::{VcpuRegistrationEnrollment, VcpuRegistry};

    #[derive(Clone)]
    struct CountingKick(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl carrick_hal::VcpuKick for CountingKick {
        fn kick(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn pump_test_parts() -> (
        std::sync::Arc<VcpuKicker>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        std::sync::Arc<dyn carrick_hal::PlatformFutex>,
    ) {
        let registry = std::sync::Arc::new(VcpuKicker::new());
        let kicks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let in_guest = carrick_hal::InGuestFlag::for_guest_thread();
        assert!(matches!(
            registry.subscribe_register(
                carrick_hal::ThreadId::synthetic_for_tests(0x7055),
                Box::new(CountingKick(std::sync::Arc::clone(&kicks))),
                &in_guest,
                std::sync::Arc::new(|| {}),
            ),
            VcpuRegistrationEnrollment::Registered
        ));
        let futex: std::sync::Arc<dyn carrick_hal::PlatformFutex> =
            std::sync::Arc::new(crate::threaded_impl::hvf_futex(
                std::sync::Arc::new(crate::thread::FutexTable::new()),
                carrick_thread::platform_futex::SharedFutexTable::new(),
            ));
        (registry, kicks, futex)
    }

    /// A CPU sampler that parks the pump on its sample -- after the timer
    /// event's generation was observed, before the expiry decision -- until
    /// the test has run `setitimer`, then reports `now_ns` guest CPU.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    struct ParkingCpuSampler {
        now_ns: u64,
        park:
            std::sync::Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    impl carrick_timer_core::CpuSampler for ParkingCpuSampler {
        fn total_cpu_ns(&self) -> u64 {
            let park = self
                .park
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some((parked, resume)) = park {
                parked.send(()).expect("test observes the parked pump");
                resume
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .expect("test resumes the parked pump");
            }
            self.now_ns
        }

        fn active_vcpus(&self) -> u64 {
            1
        }
    }

    /// Deliver a fired CPU-itimer kevent for arm `generation` on a pump-like
    /// thread whose CPU sample parks; run `setitimer` while it is parked,
    /// resume, and return how many signals the event published.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn cpu_itimer_kevent_publishes_after(
        which: usize,
        now_ns: u64,
        setitimer: impl FnOnce(),
    ) -> usize {
        let generation = carrick_timer_core::itimer::generation(which);
        let ident = carrick_timer_core::itimer::live_ident(which);
        let (parked_tx, parked_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let sampler = ParkingCpuSampler {
            now_ns,
            park: std::sync::Mutex::new(Some((parked_tx, resume_rx))),
        };
        let published = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&published);
        let pump = std::thread::spawn(move || {
            let kq = crate::darwin_kqueue::Kqueue::new_internal().expect("kqueue");
            handle_itimer_kevent(&kq, which, ident, generation, &sampler, |_| {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            });
        });
        parked_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("pump reaches its CPU sample");
        setitimer();
        resume_tx.send(()).expect("pump still parked");
        pump.join().expect("pump timer handling terminates");
        published.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn pump_cpu_itimer_does_not_publish_after_disarm_returns() {
        // The pump-state lock also serialises the process-global
        // interval-timer slots these pump timer-event tests drive.
        let _g = crate::host_signal::pump_state_test_guard();
        carrick_timer_core::itimer::clear();
        let which = 1;
        let spec = carrick_timer_core::TimerSpecNs {
            value: 1_000_000,
            interval: 1_000_000,
        };
        carrick_timer_core::itimer::arm_with_cpu_now(which, spec, false, 0);
        let published = cpu_itimer_kevent_publishes_after(which, 1_000_000, || {
            carrick_timer_core::itimer::disarm(which);
        });
        assert_eq!(
            published, 0,
            "the pump published SIGVTALRM for an itimer disarmed before its expiry decision"
        );
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn pump_cpu_itimer_stale_event_leaves_replacement_arm_alone() {
        // The pump-state lock also serialises the process-global
        // interval-timer slots these pump timer-event tests drive.
        let _g = crate::host_signal::pump_state_test_guard();
        carrick_timer_core::itimer::clear();
        let which = 1;
        let spec = carrick_timer_core::TimerSpecNs {
            value: 1_000_000,
            interval: 1_000_000,
        };
        carrick_timer_core::itimer::arm_with_cpu_now(which, spec, false, 0);
        let mut replacement = 0;
        let published = cpu_itimer_kevent_publishes_after(which, 1_000_000, || {
            // A one-shot replacement that is already due: its own kevent owns
            // that expiry; the stale event must neither publish it nor retire
            // the replacement slot.
            replacement = carrick_timer_core::itimer::arm_with_cpu_now(
                which,
                carrick_timer_core::TimerSpecNs {
                    value: 500,
                    interval: 0,
                },
                false,
                0,
            );
        });
        assert_eq!(
            published, 0,
            "a stale pump timer event published the replacement arm's expiry"
        );
        assert!(
            carrick_timer_core::itimer::is_armed(which),
            "a stale pump timer event retired the replacement arm"
        );
        assert_eq!(carrick_timer_core::itimer::generation(which), replacement);
        carrick_timer_core::itimer::disarm(which);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn wait_for_kick(kicks: &std::sync::atomic::AtomicUsize) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while kicks.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "signal pump did not reconcile durable pending state"
            );
            std::thread::yield_now();
        }
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn wake_pump_reconciles_process_pending_published_before_start() {
        let _g = crate::host_signal::pump_state_test_guard();
        crate::host_signal::reset_after_supervisor_fork();
        crate::host_signal::clear_proc_pending();
        carrick_signal_linux::publish_process_signal(crate::linux_abi::LINUX_SIGINT);
        let (registry, kicks, futex) = pump_test_parts();

        let pump = spawn_signal_wake_pump(registry, futex);
        wait_for_kick(&kicks);
        pump.stop();
        crate::host_signal::clear_proc_pending();
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn wake_pump_reconciles_xsignal_published_before_start() {
        let _g = crate::host_signal::pump_state_test_guard();
        crate::host_signal::reset_after_supervisor_fork();
        carrick_signal_linux::xsig::xsig_init();
        let _ = carrick_signal_linux::xsig::xsig_drain_for_self();
        assert!(carrick_signal_linux::xsig::xsig_enqueue(
            std::process::id() as i32,
            crate::linux_abi::LINUX_SIGUSR1,
            crate::linux_abi::LINUX_SI_USER,
            1,
            0,
            0,
            0,
        ));
        let (registry, kicks, futex) = pump_test_parts();

        let pump = spawn_signal_wake_pump(registry, futex);
        wait_for_kick(&kicks);
        pump.stop();
        let _ = carrick_signal_linux::xsig::xsig_drain_for_self();
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn wake_pump_reconciles_pending_when_start_replaces_old_pipe() {
        let _g = crate::host_signal::pump_state_test_guard();
        crate::host_signal::reset_after_supervisor_fork();
        crate::host_signal::clear_proc_pending();
        let _ = crate::host_signal::pump_install_pipe();
        crate::host_signal::publish_process_signal(crate::linux_abi::LINUX_SIGINT);
        let (registry, kicks, futex) = pump_test_parts();

        let pump = spawn_signal_wake_pump(registry, futex);
        wait_for_kick(&kicks);
        pump.stop();
        crate::host_signal::clear_proc_pending();
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn wake_pump_does_not_repeat_unchanged_process_pending_on_spurious_edge() {
        let _g = crate::host_signal::pump_state_test_guard();
        crate::host_signal::reset_after_supervisor_fork();
        crate::host_signal::clear_proc_pending();
        crate::host_signal::publish_process_signal(crate::linux_abi::LINUX_SIGINT);
        let (registry, kicks, futex) = pump_test_parts();
        let pump = spawn_signal_wake_pump(registry, futex);
        wait_for_kick(&kicks);

        crate::host_signal::wake_signal_pump_pipe();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(
            kicks.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "unchanged durable pending state must not cause duplicate kicks"
        );

        pump.stop();
        crate::host_signal::clear_proc_pending();
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn wake_pump_parks_when_thread_pending_remains_undeliverable() {
        let _g = crate::host_signal::pump_state_test_guard();
        crate::host_signal::reset_after_supervisor_fork();
        let tid = carrick_hal::ThreadId::synthetic_for_tests(0x7055);
        crate::host_signal::forget_thread(tid.raw());
        crate::host_signal::publish_pending_for(tid.raw(), crate::linux_abi::LINUX_SIGUSR1);
        let (registry, kicks, futex) = pump_test_parts();
        let pump = spawn_signal_wake_pump(registry, futex);
        wait_for_kick(&kicks);

        // Leave the pending bit in place as a blocked/otherwise-undeliverable
        // target would, then deliver unrelated pipe edges. The pump must park,
        // not repeatedly kick the same unchanged state.
        for _ in 0..8 {
            crate::host_signal::wake_signal_pump_pipe();
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(
            kicks.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "undeliverable pending state must not make the pump spin"
        );

        pump.stop();
        assert_eq!(
            crate::host_signal::take_pending_for(tid.raw()),
            crate::linux_abi::LINUX_SIGUSR1
        );
        crate::host_signal::forget_thread(tid.raw());
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn wake_pump_retries_only_vcpus_still_executing_guest_code() {
        let _g = crate::host_signal::pump_state_test_guard();
        crate::host_signal::reset_after_supervisor_fork();
        crate::host_signal::clear_proc_pending();
        crate::host_signal::publish_process_signal(crate::linux_abi::LINUX_SIGINT);

        let registry = std::sync::Arc::new(VcpuKicker::new());
        let parked_kicks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let running_kicks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let parked = carrick_hal::InGuestFlag::for_guest_thread();
        let running = carrick_hal::InGuestFlag::for_guest_thread();
        running.enter_guest();
        assert!(matches!(
            registry.subscribe_register(
                carrick_hal::ThreadId::synthetic_for_tests(0x7055),
                Box::new(CountingKick(std::sync::Arc::clone(&parked_kicks))),
                &parked,
                std::sync::Arc::new(|| {}),
            ),
            VcpuRegistrationEnrollment::Registered
        ));
        assert!(matches!(
            registry.subscribe_register(
                carrick_hal::ThreadId::synthetic_for_tests(0x7056),
                Box::new(CountingKick(std::sync::Arc::clone(&running_kicks))),
                &running,
                std::sync::Arc::new(|| {}),
            ),
            VcpuRegistrationEnrollment::Registered
        ));
        let futex: std::sync::Arc<dyn carrick_hal::PlatformFutex> =
            std::sync::Arc::new(crate::threaded_impl::hvf_futex(
                std::sync::Arc::new(crate::thread::FutexTable::new()),
                carrick_thread::platform_futex::SharedFutexTable::new(),
            ));

        let pump = spawn_signal_wake_pump(registry, futex);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while running_kicks.load(std::sync::atomic::Ordering::SeqCst) < 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "signal pump did not retry the in-guest vCPU"
            );
            std::thread::yield_now();
        }
        assert_eq!(
            parked_kicks.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "retry delivery must not kick a vCPU parked in host code"
        );

        running.leave_guest();
        pump.stop();
        crate::host_signal::clear_proc_pending();
    }

    // On non-macOS, handles carry no live id, so kicks are no-ops; we still
    // exercise the registry bookkeeping (register/unregister) here. On macOS
    // these run too — kick_ids with an empty set is a no-op.
    #[test]
    fn register_unregister_is_consistent() {
        let kicker = VcpuKicker::new();
        // Unknown tid: kick is a harmless no-op.
        kicker.kick(carrick_hal::ThreadId::synthetic_for_tests(42));
        kicker.unregister(carrick_hal::ThreadId::synthetic_for_tests(42));
        // kick_all on an empty registry does nothing.
        kicker.kick_all();
        kicker.kick_all_except(carrick_hal::ThreadId::synthetic_for_tests(1));
    }

    #[test]
    fn signal_pump_handle_stops_without_live_vcpus() {
        let _g = crate::host_signal::pump_state_test_guard();
        crate::host_signal::install_default_handlers();
        let registry: std::sync::Arc<dyn carrick_hal::VcpuRegistry> =
            std::sync::Arc::new(VcpuKicker::new());
        let futex: std::sync::Arc<dyn carrick_hal::PlatformFutex> =
            std::sync::Arc::new(crate::threaded_impl::hvf_futex(
                std::sync::Arc::new(crate::thread::FutexTable::new()),
                carrick_thread::platform_futex::SharedFutexTable::new(),
            ));
        let pump = spawn_signal_pump(registry, futex);
        pump.stop();
    }

    /// `SignalPump::stop` must be BOUNDED even when the pump can no longer be
    /// woken. The CPython forkserver-from-forkserver `test_parent_process`
    /// deadlock was exactly this: a pump stop whose single pipe-wake raced and
    /// was lost, so `join()` blocked forever. With BOTH wake
    /// channels severed, stop must still return (by detaching) rather than hang.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn signal_pump_stop_is_bounded_when_wake_is_lost() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let _g = crate::host_signal::pump_state_test_guard();
        crate::host_signal::install_default_handlers();
        let registry: std::sync::Arc<dyn carrick_hal::VcpuRegistry> =
            std::sync::Arc::new(VcpuKicker::new());
        let futex: std::sync::Arc<dyn carrick_hal::PlatformFutex> =
            std::sync::Arc::new(crate::threaded_impl::hvf_futex(
                std::sync::Arc::new(crate::thread::FutexTable::new()),
                carrick_thread::platform_futex::SharedFutexTable::new(),
            ));
        let pump = spawn_signal_pump(registry, futex);
        // Let the pump finish setting up and park in kevent().
        std::thread::sleep(std::time::Duration::from_millis(150));
        // Sever BOTH wake channels so the pump can never observe the stop flag.
        crate::host_signal::debug_break_pump_wake();
        // Run stop() on a helper thread; the main thread enforces a deadline, so
        // a hang fails the test cleanly instead of wedging the test binary.
        let done = std::sync::Arc::new(AtomicBool::new(false));
        let done2 = std::sync::Arc::clone(&done);
        let h = std::thread::spawn(move || {
            pump.stop();
            done2.store(true, Ordering::SeqCst);
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
        while !done.load(Ordering::SeqCst) {
            assert!(
                std::time::Instant::now() < deadline,
                "SignalPump::stop hung when the pump could not be woken \
                 (the forkserver-from-forkserver deadlock)"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = h.join();
        // `debug_break_pump_wake` severed the global pump pipe (PUMP_PIPE_WRITE)
        // and kqueue (both set to -1). Reinstall a fresh pump pipe so the NEXT
        // test (held off until now by the shared lock) sees a usable pump pipe
        // rather than a -1 write fd. PUMP_KQUEUE is left at -1, which is the
        // benign "no pump registered" sentinel every pump-assertion test resets
        // it to anyway.
        let _ = crate::host_signal::pump_install_pipe();
    }
}
