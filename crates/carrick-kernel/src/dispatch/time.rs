//! Clocks, sleeps, interval timers, and POSIX per-process timers.
//!
//! # Theory of operation
//!
//! Time is one place where Linux and macOS genuinely differ at the ABI level,
//! so this file is a translation layer over the host clocks rather than a
//! reimplementation. The pivot is `linux_clock_duration` (in [`super`]): it maps
//! a Linux `clock_id` to a host clock and returns a `Duration`; handlers either
//! use it directly or add syscall-specific capability checks around it. Three
//! things make that non-trivial:
//!
//!   - **The clock-id numbers differ.** Linux and macOS do NOT agree on the
//!     numeric `CLOCK_*` constants, so the Linux ids are matched explicitly and
//!     mapped to the host's symbolic `libc::CLOCK_*` — never passed through. An
//!     unrecognised id is EINVAL, exactly when `linux_clock_duration` returns
//!     `None`, which is why every handler checks it first.
//!   - **Some Linux clocks have no host analogue.** CLOCK_BOOTTIME (which
//!     includes suspend) is approximated by CLOCK_MONOTONIC; the REALTIME
//!     variants (COARSE/ALARM/TAI) collapse onto realtime; the per-task
//!     CPU-time clocks (the negative dynamic ids) map to the host
//!     thread/process CPU clocks best-effort.
//!   - **Resolution is not portable.** `clock_getres` reports a chosen
//!     stand-in (carrick does not coarsen waits), documented at the call site.
//!
//! ## Two timer families
//!
//! Interval timers (`getitimer`/`setitimer`, and glibc's `alarm()` which is
//! `setitimer(ITIMER_REAL, …)`) keep their state in the proc subsystem's
//! `ProcState::itimers`; the POSIX per-process timers
//! (`timer_create`/`timer_settime`/…) live in
//! the carrier's `GuestTimerBridge`. Both share one delivery mechanism the dispatcher
//! cannot perform itself: the expiry SIGNAL is raised by an `EVFILT_TIMER`
//! event on the signal pump's kqueue (the HVF `itimer` glue), because firing a
//! signal requires reaching the vCPU, which the syscall handler cannot. The
//! handlers here therefore only ARM/DISARM and report time-remaining; the
//! actual SIGALRM/SIGVTALRM/SIGPROF/`sigev_signo` delivery is the runtime's.
//! `timerfd_create`/`timerfd_settime` are the fd-based variant — a readable
//! `TimerFd` instead of a signal — and integrate with the epoll/poll readiness
//! model (see [`super::net`]).
//!
//! `gettimeofday`/`settimeofday`/`times`/`adjtimex` round out the file. A guest
//! is not allowed to reset the host wall clock: `settimeofday` returns EPERM
//! and `adjtimex`/`clock_adjtime` report timex state without changing it.
//!
//! Methods are `impl` blocks on [`SyscallDispatcher`]; see [`super`] for the
//! dispatcher struct and the normalized dispatch table.
use carrick_timer_core::TimerSpecNs;
use std::time::Duration;

use super::*;
use carrick_abi::syscall::nr;

// Keep `io_buffers::write_u32` referenced until Slice S2 retires `io_buffers.rs`.
const _: fn(
    &mut crate::dispatch::LinearMemory,
    u64,
    u32,
) -> Result<(), crate::linux_abi::LinuxErrno> = super::write_u32;

syscall_table! {
    /// Per-module syscall routing for the `time` subsystem (Task A1).
    ///
    /// Owns the `number → handler` arms for every syscall this module
    /// implements. `resolve_handler` in `dispatch/mod.rs` chains this with
    /// the other modules' tables. Add a `time` syscall by adding an arm
    /// HERE — no shared routing table to edit.
    pub(crate) fn dispatch_time;
    nr::TIMERFD_CREATE => timerfd_create,
    nr::TIMERFD_SETTIME => timerfd_settime,
    nr::TIMERFD_GETTIME => timerfd_gettime,
    nr::NANOSLEEP => nanosleep,
    nr::GETITIMER => getitimer,
    nr::SETITIMER => setitimer,
    nr::TIMER_CREATE => timer_create,
    nr::TIMER_GETTIME => timer_gettime,
    nr::TIMER_GETOVERRUN => timer_getoverrun,
    nr::TIMER_SETTIME => timer_settime,
    nr::TIMER_DELETE => timer_delete,
    nr::CLOCK_SETTIME => clock_settime,
    nr::CLOCK_GETTIME => clock_gettime,
    nr::CLOCK_GETRES => clock_getres,
    nr::CLOCK_NANOSLEEP => clock_nanosleep,
    nr::CARRICK_PRIVATE_X86_ALARM => x86_alarm,
    nr::CARRICK_PRIVATE_X86_TIME => x86_time,
    nr::TIMES => times,
    nr::GETRLIMIT => getrlimit,
    nr::GETRUSAGE => getrusage,
    nr::GETTIMEOFDAY => gettimeofday,
    nr::SETTIMEOFDAY => settimeofday,
    nr::ADJTIMEX => adjtimex,
    nr::SYSINFO => sysinfo,
    nr::PRLIMIT64 => prlimit64,
    nr::CLOCK_ADJTIME => clock_adjtime,
}

use crate::timer_personality::build_itimerspec_ns;

/// Sleep input is copied before any timer or remaining-time output exists.
/// Keep that exact transfer across owner waits, including a copied prefix.
#[derive(::core::fmt::Debug)]
struct SleepRequest {
    clock: Arc<crate::kernel::container::ClockDomain>,
    clock_id: u64,
    absolute: bool,
    remaining: Option<GuestPtr>,
}

#[derive(::core::fmt::Debug)]
pub struct OwnedSleepCopyIn {
    request: SleepRequest,
    suspension: carrick_guest_mem::MemoryReadSuspension,
}

impl PartialEq for OwnedSleepCopyIn {
    fn eq(&self, other: &Self) -> bool {
        self.suspension.continuation == other.suspension.continuation
    }
}
impl Eq for OwnedSleepCopyIn {}

impl OwnedSleepCopyIn {
    pub fn wait(&self) -> &carrick_guest_mem::MemoryReadWait {
        &self.suspension.wait
    }

    pub fn resume(self, memory: &impl CurrentMmMemory) -> DispatchOutcome {
        let result = memory.resume_read(self.suspension.continuation);
        self.request.complete_copy(result)
    }
}

impl SleepRequest {
    fn read(self, memory: &impl CurrentMmMemory, address: GuestPtr) -> DispatchOutcome {
        if address.0 == 0 {
            return DispatchOutcome::errno(LINUX_EFAULT);
        }
        self.complete_copy(memory.read_bytes(address.0, LinuxTimespec::ABI_SIZE))
    }

    fn complete_copy(self, result: Result<Vec<u8>, MemoryError>) -> DispatchOutcome {
        let bytes = match result {
            Ok(bytes) => bytes,
            Err(MemoryError::ReadSuspended(suspension)) => {
                return DispatchOutcome::SleepCopyInSuspended(Box::new(OwnedSleepCopyIn {
                    request: self,
                    suspension: *suspension,
                }));
            }
            Err(_) => return DispatchOutcome::errno(LINUX_EFAULT),
        };
        let Ok(timespec) = LinuxTimespec::read_from_bytes(&bytes) else {
            return DispatchOutcome::errno(LINUX_EFAULT);
        };
        let requested = match duration_from_linux_timespec(timespec) {
            Ok(duration) => duration.unwrap_or(Duration::ZERO),
            Err(errno) => return DispatchOutcome::errno(errno),
        };
        // Sample only after copy-in completes: an absolute deadline is not
        // extended by time spent waiting for memory ownership.
        let now = if self.absolute {
            match linux_clock_nanosleep_now(&self.clock, self.clock_id) {
                Ok(now) => now,
                Err(errno) => return DispatchOutcome::errno(errno),
            }
        } else {
            Duration::ZERO
        };
        if self.absolute && requested <= now {
            return DispatchOutcome::Returned { value: 0 };
        }
        if self.absolute
            && self.clock.is_frozen()
            && matches!(
                self.clock_id,
                LINUX_CLOCK_REALTIME
                    | LINUX_CLOCK_REALTIME_COARSE
                    | LINUX_CLOCK_REALTIME_ALARM
                    | LINUX_CLOCK_TAI
            )
        {
            return DispatchOutcome::WaitOnSleep {
                duration: Duration::MAX,
                remaining: None,
            };
        }
        let duration = self.clock.scale_timeout(if self.absolute {
            requested.saturating_sub(now)
        } else {
            requested
        });
        if duration.is_zero() {
            return DispatchOutcome::Returned { value: 0 };
        }
        // The runtime owns the timed continuation and EINTR copyout.
        DispatchOutcome::WaitOnSleep {
            duration,
            remaining: self.remaining,
        }
    }
}

impl SyscallDispatcher {
    /// Bind the carrier kernel's shared per-process
    /// [`crate::kernel::carrier_process::ProcessTimerDelivery`] to this
    /// dispatcher for `context`'s process, so interval and POSIX timers armed
    /// through it fire from the carrier's `TimerOwner` onto `context.task()`
    /// (#3833).
    pub fn bind_process_timer_delivery(&self, context: &crate::kernel::KernelContext) {
        *self.timer_delivery.write() = Some(std::sync::Arc::new(
            crate::kernel::carrier_process::ProcessTimerDelivery::new(
                context.kernel(),
                context.task().key(),
            ),
        ));
    }

    /// This process's limit for `resource`, from the TASK — the one authority
    /// `getrlimit`, `/proc/<pid>/limits` and every enforcement site share, so
    /// they cannot answer differently. A peer's `prlimit` is visible here
    /// because it wrote the same table.
    pub(crate) fn effective_resource_limit(&self, resource: u64) -> LinuxRlimit {
        let Ok(resource) = carrick_abi::LinuxResource::from_guest_arg(resource) else {
            return LinuxRlimit::new(LINUX_RLIM_INFINITY, LINUX_RLIM_INFINITY);
        };
        self.task_rlimits().get(resource)
    }

    /// The captured task's limit set, falling back to the defaults on lanes and
    /// unit tests where no dispatch boundary has installed a binding.
    pub(crate) fn task_rlimits(&self) -> crate::kernel::RlimitSet {
        if let Some(limits) = super::resources::rlimits() {
            return limits;
        }
        // Same shape as `cred_snapshot`: a unit test holds a binding but has not
        // installed the dispatch-boundary thread-local, so read the task
        // directly rather than silently answering with defaults.
        #[cfg(test)]
        if let Ok(context) = self.capture_one_task_context() {
            return context.task().rlimits();
        }
        crate::kernel::RlimitSet::carrick_defaults()
    }

    define_syscall! {
        fn timerfd_create(this, cx, clock_id: u64, flags: u64) {
            let clock = Arc::clone(cx.kernel.task().container().clock());
            // A timerfd accepts a strictly SMALLER set of clocks than
            // `clock_gettime` does. carrick admitted anything it could read,
            // so `timerfd_create(CLOCK_PROCESS_CPUTIME_ID)` succeeded where
            // Linux answers EINVAL (`eventwaitmatrix`
            // `timerfd_create_cputime_einval`). The CPU-time and the
            // coarse/raw clocks are readable but not armable.
            if !linux_timerfd_clock_is_supported(clock_id)
                || linux_clock_duration(&clock, clock_id).is_none()
                || flags & !LinuxTfdFlags::CREATE_SUPPORTED != 0
            {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let description = OpenDescription::TimerFd {
                state: Arc::new(TimerFdState::new(clock, clock_id)),
                base: OpenDescriptionBase::new(flags & LINUX_TFD_NONBLOCK),
            };
            let status = flags & LINUX_TFD_NONBLOCK;
            Ok(this.install_fd_with_status_flags(
                description,
                status,
                linux_fd_flags_from_open_flags(flags),
            ))
        }

        fn timerfd_settime(this, cx, fd: Fd, flags: u64, new_value: u64, old_value: u64) {
            let memory = &mut *cx.memory;
            // TFD_TIMER_ABSTIME and TFD_TIMER_CANCEL_ON_SET are the two valid
            // flags (timerfd_settime02). CANCEL_ON_SET only matters for a
            // CLOCK_REALTIME discontinuity, which carrick's virtual clock never
            // produces, so it is accepted and ignored — but rejecting it as
            // EINVAL is wrong.
            if flags & !LinuxTfdFlags::SETTIME_SUPPORTED != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let spec = read_itimerspec(memory, new_value)?;
            let (next_interval, next_value) = itimerspec_durations(spec)?;
            let Some(open_file) = this.open_file(fd.0) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            let Some(open) = crate::kernel::FileDescription::inspect(&open_file.description) else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            let OpenDescription::TimerFd { state, .. } = &*open else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            let state = Arc::clone(state);
            drop(open);
            let mut timer = state.inner.lock();

            if old_value != 0 {
                let previous =
                    timerfd_itimerspec(&state.clock, timer.clock_id, timer.state.interval(), timer.state.deadline());
                let out = match super::copyout::UserOut::<LinuxItimerspec>::new(old_value)
                    .prepare(cx.kernel, memory)
                {
                    Ok(out) => out,
                    Err(refusal) => return Ok(refusal.into_outcome()),
                };
                if out.commit(&previous).is_err() {
                    return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                }
            }

            let now = linux_clock_duration(&state.clock, timer.clock_id).unwrap_or(Duration::ZERO);
            timer.state.arm(
                now,
                next_interval,
                next_value,
                if flags & LINUX_TIMER_ABSTIME != 0 {
                    carrick_timer_core::timerfd::DeadlineMode::Absolute
                } else {
                    carrick_timer_core::timerfd::DeadlineMode::Relative
                },
            );
            drop(timer);
            state.publish_change();
            state.changed.notify_all();
            state.wait_queue.wake_all();
            Ok(DispatchOutcome::Returned { value: 0 })
        }

        fn timerfd_gettime(this, cx, fd: Fd, current_value: u64) {
            let memory = &mut *cx.memory;
            let Some(open_file) = this.open_file(fd.0) else {
                return Ok(DispatchOutcome::errno(LINUX_EBADF));
            };
            let Some(open) = crate::kernel::FileDescription::inspect(&open_file.description) else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            let OpenDescription::TimerFd { state, .. } = &*open else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            let mut timer = state.inner.lock();
            refresh_timerfd_locked(&state.clock, &mut timer);
            let current =
                timerfd_itimerspec(&state.clock, timer.clock_id, timer.state.interval(), timer.state.deadline());
            Ok(super::copyout::copyout_record(cx.kernel, memory, current_value, &current, DispatchOutcome::Returned { value: 0 }))
        }

        fn nanosleep(this, cx, request_address: GuestPtr, rem_ptr: GuestPtr) {
            Ok(SleepRequest {
                clock: Arc::clone(cx.kernel.task().container().clock()),
                clock_id: LINUX_CLOCK_MONOTONIC,
                absolute: false,
                remaining: (rem_ptr.0 != 0).then_some(rem_ptr),
            }.read(cx.memory, request_address))
        }

        fn clock_nanosleep(this, cx, clock_id: u64, flags: u64, request_address: GuestPtr, rem_ptr: GuestPtr) {
            if flags & !LINUX_TIMER_ABSTIME != 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let clock = Arc::clone(cx.kernel.task().container().clock());
            if let Err(errno) = linux_clock_nanosleep_now(&clock, clock_id) {
                return Ok(DispatchOutcome::errno(errno));
            }
            let absolute = flags & LINUX_TIMER_ABSTIME != 0;
            Ok(SleepRequest {
                clock,
                clock_id,
                absolute,
                remaining: (!absolute && rem_ptr.0 != 0).then_some(rem_ptr),
            }.read(cx.memory, request_address))
        }

        fn clock_gettime(this, cx, clock_id: u64, address: GuestPtr) {
            let memory = &mut *cx.memory;
            let container = cx.kernel.task().container();
            let Some(duration) = linux_clock_duration(container.clock(), clock_id) else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            let timespec = linux_timespec_from_duration(duration);
            Ok(super::copyout::copyout_record(
                cx.kernel,                memory,
                address.0,
                &timespec,
                DispatchOutcome::Returned { value: 0 },
            ))
        }

        fn clock_getres(this, cx, clock_id: u64, address: GuestPtr) {
            let Some(resolution) = carrick_abi::linux_clock_resolution_ns(clock_id as i32) else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            if address.0 == 0 {
                return Ok(DispatchOutcome::Returned { value: 0 });
            }
            Ok(super::copyout::copyout_record(
                cx.kernel, cx.memory, address.0,
                &LinuxTimespec::new(0, resolution),
                DispatchOutcome::Returned { value: 0 },
            ))
        }

        fn clock_settime(this, cx, clock_id: u64, address: GuestPtr) {
            let memory = &*cx.memory;
            // CAP_SYS_TIME is checked BEFORE any argument validation.
            // Oracle-derived (`eventwaitmatrix`): a container without the
            // capability -- Docker's default profile, which denies
            // `clock_settime`/`clock_adjtime` outright -- answers EPERM for an
            // unknown clock id, a NULL `timespec`, a negative `tv_nsec`, an
            // out-of-range `tv_nsec` and a non-settable clock alike. carrick
            // validated arguments first and so reported EINVAL/EFAULT for all
            // five. With the capability present every check below still runs
            // in its original order, which is what `clocksettimevdso`
            // (`--cap-add SYS_TIME`) exercises.
            if !super::creds::has_effective_capability(
                cx.kernel,
                crate::namespace::process::CAP_SYS_TIME,
            ) {
                return Ok(DispatchOutcome::errno(LINUX_EPERM));
            }
            if !linux_clock_is_known(clock_id) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let timespec = read_timespec(memory, address.0)?;
            let tv_nsec = timespec.tv_nsec;
            if !(0..1_000_000_000).contains(&tv_nsec) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            if !linux_clock_is_settable(clock_id) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            if clock_id == LINUX_CLOCK_REALTIME {
                let target_secs = timespec.tv_sec.max(0) as u64;
                let target_nanos = (timespec.tv_nsec as u32).min(999_999_999);
                let clock = Arc::clone(cx.kernel.task().container().clock());
                let target = Duration::new(target_secs, target_nanos);
                // Linux refuses to move CLOCK_REALTIME behind the current
                // CLOCK_MONOTONIC value (timekeeping_inject_offset_valid): the
                // wall clock must not become earlier than boot. This check is
                // capability-ordered after CAP_SYS_TIME, like the kernel.
                if target < clock.monotonic_now() {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
                // Moves the container's guest wall clock and re-stamps THIS
                // MM's vvar so a vDSO read right after the syscall agrees;
                // other MMs re-stamp at their next syscall entry
                // (`sync_vvar_realtime_offset`). Probe: clocksettimevdso.
                this.set_guest_realtime(&clock, &mut *cx.memory, target)?;
                return Ok(DispatchOutcome::Returned { value: 0 });
            }
            Ok(DispatchOutcome::errno(LINUX_EPERM))
        }

        fn getitimer(this, cx, which: u64, address: GuestPtr) {
            let memory = &mut *cx.memory;
            if !linux_itimer_which_is_valid(which) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            if address.0 == 0 {
                return Ok(DispatchOutcome::errno(LINUX_EFAULT));
            }
            let current = itimerval_from_state(this.proc.lock().itimers[which as usize]);
            Ok(super::copyout::copyout_record(cx.kernel, memory, address.0, &current, DispatchOutcome::Returned { value: 0 }))
        }

        fn setitimer(this, cx, which: u64, new_address: GuestPtr, old_address: GuestPtr) {
            let memory = &mut *cx.memory;
            if !linux_itimer_which_is_valid(which) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let new_value = if new_address.0 != 0 {
                let v = read_itimerval(memory, new_address.0)?;
                if !linux_timeval_usec_is_valid(v.it_interval)
                    || !linux_timeval_usec_is_valid(v.it_value)
                {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
                Some(v)
            } else {
                None
            };

            let idx = which as usize;
            if old_address.0 != 0 {
                let prev = itimerval_from_state(this.proc.lock().itimers[idx]);
                let out = match super::copyout::UserOut::<LinuxItimerval>::new(old_address.0)
                    .prepare(cx.kernel, memory)
                {
                    Ok(out) => out,
                    Err(refusal) => return Ok(refusal.into_outcome()),
                };
                if let Err(fault) = out.commit(&prev) {
                    return Ok(fault.outcome());
                }
            }
            if let Some(v) = new_value {
                let value = duration_from_timeval(v.it_value);
                let interval = duration_from_timeval(v.it_interval);
                this.proc.lock().itimers[idx] = if value.is_zero() {
                    None
                } else {
                    Some(crate::dispatch::proc::ItimerState {
                        set_at: std::time::Instant::now(),
                        value,
                        interval,
                    })
                };

                if value.is_zero() {
                    // Disarm: clear the slot + tear down backend delivery (HVF
                    // deletes the EVFILT_TIMER; KVM just clears the slot). No
                    // registered backend (a backing-loop-less unit test) → just
                    // clear the neutral slot.
                    match this.timer_delivery() {
                        Some(d) => d.disarm_itimer(idx),
                        None => this.timers.itimer_disarm(idx),
                    }
                } else {
                    let spec_ns = TimerSpecNs::from_durations(value, interval);
                    let needs_periodic = !interval.is_zero() && value != interval;
                    let signum = this.timers.itimer_signum_for(idx);
                    let signal_name = match signum {
                        crate::linux_abi::LINUX_SIGVTALRM => "SIGVTALRM",
                        crate::linux_abi::LINUX_SIGPROF => "SIGPROF",
                        _ => "SIGALRM",
                    };
                    cx.reporter
                        .record(crate::compat::CompatEvent::partial_syscall(
                            103,
                            "setitimer",
                            cx.raw_args(),
                            format!(
                                "setitimer delivery is emulated with an EVFILT_TIMER on the signal pump kqueue and {signal_name}"
                            ),
                        ));
                    // `arm_itimer` returns true if the backend owns delivery
                    // (HVF armed an EVFILT_TIMER on the pump kq); false → spawn
                    // the shared wall-clock fallback thread (KVM, or an HVF
                    // process with no pump kqueue yet). No registered backend (a
                    // backing-loop-less unit test) also falls back.
                    let delivery = this.timer_delivery();
                    // One host process represents one Linux process on the
                    // mature VMM/native lanes, so their neutral timer-core slot
                    // remains process-global. HVPatch multiplexes Linux
                    // processes as host threads: its exact-task delivery owns
                    // independent slots and must not mutate this global state.
                    let generation = if delivery
                        .as_ref()
                        .is_some_and(|delivery| delivery.owns_itimer_state())
                    {
                        0
                    } else {
                        this.timers.itimer_arm(idx, spec_ns, needs_periodic)
                    };
                    let owned = delivery
                        .is_some_and(|d| d.arm_itimer(idx, spec_ns, needs_periodic, signum));
                    if !owned {
                        this.timers.itimer_spawn_fallback_timer(idx, generation, spec_ns);
                    }
                }
            }
            Ok(DispatchOutcome::Returned { value: 0 })
        }

        /// x86_64 `alarm(seconds)`: legacy syscall with no asm-generic
        /// canonical number. It is equivalent to arming/disarming
        /// `ITIMER_REAL` with zero interval and returns the previous timer's
        /// remaining seconds.
        fn x86_alarm(this, cx, seconds: u64) {
            let idx = LINUX_ITIMER_REAL as usize;
            let previous = x86_alarm_remaining_seconds(this.proc.lock().itimers[idx]);
            if seconds == 0 {
                this.proc.lock().itimers[idx] = None;
                match this.timer_delivery() {
                    Some(d) => d.disarm_itimer(idx),
                    None => this.timers.itimer_disarm(idx),
                }
                return Ok(DispatchOutcome::returned_u64(previous)?);
            }

            let value = Duration::from_secs(seconds);
            let interval = Duration::ZERO;
            this.proc.lock().itimers[idx] = Some(crate::dispatch::proc::ItimerState {
                set_at: std::time::Instant::now(),
                value,
                interval,
            });

            let spec_ns = TimerSpecNs::from_durations(value, interval);
            let signum = this.timers.itimer_signum_for(idx);
            let delivery = this.timer_delivery();
            let generation = if delivery
                .as_ref()
                .is_some_and(|delivery| delivery.owns_itimer_state())
            {
                0
            } else {
                this.timers.itimer_arm(idx, spec_ns, false)
            };
            let owned = delivery.is_some_and(|d| d.arm_itimer(idx, spec_ns, false, signum));
            if !owned {
                this.timers.itimer_spawn_fallback_timer(idx, generation, spec_ns);
            }

            Ok(DispatchOutcome::returned_u64(previous)?)
        }

        /// `timer_create(clock_id, sevp, &id)`: allocate a per-process timer.
        /// `sevp == NULL` means "default: deliver SIGALRM via SIGEV_SIGNAL".
        /// Only SIGEV_SIGNAL (and NULL default) are implemented; SIGEV_THREAD
        /// would require synthesising a guest thread we can't create from the
        /// host. Linux sigevent layout: si_value (8) | sigev_signo (4) |
        /// sigev_notify (4) | _sigev_un (48) = 64 bytes total.
        fn timer_create(this, cx, clock_id: u64, sevp: GuestPtr, id_out: GuestPtr) {
            let memory = &mut *cx.memory;
            // The two ALARM clocks wake a suspended system, which Linux gates
            // on CAP_WAKE_ALARM — and Docker's default set drops it, so the
            // oracle answers EPERM for `timer_create(CLOCK_BOOTTIME_ALARM)`
            // and `CLOCK_REALTIME_ALARM` (LTP timer_settime01/02,
            // timer_create01). carrick answered EINVAL, which sent those
            // suites down their "clock unsupported" TCONF path instead of the
            // oracle's failure path. Checked BEFORE the supported-clock test:
            // the capability answer does not depend on whether carrick can
            // service the clock.
            if matches!(
                clock_id,
                crate::linux_abi::LINUX_CLOCK_REALTIME_ALARM
                    | crate::linux_abi::LINUX_CLOCK_BOOTTIME_ALARM
            ) && !super::creds::has_effective_capability(
                cx.kernel,
                crate::namespace::process::CAP_WAKE_ALARM,
            ) {
                return Ok(DispatchOutcome::errno(crate::linux_abi::LINUX_EPERM));
            }
            // Validate the clock — we only support the same set as clock_gettime.
            let container = cx.kernel.task().container();
            if linux_clock_duration(container.clock(), clock_id).is_none() {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            if id_out.0 == 0 {
                return Ok(DispatchOutcome::errno(LINUX_EFAULT));
            }
            let mut signum = crate::linux_abi::LINUX_SIGALRM;
            let mut target_tid = None;
            let mut sigval = 0_i64;
            if sevp.0 != 0 {
                let bytes = memory.read_bytes(sevp.0, 16)?;
                sigval = i64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8]));
                let signo = i32::from_le_bytes(bytes[8..12].try_into().unwrap_or([0; 4]));
                let notify = i32::from_le_bytes(bytes[12..16].try_into().unwrap_or([0; 4]));
                const LINUX_SIGEV_SIGNAL: i32 = 0;
                const LINUX_SIGEV_NONE: i32 = 1;
                const LINUX_SIGEV_THREAD: i32 = 2;
                const LINUX_SIGEV_THREAD_ID: i32 = 4;
                if notify == LINUX_SIGEV_NONE {
                    // Accept but never fires a signal; we just track for
                    // settime/gettime/delete bookkeeping.
                    signum = 0;
                } else if notify == LINUX_SIGEV_SIGNAL
                    || notify == LINUX_SIGEV_THREAD
                    || notify == LINUX_SIGEV_THREAD_ID
                {
                    // SIGEV_THREAD (2) and SIGEV_THREAD_ID (4) both reach
                    // the kernel and are NOT interchangeable — verified
                    // against the oracle with a raw-syscall probe over
                    // sigev_notify 0..4 (`timer_create(CLOCK_REALTIME, …)`):
                    //   notify 0/1/2 -> 0, notify 3 -> EINVAL,
                    //   notify 4 with an unset `_tid` -> EINVAL.
                    // carrick had the last two INVERTED: it rejected
                    // SIGEV_THREAD outright ("the kernel never sees it —
                    // glibc rewrites it", which the probe refutes) and
                    // accepted SIGEV_THREAD_ID without looking at the tid.
                    // LTP timer_create01 drives the raw syscall, so the
                    // inversion cost every SIGEV_THREAD row in that suite.
                    if notify == LINUX_SIGEV_THREAD_ID {
                        // The target must name a live thread of this process.
                        let tid = memory
                            .read_bytes(sevp.0 + 16, 4)
                            .ok()
                            .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                            .unwrap_or(0);
                        if tid <= 0 {
                            return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                        }
                        target_tid = Some(tid);
                    }
                    if !(1..=64).contains(&signo) {
                        return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                    }
                    signum = signo;
                } else {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
            }
            // Thread-CPU clock timers (CLOCK_THREAD_CPUTIME_ID or dynamic per-thread
            // clocks) measure CPU time consumed by a specific thread. When SIGEV_THREAD_ID
            // targets a specific thread, Linux requires that the target be a live thread
            // of the calling process (thread group). When unset, default target_tid to the
            // clock's thread.
            let is_thread_cpu_clock = clock_id
                == crate::linux_abi::LINUX_CLOCK_THREAD_CPUTIME_ID
                || matches!(
                    super::dynamic_cpu_clock(clock_id),
                    Some(super::DynamicCpuClock::PerThread)
                );
            if is_thread_cpu_clock {
                if let Some(target) = target_tid {
                    let is_live_member = crate::namespace::pid::guest_tid_to_kernel_for(cx.kernel, target)
                        .and_then(|tid| crate::kernel::LinuxTid::from_abi_positive(tid).ok())
                        .is_some_and(|kernel_tid| {
                            cx.kernel
                                .kernel()
                                .live_keys_for_thread(Some(cx.kernel.task().key().id), kernel_tid)
                                .is_some()
                        });
                    if !is_live_member {
                        return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                    }
                } else if clock_id == crate::linux_abi::LINUX_CLOCK_THREAD_CPUTIME_ID {
                    let tid = cx.kernel.thread().key().tid.raw();
                    if tid > 0 {
                        target_tid = Some(tid);
                    }
                } else {
                    let raw = clock_id as i32;
                    let encoded_tid = if raw < 0 { !(raw >> 3) } else { 0 };
                    let tid = if encoded_tid > 0 {
                        encoded_tid
                    } else {
                        cx.kernel.thread().key().tid.raw()
                    };
                    if tid > 0 {
                        target_tid = Some(tid);
                    }
                }
            }
            let out = match super::copyout::prepare(
                cx.kernel,
                memory,
                [Some(super::copyout::UserSlot::new(id_out.0, 4))],
            ) {
                Ok(out) => out,
                Err(refusal) => return Ok(refusal.into_outcome()),
            };
            // The calling PROCESS's own table: ids are per process, never
            // shared with another process of this carrier, a fork child, or
            // another carrier in this host process (#3833).
            let Some(timers) = cx.kernel.kernel().posix_timers_for_create(cx.kernel.task().key())
            else {
                // The caller's process already retired (a racing exit_group):
                // it can own no timer and nothing observes this result.
                return Ok(DispatchOutcome::errno(LINUX_EAGAIN));
            };
            let timer_id = timers.create_for_clock(
                clock_id as i32,
                signum,
                target_tid,
                sigval,
            );
            // The raw timer_create(2) ABI writes a kernel `timer_t`, which is a
            // 4-byte `int` (`__kernel_timer_t`) — NOT glibc's 8-byte opaque
            // timer_t (glibc synthesises that pointer from this int). Writing 8
            // bytes overruns a guest `kernel_timer_t` (int) buffer and trips its
            // stack canary (LTP timer_delete01: "stack smashing detected").
            let id_bytes = (timer_id).to_le_bytes();
            if out.commit([&id_bytes]).is_err() {
                let _ = timers.delete(timer_id);
                return Ok(DispatchOutcome::errno(LINUX_EFAULT));
            }
            Ok(DispatchOutcome::Returned { value: 0 })
        }

        /// `timer_settime(id, flags, new, old)`: arm / disarm the timer.
        /// `flags` of 0 = relative `it_value`; TIMER_ABSTIME = an absolute
        /// deadline on the timer's clock, converted to a relative interval here.
        /// `old` (NULL allowed) receives the previous spec.
        fn timer_settime(this, cx, timer_id: u64, flags: u64, new_ptr: GuestPtr, old_ptr: GuestPtr) {
            let memory = &mut *cx.memory;
            let id = timer_id as i64 as i32;
            let Some(timers) = cx.kernel.kernel().posix_timers(cx.kernel.task().key()) else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            if !timers.exists(id) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            // Only TIMER_ABSTIME is a valid flag; reject any other bit. (audit M4)
            if crate::timer_personality::validate_timer_settime_flags(flags).is_err() {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            // A NULL `new_value` is EINVAL, not EFAULT: Linux rejects the absent
            // argument before it ever tries to copy one in, so only a non-NULL
            // but unreadable pointer is a fault (that case is `read_itimerspec`
            // below). Conflating them cost `timer_settime02` six assertions,
            // one per clock.
            if new_ptr.0 == 0 {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let spec = read_itimerspec(memory, new_ptr.0)?;
            // Validate the timespec (EINVAL on tv_nsec>=1e9 or negative) via the
            // shared helper, exactly like timerfd_settime. (audit M4)
            let (interval_dur, value_dur) = itimerspec_durations(spec)?;
            let interval_ns =
                interval_dur.map_or(0, |d| u64::try_from(duration_to_nanos(d)).unwrap_or(u64::MAX));
            // Not `TimerSpecNs::from_durations`: the value leg has its own
            // shape (None disarms; a TIMER_ABSTIME deadline becomes a relative
            // interval floored at 1ns), so it can't share the plain
            // Duration-pair saturation.
            // For a TIMER_ABSTIME arm whose deadline is already in the PAST and
            // that is periodic, the first delivered expiry carries the count of
            // intervals missed since that deadline. Linux caps that count at
            // INT_MAX rather than wrapping negative (CVE-2018-12896). Carrick's
            // firing model floors a past deadline to a 1ns "fire now", losing the
            // missed count, so we compute it here and seed the overrun counter
            // after arming (LTP timer_settime03).
            let mut seed_overrun: u32 = 0;
            let value_ns = match value_dur {
                None => 0, // all-zero it_value disarms (Linux semantics)
                Some(deadline) => {
                    if flags & LINUX_TIMER_ABSTIME != 0 {
                        // Absolute deadline on the timer's clock -> relative.
                        let clock = Arc::clone(cx.kernel.task().container().clock());
                        let now =
                            linux_clock_duration(
                                &clock,
                                timers.clock_id(id) as u64,
                            )
                                .unwrap_or(Duration::ZERO);
                        if interval_ns > 0 && deadline < now {
                            let past_ns = duration_to_nanos(now - deadline);
                            seed_overrun = u32::try_from(past_ns / u128::from(interval_ns))
                                .unwrap_or(u32::MAX);
                        }
                        // A now/past deadline must still arm-and-fire; arm() uses
                        // value_ns==0 as the DISARM sentinel, so floor at 1ns.
                        let rel = deadline.saturating_sub(now);
                        u64::try_from(duration_to_nanos(rel)).unwrap_or(u64::MAX).max(1)
                    } else {
                        u64::try_from(duration_to_nanos(deadline)).unwrap_or(u64::MAX)
                    }
                }
            };
            let spec_ns = TimerSpecNs {
                value: value_ns,
                interval: interval_ns,
            };
            let out = match super::copyout::prepare(
                cx.kernel,
                memory,
                [super::copyout::UserSlot::optional(
                    old_ptr.0,
                    LinuxItimerspec::ABI_SIZE,
                )],
            ) {
                Ok(out) => out,
                Err(refusal) => return Ok(refusal.into_outcome()),
            };
            // One arm path for every lane: the carrier's table mutates the
            // slot and enrols the arm on the carrier's timer owner; the bound
            // `TimerDelivery` supplies only HOW an expiry is delivered
            // (signum/si_value were captured at timer_create and live on the
            // slot). No bound backend (a backing-loop-less unit test) → the
            // arm is recorded and nothing fires.
            let old = timers.arm_with_delivery(
                id,
                spec_ns,
                this.timer_delivery().as_deref(),
            );
            // Seed the missed-interval overrun for a past absolute deadline (the
            // arm above reset the counter to 0); `fetch_max` keeps it above any
            // increment the firing thread has already recorded.
            if seed_overrun > 0 {
                timers.seed_overrun(id, seed_overrun);
            }
            if old_ptr.0 != 0 {
                let prev = old.unwrap_or(carrick_hal::PosixTimerSpec {
                    signum: 0,
                    spec: TimerSpecNs::DISARM,
                    si_value: 0,
                });
                let old_spec = build_itimerspec_ns(prev.spec);
                if out.commit([old_spec.as_bytes()]).is_err() {
                    return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                }
            }
            Ok(DispatchOutcome::Returned { value: 0 })
        }

        /// `timer_gettime(id, cur)`: write the remaining time + interval.
        fn timer_gettime(this, cx, timer_id: u64, cur_ptr: GuestPtr) {
            let memory = &mut *cx.memory;
            let id = timer_id as i64 as i32;
            let Some(remaining) = cx
                .kernel
                .kernel()
                .posix_timers(cx.kernel.task().key())
                .and_then(|timers| timers.remaining(id))
            else {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            };
            if cur_ptr.0 == 0 {
                return Ok(DispatchOutcome::errno(LINUX_EFAULT));
            }
            let spec = build_itimerspec_ns(remaining);
            let out = match super::copyout::prepare(
                cx.kernel,
                memory,
                [Some(super::copyout::UserSlot::new(
                    cur_ptr.0,
                    LinuxItimerspec::ABI_SIZE,
                ))],
            ) {
                Ok(out) => out,
                Err(refusal) => return Ok(refusal.into_outcome()),
            };
            out.commit([spec.as_bytes()])?;
            Ok(DispatchOutcome::Returned { value: 0 })
        }

        /// `timer_delete(id)`: tear down a timer.
        fn timer_delete(this, cx, timer_id: u64) {
            let id = timer_id as i64 as i32;
            let deleted = cx
                .kernel
                .kernel()
                .posix_timers(cx.kernel.task().key())
                .is_some_and(|timers| timers.delete(id));
            if deleted {
                Ok(DispatchOutcome::Returned { value: 0 })
            } else {
                Ok(DispatchOutcome::errno(LINUX_EINVAL))
            }
        }

        /// `timer_getoverrun(id)`: number of missed expiries since last query.
        fn timer_getoverrun(this, cx, timer_id: u64) {
            let id = timer_id as i64 as i32;
            match cx
                .kernel
                .kernel()
                .posix_timers(cx.kernel.task().key())
                .and_then(|timers| timers.getoverrun(id))
            {
                Some(n) => Ok(DispatchOutcome::returned_u32(n)),
                None => Ok(DispatchOutcome::errno(LINUX_EINVAL)),
            }
        }

        fn adjtimex(this, cx, address: GuestPtr) {
            let clock = Arc::clone(cx.kernel.task().container().clock());
            let can_adjust = super::creds::has_effective_capability(
                cx.kernel,
                crate::namespace::process::CAP_SYS_TIME,
            );
            Ok(adjtimex_bootstrap(
                cx.kernel,
                &clock,
                &mut *cx.memory,
                address.0,
                can_adjust,
            ))
        }

        fn clock_adjtime(this, cx, clock_id: u64, address: GuestPtr) {
            let memory = &mut *cx.memory;
            // `clock_adjtime` orders its checks differently from
            // `clock_settime`, and the oracle shows all three steps:
            //   - an UNKNOWN clock id is EINVAL;
            //   - a bad `timex` pointer is EFAULT;
            //   - a KNOWN but non-adjustable clock (CLOCK_MONOTONIC,
            //     CLOCK_BOOTTIME, CLOCK_PROCESS_CPUTIME_ID) is EOPNOTSUPP, not
            //     EINVAL -- carrick answered EINVAL for all of them.
            // The capability only gates an actual adjustment, which
            // `adjtimex_bootstrap` already handles, so it is NOT checked first
            // here the way `clock_settime` checks it.
            if !linux_clock_is_known(clock_id) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            if address.0 == 0 {
                return Ok(DispatchOutcome::errno(LINUX_EFAULT));
            }
            if !linux_clock_is_settable(clock_id) {
                return Ok(DispatchOutcome::errno(LINUX_EOPNOTSUPP));
            }
            let can_adjust = super::creds::has_effective_capability(
                cx.kernel,
                crate::namespace::process::CAP_SYS_TIME,
            );
            let clock = Arc::clone(cx.kernel.task().container().clock());
            Ok(adjtimex_bootstrap(cx.kernel, &clock, memory, address.0, can_adjust))
        }

        fn x86_time(this, cx, result: GuestPtr) {
            let now = cx.kernel.task().container().clock().realtime_now();
            let seconds = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
            if result.0 != 0 {
                let out = match super::copyout::prepare(
                    cx.kernel,
                    cx.memory,
                    [Some(super::copyout::UserSlot::new(result.0, 8))],
                ) {
                    Ok(out) => out,
                    Err(refusal) => return Ok(refusal.into_outcome()),
                };
                if out.commit([&seconds.to_ne_bytes()]).is_err() {
                    return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                }
            }
            Ok(DispatchOutcome::Returned { value: seconds })
        }

        fn gettimeofday(this, cx, timeval: GuestPtr, timezone: GuestPtr) {
            use super::copyout::{UserSlot, prepare};
            let memory = &mut *cx.memory;
            let now = cx.kernel.task().container().clock().realtime_now();
            let tv = linux_timeval_from_duration(now);
            let timezone_value = LinuxTimezone::utc();
            let out = match prepare(
                cx.kernel,
                memory,
                [
                    UserSlot::optional(timeval.0, tv.as_bytes().len()),
                    UserSlot::optional(timezone.0, LinuxTimezone::ABI_SIZE),
                ],
            ) {
                Ok(out) => out,
                Err(refusal) => return Ok(refusal.into_outcome()),
            };
            out.commit([tv.as_bytes(), timezone_value.abi_bytes()])?;
            Ok(DispatchOutcome::Returned { value: 0 })
        }

        fn settimeofday(this, cx, timeval: GuestPtr, _timezone: GuestPtr) {
            let memory = &*cx.memory;
            if !super::creds::has_effective_capability(
                cx.kernel,
                crate::namespace::process::CAP_SYS_TIME,
            ) {
                return Ok(DispatchOutcome::errno(LINUX_EPERM));
            }
            if timeval.0 == 0 {
                return Ok(DispatchOutcome::Returned { value: 0 });
            }
            let bytes = memory.read_bytes(timeval.0, 16)?;
            let tv_sec = i64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8]));
            let tv_usec = i64::from_le_bytes(bytes[8..16].try_into().unwrap_or([0; 8]));
            if !(0..1_000_000).contains(&tv_usec) {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let target_secs = tv_sec.max(0) as u64;
            let target_nanos = (tv_usec as u32) * 1000;
            let clock = Arc::clone(cx.kernel.task().container().clock());
            this.set_guest_realtime(&clock, &mut *cx.memory, Duration::new(target_secs, target_nanos))?;
            Ok(DispatchOutcome::Returned { value: 0 })
        }

        fn sysinfo(this, cx, info_ptr: GuestPtr) {
            let memory = &mut *cx.memory;
            let info = LinuxSysinfo {
                // Same authority as /proc/uptime and CLOCK_BOOTTIME — Linux
                // computes sysinfo.uptime from the boottime clock, and
                // sysinfo01 cross-checks the two sources within seconds. The
                // old host KERN_BOOTTIME wall-delta ran ~5 s skewed from
                // CLOCK_BOOTTIME (sleep accounting), failing that band.
                uptime: crate::dispatch::boottime_duration().as_secs() as i64,
                loads: [0; 3],
                totalram: 16 * 1024 * 1024 * 1024,
                freeram: 16 * 1024 * 1024 * 1024,
                sharedram: 0,
                bufferram: 0,
                totalswap: 0,
                freeswap: 0,
                procs: 1,
                totalhigh: 0,
                freehigh: 0,
                mem_unit: 1,
                pad: 0,
                _pad_align: [0; 4],
                _f: [0; 4],
            };
            Ok(super::copyout::copyout_record(cx.kernel, memory, info_ptr.0, &info, DispatchOutcome::Returned { value: 0 }))
        }

        fn times(this, cx, buf: GuestPtr) {
            let memory = &mut *cx.memory;
            let secs = cx.kernel.task().container().clock().realtime_now().as_secs();
            let clock = i64::try_from(secs)
                .ok()
                .and_then(|s| s.checked_mul(LINUX_CLK_TCK))
                .unwrap_or(i64::MAX);
            // Both ledgers come from the kernel's own per-task accounting, not
            // from the host process. Under HVPatch every Linux process is a
            // THREAD of one host process, so `proc_pid_rusage` answers for all
            // of them at once — it reported a shell that had burned the whole
            // build's CPU and children that had burned none.
            let (user_us, system_us) = task_self_cpu_us();
            let system_us = system_us.saturating_add(el1_counted_system_us(memory));
            let (child_user_us, child_system_us) = task_children_cpu_us();
            let to_ticks = |us: u64| (us as i64).saturating_mul(LINUX_CLK_TCK) / 1_000_000;
            let tms = LinuxTms {
                tms_utime: to_ticks(user_us),
                tms_stime: to_ticks(system_us),
                tms_cutime: to_ticks(child_user_us),
                tms_cstime: to_ticks(child_system_us),
            };
            if buf.0 == 0 {
                return Ok(DispatchOutcome::Returned { value: clock });
            }
            Ok(super::copyout::copyout_record(
                cx.kernel,                memory,
                buf.0,
                &tms,
                DispatchOutcome::Returned { value: clock },
            ))
        }

        fn getrusage(this, cx, who: u64, usage: GuestPtr) {
            let memory = &mut *cx.memory;
            let who = who as i32;
            match who {
                LINUX_RUSAGE_SELF | LINUX_RUSAGE_CHILDREN | LINUX_RUSAGE_THREAD => {}
                _ => {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
            }
            if usage.0 == 0 {
                return Ok(DispatchOutcome::errno(LINUX_EFAULT));
            }
            // `maxrss`/`majflt` remain host-sourced: they describe the address
            // space, which carrick does not yet account per task. The CPU
            // fields must NOT come from here — see `times` above.
            let host = crate::host_proc::self_resource_usage().unwrap_or_default();
            let (self_user_us, self_system_us) = task_self_cpu_us();
            let rusage = match who {
                LINUX_RUSAGE_THREAD => {
                    let (user_us, system_us) = task_thread_cpu_us();
                    rusage_from(user_us, system_us, host.maxrss_bytes, host.majflt)
                }
                LINUX_RUSAGE_CHILDREN => {
                    let (user_us, system_us) = task_children_cpu_us();
                    rusage_from(user_us, system_us, host.maxrss_bytes, 0)
                }
                _ => rusage_from(
                    self_user_us,
                    self_system_us.saturating_add(el1_counted_system_us(memory)),
                    host.maxrss_bytes,
                    host.majflt,
                ),
            };
            Ok(super::copyout::copyout_record(cx.kernel, memory, usage.0, &rusage, DispatchOutcome::Returned { value: 0 }))
        }

        // getrlimit(2) (syscall 163) — the older 2-arg form glibc and Apple
        // Rosetta still use. Equivalent to prlimit64 reading the current limit.
        fn getrlimit(this, cx, resource: u64, rlimit: GuestPtr) {
            if resource >= LINUX_RLIM_NLIMITS {
                return Ok(DispatchOutcome::errno(LINUX_EINVAL));
            }
            let limit = this.effective_resource_limit(resource);
            let memory = &mut *cx.memory;
            if rlimit.0 == 0 {
                return Ok(DispatchOutcome::Returned { value: 0 });
            }
            Ok(super::copyout::copyout_record(cx.kernel, memory, rlimit.0, &limit, DispatchOutcome::Returned { value: 0 }))
        }

        fn prlimit64(this, cx, pid: Pid, resource: u64, new_limit: GuestPtr, old_limit: GuestPtr) {
            let memory = &mut *cx.memory;
            // The pid arg selects the target process: 0 names the caller, any
            // other pid names another task that must EXIST or the call is ESRCH
            // (CPython test_resource.test_prlimit: prlimit(-1)→ESRCH,
            // prlimit(0)→ok, prlimit(999999)→ESRCH). carrick's getpid returns the
            // host pid, so the guest's "own pid" is std::process::id(); any other
            // pid is probed via kill(pid,0) — rc==0 (signalable) or EPERM (exists,
            // foreign owner, e.g. launchd) means it exists, ESRCH means it does
            // not. A negative or out-of-range pid is never a real task → ESRCH.
            // The pid names WHOSE limits these are, so resolve it to a task and
            // act on THAT task's state. Previously the pid was only validated for
            // existence and every read/write then went to `this.proc` — the
            // CALLER's private table — so `prlimit(child, …)` left the child
            // untouched and moved the caller's own limit instead. Go's
            // `TestPrlimitFileLimit` sees both halves of that.
            //
            // Resolution is entirely guest-domain. The old existence probe
            // compared against `std::process::id()` and fell back to
            // `kill(pid, 0)`: under HVPatch that value is the CARRIER's and is
            // identical for every guest process, and a guest pid is not a host
            // pid at all, so the answer was a coincidence either way.
            let Some(target) = this.task_for_guest_pid(cx.kernel, pid.0) else {
                return Ok(DispatchOutcome::errno(LINUX_ESRCH));
            };
            // An invalid resource (>= RLIM_NLIMITS) is EINVAL, checked before any
            // limit read/write (LTP getrlimit02 invalid-resource-type case).
            // Valid resources are 0..=15 (RLIMIT_CPU..RLIMIT_RTTIME); carrick
            // previously treated unknown resources as RLIM_INFINITY and
            // "succeeded".
            let resource = match carrick_abi::LinuxResource::from_guest_arg(resource) {
                Ok(resource) => resource,
                Err(errno) => return Ok(DispatchOutcome::errno(errno)),
            };
            // The old (current) limit is reported BEFORE the new one is applied,
            // and it is the TARGET's, not the caller's.
            let old = target.rlimit(resource);
            let new = if new_limit.0 != 0 {
                let bytes = match memory.read_bytes(new_limit.0, 16) {
                    Ok(b) => b,
                    Err(error) => {
                        return Ok(super::copyout::CopyoutRefusal::from_read_error(error)
                            .map_or_else(|| DispatchOutcome::errno(LINUX_EFAULT), |refusal| refusal.into_outcome()));
                    }
                };
                let rlim_cur = u64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8]));
                let rlim_max = u64::from_le_bytes(bytes[8..16].try_into().unwrap_or([0; 8]));
                if rlim_cur > rlim_max {
                    return Ok(DispatchOutcome::errno(LINUX_EINVAL));
                }
                // RLIMIT_NOFILE's hard limit can never exceed the system-wide
                // nr_open ceiling (/proc/sys/fs/nr_open, which carrick advertises
                // as 1 Mi fds = NOFILE_HARD). This is an ABSOLUTE cap: real Linux
                // returns EPERM even to a CAP_SYS_RESOURCE/root process, so the
                // check runs BEFORE the euid-gate below and is NOFILE-specific
                // (LTP setrlimit03). Without it, a root guest's raise of NOFILE
                // above nr_open would wrongly succeed.
                const NR_OPEN_CEILING: u64 = 1024 * 1024;
                if resource == carrick_abi::LinuxResource::Nofile && rlim_max > NR_OPEN_CEILING {
                    return Ok(DispatchOutcome::errno(LINUX_EPERM));
                }
                // Raising a (previously-lowered) hard limit needs
                // CAP_SYS_RESOURCE in the initial user namespace. Container
                // root does not receive that capability in Docker's default
                // bounded set, and a fresh user namespace's local full set is
                // insufficient.
                let creds_ns_privileged = {
                    let task = cx.kernel.task();
                    task.user_ns().id == crate::namespace::INITIAL_USER_NS
                        && task
                            .caps()
                            .has_effective(crate::namespace::process::CAP_SYS_RESOURCE)
                };
                if rlim_max > old.rlim_max && !creds_ns_privileged {
                    return Ok(DispatchOutcome::errno(LINUX_EPERM));
                }
                let soft = if resource == carrick_abi::LinuxResource::Nofile {
                    rlim_cur.min(1024 * 1024)
                } else {
                    rlim_cur
                };
                Some(LinuxRlimit::new(soft, rlim_max))
            } else {
                None
            };
            // Input and permission errors precede any access to old_limit.
            if old_limit.0 != 0 {
                let out = match super::copyout::UserOut::<carrick_abi::LinuxRlimit>::new(
                    old_limit.0,
                )
                .prepare(cx.kernel, memory)
                {
                    Ok(out) => out,
                    Err(refusal) => return Ok(refusal.into_outcome()),
                };
                if out.commit(&old).is_err() {
                    return Ok(DispatchOutcome::errno(LINUX_EFAULT));
                }
            }
            if let Some(limit) = new {
                let soft = limit.rlim_cur;
                // Published on the TARGET task, which is the whole point.
                let _ = target.replace_rlimit(resource, |_current| Ok::<_, ()>(limit));
                if matches!(
                    resource,
                    carrick_abi::LinuxResource::As | carrick_abi::LinuxResource::Data
                ) && Arc::ptr_eq(&target, cx.kernel.task())
                {
                    // The caller's own MM: a delegated break root decides
                    // growth against these limits on either venue.
                    this.mem_view().push_break_limits()?;
                }
                if resource == carrick_abi::LinuxResource::Fsize {
                    crate::el1_delegation::recall_all_delegated();
                }
                if resource == carrick_abi::LinuxResource::Cpu {
                    // A finite CPU limit is enforced by the kernel's watchdog,
                    // not on the syscall path: a target that never traps again
                    // must still get SIGXCPU/SIGKILL on time.
                    cx.kernel
                        .kernel()
                        .cpu_limit_watch()
                        .ensure_watching(cx.kernel.kernel(), &target);
                }
                if resource == carrick_abi::LinuxResource::Nofile {
                    // Back the guest's fd soft limit with real host descriptors.
                    // Host-backed opens (regular files, /dev/null and other char
                    // devices, sockets, pipes) each consume a native_run fd, so a
                    // guest that raises RLIMIT_NOFILE and then opens up to that many
                    // fds would hit the HOST process's RLIMIT_NOFILE (EMFILE) long
                    // before its own limit — Linux never does, because the guest's
                    // fds ARE kernel fds. This is the host being the authority for
                    // CARRICK's own descriptor budget, which is legitimate and must
                    // stay. Only ever raises, and is clamped to the host's hard
                    // limit.
                    raise_host_nofile_backing(soft);
                }
            }
            Ok(DispatchOutcome::Returned { value: 0 })
        }
    }
}

/// Check the task's CPU time against its container's budget quota.
///
/// `RLIMIT_CPU` itself is NOT judged here: it is enforced by the kernel's
/// watchdog (`kernel::cpu_limit`) so that a process which never makes another
/// syscall still gets `SIGXCPU`/`SIGKILL` on time.
#[allow(clippy::result_large_err)]
pub(crate) fn check_cpu_limits(
    kernel: &crate::kernel::KernelContext,
) -> Result<(), DispatchOutcome> {
    let task = kernel.task();
    let user_cpu_us = task.self_cpu_us();

    // Check container resource budget CPU limit
    if let Some(budget) = task.container().budget() {
        let total_cpu_us = user_cpu_us.saturating_add(task.self_system_cpu_us());
        if let Some(action) = budget.check_cpu_time(total_cpu_us) {
            match action {
                crate::observe::ExceedAction::Kill => {
                    return Err(DispatchOutcome::SignalDeath {
                        signum: carrick_abi::LINUX_SIGKILL,
                    });
                }
                crate::observe::ExceedAction::Signal(sig) => {
                    return Err(DispatchOutcome::SignalDeath { signum: sig.0 });
                }
                crate::observe::ExceedAction::Errno(errno) => {
                    return Err(DispatchOutcome::Errno { errno });
                }
            }
        }
    }

    Ok(())
}

/// Headroom the carrier keeps for its own descriptors on top of what it
/// advertises to guests as the file table: event ring, epoll/kqueue and
/// per-thread waiters, host stdio, the macOS trusted-dirfd cache (up to 4096
/// dirfds), and the dispatcher's transient host fds. Sized so a guest that
/// fills the whole advertised table still leaves the carrier able to open
/// its own files; 256 was measured too small once the dirfd cache existed.
pub const HOST_FD_HEADROOM: u64 = 8192;

/// The most host descriptors this carrier process can hold: the finite
/// `RLIMIT_NOFILE` hard limit, further clamped by the kernel's per-process
/// ceiling (`kern.maxfilesperproc` on macOS, which sits below an unlimited
/// hard limit and which `setrlimit` refuses to exceed). `None` when the host
/// reports no finite bound at all.
// `rlim_t` is `u64` on macOS/Linux/NetBSD but `i64` on FreeBSD — the `as u64`
// casts are load-bearing for portability even where clippy sees them as
// redundant.
#[allow(clippy::unnecessary_cast)]
fn host_descriptor_budget(rl: &libc::rlimit) -> Option<u64> {
    let hard = rl.rlim_max;
    let finite_hard =
        (hard > 0 && (hard as u64) != libc::RLIM_INFINITY as u64).then_some(hard as u64);
    let ceiling = carrick_host::host_facts::per_process_descriptor_ceiling();
    match (finite_hard, ceiling) {
        (Some(h), Some(c)) => Some(h.min(c)),
        (Some(h), None) => Some(h),
        (None, c) => c,
    }
}

/// Read the carrier's current `RLIMIT_NOFILE`; `None` if the host refuses.
fn host_nofile() -> Option<libc::rlimit> {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rl` is a valid, writable rlimit; RLIMIT_NOFILE is a valid resource.
    (unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0).then_some(rl)
}

/// The open-file table a guest can honestly be told about: the descriptors
/// the carrier can actually hold minus [`HOST_FD_HEADROOM`]. "Actually hold"
/// is the current `RLIMIT_NOFILE` soft limit (after
/// [`raise_host_nofile_backing`]) clamped by [`host_descriptor_budget`]: a
/// launchd/shell soft limit above `kern.maxfilesperproc` is accepted by
/// `setrlimit` but the kernel still refuses the open at the ceiling
/// (measured: soft 1048576, `open` fails at 122880). This is what
/// `/proc/sys/fs/file-max` and the third field of `file-nr` report, so a
/// guest sizing itself from those leaves sees the budget the host will really
/// grant instead of a literal it can never reach. It is deliberately NOT the
/// guest's `RLIMIT_NOFILE` (Docker's 1 Mi default): a guest below its own
/// per-process limit whose open is refused by this budget gets `ENFILE` —
/// Linux's answer for a full system file table.
#[allow(clippy::unnecessary_cast)]
pub fn guest_file_table_max() -> u64 {
    host_nofile()
        .map(|rl| {
            let soft = rl.rlim_cur as u64;
            host_descriptor_budget(&rl)
                .map_or(soft, |budget| soft.min(budget))
                .saturating_sub(HOST_FD_HEADROOM)
        })
        .unwrap_or(0)
}

/// Number of descriptors the carrier currently holds — the first field of
/// `/proc/sys/fs/file-nr`. Counted through the host's own descriptor listing
/// (`/dev/fd`, `/proc/self/fd` on Linux); `0` if the host cannot list them.
pub fn host_open_descriptor_count() -> u64 {
    #[cfg(target_os = "linux")]
    let listing = "/proc/self/fd";
    #[cfg(not(target_os = "linux"))]
    let listing = "/dev/fd";
    std::fs::read_dir(listing)
        .map(|entries| entries.filter(|entry| entry.is_ok()).count() as u64)
        .unwrap_or(0)
}

/// Raise the carrier's own `RLIMIT_NOFILE` soft limit so it can back a guest
/// whose fd soft cap is `guest_soft`: target that plus [`HOST_FD_HEADROOM`],
/// clamped to [`host_descriptor_budget`]. Only ever raises — never lowers the
/// host soft limit (which could starve carrick's own descriptors) — and is a
/// no-op if the host already covers it. Called once per carrier at boot for
/// the guest default (`RlimitSet::carrick_defaults`) and again from guest
/// `setrlimit(RLIMIT_NOFILE)`; best-effort, the limit is left alone on failure.
// `rlim_t` is `u64` on macOS/Linux/NetBSD but `i64` on FreeBSD — the `as u64`
// casts below are load-bearing for portability (comparing/assigning against
// the `u64` guest limit) even though clippy sees them as redundant on
// targets where `rlim_t` already is `u64`.
#[allow(clippy::unnecessary_cast)]
pub fn raise_host_nofile_backing(guest_soft: u64) {
    let Some(rl) = host_nofile() else {
        return;
    };
    let cur_soft = rl.rlim_cur as u64;
    let desired = guest_soft.saturating_add(HOST_FD_HEADROOM);
    let target = host_descriptor_budget(&rl).map_or(desired, |budget| desired.min(budget));
    if target <= cur_soft {
        return;
    }
    let new = libc::rlimit {
        rlim_cur: target as libc::rlim_t,
        rlim_max: rl.rlim_max,
    };
    // SAFETY: `new` is a valid rlimit whose soft <= hard (target clamped to hard).
    unsafe {
        libc::setrlimit(libc::RLIMIT_NOFILE, &new);
    }
}

/// Convert a Linux `timeval` to a `Duration` (saturating; negative components,
/// already rejected by `linux_timeval_usec_is_valid`, clamp to zero).
fn duration_from_timeval(tv: crate::linux_abi::LinuxTimeval) -> std::time::Duration {
    let secs = tv.tv_sec.max(0) as u64;
    let usecs = tv.tv_usec.clamp(0, 999_999) as u32;
    std::time::Duration::new(secs, usecs * 1000)
}

/// Build a `timeval` from a `Duration`.
fn timeval_from_duration(d: std::time::Duration) -> crate::linux_abi::LinuxTimeval {
    crate::linux_abi::LinuxTimeval {
        tv_sec: d.as_secs() as i64,
        tv_usec: i64::from(d.subsec_micros()),
    }
}

/// Build a `LinuxRusage` from CPU times (microseconds), peak RSS (bytes), and a
/// major-fault count. `ru_maxrss` is reported in KiB, as Linux does. Fields we
/// do not yet account (ixrss/idrss/swaps/blocks/context switches) stay zero.
/// The calling Linux process's OWN CPU as (user µs, system µs).
///
/// Sourced from the kernel's per-task accounting, which totals the task's live
/// threads and the threads it has retired. The host process is deliberately
/// not consulted: under HVPatch every Linux process is a thread of one host
/// process, so `proc_pid_rusage` describes all of them at once — it reported a
/// guest shell as having burned a whole `go build`'s CPU (5.98 CPU-s against a
/// host process that had spent 4.29) while the compiler processes it forked
/// showed none.
///
/// USER time is the guest executing its own instructions, measured by the
/// per-vCPU exec slots. SYSTEM time is carrick's own CPU spent servicing this
/// task's syscalls, accumulated at the dispatch boundary on the host thread's
/// own CPU clock — so a task blocked in `wait4` accrues neither, exactly as on
/// Linux. Both come from the kernel's task objects, never from a host
/// per-process counter, which under HVPatch would describe every guest at once.
/// SYSTEM µs owed to syscalls the EL1 shim serviced entirely in-guest (no VM
/// exit, so `Thread::charge_system_ns` never saw them): the identity page's
/// serviced-syscall counter x the nominal per-syscall kernel cost. Read live
/// for RUSAGE_SELF/`times`; `sys_exit` folds-and-zeroes it into the thread
/// ledger so the zombie snapshot and RUSAGE_CHILDREN carry it after exit.
fn el1_counted_system_us(memory: &impl CurrentMmMemory) -> u64 {
    let Ok(bytes) = crate::kernel::identity_page::read_serviced_syscalls(memory) else {
        return 0;
    };
    let count = u64::from_le_bytes(bytes.as_slice().try_into().unwrap_or([0; 8]));
    count.saturating_mul(crate::memory::EL1_SHIM_SYSCALL_NOMINAL_NS) / 1_000
}

pub(crate) fn task_self_cpu_us() -> (u64, u64) {
    super::resources::with_active_context(|context| {
        let task = context.task();
        (task.self_cpu_us(), task.self_system_cpu_us())
    })
    .unwrap_or((0, 0))
}

pub(crate) fn task_thread_cpu_us() -> (u64, u64) {
    super::resources::with_active_context(|context| {
        let thread = context.thread();
        (thread.cpu_us(), thread.system_cpu_us())
    })
    .unwrap_or((0, 0))
}

/// One CPU-time clock as the host dispatcher reads it: the caller's, or the
/// process or thread a dynamic id names ([`carrick_abi::LinuxCpuClock::owner`]
/// against the calling thread's tid), sampled as it asks (`CPUCLOCK_VIRT` is
/// user time; PROF and SCHED are user plus system). `None` is EINVAL: a pid
/// naming no process in the caller's namespace (another thread's tid is not
/// a process), or a tid naming no live thread of the caller's own thread
/// group.
pub(crate) fn cpu_clock_ns(cpu: carrick_abi::LinuxCpuClock) -> Option<u64> {
    use carrick_abi::{LinuxCpuClockOwner as Owner, LinuxCpuSample};
    let user_only = cpu.sample == LinuxCpuSample::Virt;
    super::resources::with_active_context(|context| {
        // The caller's tid in its own pid namespace, what gettid(2) reports.
        let caller_tid = crate::namespace::pid::ns_visible_guest_tid(context)
            .and_then(core::num::NonZeroU32::new)?;
        let thread_ns = |thread: &crate::kernel::Thread| {
            if user_only {
                thread.cpu_ns_including_active()
            } else {
                thread.total_cpu_ns_including_active()
            }
        };
        let task = match cpu.owner(caller_tid) {
            Owner::CallerThread => return Some(thread_ns(context.thread())),
            Owner::Thread(tid) => {
                let tid = crate::namespace::pid::guest_tid_to_kernel_for(
                    context,
                    i32::try_from(tid.get()).ok()?,
                )?;
                let tid = crate::kernel::LinuxTid::from_abi_positive(tid).ok()?;
                let thread = context.task().thread(tid)?;
                return Some(thread_ns(&thread));
            }
            Owner::CallerProcess => std::sync::Arc::clone(context.task()),
            Owner::Process(pid) => {
                let kernel = crate::namespace::pid::ns_to_kernel_for(context, pid.get())?;
                let id = carrick_personality_linux::identity::task_id_from_linux_pid(
                    i32::try_from(kernel).ok()?,
                )
                .ok()?;
                match context.kernel().live_task(id) {
                    Some(task) if task.container().id() == context.container().id() => task,
                    Some(_) => return None,
                    // An unreaped process still reads its final CPU time.
                    None => {
                        let zombie = context.kernel().registry().exited_process(id)?;
                        if zombie.container != context.container().id() {
                            return None;
                        }
                        let nanos =
                            |time: Duration| u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
                        let user = nanos(zombie.rusage.user_time);
                        return Some(if user_only {
                            user
                        } else {
                            user.saturating_add(nanos(zombie.rusage.system_time))
                        });
                    }
                }
            }
        };
        let user = task.self_cpu_ns_including_active();
        Some(if user_only {
            user
        } else {
            user.saturating_add(task.self_system_cpu_us().saturating_mul(1000))
        })
    })
    // Outside a dispatch scope there is no caller: its own clock reads 0, as
    // it always has, and a named task resolves to nothing.
    .unwrap_or(cpu.names_caller_implicitly().then_some(0))
}

/// The calling Linux process's CHILDREN ledger as (user µs, system µs) — the
/// summed CPU of every child it has reaped, including those children's own
/// reaped children.
fn task_children_cpu_us() -> (u64, u64) {
    super::resources::with_active_context(|context| context.task().children_cpu_us())
        .unwrap_or((0, 0))
}

pub(super) fn rusage_from(
    user_us: u64,
    system_us: u64,
    maxrss_bytes: u64,
    majflt: u64,
) -> LinuxRusage {
    LinuxRusage::from_accounting(user_us, system_us, maxrss_bytes, majflt)
}

/// Render an interval-timer's state as an `itimerval`, computing the time
/// remaining (`value - elapsed`, saturating to zero on/after expiry). A
/// disarmed timer (`None`) is the zeroed struct.
fn itimerval_from_state(
    state: Option<crate::dispatch::proc::ItimerState>,
) -> crate::linux_abi::LinuxItimerval {
    match state {
        Some(t) => {
            let remaining = t.value.saturating_sub(t.set_at.elapsed());
            crate::linux_abi::LinuxItimerval {
                it_interval: timeval_from_duration(t.interval),
                it_value: timeval_from_duration(remaining),
            }
        }
        None => crate::linux_abi::LinuxItimerval::zeroed(),
    }
}

fn x86_alarm_remaining_seconds(state: Option<crate::dispatch::proc::ItimerState>) -> u64 {
    let Some(timer) = state else {
        return 0;
    };
    let remaining = timer.value.saturating_sub(timer.set_at.elapsed());
    if remaining.is_zero() {
        0
    } else {
        remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0)
    }
}

// `nanosleep`/`clock_nanosleep` now return `DispatchOutcome::WaitOnSleep` and
// the run loop performs the timed wait via the per-thread waiter (so it is
// fork-quiesce-parkable). The former in-dispatcher `host_sleep_interruptible`
// blocking host nanosleep was removed: a sibling stuck in it never reached the
// run-loop top and deadlocked multithreaded fork.

#[cfg(test)]
mod rlimit_tests {
    use super::*;

    #[test]
    fn thread_cpu_surfaces_read_exact_logical_thread_accounting() {
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().expect("task context");
        super::super::resources::with_captured_resources(&context, || {
            // Entering the dispatch scope opens this host thread's system-CPU
            // charge window, and reading the surfaces flushes it — so close it
            // first, exactly as the executor does at a residency boundary, and
            // the assertion then reads only what this test charged rather than
            // the microseconds the test process happens to have burned. See
            // `Thread::system_ns`.
            crate::kernel::close_system_charge_window();
            let (user_before_us, system_before_us) = task_thread_cpu_us();
            context.thread().charge_user_ns(17_000);
            context.thread().charge_system_ns(19_000);
            // Whole microseconds, so the truncation of whatever the closed
            // window already committed is unchanged by the addition and the
            // assertion stays exact rather than approximate.
            assert_eq!(
                task_thread_cpu_us(),
                (user_before_us + 17, system_before_us + 19)
            );
        });
    }
    #[test]
    fn nofile_uses_process_override() {
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().expect("task context");
        context
            .task()
            .replace_rlimit(carrick_abi::LinuxResource::Nofile, |_| {
                Ok::<_, ()>(LinuxRlimit::new(2048, 1024 * 1024))
            })
            .expect("set");
        let r =
            dispatcher.effective_resource_limit(carrick_abi::LinuxResource::Nofile.index() as u64);
        // `LinuxRlimit` is `#[repr(C, packed)]`, so copy the fields to locals
        // before asserting to avoid taking references to unaligned fields.
        let (cur, max) = (r.rlim_cur, r.rlim_max);
        assert_eq!(cur, 2048);
        assert_eq!(max, 1024 * 1024);
    }
    /// An out-of-range resource is no longer resolved to a value at all — it
    /// cannot be constructed, so it never reaches a limit table. That is the
    /// point of `LinuxResource::from_guest_arg` being the only constructor: the
    /// old `rlimit_for_resource(99)` answered "infinity" for a resource Linux
    /// rejects with EINVAL.
    #[test]
    fn unknown_resource_cannot_be_constructed() {
        assert_eq!(
            carrick_abi::LinuxResource::from_guest_arg(99),
            Err(crate::linux_abi::LINUX_EINVAL)
        );
        let dispatcher = SyscallDispatcher::new();
        let r = dispatcher.effective_resource_limit(99);
        let cur = r.rlim_cur;
        assert_eq!(
            cur, LINUX_RLIM_INFINITY,
            "a rejected resource reads as unlimited, never as a slot"
        );
    }

    #[test]
    fn check_cpu_limits_leaves_rlimit_cpu_to_the_watchdog() {
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().expect("task context");
        context
            .task()
            .replace_rlimit(carrick_abi::LinuxResource::Cpu, |_| {
                Ok::<_, ()>(LinuxRlimit::new(10, 20))
            })
            .expect("set cpu limit");
        // Past the hard limit the syscall path still returns: RLIMIT_CPU is
        // the watchdog's job (`kernel::cpu_limit`), which does not depend on
        // the guest ever trapping again.
        context.thread().charge_user_ns(25_000_000_000);
        assert!(check_cpu_limits(&context).is_ok());
    }

    #[test]
    fn check_cpu_limits_enforces_container_budget() {
        let budget = Arc::new(
            crate::observe::ResourceBudget::new()
                .max_cpu_time(Duration::from_millis(50))
                .on_exceed(crate::observe::ExceedAction::Kill),
        );
        let container =
            Arc::new(crate::kernel::Container::for_reference_model().with_resource_budget(budget));
        let bootstrap = crate::kernel::RootBootstrap::for_reference_model(
            100,
            crate::thread::ThreadId::synthetic_for_tests(100),
            "test-budget".to_string(),
        )
        .expect("root bootstrap")
        .with_container(container);
        let (_kernel, context) =
            crate::kernel::Kernel::bootstrap_root(bootstrap).expect("root kernel");

        // Below budget (10 ms < 50 ms): passes
        context.thread().charge_user_ns(10_000_000);
        assert!(check_cpu_limits(&context).is_ok());

        // Above budget (60 ms >= 50 ms): killed
        context.thread().charge_user_ns(50_000_000);
        let outcome = check_cpu_limits(&context);
        assert!(matches!(
            outcome,
            Err(DispatchOutcome::SignalDeath { signum }) if signum == carrick_abi::LINUX_SIGKILL
        ));
    }
}

#[cfg(test)]
mod owner_sleep_tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{
        GuestMemory, MemoryReadSuspension, MemoryReadWait, OwnedReadContinuation,
    };
    use std::num::NonZeroU64;

    struct SuspendedTimespec {
        wait: PortalOwnerWait,
        starts: std::cell::Cell<usize>,
        resumes: std::cell::Cell<usize>,
    }
    impl GuestMemory for SuspendedTimespec {
        fn read_bytes_raw(&self, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
            self.starts.set(self.starts.get() + 1);
            Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                wait: MemoryReadWait::Owner(self.wait),
                continuation: OwnedReadContinuation::new(vec![0u8; 8]),
            })))
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            panic!("sleep input must not write memory")
        }
        fn resume_read(&self, continuation: OwnedReadContinuation) -> Result<Vec<u8>, MemoryError> {
            let mut bytes = continuation.take::<Vec<u8>>().unwrap();
            assert_eq!(bytes, vec![0u8; 8], "retain the original seconds prefix");
            let resumes = self.resumes.get();
            self.resumes.set(resumes + 1);
            if resumes == 0 {
                return Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                    wait: MemoryReadWait::Owner(self.wait),
                    continuation: OwnedReadContinuation::new(bytes),
                })));
            }
            bytes.extend_from_slice(&30_000_000i64.to_ne_bytes());
            Ok(bytes)
        }
    }
    impl CurrentMmMemory for SuspendedTimespec {}

    #[test]
    fn sleep_copyin_owner_wait_is_not_efault() {
        let mut dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let wait = unsafe {
            PortalOwnerWait::from_owner(
                El1MmHandle::from_admitted_owner(
                    NonZeroU64::new(1).unwrap(),
                    ReservationMm::new(context.shared().mm().id().raw()).unwrap(),
                    NonZeroU64::new(3).unwrap(),
                ),
                PortalWaitCause::Reservations,
                7,
            )
        };
        for (number, args) in [
            (nr::NANOSLEEP, [0x20000, 0, 0, 0, 0, 0]),
            (
                nr::CLOCK_NANOSLEEP,
                [LINUX_CLOCK_MONOTONIC, 0, 0x20000, 0, 0, 0],
            ),
        ] {
            let mut memory = SuspendedTimespec {
                wait,
                starts: std::cell::Cell::new(0),
                resumes: std::cell::Cell::new(0),
            };
            let result = dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(number.raw(), SyscallArgs::from(args)),
                    &mut memory,
                    &CompatReporter::default(),
                )
                .unwrap();
            let DispatchOutcome::SleepCopyInSuspended(first) = result else {
                panic!("owner reservation contention must retain the sleep: {result:?}");
            };
            assert_eq!(first.wait(), &MemoryReadWait::Owner(wait));
            let second = first.resume(&memory);
            let DispatchOutcome::SleepCopyInSuspended(second) = second else {
                panic!("a second owner wait must retain the same prefix: {second:?}");
            };
            assert_eq!(second.wait(), &MemoryReadWait::Owner(wait));
            assert_eq!(
                second.resume(&memory),
                DispatchOutcome::WaitOnSleep {
                    duration: Duration::from_millis(30),
                    remaining: None,
                }
            );
            assert_eq!(memory.starts.get(), 1, "never redispatch the copied prefix");
            assert_eq!(memory.resumes.get(), 2);
        }
    }

    #[test]
    fn sleep_copyin_preserves_real_faults_and_timespec_validation() {
        let mut dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        for (address, sec, nsec, expected) in [
            (0, 0i64, 1i64, DispatchOutcome::errno(LINUX_EFAULT)),
            (0x30000, 0, 1, DispatchOutcome::errno(LINUX_EFAULT)),
            (0x20000, -1, 0, DispatchOutcome::errno(LINUX_EINVAL)),
            (
                0x20000,
                0,
                1_000_000_000,
                DispatchOutcome::errno(LINUX_EINVAL),
            ),
            (0x20000, 0, 0, DispatchOutcome::Returned { value: 0 }),
        ] {
            for (number, args) in [
                (nr::NANOSLEEP, [address, 0, 0, 0, 0, 0]),
                (
                    nr::CLOCK_NANOSLEEP,
                    [LINUX_CLOCK_MONOTONIC, 0, address, 0, 0, 0],
                ),
            ] {
                let bytes = [sec.to_ne_bytes(), nsec.to_ne_bytes()].concat();
                let result = dispatcher
                    .dispatch(
                        &context,
                        SyscallRequest::new(number.raw(), SyscallArgs::from(args)),
                        &mut LinearMemory::new(0x20000, bytes),
                        &CompatReporter::default(),
                    )
                    .unwrap();
                assert_eq!(result, expected);
            }
        }
    }

    #[test]
    fn absolute_sleep_samples_clock_after_suspended_copy_finishes() {
        let clock = Arc::new(crate::kernel::container::ClockDomain::deterministic(
            std::time::UNIX_EPOCH,
        ));
        let request = SleepRequest {
            clock: Arc::clone(&clock),
            clock_id: LINUX_CLOCK_MONOTONIC,
            absolute: true,
            remaining: None,
        };
        let wait = unsafe {
            PortalOwnerWait::from_owner(
                El1MmHandle::from_admitted_owner(
                    NonZeroU64::new(1).unwrap(),
                    ReservationMm::new(1).unwrap(),
                    NonZeroU64::new(3).unwrap(),
                ),
                PortalWaitCause::Reservations,
                7,
            )
        };
        let memory = SuspendedTimespec {
            wait,
            starts: std::cell::Cell::new(0),
            resumes: std::cell::Cell::new(1),
        };
        let DispatchOutcome::SleepCopyInSuspended(pending) =
            request.read(&memory, GuestPtr(0x20000))
        else {
            panic!("expected owner suspension");
        };
        clock.advance(Duration::from_secs(1)).unwrap();
        assert_eq!(
            pending.resume(&memory),
            DispatchOutcome::Returned { value: 0 },
            "the absolute 30 ms deadline expired during the owner wait"
        );
    }
}

#[cfg(test)]
mod s3_review_tests {
    use super::*;
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;

    #[test]
    fn interrupted_sleep_refusal_does_not_redispatch_consumed_wait() {
        let dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let mut memory = OwnerRefusingMemory::new(0x4000, 4096, 0xa5);
        memory.refuse_next();
        let remaining = crate::kernel::continuation::GuestOutputRange::new(
            carrick_guest_mem::GuestVa::new(0x4000),
            16,
            context.shared().mm_id(),
            context.shared().mm().id().raw(),
        )
        .unwrap();
        let completion = crate::kernel::continuation::ContinuationCompletion::InterruptedSleep {
            remaining: Some((remaining, Duration::from_millis(750))),
        };
        let Some(DispatchOutcome::OutputSuspended(pending)) =
            crate::kernel::continuation::fold_continuation_completion(
                completion,
                &dispatcher,
                &context,
                &mut memory,
                (context.shared().mm().id(), context.shared().mm().id().raw()),
            )
            .unwrap()
        else {
            panic!("consumed sleep retains its remainder and errno across refusal")
        };
        assert_eq!(memory.prepares, 1);
        assert_eq!(memory.read_bytes(0x4000, 16).unwrap(), [0xa5; 16]);
        assert_eq!(
            pending
                .resume(
                    &context,
                    &mut memory,
                    (context.shared().mm().id(), context.shared().mm().id().raw()),
                    &dispatcher.fs_view()
                )
                .unwrap(),
            DispatchOutcome::errno(LINUX_EINTR)
        );
        assert_eq!(memory.prepares, 2);
        assert_eq!(
            memory.read_bytes(0x4000, 16).unwrap(),
            LinuxTimespec::new(0, 750_000_000).abi_bytes()
        );
    }

    #[test]
    fn prlimit_input_refusal_waits_before_output_or_mutation() {
        let mut dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let mut memory = OwnerRefusingMemory::new(0x4000, 4096, 0xa5);
        memory.seed(0x4000, carrick_abi::LinuxRlimit::new(1, 2).abi_bytes());
        let before = context.task().rlimit(carrick_abi::LinuxResource::Core);
        let wait = memory.refuse_next_read();
        let request = SyscallRequest::new(
            nr::PRLIMIT64.raw(),
            SyscallArgs::from([
                0,
                carrick_abi::LINUX_RLIMIT_CORE as u64,
                0x4000,
                0x4100,
                0,
                0,
            ]),
        );
        let reporter = crate::compat::CompatReporter::default();
        assert_eq!(
            dispatcher
                .dispatch(&context, request, &mut memory, &reporter)
                .unwrap(),
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 }
        );
        assert_eq!(memory.prepares, 0);
        assert_eq!(
            context.task().rlimit(carrick_abi::LinuxResource::Core),
            before
        );
        assert_eq!(
            dispatcher
                .dispatch(&context, request, &mut memory, &reporter)
                .unwrap(),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(
            context.task().rlimit(carrick_abi::LinuxResource::Core),
            carrick_abi::LinuxRlimit::new(1, 2)
        );
        let bad = SyscallRequest::new(
            nr::PRLIMIT64.raw(),
            SyscallArgs::from([0, carrick_abi::LINUX_RLIMIT_CORE as u64, 0x8000, 0, 0, 0]),
        );
        assert_eq!(
            dispatcher
                .dispatch(&context, bad, &mut memory, &reporter)
                .unwrap(),
            DispatchOutcome::errno(LINUX_EFAULT)
        );
    }

    #[test]
    fn prlimit_invalid_input_precedes_output_preparation() {
        let mut dispatcher = SyscallDispatcher::new();
        let context = dispatcher.capture_one_task_context().unwrap();
        let mut memory = OwnerRefusingMemory::new(0x4000, 4096, 0xa5);
        memory.seed(0x4000, carrick_abi::LinuxRlimit::new(2, 1).abi_bytes());
        memory.refuse_next();
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        nr::PRLIMIT64.raw(),
                        SyscallArgs::from([
                            0,
                            carrick_abi::LINUX_RLIMIT_CORE as u64,
                            0x4000,
                            0x4100,
                            0,
                            0
                        ])
                    ),
                    &mut memory,
                    &crate::compat::CompatReporter::default()
                )
                .unwrap(),
            DispatchOutcome::errno(LINUX_EINVAL)
        );
        assert_eq!(memory.prepares, 0);
    }
}
