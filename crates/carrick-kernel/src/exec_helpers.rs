//! Cross-platform signal-death / stop helpers and shebang resolution.
//!
//! Six helpers that were previously duplicated byte-for-byte between
//! `runtime/exec.rs` (macOS, `pub(crate)`) and `vcpu_loop`'s
//! `macos_helper_stubs` (Linux, `pub(super)`) now live here once.
//!
//! Every dependency is reached through `crate::...` paths that resolve
//! per-platform:
//!
//! - `carrick_hal::HostSignalBridge::linux_to_host_signum` — the host signal
//!   bridge the product bootstrap installed: the Darwin signal-number mapping
//!   on macOS, the identity function on a Linux host.
//! - `crate::guest_cpu::{record_child_exit, total_ns}` — always from
//!   `carrick_host` (an unconditional dependency on both platforms).
//! - `crate::linux_abi::LINUX_{ENOENT,SIGTRAP}` — always from `carrick_abi`.
//!
//! `load_execve_image` is intentionally NOT here: its body differs per
//! platform (Rosetta/EL-bring-up on macOS vs the KVM image builder on Linux).

use crate::dispatch::SyscallDispatcher;
use crate::linux_abi::LinuxErrno;

/// Translate an executable-image load failure at the Linux execve boundary.
pub fn exec_image_errno(error: carrick_mem::memory::AddressSpaceError) -> LinuxErrno {
    use crate::linux_abi::{LINUX_EIO, LINUX_ELIBBAD, LINUX_ENOENT, LINUX_ENOEXEC, LINUX_ENOMEM};
    use carrick_mem::{elf::ElfInspectError, memory::AddressSpaceError};
    match error {
        AddressSpaceError::LoadPayloadTooLarge(_) => LINUX_ENOMEM,
        AddressSpaceError::Interpreter(error) => match *error {
            AddressSpaceError::LoadPayloadTooLarge(_) => LINUX_ENOMEM,
            _ => LINUX_ELIBBAD,
        },
        AddressSpaceError::Io(error) | AddressSpaceError::Elf(ElfInspectError::Io(error)) => {
            if error.kind() == std::io::ErrorKind::NotFound {
                LINUX_ENOENT
            } else {
                error
                    .raw_os_error()
                    .map(crate::host_to_linux_errno)
                    .unwrap_or(LINUX_EIO)
            }
        }
        _ => LINUX_ENOEXEC,
    }
}

/// Resolve `#!` shebang scripts the way the Linux kernel does: if `path` names
/// a file starting with `#!`, re-target at the interpreter with the script path
/// spliced into argv, repeating up to BINPRM_MAX_RECURSION (4) levels. A
/// non-script passes through unchanged. Shared by the guest `execve(2)` path
/// and the initial `carrick run` entrypoint load.
///
/// `argv` items are opaque bytes (Linux ABI); the interpreter / optional arg /
/// script path are UTF-8 (from the shebang line and the resolved path) and are
/// pushed as bytes. `#!/i x` on argv `[script, a, b]` becomes path `/i`, argv
/// `[/i, x, /script, a, b]`.
pub fn resolve_shebang(
    dispatcher: &SyscallDispatcher,
    mut path: String,
    mut argv: Vec<Vec<u8>>,
) -> Result<(String, Vec<Vec<u8>>), LinuxErrno> {
    for _ in 0..4 {
        // Only the first BINPRM_BUF_SIZE (256) bytes matter: the kernel reads
        // exactly that much for the `#!` probe, and `parse_shebang` clamps the
        // line to 256 bytes anyway. A bounded head read keeps this probe from
        // walking a whole multi-MB ELF per exec.
        let Some(head) = dispatcher.read_exec_file_head(&path, 256) else {
            break;
        };
        if !head.starts_with(b"#!") {
            break;
        }
        let Some((interp, optarg)) = parse_shebang(&head) else {
            return Err(crate::linux_abi::LINUX_ENOENT);
        };
        let mut new_argv: Vec<Vec<u8>> = Vec::with_capacity(argv.len() + 3);
        new_argv.push(interp.clone().into_bytes());
        if let Some(arg) = optarg {
            new_argv.push(arg.into_bytes());
        }
        new_argv.push(path.clone().into_bytes());
        new_argv.extend(argv.into_iter().skip(1));
        argv = new_argv;
        path = interp;
    }
    Ok((path, argv))
}

/// PATH-resolve a BARE initial-entrypoint command (`carrick run alpine ls`) the
/// way Docker/`execvp` does — searching `$PATH` (or a sane default) for the first
/// readable match in the dispatcher's rootfs. A name with `/` is left as-is. This
/// applies ONLY to the initial entrypoint; the guest's own `execve(2)` keeps
/// full-path semantics. Shared by the macOS (HVF) and KVM run paths.
//
// The OCI/entrypoint run path is live on macOS (HVF) and aarch64-KVM (`run_oci`)
// but not yet wired on x86_64-KVM, where `run_oci` is a stub until OCI-x86 lands
// — so this is legitimately unused ONLY on the x86_64 platform-linux build.
#[cfg_attr(all(target_os = "linux", target_arch = "x86_64"), allow(dead_code))]
pub fn resolve_entrypoint_path(
    path: &str,
    env: &[String],
    dispatcher: &SyscallDispatcher,
) -> String {
    if path.contains('/') {
        return path.to_owned();
    }
    const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    let search = env
        .iter()
        .find_map(|e| e.strip_prefix("PATH="))
        .filter(|p| !p.is_empty())
        .unwrap_or(DEFAULT_PATH);
    for dir in search.split(':') {
        if dir.is_empty() {
            continue;
        }
        let candidate = format!("{}/{}", dir.trim_end_matches('/'), path);
        if dispatcher.read_exec_file(&candidate).is_some() {
            return candidate;
        }
    }
    // No match: keep the bare name so the existing NotFound error names it.
    path.to_owned()
}

/// Resolve the initial entrypoint program for `carrick run`: PATH-resolve a bare
/// command, then resolve any `#!` shebang to its interpreter, so a script
/// entrypoint runs like Docker/`execve(2)`. Returns the final (program path,
/// argv as opaque Linux-ABI bytes). Shared by both backends.
#[cfg_attr(all(target_os = "linux", target_arch = "x86_64"), allow(dead_code))]
pub fn resolve_entrypoint_program(
    path: &str,
    env: &[String],
    argv: Vec<Vec<u8>>,
    dispatcher: &SyscallDispatcher,
) -> Result<(String, Vec<Vec<u8>>), LinuxErrno> {
    let resolved = resolve_entrypoint_path(path, env, dispatcher);
    resolve_shebang(dispatcher, resolved, argv)
}

/// Build the initial guest `AddressSpace` from already-read entrypoint `bytes`:
/// load the ELF (PT_INTERP / dynamic loader read through the dispatcher's rootfs
/// reader), attach the vDSO auxv, optionally force `AT_BASE` (the Rosetta
/// dynamic-target case — `None` on the native path), and serialise the initial
/// Linux stack. The platform-NEUTRAL heart of `carrick run`: the ONLY divergence
/// is the run-loop entry that consumes the returned image (HVF `finish_and_run_
/// image` vs KVM `KvmTrapEngine::new` + `run_threaded_kvm_loop`).
#[cfg_attr(
    any(target_os = "linux", target_os = "freebsd", target_os = "netbsd"),
    allow(dead_code)
)]
pub fn build_run_image(
    bytes: &[u8],
    argv: Vec<Vec<u8>>,
    env: &[String],
    dispatcher: &SyscallDispatcher,
    vdso_enabled: bool,
    at_base: Option<u64>,
) -> Result<crate::memory::AddressSpace, crate::memory::AddressSpaceError> {
    use goblin::elf::header::EM_AARCH64;
    build_run_image_for(
        bytes,
        argv,
        env,
        dispatcher,
        RunImageBuildOptions {
            vdso_enabled,
            at_base,
            linux_page_size: crate::page_profile::DEFAULT_LINUX_PAGE_SIZE,
            machine: EM_AARCH64,
        },
    )
}

#[derive(Debug, Clone, Copy)]
pub struct RunImageBuildOptions {
    pub(crate) vdso_enabled: bool,
    pub(crate) at_base: Option<u64>,
    pub(crate) linux_page_size: u64,
    pub(crate) machine: u16,
}

#[cfg_attr(any(target_os = "freebsd", target_os = "netbsd"), allow(dead_code))]
pub(crate) fn build_run_image_for(
    bytes: &[u8],
    argv: Vec<Vec<u8>>,
    env: &[String],
    dispatcher: &SyscallDispatcher,
    options: RunImageBuildOptions,
) -> Result<crate::memory::AddressSpace, crate::memory::AddressSpaceError> {
    let mut image = crate::memory::AddressSpace::load_elf_bytes_with_reader_for(
        bytes,
        &|p| dispatcher.read_exec_file(p),
        options.machine,
    )?
    .with_vdso_auxv(options.vdso_enabled);
    if let Some(base) = options.at_base {
        image = image.with_auxv_base(base);
    }
    image.with_linux_initial_stack_page_size(
        argv,
        env.iter().map(|s| s.as_bytes()),
        options.linux_page_size,
    )
}

/// Parse a `#!` shebang line into (interpreter, optional single arg),
/// matching Linux semantics: skip blanks after `#!`, take the interpreter up
/// to the next whitespace, then the remainder of the line (trimmed) as ONE
/// argument. Only the first line is consulted. Linux caps the shebang line at
/// BINPRM_BUF_SIZE (256).
pub fn parse_shebang(head: &[u8]) -> Option<(String, Option<String>)> {
    let line_end = head.iter().position(|&b| b == b'\n').unwrap_or(head.len());
    let line = &head[2..line_end.min(256)];
    let line = std::str::from_utf8(line).ok()?;
    let line = line.trim_start_matches([' ', '\t']);
    let mut parts = line.splitn(2, [' ', '\t']);
    let interp = parts.next()?.to_string();
    if interp.is_empty() {
        return None;
    }
    let optarg = parts
        .next()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    Some((interp, optarg))
}

fn flush_fork_child_fd(fd: libc::c_int, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: `bytes` is a live readable slice and `fd` is inherited from
        // the parent. This path is terminal and performs no Rust allocation.
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written > 0 {
            bytes = &bytes[written as usize..];
            continue;
        }
        if written == 0 {
            return;
        }
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno == libc::EINTR {
            continue;
        }
        if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
            let mut pollfd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: one valid pollfd; retry EINTR/EAGAIN through the loop.
            if unsafe { libc::poll(&mut pollfd, 1, -1) } >= 0
                || std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
            {
                continue;
            }
        }
        return;
    }
}

/// Host-fs marker path for a forked-child signal death the BSD host kernel could
/// not represent as WIFSIGNALED. Keyed by the globally-unique host pid (so it
/// never collides across concurrent guests or carrick instances).
#[cfg(not(target_os = "linux"))]
fn sigdeath_marker_path(host_pid: u32) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(".carrick-sigdeath-{host_pid}"))
}

/// Called from a forked child when a default-action signal (no installed
/// handler) must terminate it. Flushes buffered stdio to the inherited host
/// fds, then makes THIS host process die *by* `signum` — resetting the
/// disposition to default and unblocking it first — so the parent's `wait4`
/// reports `WIFSIGNALED(signum)` instead of a normal exit. Falls back to
/// `_exit(128+signum)` if the signal doesn't terminate us.
///
/// `signum` is a Linux signal number; `linux_to_host_signum` maps it to the
/// host number (identity on Linux, Darwin mapping on macOS) so the host wait
/// status carries the right value.
pub fn forked_child_die_by_signal(
    host_signal: &dyn carrick_hal::HostSignalBridge,
    signum: i32,
    stdout_buf: impl AsRef<[u8]>,
    stderr_buf: impl AsRef<[u8]>,
) -> ! {
    let pid = std::process::id();
    crate::guest_cpu::adopt_children_of(pid);
    let adopted_parent = crate::guest_cpu::adopted_parent_for(pid);
    // Enqueue-before-record: the reaping wait4
    // drains the ring on an adopted reap, so the ring entry must exist by the
    // time the exit record is observable.
    if let Some(parent) = adopted_parent {
        let _ = host_signal.xsig_enqueue(
            parent as i32,
            crate::linux_abi::LINUX_SIGCHLD,
            0,
            pid as i32,
            0,
            0,
            0,
        );
        host_signal.xsig_nudge(parent as i32);
    }
    crate::guest_cpu::record_child_exit_status(
        pid,
        crate::guest_cpu::total_ns(),
        signum & 0x7f,
        adopted_parent.is_some(),
    );
    flush_fork_child_fd(1, stdout_buf.as_ref());
    flush_fork_child_fd(2, stderr_buf.as_ref());
    stop_for_debug_signal(signum);
    let host_signum = host_signal.linux_to_host_signum(signum);
    #[cfg(not(target_os = "linux"))]
    if host_signum == 0 {
        let _ = std::fs::write(sigdeath_marker_path(std::process::id()), [signum as u8]);
        unsafe { libc::_exit(128 + signum) };
    }
    unsafe {
        libc::signal(host_signum, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, host_signum);
        libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(host_signum);
        // Only reached if the host signal did NOT terminate us. On the BSDs the
        // host signal mapped from some default-TERMINATE Linux signals is itself
        // default-IGNORE or otherwise not Linux-faithful, so `raise` may be a
        // silent no-op or report the wrong host signal. The child cannot make its
        // OWN host wait status WIFSIGNALED, so leave a marker keyed by host pid:
        // the parent's wait4 reap reconstructs WIFSIGNALED(signum) from it instead
        // of reporting `exited 128+signum`.
        #[cfg(not(target_os = "linux"))]
        let _ = std::fs::write(sigdeath_marker_path(std::process::id()), [signum as u8]);
        libc::_exit(128 + signum)
    }
}

pub fn stop_for_debug_signal(signum: i32) {
    let Ok(raw) = std::env::var("CARRICK_DEBUG_STOP_ON_SIGNAL") else {
        return;
    };
    if !debug_stop_matches_signal(&raw, signum) {
        return;
    }
    unsafe {
        libc::raise(libc::SIGSTOP);
    }
}

fn debug_stop_matches_signal(raw: &str, signum: i32) -> bool {
    raw.split(',')
        .filter_map(|value| value.trim().parse::<i32>().ok())
        .any(|wanted| wanted == signum)
}

/// Stop THIS process by `signum` (job control / ptrace stop): reset the
/// disposition to default, unblock the signal, and `raise` it.
///
/// `signum` is a Linux signal number; translated to the host signal via
/// `linux_to_host_signum` (identity on Linux, Darwin mapping on macOS).
pub fn stop_by_signal(host_signal: &dyn carrick_hal::HostSignalBridge, signum: i32) {
    let host_signum = host_signal.linux_to_host_signum(signum);
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(host_signum, &action, std::ptr::null_mut());

        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, host_signum);
        libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(host_signum);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PtraceSignalRoute {
    DeliverNormally,
    LegacyStop,
    VirtualStop,
    Terminate,
}

fn ptrace_signal_route(
    traceme: bool,
    native: bool,
    virtual_owner: bool,
    signum: i32,
) -> PtraceSignalRoute {
    if !traceme || (native && !virtual_owner) {
        return PtraceSignalRoute::DeliverNormally;
    }
    if signum == crate::linux_abi::LINUX_SIGKILL {
        return PtraceSignalRoute::Terminate;
    }
    if native {
        PtraceSignalRoute::VirtualStop
    } else {
        PtraceSignalRoute::LegacyStop
    }
}

fn await_virtual_ptrace_stop_request<F>(mut request: F) -> bool
where
    F: FnMut() -> crate::guest_cpu::VirtualPtraceStopRequest,
{
    loop {
        match request() {
            crate::guest_cpu::VirtualPtraceStopRequest::Requested => return true,
            crate::guest_cpu::VirtualPtraceStopRequest::Busy => std::thread::yield_now(),
            crate::guest_cpu::VirtualPtraceStopRequest::Detached
            | crate::guest_cpu::VirtualPtraceStopRequest::InvalidSignal => return false,
        }
    }
}

/// Stop the current tracee before delivering a Linux signal.
///
/// Native execution publishes the Linux signal through the fork-coherent
/// virtual ptrace record and uses host SIGSTOP only as an invisible carrier.
/// Other backends retain the legacy marker path. `false` means the tracee is
/// not currently owned (including after native detach), so normal delivery
/// must continue.
pub fn stop_for_ptrace_signal(dispatcher: &SyscallDispatcher, signum: i32) -> bool {
    if let Some(process) = dispatcher.hvpatch_process() {
        // The kernel graph's `ptrace_tracer` is the only authority on whether
        // this task is traced: a `PTRACE_ATTACH`ed tracee never set the
        // per-process TRACEME flag, and `stop_for_ptrace` already answers
        // false for an untraced task.
        if process.consume_ptrace_resume_signal(signum) {
            return false;
        }
        // SIGKILL is never a ptrace-delivery stop. Let the kernel lane's
        // ordinary fatal-signal path retire only this logical task; lowering it
        // to the host would kill every HVPatch process in the carrier.
        if signum == crate::linux_abi::LINUX_SIGKILL {
            return false;
        }
        return process.stop_for_ptrace_signal(signum);
    }
    let native = dispatcher.page_geometry().native_profile.is_some();
    let virtual_owner = native && crate::guest_cpu::self_is_virtual_ptrace_tracee();
    match ptrace_signal_route(
        dispatcher.is_ptrace_traceme(),
        native,
        virtual_owner,
        signum,
    ) {
        PtraceSignalRoute::DeliverNormally => false,
        PtraceSignalRoute::LegacyStop => {
            crate::guest_cpu::mark_self_ptrace_stop_pending(signum);
            stop_by_signal(&*dispatcher.host_signal, crate::linux_abi::LINUX_SIGSTOP);
            true
        }
        PtraceSignalRoute::VirtualStop => {
            if !await_virtual_ptrace_stop_request(|| {
                crate::guest_cpu::request_self_virtual_ptrace_stop_result(signum)
            }) {
                return false;
            }
            stop_by_signal(&*dispatcher.host_signal, crate::linux_abi::LINUX_SIGSTOP);
            true
        }
        PtraceSignalRoute::Terminate => {
            crate::guest_cpu::record_child_exit(std::process::id(), crate::guest_cpu::total_ns());
            if !native {
                crate::guest_cpu::mark_self_ptrace_stop_pending(signum);
            }
            stop_by_signal(&*dispatcher.host_signal, crate::linux_abi::LINUX_SIGKILL);
            true
        }
    }
}

pub fn stop_for_ptrace_fault(
    dispatcher: &SyscallDispatcher,
    fault: crate::kernel::objects::PtraceSynchronousFault,
) -> bool {
    let Some(process) = dispatcher.hvpatch_process() else {
        return stop_for_ptrace_signal(dispatcher, fault.signal.raw());
    };
    if process.consume_ptrace_resume_signal(fault.signal.raw()) {
        return false;
    }
    if fault.signal.raw() == crate::linux_abi::LINUX_SIGKILL {
        return false;
    }
    process.stop_for_ptrace_fault(fault)
}

/// After a `PTRACE_TRACEME`d exec, stop with SIGTRAP so a tracer sees the
/// exec stop.
pub fn stop_after_traced_exec(dispatcher: &SyscallDispatcher) {
    if dispatcher.page_geometry().native_profile.is_some() || dispatcher.hvpatch_process().is_some()
    {
        let _ = stop_for_ptrace_signal(dispatcher, crate::linux_abi::LINUX_SIGTRAP);
    } else if dispatcher.is_ptrace_traceme() {
        stop_by_signal(&*dispatcher.host_signal, crate::linux_abi::LINUX_SIGTRAP);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_image_format_and_missing_file_have_distinct_errno() {
        use carrick_mem::{elf::ElfInspectError, memory::AddressSpaceError};
        assert_eq!(
            exec_image_errno(AddressSpaceError::Io(std::io::ErrorKind::NotFound.into())),
            crate::linux_abi::LINUX_ENOENT
        );
        assert_eq!(
            exec_image_errno(AddressSpaceError::Elf(ElfInspectError::NotElf)),
            crate::linux_abi::LINUX_ENOEXEC
        );
        assert_eq!(
            exec_image_errno(AddressSpaceError::Elf(ElfInspectError::Io(
                std::io::ErrorKind::NotFound.into()
            ))),
            crate::linux_abi::LINUX_ENOENT
        );
        assert_eq!(
            exec_image_errno(AddressSpaceError::Interpreter(Box::new(
                AddressSpaceError::Elf(ElfInspectError::NotElf)
            ))),
            crate::linux_abi::LINUX_ELIBBAD
        );
        let refusal = || AddressSpaceError::LoadPayloadTooLarge(0x1_0000);
        assert_eq!(exec_image_errno(refusal()).get(), 12);
        assert_eq!(
            exec_image_errno(AddressSpaceError::Interpreter(Box::new(refusal()))).get(),
            12
        );
        assert_eq!(crate::linux_abi::LINUX_ELIBBAD.get(), 80);
        assert_eq!(
            crate::linux_abi::errno_name(crate::linux_abi::LINUX_ELIBBAD),
            Some("ELIBBAD")
        );
    }

    const EM_X86_64: u16 = 62;

    #[test]
    fn debug_stop_signal_selector_accepts_comma_list() {
        assert!(debug_stop_matches_signal("5", 5));
        assert!(debug_stop_matches_signal(" 4, 5, 11 ", 5));
        assert!(!debug_stop_matches_signal("4,11", 5));
        assert!(!debug_stop_matches_signal("not-a-signal", 5));
    }

    #[test]
    fn ptrace_signal_stop_route_preserves_host_and_virtualizes_native_stops() {
        assert_eq!(
            ptrace_signal_route(true, false, false, 12),
            PtraceSignalRoute::LegacyStop
        );
        assert_eq!(
            ptrace_signal_route(true, true, true, 12),
            PtraceSignalRoute::VirtualStop
        );
    }

    #[test]
    fn ptrace_signal_stop_route_delivers_normally_after_native_detach() {
        assert_eq!(
            ptrace_signal_route(true, true, false, 12),
            PtraceSignalRoute::DeliverNormally
        );
        assert_eq!(
            ptrace_signal_route(false, true, false, 12),
            PtraceSignalRoute::DeliverNormally
        );
    }

    #[test]
    fn ptrace_signal_stop_route_keeps_sigkill_terminal() {
        assert_eq!(
            ptrace_signal_route(true, false, false, crate::linux_abi::LINUX_SIGKILL),
            PtraceSignalRoute::Terminate
        );
        assert_eq!(
            ptrace_signal_route(true, true, true, crate::linux_abi::LINUX_SIGKILL),
            PtraceSignalRoute::Terminate
        );
    }

    #[test]
    fn ptrace_signal_stop_retries_busy_owner_without_losing_signal() {
        let mut requests = [
            crate::guest_cpu::VirtualPtraceStopRequest::Busy,
            crate::guest_cpu::VirtualPtraceStopRequest::Busy,
            crate::guest_cpu::VirtualPtraceStopRequest::Requested,
        ]
        .into_iter();
        assert!(await_virtual_ptrace_stop_request(|| requests
            .next()
            .unwrap_or(
                crate::guest_cpu::VirtualPtraceStopRequest::Detached
            )));
        assert!(!await_virtual_ptrace_stop_request(|| {
            crate::guest_cpu::VirtualPtraceStopRequest::Detached
        }));
    }

    fn synthetic_elf(machine: u16) -> Vec<u8> {
        const ET_EXEC: u16 = 2;
        const PT_LOAD: u32 = 1;
        let mut elf = vec![0u8; 0x1000];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&machine.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        let ph = 64;
        elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
        elf[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
        elf[ph + 16..ph + 24].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[ph + 24..ph + 32].copy_from_slice(&0x400000u64.to_le_bytes());
        let len = elf.len() as u64;
        elf[ph + 32..ph + 40].copy_from_slice(&len.to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&len.to_le_bytes());
        elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        elf
    }

    #[cfg(target_os = "macos")]
    fn host_dispatcher(files: &[(&str, &[u8])]) -> (SyscallDispatcher, tempfile::TempDir) {
        use carrick_vfs::fs_backend::FsBackend as _;
        let scratch = tempfile::TempDir::new().unwrap();
        let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
        for (path, contents) in files {
            backend.create_file(path).unwrap();
            backend.set_file_contents(path, contents.to_vec()).unwrap();
        }
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_fs_backend(Box::new(backend));
        (dispatcher, scratch)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolve_shebang_splices_interpreter_from_bounded_head() {
        // The probe reads only a 256-byte head (BINPRM_BUF_SIZE); the splice
        // must still match Linux: `#!/i x` on argv [script, a] becomes path
        // /i, argv [/i, x, script, a].
        let (dispatcher, _scratch) =
            host_dispatcher(&[("/bin/tool.sh", b"#!/bin/sh -e\nexit 0\n")]);

        let (path, argv) = resolve_shebang(
            &dispatcher,
            "/bin/tool.sh".to_owned(),
            vec![b"/bin/tool.sh".to_vec(), b"a".to_vec()],
        )
        .unwrap();

        assert_eq!(path, "/bin/sh");
        assert_eq!(
            argv,
            vec![
                b"/bin/sh".to_vec(),
                b"-e".to_vec(),
                b"/bin/tool.sh".to_vec(),
                b"a".to_vec(),
            ]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolve_shebang_leaves_binaries_untouched_and_clamps_long_lines() {
        // A large ELF-like binary passes through unchanged (and the probe
        // must not depend on reading the whole payload); a shebang line
        // longer than 256 bytes is clamped to the head, exactly as
        // `parse_shebang` clamped it when handed the full file.
        let mut binary = b"\x7fELF".to_vec();
        binary.extend(std::iter::repeat_n(0xAB_u8, 1 << 20));
        let mut long = b"#!/".to_vec();
        long.extend(std::iter::repeat_n(b'x', 400));
        long.push(b'\n');
        let (dispatcher, _scratch) =
            host_dispatcher(&[("/bin/big", binary.as_slice()), ("/bin/long.sh", &long)]);

        let (path, argv) = resolve_shebang(
            &dispatcher,
            "/bin/big".to_owned(),
            vec![b"/bin/big".to_vec()],
        )
        .unwrap();
        assert_eq!(path, "/bin/big");
        assert_eq!(argv, vec![b"/bin/big".to_vec()]);

        let expected = parse_shebang(&long).unwrap().0;
        let (path, _argv) = resolve_shebang(
            &dispatcher,
            "/bin/long.sh".to_owned(),
            vec![b"/bin/long.sh".to_vec()],
        )
        .unwrap();
        assert_eq!(path, expected);
        assert_eq!(path.len(), 254, "interpreter clamped to the 256-byte head");
    }

    #[test]
    fn build_run_image_for_accepts_x86_64_machine() {
        let dispatcher = SyscallDispatcher::new();
        let image = build_run_image_for(
            &synthetic_elf(EM_X86_64),
            vec![b"/bin/true".to_vec()],
            &[],
            &dispatcher,
            RunImageBuildOptions {
                vdso_enabled: false,
                at_base: None,
                linux_page_size: crate::page_profile::DEFAULT_LINUX_PAGE_SIZE,
                machine: EM_X86_64,
            },
        )
        .expect("x86_64 ELF accepted when requested");

        assert_eq!(image.entry(), 0x400000);
    }
}
