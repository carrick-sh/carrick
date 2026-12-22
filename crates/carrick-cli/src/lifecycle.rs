//! `carrick run -d` (detached) plus the full container lifecycle surface
//! (`create`, `start`, `restart`, `stop`, `kill`, `rm`, `ps`, `inspect`,
//! `logs`, `wait`, `exec`).
//!
//! # Theory of operation: daemonless containers
//!
//! There is no `carrickd`. Docker keeps a long-lived daemon that owns every
//! container's process and state; carrick has nothing of the kind. The model
//! here is podman-style: **a detached container is one VM carrier, and the
//! source of truth is the on-disk registry**, not a running service. All the
//! "control-plane" subcommands in this module are therefore registry reads plus
//! authenticated requests to the carrier's in-kernel control endpoint — they
//! never talk to a daemon because there isn't one.
//!
//! The registry lives in `carrick_kernel::container`: a directory per
//! container holding a serialized [`ContainerState`] (id, name, image, command,
//! status, compatibility pid fields that both name the carrier, exit code, and
//! the full [`RunConfig`] needed to relaunch) and an `output.log`. Liveness is
//! not trusted blindly: the carrier writes exact normal terminal receipts, and
//! a dead carrier without a receipt is reconciled to fail-closed exit 255. No
//! helper remains to recover an uncatchable signal's exact wait status.
//!
//! ## The detach handshake (`run -d`, shared with `start`)
//!
//! `run -d` is a `posix_spawn` of this same binary as the hidden
//! `__carrier-entry` subcommand (`CarrierLauncher::launch`, the one product
//! boundary allowed to create a carrier; it carries no borrowed Rust/tokio
//! state, so it is equally safe from the API server's multi-threaded runtime).
//! The LAUNCHER writes a `Created` registry entry, waits for the carrier's
//! readiness receipt, prints the container id, and returns, freeing the user's
//! shell. The CARRIER (`carrier_entry`) becomes the container's lifetime:
//! `setsid()` → redirect stdio (stdin←`/dev/null`, stdout/stderr→`output.log`,
//! so `carrick logs` can replay it) → export `CARRICK_CONTAINER_ID` → run the
//! engine in that same process. It records itself as `Running`, owns every
//! logical guest task, and marks the entry `Exited` (or removes it for `--rm`)
//! on normal completion. `run_detached_carrier` is the shared carrier body;
//! `start`/`restart` reuse it, additionally setting `CARRICK_EXEC_OVERLAY` to
//! re-attach an already-extracted rootfs overlay instead of re-extracting.
//!
//! Image resolution is deliberately done in the FOREGROUND before forking
//! (`resolve_request_image`), so a pull error reaches the user's terminal rather
//! than vanishing into the detached log, and so the effective `STOPSIGNAL` is
//! baked into the persisted config before the child exists.
//!
//! ## Relaunch over a persisted config
//!
//! `create`/`start`/`restart` reconstruct a [`LaunchRequest`] (the engine's
//! [`carrick_engine::RunRequest`] plus the CLI's lifecycle fields) from the
//! stored [`RunConfig`] via `rebuild_request_from_state`. The subtlety
//! captured there: the command is persisted *split* (state.command = the cmd
//! args, config.entrypoint = the override) so the engine re-merges
//! entrypoint+cmd on relaunch rather than double-applying the image's
//! entrypoint. `reset_for_relaunch` clears volatile state (status/pids and the
//! stale `exit_code`) while preserving the overlay path and the stop config. A
//! relaunch creates a *fresh* carrier, whose kernel arena and pid-namespace
//! region are private to it, over the *same* overlay.
//!
//! ## Logical `exec` topology
//!
//! Noninteractive `exec` authenticates the carrier incarnation, admits a fresh
//! parentless logical process through its persistent executor scheduler, and
//! retrieves the bounded terminal result by opaque capability. It never starts
//! a second runtime. Interactive stdin and TTY streaming remain unavailable
//! until the control protocol has framed bidirectional transport.
//!
//! ## Signals are logical Linux signals
//!
//! `stop`/`kill`/`rm --force` authenticate the persisted carrier incarnation
//! (nonce + exact kernel `TaskKey`) and ask that carrier to signal logical
//! guest init. `parse_signal` therefore resolves Linux ABI numbering regardless
//! of the host — notably Linux `SIGUSR1` is 10 even though Darwin's is 30.
//! `stop` honours the configured stop signal and grace window (flag > image
//! `STOPSIGNAL`/`--stop-timeout` > `SIGTERM`/10s), polling authenticated kernel
//! status and refreshed durable state before escalating to logical SIGKILL.
//!
//! The remaining helpers reproduce docker's *presentation* — `ps`/`inspect`
//! column layouts and JSON schema, the minimal Go-`text/template` subset in
//! `render_format` (`{{.State.ExitCode}}`, `{{json .}}`), `docker logs --tail N`
//! line counting in `select_tail`, and the `adjective_surname` name generator —
//! so existing docker tooling and the conformance harness consume carrick's
//! output unmodified.

use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use carrick_kernel::container::{
    self, CarrierControlState, CarrierTerminalReceipt, ContainerState, ContainerStatus, RunConfig,
    StopSignalAbi,
};
use carrick_kernel::kernel::control::{ControlOperation, ControlOutcome};

use crate::runtime_util::{human_age, human_size, truncate_str};

/// A `run`/`create` request as the CLI owns it: the engine's
/// [`carrick_engine::RunRequest`] (everything `resolve_run_spec` merges) plus
/// the container-lifecycle inputs the engine never reads. Those are persisted
/// into [`RunConfig`] at create time and consumed by `stop`/`rm`/`inspect` and
/// the Docker API — never by the merge.
#[derive(Debug, Clone)]
pub(crate) struct LaunchRequest {
    pub run: carrick_engine::RunRequest,
    /// `-i`: keep stdin open (persisted for `start --attach` / API attach).
    pub interactive: bool,
    /// `--rm`: remove the container when it exits.
    pub rm: bool,
    /// Raw `--stop-signal` value, resolved against the image `STOPSIGNAL` at
    /// create time; `None` defers to the image.
    pub stop_signal: Option<String>,
    /// `--stop-timeout` seconds; `None` for the default grace window.
    pub stop_timeout: Option<u64>,
    /// Raw `--volumes-from` specs. Already expanded into `run.mounts`; kept so
    /// `inspect` can report `VolumesFrom`.
    pub volumes_from: Vec<String>,
}

/// Detach into the background and run the container as one VM carrier,
/// printing the container id and returning. Mirrors `docker run -d`.
///
/// Flow (daemonless, podman-style):
///  1. Generate the id and write a `Created` registry entry.
///  2. `CarrierLauncher` uses `posix_spawn` to re-exec `__carrier-entry`. The
///     launcher prints the id and returns after readiness. The carrier
///     `setsid()`s, redirects stdio (stdin←/dev/null,
///     stdout/stderr→the container log), exports `CARRICK_CONTAINER_ID`, and
///     runs the engine in that same carrier process, records itself as Running,
///     and blocks until the logical guest-init exits.
pub(crate) fn run_detached(
    req: LaunchRequest,
    store: carrick_image::ImageStore,
    name: Option<String>,
) -> anyhow::Result<()> {
    let created_secs = now_secs();
    let id = new_container_id(created_secs);
    let _lifecycle_lock = container::lock_lifecycle(&id)?;
    // Resolve the image in the foreground (before carrier birth) so pull errors reach
    // the user's terminal — and so the effective stop signal (flag > image
    // STOPSIGNAL) is baked into the persisted RunConfig for a later `stop`.
    let resolved = resolve_request_image(&req.run, &store)?;
    let stop_signal = resolve_stop_signal(
        req.stop_signal.as_deref(),
        resolved.config.stop_signal.as_deref(),
    )?;
    let name_lock = container::lock_name_registry()?;
    let name = resolve_name(name, &id)?;
    build_created_state(&req, &id, name, created_secs, stop_signal)
        .create()
        .with_context(|| format!("failed to create container registry entry for {id}"))?;
    drop(name_lock);

    let pid = match CarrierLauncher::launch(&store, &id) {
        Ok(pid) => pid,
        Err(error) => {
            let _ = ContainerState::remove(&id);
            return Err(error);
        }
    };
    await_detached_ready(&id, pid)?;
    println!("{id}");
    Ok(())
}

struct CarrierLauncher;

const CARRIER_LAUNCH_GRANT_FD: libc::c_int = 198;

impl CarrierLauncher {
    /// The one product boundary allowed to create a carrier. `posix_spawn`
    /// re-execs a hidden carrier entry, so this remains safe when called from
    /// the API server's multi-threaded tokio process and carries no borrowed
    /// Rust/tokio state across a fork.
    fn launch(store: &carrick_image::ImageStore, id: &str) -> anyhow::Result<libc::pid_t> {
        use std::io::Write;
        use std::os::fd::FromRawFd;

        let executable_path = std::env::current_exe().context("resolve carrier executable")?;
        let environment = std::env::vars_os()
            .map(|(key, value)| {
                let mut bytes = key.as_os_str().as_bytes().to_vec();
                bytes.push(b'=');
                bytes.extend_from_slice(value.as_os_str().as_bytes());
                std::ffi::CString::new(bytes)
            })
            .collect::<Result<Vec<_>, _>>()
            .context("carrier environment contains NUL")?;
        let executable = std::ffi::CString::new(executable_path.as_os_str().as_bytes())
            .context("carrier executable path contains NUL")?;
        let mut state = ContainerState::load(id)?;
        let ticket = container::prepare_launch_ticket(&mut state)?;
        let (grant_read, grant_write) = match launch_grant_pipe() {
            Ok(pipe) => pipe,
            Err(error) => {
                container::cancel_launch_ticket(id, &ticket);
                return Err(error).context("create carrier launch grant");
            }
        };
        let argv = match carrier_entry_argv(&executable_path, store.root(), id) {
            Ok(argv) => argv,
            Err(error) => {
                unsafe {
                    libc::close(grant_read);
                    libc::close(grant_write);
                }
                container::cancel_launch_ticket(id, &ticket);
                return Err(error);
            }
        };
        let mut argv_ptrs = argv
            .iter()
            .map(|arg| arg.as_ptr().cast_mut())
            .collect::<Vec<_>>();
        argv_ptrs.push(std::ptr::null_mut());
        let mut env_ptrs = environment
            .iter()
            .map(|entry| entry.as_ptr().cast_mut())
            .collect::<Vec<_>>();
        env_ptrs.push(std::ptr::null_mut());
        let mut actions = std::mem::MaybeUninit::<libc::posix_spawn_file_actions_t>::uninit();
        let actions_rc = unsafe { libc::posix_spawn_file_actions_init(actions.as_mut_ptr()) };
        if actions_rc != 0 {
            unsafe {
                libc::close(grant_read);
                libc::close(grant_write);
            }
            container::cancel_launch_ticket(id, &ticket);
            return Err(std::io::Error::from_raw_os_error(actions_rc))
                .context("initialize carrier spawn actions");
        }
        let mut actions = unsafe { actions.assume_init() };
        let mut action_rc = unsafe {
            libc::posix_spawn_file_actions_adddup2(
                &mut actions,
                grant_read,
                CARRIER_LAUNCH_GRANT_FD,
            )
        };
        if action_rc == 0 {
            action_rc =
                unsafe { libc::posix_spawn_file_actions_addclose(&mut actions, grant_read) };
        }
        if action_rc == 0 {
            action_rc =
                unsafe { libc::posix_spawn_file_actions_addclose(&mut actions, grant_write) };
        }
        if action_rc != 0 {
            unsafe {
                libc::posix_spawn_file_actions_destroy(&mut actions);
                libc::close(grant_read);
                libc::close(grant_write);
            }
            container::cancel_launch_ticket(id, &ticket);
            return Err(std::io::Error::from_raw_os_error(action_rc))
                .context("configure carrier launch grant");
        }
        let mut pid = 0;
        // SAFETY: all argv/env strings and pointer arrays remain live through
        // the call and are NUL terminated; file actions/attributes are null.
        let rc = unsafe {
            libc::posix_spawn(
                &mut pid,
                executable.as_ptr(),
                &actions,
                std::ptr::null(),
                argv_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
            )
        };
        unsafe {
            libc::posix_spawn_file_actions_destroy(&mut actions);
            libc::close(grant_read);
        }
        if rc != 0 {
            unsafe { libc::close(grant_write) };
            container::cancel_launch_ticket(id, &ticket);
            bail!(
                "posix_spawn carrier failed: {}",
                std::io::Error::from_raw_os_error(rc)
            );
        }
        let authorization = match container::bind_launch_ticket_to_pid(id, &ticket, pid) {
            Ok(authorization) => authorization,
            Err(error) => {
                unsafe { libc::close(grant_write) };
                rollback_spawned_carrier(pid);
                container::cancel_launch_ticket(id, &ticket);
                return Err(error).context("bind carrier launch authorization to spawned pid");
            }
        };
        let mut grant = unsafe { std::fs::File::from_raw_fd(grant_write) };
        if let Err(error) = grant.write_all(ticket.as_bytes()) {
            rollback_spawned_carrier(pid);
            container::cancel_launch_ticket(id, &ticket);
            return Err(error).context("release exact carrier launch grant");
        }
        drop(grant);
        debug_assert_eq!(authorization, format!("{ticket}:{pid}"));
        Ok(pid)
    }
}

fn launch_grant_pipe() -> std::io::Result<(libc::c_int, libc::c_int)> {
    let mut pipe = [0_i32; 2];
    if unsafe { libc::pipe(pipe.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    for fd in pipe {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            let error = std::io::Error::last_os_error();
            unsafe {
                libc::close(pipe[0]);
                libc::close(pipe[1]);
            }
            return Err(error);
        }
    }
    for index in 0..pipe.len() {
        if pipe[index] == CARRIER_LAUNCH_GRANT_FD {
            let relocated = unsafe {
                libc::fcntl(
                    pipe[index],
                    libc::F_DUPFD_CLOEXEC,
                    CARRIER_LAUNCH_GRANT_FD + 1,
                )
            };
            if relocated < 0 {
                let error = std::io::Error::last_os_error();
                unsafe {
                    libc::close(pipe[0]);
                    libc::close(pipe[1]);
                }
                return Err(error);
            }
            unsafe { libc::close(pipe[index]) };
            pipe[index] = relocated;
        }
    }
    Ok((pipe[0], pipe[1]))
}

fn rollback_spawned_carrier(pid: libc::pid_t) {
    // The sole host process-control exception: `pid` is the exact unreaped direct child
    // returned by posix_spawn and is used only for startup rollback.
    let mut status = 0;
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    loop {
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        if waited == pid {
            break;
        }
        if waited < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }
}

fn carrier_entry_argv(
    executable: &std::path::Path,
    store: &std::path::Path,
    id: &str,
) -> anyhow::Result<Vec<std::ffi::CString>> {
    let grant_fd = CARRIER_LAUNCH_GRANT_FD.to_string();
    [
        executable.as_os_str().as_bytes(),
        b"--store",
        store.as_os_str().as_bytes(),
        b"__carrier-entry",
        id.as_bytes(),
        grant_fd.as_bytes(),
    ]
    .into_iter()
    .map(std::ffi::CString::new)
    .collect::<Result<Vec<_>, _>>()
    .context("carrier argv contains NUL")
}

pub(crate) fn carrier_entry(store: carrick_image::ImageStore, id: &str, grant_fd: i32) -> ! {
    use std::io::Read;
    use std::os::fd::FromRawFd;

    if grant_fd < 3 {
        eprintln!("carrick carrier entry rejected invalid launch grant fd for {id}");
        std::process::exit(125);
    }
    let mut ticket = [0_u8; 32];
    let mut grant = unsafe { std::fs::File::from_raw_fd(grant_fd) };
    if let Err(error) = grant.read_exact(&mut ticket) {
        eprintln!("carrick carrier entry failed to read launch grant for {id}: {error}");
        std::process::exit(125);
    }
    drop(grant);
    let ticket = match std::str::from_utf8(&ticket) {
        Ok(ticket) if ticket.bytes().all(|byte| byte.is_ascii_hexdigit()) => ticket,
        _ => {
            eprintln!("carrick carrier entry rejected malformed launch grant for {id}");
            std::process::exit(125);
        }
    };
    let authorization =
        match container::consume_launch_ticket(id, ticket, std::process::id() as libc::pid_t) {
            Ok(authorization) => authorization,
            Err(error) => {
                eprintln!("carrick carrier entry rejected launch ticket for {id}: {error}");
                std::process::exit(125);
            }
        };
    let state = ContainerState::load(id).unwrap_or_else(|error| {
        eprintln!("carrick carrier entry failed to load {id}: {error}");
        std::process::exit(125);
    });
    if state.status != ContainerStatus::Created
        || state.control.is_some()
        || state.launch_ticket.as_deref() != Some(authorization.as_str())
    {
        eprintln!("carrick carrier entry refused non-created or already-owned container {id}");
        std::process::exit(125);
    }
    let request = rebuild_request_from_state(&state);
    let log = container::log_path(id).unwrap_or_else(|error| {
        eprintln!("carrick carrier entry failed to resolve log for {id}: {error}");
        std::process::exit(125);
    });
    run_detached_carrier(
        request,
        store,
        id,
        &log,
        state.config.scratch_path.as_deref(),
        &authorization,
    )
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn new_container_id(created_secs: u64) -> String {
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let sequence = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    container::make_id(
        std::process::id() as u64 ^ sequence.rotate_left(17),
        created_secs ^ sequence,
    )
}

/// Resolve the container's name: reject a user-supplied `--name` that collides
/// with an existing container (docker `Conflict`); auto-generate one otherwise.
fn resolve_name(name: Option<String>, id: &str) -> anyhow::Result<Option<String>> {
    match name {
        Some(n) => {
            if container::resolve(&n).is_ok() {
                bail!("Conflict. The container name {n:?} is already in use");
            }
            Ok(Some(n))
        }
        None => Ok(Some(gen_name(id))),
    }
}

/// Build the `Created` registry entry for a detached run, persisting the full
/// relaunch inputs into RunConfig. `scratch_path` is filled in by the runtime
/// once the launched carrier sets up its overlay.
fn build_created_state(
    req: &LaunchRequest,
    id: &str,
    name: Option<String>,
    created_secs: u64,
    stop_signal: Option<i32>,
) -> ContainerState {
    let run = &req.run;
    ContainerState {
        id: id.to_string(),
        name,
        image: run.image_ref.clone(),
        command: run.args.clone(),
        status: ContainerStatus::Created,
        supervisor_pid: 0,
        init_pid: 0,
        created_secs,
        exit_code: None,
        auto_remove: req.rm,
        api_auto_remove: false,
        labels: std::collections::HashMap::new(),
        control: None,
        terminal_control: None,
        launch_ticket: None,
        config: RunConfig {
            arm_ring_first: run.arm_ring_first_policy(),
            platform: run.platform.clone(),
            exec_backend: run.exec_backend,
            vcpu: run.vcpu,
            env: run.env_overrides.clone(),
            workdir: run.workdir.clone(),
            user: run.user.clone(),
            hostname: run.hostname.clone(),
            pid: run.pid,
            network: run.network,
            api_network_mode: run.network_bridge.clone().or_else(|| match run.network {
                carrick_spec::NetworkMode::Bridge => Some("bridge".to_string()),
                carrick_spec::NetworkMode::Host => Some("host".to_string()),
                carrick_spec::NetworkMode::None => Some("none".to_string()),
            }),
            network_aliases: run.network_aliases.clone(),
            network_attachments: default_network_attachments(
                run.network,
                run.network_bridge.as_deref(),
                &run.network_aliases,
                run.network_ipv4.as_deref(),
            ),
            network_container: run.network_container.clone(),
            extra_hosts: run.extra_hosts.clone(),
            dns_servers: run.dns_servers.clone(),
            dns_search: run.dns_search.clone(),
            dns_options: run.dns_options.clone(),
            volumes_from: req.volumes_from.clone(),
            published_ports: run.published_ports.clone(),
            scratch_path: None,
            entrypoint: run.entrypoint_override.clone(),
            mounts: run.mounts.clone(),
            fs: run.fs,
            tty: run.tty,
            interactive: req.interactive,
            max_traps: run.max_traps,
            stop_signal,
            stop_signal_abi: StopSignalAbi::Linux,
            stop_timeout: req.stop_timeout,
            security_opts: run.security_opts.clone(),
            cap_add: run.cap_add.clone(),
        },
    }
}

fn default_network_attachments(
    network: carrick_spec::NetworkMode,
    bridge: Option<&str>,
    aliases: &[String],
    ipv4_address: Option<&str>,
) -> Vec<carrick_kernel::container::NetworkAttachment> {
    match network {
        carrick_spec::NetworkMode::Bridge => {
            vec![carrick_kernel::container::NetworkAttachment {
                name: bridge.unwrap_or("bridge").to_string(),
                aliases: aliases.to_vec(),
                links: Vec::new(),
                mac_address: None,
                gw_priority: 0,
                ipv4_address: ipv4_address.map(str::to_string),
                ipv6_address: None,
                link_local_ips: Vec::new(),
                driver_opts: std::collections::HashMap::new(),
            }]
        }
        carrick_spec::NetworkMode::Host | carrick_spec::NetworkMode::None => Vec::new(),
    }
}

/// Pull/warm the request's image and return the resolved config (so image errors
/// surface eagerly, like `docker create`/`run -d`). Shared by `create` and
/// `run_detached`, which both need the image's `STOPSIGNAL` before forking.
fn resolve_request_image(
    req: &carrick_engine::RunRequest,
    store: &carrick_image::ImageStore,
) -> anyhow::Result<carrick_image::ResolvedImage> {
    // Reject an unrunnable `--platform` (e.g. amd64 on an Apple Silicon host with
    // no Rosetta, or arm64 on x86_64) here in the foreground, so `create` / `run
    // -d` fail to the user's terminal rather than in the detached log — and
    // before pulling the image. `Engine::resolve` re-checks as the authoritative
    // gate when the container is actually started.
    carrick_engine::check_platform_runnable(carrick_engine::request_platform(req))
        .map_err(anyhow::Error::msg)?;
    let image_ref = carrick_image::ImageReference::parse(&req.image_ref)?;
    let target = req
        .platform
        .as_deref()
        .and_then(carrick_image::PlatformTarget::parse)
        .unwrap_or_else(carrick_image::PlatformTarget::default_target);
    Ok(crate::runtime_util::block_on_oci(
        store.resolve_with_platform(&image_ref, &target),
    )?)
}

/// The post-fork carrier body shared by `run -d` and `start`: become a session
/// leader, redirect stdio to the container log, point the runtime at this
/// container (`CARRICK_CONTAINER_ID`), optionally attach an already-extracted
/// overlay (`attach_overlay` — set on `start`/`restart` to skip re-extraction),
/// run the engine, and exit with the container's code. Never returns.
fn run_detached_carrier(
    req: LaunchRequest,
    store: carrick_image::ImageStore,
    id: &str,
    log: &std::path::Path,
    attach_overlay: Option<&str>,
    launch_authorization: &str,
) -> ! {
    // SAFETY: setsid on a fresh fork child that is not a process-group leader.
    unsafe {
        libc::setsid();
    }
    redirect_detached_stdio(log);
    // SAFETY: single-threaded child, pre-runtime.
    unsafe {
        std::env::set_var("CARRICK_CONTAINER_ID", id);
        std::env::set_var("CARRICK_LAUNCH_AUTHORIZATION", launch_authorization);
        if let Some(scratch) = attach_overlay {
            // Reuse the existing overlay (already holds the rootfs + prior
            // writes); the runtime attaches it and skips layer extraction.
            std::env::set_var("CARRICK_EXEC_OVERLAY", scratch);
        }
    }
    let engine = carrick_engine::Engine::new(store);
    // Resolve under tokio, then drop the runtime before forking in execute (no
    // tokio alive across the fork — see the tokio-fork-isolation spec).
    let resolved = match crate::runtime_util::block_on_oci(engine.resolve(req.run)) {
        Ok(resolved) => resolved,
        Err(_) => {
            container::mark_exited(id, 1);
            std::process::exit(1);
        }
    };
    // stderr is the container log here; the notice lands with the run.
    crate::runtime_util::emit_resolve_warnings(&resolved.warnings);
    let carrier = match carrick_runtime::CarrierRuntime::new_explicit() {
        Ok(carrier) => carrier,
        Err(_) => {
            container::mark_exited(id, 1);
            std::process::exit(1);
        }
    };
    let launch = match carrick_kernel::kernel::LaunchContext::from_process_env() {
        Ok(launch) => launch,
        Err(_) => {
            container::mark_exited(id, 1);
            carrick_runtime::carrier::exit_explicit_carrier(&carrier, 1);
        }
    };
    match carrick_runtime::Runtime::execute_on(&carrier, &resolved.spec, launch) {
        Ok(r) => carrick_runtime::carrier::exit_explicit_carrier(&carrier, r.exit_code),
        Err(_) => {
            container::mark_exited(id, 1);
            carrick_runtime::carrier::exit_explicit_carrier(&carrier, 1);
        }
    }
}

/// `carrick create` — build a container (and warm/pull its image so image errors
/// surface now, like `docker create`) WITHOUT starting it; print its id. The
/// rootfs overlay is extracted lazily on the first `start`.
pub(crate) fn create(
    req: LaunchRequest,
    store: carrick_image::ImageStore,
    name: Option<String>,
) -> anyhow::Result<()> {
    let id = create_one_direct(req, store, name)?;
    println!("{id}");
    Ok(())
}

pub(crate) fn create_one_direct(
    req: LaunchRequest,
    store: carrick_image::ImageStore,
    name: Option<String>,
) -> anyhow::Result<String> {
    create_one_direct_with_metadata(req, store, name, InitialContainerMetadata::default())
}

#[derive(Default)]
pub(crate) struct InitialContainerMetadata {
    pub hostname: Option<String>,
    pub labels: std::collections::HashMap<String, String>,
    pub api_auto_remove: bool,
    pub api_network_mode: Option<String>,
    pub network_container: Option<String>,
    pub network_attachments: Vec<carrick_kernel::container::NetworkAttachment>,
}

fn apply_initial_metadata(state: &mut ContainerState, metadata: InitialContainerMetadata) {
    state.config.hostname = metadata.hostname;
    state.labels = metadata.labels;
    state.api_auto_remove = metadata.api_auto_remove;
    state.config.api_network_mode = metadata.api_network_mode;
    state.config.network_container = metadata.network_container;
    if !metadata.network_attachments.is_empty() {
        state.config.network_attachments = metadata.network_attachments;
    }
}

pub(crate) fn create_one_direct_with_metadata(
    req: LaunchRequest,
    store: carrick_image::ImageStore,
    name: Option<String>,
    metadata: InitialContainerMetadata,
) -> anyhow::Result<String> {
    let created_secs = now_secs();
    let id = new_container_id(created_secs);
    // Warm the image cache + surface image errors at create time, and capture
    // the image's STOPSIGNAL so a later `stop` honors it (flag > image > TERM).
    let resolved = resolve_request_image(&req.run, &store)?;
    let stop_signal = resolve_stop_signal(
        req.stop_signal.as_deref(),
        resolved.config.stop_signal.as_deref(),
    )?;
    let name_lock = container::lock_name_registry()?;
    let name = resolve_name(name, &id)?;
    let mut state = build_created_state(&req, &id, name, created_secs, stop_signal);
    apply_initial_metadata(&mut state, metadata);
    state
        .create()
        .with_context(|| format!("failed to create container registry entry for {id}"))?;
    drop(name_lock);
    Ok(id)
}

/// Reconstruct a [`LaunchRequest`] from a persisted container so `start` can
/// relaunch it. The command is persisted SPLIT (state.command = cmd args,
/// config.entrypoint = the override) so the engine re-merges entrypoint+cmd
/// instead of double-applying the image entrypoint.
fn rebuild_request_from_state(state: &ContainerState) -> LaunchRequest {
    let c = &state.config;
    let network_source = shared_network_source_state(c);
    let effective_network = network_source
        .as_ref()
        .map(|state| &state.config)
        .unwrap_or(c);
    let effective_name = network_source
        .as_ref()
        .and_then(|state| state.name.as_deref())
        .or(state.name.as_deref());
    LaunchRequest {
        run: carrick_engine::RunRequest {
            image_ref: state.image.clone(),
            image_source: carrick_spec::ImageSource::Oci(state.image.clone()),
            // Restart/exec reuses the already-resolved image; no re-pull.
            pull: carrick_image::PullPolicy::Missing,
            platform: c.platform.clone(),
            args: state.command.clone(),
            env_overrides: c.env.clone(),
            // A bare `-e KEY` persisted in `env` re-imports from THIS process's
            // environment at relaunch, exactly as before.
            host_env: Some(crate::runtime_util::host_env_snapshot()),
            arm_ring_first: Some(c.arm_ring_first),
            mounts: c.mounts.clone(),
            workdir: c.workdir.clone(),
            user: c.user.clone(),
            hostname: c.hostname.clone(),
            entrypoint_override: c.entrypoint.clone(),
            tty: c.tty,
            stdio: carrick_spec::StdioMode::Inherit,
            name: state.name.clone(),
            max_traps: c.max_traps,
            debug_state_path: None,
            fs: c.fs,
            exec_backend: c.exec_backend,
            vcpu: c.vcpu,
            pid: c.pid,
            network: effective_network.network,
            network_bridge: bridge_network_name(effective_network),
            network_container: c.network_container.clone(),
            network_namespace_id: Some(
                c.network_container
                    .clone()
                    .unwrap_or_else(|| state.id.clone()),
            ),
            // `network_namespace_id` above is always set on a relaunch, so the
            // anonymous fallback can never be consulted.
            bridge_namespace_id: None,
            network_attachments: bridge_network_attachments(effective_network, effective_name),
            network_ipv4: bridge_network_ipv4(effective_network, effective_name),
            network_aliases: bridge_network_aliases(effective_network),
            extra_hosts: c.extra_hosts.clone(),
            dns_servers: c.dns_servers.clone(),
            dns_search: c.dns_search.clone(),
            dns_options: c.dns_options.clone(),
            published_ports: c.published_ports.clone(),
            security_opts: c.security_opts.clone(),
            cap_add: c.cap_add.clone(),
        },
        interactive: c.interactive,
        rm: state.auto_remove,
        // The effective Linux stop signum is already persisted in RunConfig and
        // preserved across relaunch, so leave these unset.
        stop_signal: None,
        stop_timeout: None,
        volumes_from: c.volumes_from.clone(),
    }
}

fn bridge_network_name(config: &RunConfig) -> Option<String> {
    if config.network != carrick_spec::NetworkMode::Bridge {
        return None;
    }
    config
        .network_attachments
        .iter()
        .find(|attachment| attachment.name != "bridge")
        .map(|attachment| attachment.name.clone())
}

fn bridge_network_aliases(config: &RunConfig) -> Vec<String> {
    if config.network != carrick_spec::NetworkMode::Bridge {
        return config.network_aliases.clone();
    }
    config
        .network_attachments
        .iter()
        .find(|attachment| attachment.name != "bridge")
        .or_else(|| {
            config
                .network_attachments
                .iter()
                .find(|attachment| attachment.name == "bridge")
        })
        .map(|attachment| attachment.aliases.clone())
        .unwrap_or_else(|| config.network_aliases.clone())
}

fn bridge_network_ipv4(config: &RunConfig, container_name: Option<&str>) -> Option<String> {
    if config.network != carrick_spec::NetworkMode::Bridge {
        return None;
    }
    config
        .network_attachments
        .iter()
        .find(|attachment| attachment.name != "bridge")
        .or_else(|| {
            config
                .network_attachments
                .iter()
                .find(|attachment| attachment.name == "bridge")
        })
        .map(|attachment| attachment_ipv4_address(attachment, container_name))
}

fn bridge_network_attachments(
    config: &RunConfig,
    container_name: Option<&str>,
) -> Vec<carrick_engine::CliNetworkAttachment> {
    if config.network != carrick_spec::NetworkMode::Bridge {
        return Vec::new();
    }
    config
        .network_attachments
        .iter()
        .map(|attachment| carrick_engine::CliNetworkAttachment {
            bridge_id: carrick_spec::BridgeId::new(attachment.name.clone()),
            aliases: attachment.aliases.clone(),
            ipv4: Some(attachment_ipv4_address(attachment, container_name)),
        })
        .collect()
}

fn attachment_ipv4_address(
    attachment: &carrick_kernel::container::NetworkAttachment,
    container_name: Option<&str>,
) -> String {
    if let Some(ipv4) = attachment
        .ipv4_address
        .as_deref()
        .filter(|addr| !addr.is_empty())
    {
        return ipv4.to_string();
    }
    carrick_spec::NetworkNamespaceSpec::bridge_default(
        container_name.map(str::to_string),
        attachment.aliases.clone(),
        Vec::new(),
    )
    .ipv4
    .to_string()
}

fn shared_network_source_state(config: &RunConfig) -> Option<ContainerState> {
    config
        .network_container
        .as_deref()
        .and_then(|target| ContainerState::load(target).ok())
}

/// Run `action` over each container spec, printing the returned id/code on
/// success and the error on failure (docker's per-item semantics), then bail
/// with `fail_message` if any item failed. Shared by
/// start/restart/stop/kill/rm/wait; `inspect` renders after its loop and keeps
/// its own copy.
fn for_each_container<T: std::fmt::Display>(
    specs: &[String],
    fail_message: &str,
    mut action: impl FnMut(&str) -> anyhow::Result<T>,
) -> anyhow::Result<()> {
    let mut had_err = false;
    for spec in specs {
        match action(spec) {
            Ok(out) => println!("{out}"),
            Err(e) => {
                eprintln!("Error: {e}");
                had_err = true;
            }
        }
    }
    if had_err {
        bail!("{fail_message}");
    }
    Ok(())
}

/// `carrick start` — (re)launch one or more created/stopped containers, reusing
/// their persisted config + overlay. Daemonless restart = a fresh carrier +
/// compatibility region over the SAME overlay.
pub(crate) fn start(
    store: &carrick_image::ImageStore,
    _attach: bool,
    specs: &[String],
) -> anyhow::Result<()> {
    for_each_container(specs, "one or more containers failed to start", |spec| {
        start_one_direct(store, spec)
    })
}

pub(crate) fn start_one_direct(
    store: &carrick_image::ImageStore,
    spec: &str,
) -> anyhow::Result<String> {
    let id = container::resolve(spec).map_err(anyhow::Error::msg)?;
    let _lifecycle_lock = container::lock_lifecycle(&id)?;
    start_one_locked(store, &id)
}

fn start_one_locked(store: &carrick_image::ImageStore, id: &str) -> anyhow::Result<String> {
    let mut state = ContainerState::load(id)?;
    let status = container::reconciled_status(&state);
    if status == ContainerStatus::Running {
        // docker: starting an already-running container is a no-op success.
        return Ok(id.to_owned());
    }
    if (state.auto_remove || state.api_auto_remove) && status != ContainerStatus::Created {
        bail!(
            "container {} was created with auto-remove and cannot be started/restarted",
            container::short_id(id)
        );
    }
    // A memory-backed container is not joinable/startable. When the fs-memory
    // feature is off, the variant cannot exist, so the guard is vacuous and is
    // compiled out.
    #[cfg(feature = "fs-memory")]
    if matches!(state.config.fs, Some(carrick_spec::FsBackendKind::Memory)) {
        bail!("start requires a container created with --fs host");
    }
    validate_published_port_availability(&state.config)?;
    // If a prior run populated the overlay (scratch_path set), attach it (skip
    // re-extraction, preserving the container's writes); otherwise this is the
    // first start and the runtime extracts the rootfs.
    reset_for_relaunch(&mut state);
    container::clear_terminal_receipt(id)?;
    state.persist()?;

    let req = rebuild_request_from_state(&state);
    // Surface an unrunnable platform (e.g. an amd64 container on a host that
    // lost Rosetta) here in the foreground, before creating the carrier —
    // `Engine::resolve`'s re-check otherwise fires inside the detached child,
    // where its actionable message is swallowed to the container log.
    carrick_engine::check_platform_runnable(carrick_engine::request_platform(&req.run))
        .map_err(anyhow::Error::msg)?;
    let pid = CarrierLauncher::launch(store, id)?;
    await_detached_ready(id, pid)?;
    Ok(id.to_owned())
}

const DETACHED_READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

fn await_detached_ready(id: &str, child_pid: libc::pid_t) -> anyhow::Result<()> {
    let deadline = std::time::Instant::now() + DETACHED_READY_TIMEOUT;
    loop {
        if let Ok(state) = ContainerState::load(id) {
            if let Some(control) = published_control_for_child(&state, child_pid)
                && matches!(
                    carrick_kernel::kernel::control::send(
                        id,
                        control,
                        carrick_kernel::kernel::control::ControlOperation::Status,
                    ),
                    Ok(carrick_kernel::kernel::control::ControlOutcome::Alive)
                )
            {
                return Ok(());
            }
            if state.status == ContainerStatus::Exited {
                if container::terminal_receipt(id)?
                    .as_ref()
                    .is_some_and(|receipt| {
                        exact_clean_terminal_receipt_for_child(&state, child_pid, receipt)
                    })
                {
                    return Ok(());
                }
                bail!(
                    "container {} exited before carrier control became ready (status {})",
                    container::short_id(id),
                    state
                        .exit_code
                        .unwrap_or(container::UNKNOWN_CARRIER_EXIT_CODE)
                );
            }
        }

        let mut status = 0;
        let waited = unsafe { libc::waitpid(child_pid, &mut status, libc::WNOHANG) };
        if waited == child_pid {
            let exit_code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else if libc::WIFSIGNALED(status) {
                128 + libc::WTERMSIG(status)
            } else {
                125
            };
            container::mark_exited(id, exit_code);
            bail!(
                "container {} carrier exited before readiness (status {exit_code})",
                container::short_id(id)
            );
        }
        if waited < 0 {
            bail!(
                "failed to observe container {} carrier readiness: {}",
                container::short_id(id),
                std::io::Error::last_os_error()
            );
        }
        if std::time::Instant::now() >= deadline {
            // The pid is still our unreaped direct child, so it cannot have
            // been recycled between WNOHANG and this exact startup rollback.
            rollback_spawned_carrier(child_pid);
            container::mark_exited(id, 125);
            bail!(
                "container {} carrier control did not become ready within {}s",
                container::short_id(id),
                DETACHED_READY_TIMEOUT.as_secs()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

/// A successful one-shot container may publish Running and its exact terminal
/// receipt between two 25 ms readiness polls. Accept that only when the exited
/// state and durable receipt authenticate the exact spawned carrier
/// incarnation; a bare exit status zero is never readiness authority.
fn exact_clean_terminal_receipt_for_child(
    state: &ContainerState,
    child_pid: libc::pid_t,
    receipt: &CarrierTerminalReceipt,
) -> bool {
    state.status == ContainerStatus::Exited
        && state.init_pid == child_pid
        && state.control.is_none()
        && state.exit_code == Some(0)
        && state.terminal_control.as_ref() == Some(&receipt.control)
        && receipt.exit_code == 0
}

fn published_control_for_child(
    state: &ContainerState,
    child_pid: libc::pid_t,
) -> Option<&carrick_kernel::container::CarrierControlState> {
    (state.status == ContainerStatus::Running && state.init_pid == child_pid)
        .then_some(state.control.as_ref())
        .flatten()
}

/// Reset a container's volatile state for a relaunch. The carrier overwrites
/// status and both compatibility pid fields on takeover but NOT exit_code, so a stale
/// `Some(code)` would otherwise persist into the new Running entry.
fn reset_for_relaunch(state: &mut ContainerState) {
    state.status = ContainerStatus::Created;
    state.exit_code = None;
    state.init_pid = 0;
    state.supervisor_pid = 0;
    state.control = None;
    state.terminal_control = None;
    state.launch_ticket = None;
}

fn validate_published_port_availability(config: &RunConfig) -> anyhow::Result<()> {
    if config.network != carrick_spec::NetworkMode::Bridge || config.network_container.is_some() {
        return Ok(());
    }
    for mapping in &config.published_ports {
        let Some(host_port) = mapping.host_port else {
            continue;
        };
        let host_ip = mapping
            .host_ip
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let addr = std::net::SocketAddr::new(host_ip, host_port);
        match mapping.protocol {
            carrick_spec::PortProtocol::Tcp => {
                let listener = std::net::TcpListener::bind(addr).map_err(|e| match e.kind() {
                    std::io::ErrorKind::AddrInUse => {
                        anyhow::anyhow!("published TCP port {addr} is already in use")
                    }
                    _ => anyhow::anyhow!("failed to bind published TCP port {addr}: {e}"),
                })?;
                drop(listener);
            }
            carrick_spec::PortProtocol::Udp => {
                let socket = std::net::UdpSocket::bind(addr).map_err(|e| match e.kind() {
                    std::io::ErrorKind::AddrInUse => {
                        anyhow::anyhow!("published UDP port {addr} is already in use")
                    }
                    _ => anyhow::anyhow!("failed to bind published UDP port {addr}: {e}"),
                })?;
                drop(socket);
            }
        }
    }
    Ok(())
}

/// `carrick restart` — stop (if running) then start, reusing the overlay.
/// `time` is `None` when `-t` is not given (the container's `--stop-timeout`,
/// else 10s, applies).
pub(crate) fn restart(
    store: &carrick_image::ImageStore,
    time: Option<u64>,
    specs: &[String],
) -> anyhow::Result<()> {
    for_each_container(specs, "one or more containers failed to restart", |spec| {
        let id = container::resolve(spec).map_err(anyhow::Error::msg)?;
        let _lifecycle_lock = container::lock_lifecycle(&id)?;
        stop_one_locked(&id, time)?;
        start_one_locked(store, &id)
    })
}

/// Point fd 0 at /dev/null and fds 1/2 at the container log file (append).
fn redirect_detached_stdio(log: &std::path::Path) {
    use std::os::fd::IntoRawFd;
    // /dev/null for stdin.
    if let Ok(devnull) = std::fs::OpenOptions::new().read(true).open("/dev/null") {
        let fd = devnull.into_raw_fd();
        // SAFETY: dup2 onto fd 0, then close the temp fd.
        unsafe {
            libc::dup2(fd, 0);
            libc::close(fd);
        }
    }
    if let Ok(out) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
    {
        let fd = out.into_raw_fd();
        // SAFETY: dup2 onto fds 1 and 2, then close the temp fd.
        unsafe {
            libc::dup2(fd, 1);
            libc::dup2(fd, 2);
            libc::close(fd);
        }
    }
}

/// `carrick ps` — list containers, docker-shaped. Running only by default;
/// `--all` includes exited. `--quiet` prints just ids; `--format` renders a
/// Go-template-style expression per row; `--no-trunc` keeps full ids/commands.
pub(crate) fn ps(
    all: bool,
    quiet: bool,
    no_trunc: bool,
    format: Option<&str>,
) -> anyhow::Result<()> {
    let mut containers = container::list();
    // Stable, newest-first by creation time.
    containers.sort_by_key(|c| std::cmp::Reverse(c.created_secs));

    let rows: Vec<(&ContainerState, ContainerStatus)> = containers
        .iter()
        .map(|c| (c, container::reconciled_status(c)))
        .filter(|(_, st)| all || *st == ContainerStatus::Running)
        .collect();

    if let Some(fmt) = format {
        for (c, st) in &rows {
            println!("{}", render_format(fmt, &ps_row_json(c, *st, no_trunc)));
        }
        return Ok(());
    }
    if quiet {
        for (c, _) in &rows {
            println!("{}", ps_id(&c.id, no_trunc));
        }
        return Ok(());
    }

    println!(
        "{:<14}{:<22}{:<26}{:<22}{:<20}{:<8}NAMES",
        "CONTAINER ID", "IMAGE", "COMMAND", "CREATED", "STATUS", "PORTS"
    );
    for (c, st) in &rows {
        println!(
            "{:<14}{:<22}{:<26}{:<22}{:<20}{:<8}{}",
            ps_id(&c.id, no_trunc),
            truncate_str(&c.image, 20),
            ps_command(&c.command, no_trunc),
            human_age(c.created_secs),
            ps_status(c, *st),
            ps_ports(&c.config),
            c.name.as_deref().unwrap_or("")
        );
    }
    Ok(())
}

/// `carrick system df` — disk-usage summary for images and containers.
pub(crate) fn system_df(store: &carrick_image::ImageStore) -> anyhow::Result<()> {
    let carrick_image::ImageListing { images, broken } = store.list_images();
    let blobs = store
        .blob_disk_usage()
        .context("cannot read the layer store")?;
    let containers = container::list();
    let running = containers
        .iter()
        .filter(|c| container::reconciled_status(c) == ContainerStatus::Running)
        .count();
    let (mut cont_total, mut cont_reclaimable) = (0u64, 0u64);
    for c in &containers {
        let sz = c
            .config
            .scratch_path
            .as_deref()
            .map(|p| dir_size(std::path::Path::new(p)))
            .unwrap_or(0);
        cont_total += sz;
        if container::reconciled_status(c) != ContainerStatus::Running {
            cont_reclaimable += sz;
        }
    }
    println!(
        "{:<16}{:<8}{:<8}{:<12}RECLAIMABLE",
        "TYPE", "TOTAL", "ACTIVE", "SIZE"
    );
    println!(
        "{:<16}{:<8}{:<8}{:<12}{}",
        "Images",
        images.len(),
        images.len(),
        human_size(blobs.total),
        blobs
            .reclaimable
            .map_or_else(|_| "unknown".to_string(), human_size)
    );
    println!(
        "{:<16}{:<8}{:<8}{:<12}{}",
        "Containers",
        containers.len(),
        running,
        human_size(cont_total),
        human_size(cont_reclaimable)
    );
    warn_broken_images(&broken);
    Ok(())
}

/// `carrick system prune` — remove stopped containers and unreferenced image
/// layers, reporting reclaimed space.
pub(crate) fn system_prune(store: &carrick_image::ImageStore) -> anyhow::Result<()> {
    let (mut removed, mut cont_bytes) = (0usize, 0u64);
    for c in container::list() {
        let Ok(_lifecycle_lock) = container::lock_lifecycle(&c.id) else {
            continue;
        };
        let Ok(mut current) = ContainerState::load(&c.id) else {
            continue;
        };
        if container::reconcile_terminal_state(&mut current) != ContainerStatus::Running {
            if let Some(p) = current.config.scratch_path.as_deref() {
                cont_bytes += dir_size(std::path::Path::new(p));
            }
            if ContainerState::remove(&current.id).is_ok() {
                removed += 1;
            }
        }
    }
    // The containers are gone whether or not the layer cleanup runs.
    let cleanup = store.gc_blobs().map_err(explain_cleanup);
    let reclaimed = cleanup.as_ref().copied().unwrap_or_default();
    println!("Deleted {removed} stopped container(s)");
    println!(
        "Total reclaimed space: {} ({} unreferenced layer(s))",
        human_size(cont_bytes + reclaimed.bytes),
        reclaimed.blobs
    );
    cleanup.map(|_| ())
}

/// Why a cleanup stopped, with what to do about the entries that prevented it.
pub(crate) fn explain_cleanup(err: carrick_image::CleanupError) -> anyhow::Error {
    match &err {
        carrick_image::CleanupError::Unreadable(unreadable) => {
            anyhow::anyhow!("{err}\n{}", broken_image_advice(unreadable.entries()))
        }
        carrick_image::CleanupError::Blob { .. } => err.into(),
    }
}

/// What to do about each stored entry that cannot be read. It names
/// `carrick rmi` only for the entries which that would remove.
fn broken_image_advice(broken: &[carrick_image::BrokenEntry]) -> String {
    use carrick_image::NotRemovable;
    let mut fixes: std::collections::BTreeMap<String, Vec<&str>> = Default::default();
    for entry in broken {
        let fix = match &entry.not_removable {
            None => "pull or load the image again, or remove it with `carrick rmi <id>`.".into(),
            Some(link @ NotRemovable::Link(_)) => link.to_string(),
            Some(NotRemovable::Io(err)) => {
                format!("make its directory accessible; `carrick rmi` fails with: {err}")
            }
        };
        fixes.entry(fix).or_default().push(&entry.id);
    }
    let mut advice =
        String::from("If a pull or load of such an image is still running, let it finish.");
    for (fix, ids) in fixes {
        advice.push_str(&format!("\nTo fix {}: {fix}", ids.join(", ")));
    }
    advice
}

/// Report on stderr the stored entries a listing has to leave out.
pub(crate) fn warn_broken_images(broken: &[carrick_image::BrokenEntry]) {
    if broken.is_empty() {
        return;
    }
    eprintln!("Warning: these stored images cannot be listed:");
    for entry in broken {
        eprintln!("  {entry}");
    }
    eprintln!("{}", broken_image_advice(broken));
}

/// Recursively sum the byte sizes of regular files under `path`.
fn dir_size(path: &std::path::Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            match entry.metadata() {
                Ok(m) if m.is_dir() => stack.push(entry.path()),
                Ok(m) => total += m.len(),
                Err(_) => {}
            }
        }
    }
    total
}

/// Generate a docker-style `adjective_surname` container name seeded by the id,
/// appending a short id suffix if it collides with an existing container (so
/// by-name `stop`/`kill`/`rm`/`logs` stay unambiguous).
fn gen_name(id: &str) -> String {
    const ADJ: &[&str] = &[
        "bold", "calm", "eager", "brave", "clever", "gentle", "jolly", "keen", "lucid", "merry",
        "nifty", "proud", "quirky", "serene", "witty", "amber", "cosmic", "mellow", "vivid",
        "stoic",
    ];
    const SUR: &[&str] = &[
        "turing",
        "hopper",
        "lovelace",
        "ritchie",
        "torvalds",
        "knuth",
        "dijkstra",
        "hamilton",
        "babbage",
        "liskov",
        "carmack",
        "thompson",
        "kernighan",
        "shannon",
        "noether",
        "euler",
        "gauss",
        "tesla",
        "curie",
        "bohr",
    ];
    let b = id.as_bytes();
    let a = ADJ[b.first().copied().unwrap_or(0) as usize % ADJ.len()];
    let s = SUR[b.get(1).copied().unwrap_or(0) as usize % SUR.len()];
    let base = format!("{a}_{s}");
    if container::resolve(&base).is_ok() {
        format!("{base}_{}", id.get(..4).unwrap_or("0000"))
    } else {
        base
    }
}

fn ps_id(id: &str, no_trunc: bool) -> String {
    if no_trunc {
        id.to_string()
    } else {
        container::short_id(id).to_string()
    }
}

/// docker COMMAND column: the argv joined + quoted, truncated unless `no_trunc`.
fn ps_command(command: &[String], no_trunc: bool) -> String {
    let quoted = format!("\"{}\"", command.join(" "));
    if no_trunc {
        quoted
    } else {
        truncate_str(&quoted, 22)
    }
}

/// docker STATUS column: `Created` / `Up <age>` / `Exited (N) <age>`.
fn ps_status(c: &ContainerState, st: ContainerStatus) -> String {
    match st {
        ContainerStatus::Created => "Created".to_string(),
        ContainerStatus::Running => {
            format!("Up {}", human_age(c.created_secs).trim_end_matches(" ago"))
        }
        ContainerStatus::Exited => format!(
            "Exited ({}) {}",
            c.exit_code.unwrap_or(0),
            human_age(c.created_secs)
        ),
    }
}

/// A docker-ps-shaped JSON row for `--format` (`.ID`, `.Image`, `.Command`,
/// `.CreatedAt`, `.Status`, `.State`, `.Ports`, `.Names`).
fn ps_row_json(c: &ContainerState, st: ContainerStatus, no_trunc: bool) -> serde_json::Value {
    serde_json::json!({
        "ID": ps_id(&c.id, no_trunc),
        "Image": c.image,
        "Command": ps_command(&c.command, no_trunc),
        "CreatedAt": human_age(c.created_secs),
        "RunningFor": human_age(c.created_secs),
        "Status": ps_status(c, st),
        "Ports": ps_ports(&c.config),
        "Names": c.name.as_deref().unwrap_or(""),
        "State": match st {
            ContainerStatus::Created => "created",
            ContainerStatus::Running => "running",
            ContainerStatus::Exited => "exited",
        },
    })
}

fn ps_ports(config: &RunConfig) -> String {
    if config.network_container.is_some() {
        return String::new();
    }
    if matches!(
        config.network,
        carrick_spec::NetworkMode::Host | carrick_spec::NetworkMode::None
    ) {
        return String::new();
    }

    config
        .published_ports
        .iter()
        .map(|mapping| {
            let host_ip = mapping
                .host_ip
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
            let host_port = mapping.host_port.unwrap_or(0);
            let protocol = match mapping.protocol {
                carrick_spec::PortProtocol::Tcp => "tcp",
                carrick_spec::PortProtocol::Udp => "udp",
            };
            format!(
                "{host_ip}:{host_port}->{}/{protocol}",
                mapping.container_port
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// `carrick stop` — send the container's stop signal (its `--stop-signal` /
/// image `STOPSIGNAL`, else SIGTERM) to init, wait out the grace window (`-t`
/// flag > the container's `--stop-timeout` > 10s), then SIGKILL. Prints the id
/// of each stopped container (docker behavior). `time` is `None` when `-t` is
/// not given.
pub(crate) fn stop(time: Option<u64>, containers: &[String]) -> anyhow::Result<()> {
    for_each_container(
        containers,
        "one or more containers failed to stop",
        |spec| stop_one(spec, time),
    )
}

pub(crate) fn stop_one(spec: &str, time: Option<u64>) -> anyhow::Result<String> {
    let id = container::resolve(spec).map_err(anyhow::Error::msg)?;
    let _lifecycle_lock = container::lock_lifecycle(&id)?;
    stop_one_locked(&id, time)
}

fn stop_one_locked(id: &str, time: Option<u64>) -> anyhow::Result<String> {
    let state = ContainerState::load(id)?;
    if state.status != ContainerStatus::Running {
        // Already stopped — docker treats `stop` of a stopped container as a
        // no-op success and echoes the id.
        return Ok(id.to_owned());
    }
    let control = running_control(id, &state)?.clone();
    let auto_remove = state.auto_remove;
    // The container's configured stop signal (image STOPSIGNAL / --stop-signal),
    // else Linux SIGTERM; then the grace window (flag > config timeout > 10s).
    let signum = configured_stop_signal(id, &state.config)?;
    let secs = stop_grace_secs(time, state.config.stop_timeout);
    send_logical_signal(id, &control, signum, auto_remove)?;
    if wait_for_terminal_receipt(
        id,
        &control,
        auto_remove,
        std::time::Duration::from_secs(secs),
    )? {
        return Ok(id.to_owned());
    }
    // Grace expired: logical Linux SIGKILL to the same authenticated task.
    send_logical_signal(id, &control, LINUX_SIGKILL, auto_remove)?;
    if !wait_for_terminal_receipt(id, &control, auto_remove, TERMINAL_RECEIPT_TIMEOUT)? {
        bail!(
            "container {} accepted SIGKILL but did not publish a terminal receipt",
            container::short_id(id)
        );
    }
    Ok(id.to_owned())
}

fn configured_stop_signal(id: &str, config: &RunConfig) -> anyhow::Result<i32> {
    match (config.stop_signal_abi, config.stop_signal) {
        (StopSignalAbi::Linux, Some(signum)) => Ok(signum),
        (StopSignalAbi::Linux | StopSignalAbi::LegacyHost, None) => Ok(LINUX_SIGTERM),
        (StopSignalAbi::LegacyHost, Some(_)) => bail!(
            "container {} has an ambiguous legacy host-numbered stop signal; recreate it to persist Linux signal semantics",
            container::short_id(id)
        ),
    }
}

/// `carrick kill` — send `signal` to the container's init.
pub(crate) fn kill(signal: &str, containers: &[String]) -> anyhow::Result<()> {
    let signum = parse_signal(signal).with_context(|| format!("invalid signal: {signal}"))?;
    for_each_container(
        containers,
        "one or more containers failed to receive the signal",
        |spec| kill_one(spec, signum),
    )
}

pub(crate) fn kill_one(spec: &str, signum: i32) -> anyhow::Result<String> {
    let id = container::resolve(spec).map_err(anyhow::Error::msg)?;
    let _lifecycle_lock = container::lock_lifecycle(&id)?;
    let state = ContainerState::load(&id)?;
    if state.status != ContainerStatus::Running {
        bail!("container {} is not running", container::short_id(&id));
    }
    let control = running_control(&id, &state)?;
    send_logical_signal(&id, control, signum, state.auto_remove)?;
    Ok(id)
}

/// `carrick rm` — remove a container's registry entry. Refuses a running
/// container unless `force` (which sends logical Linux SIGKILL and requires a
/// durable terminal receipt before removing the registry entry).
pub(crate) fn rm(force: bool, containers: &[String]) -> anyhow::Result<()> {
    for_each_container(
        containers,
        "one or more containers failed to be removed",
        |spec| remove_one_direct(spec, force),
    )
}

pub(crate) fn remove_one_direct(spec: &str, force: bool) -> anyhow::Result<String> {
    let id = container::resolve(spec).map_err(anyhow::Error::msg)?;
    let _lifecycle_lock = container::lock_lifecycle(&id)?;
    let state = ContainerState::load(&id)?;
    let was_running = state.status == ContainerStatus::Running;
    if was_running {
        if !force {
            bail!(
                "container {} is running; stop it first or use --force",
                container::short_id(&id)
            );
        }
        let control = running_control(&id, &state)?.clone();
        send_logical_signal(&id, &control, LINUX_SIGKILL, state.auto_remove)?;
        if !wait_for_terminal_receipt(&id, &control, state.auto_remove, TERMINAL_RECEIPT_TIMEOUT)? {
            bail!(
                "container {} accepted SIGKILL but is still live or unresponsive; refusing unsafe removal",
                container::short_id(&id)
            );
        }
    }
    if was_running {
        match ContainerState::load(&id) {
            Ok(current)
                if current.status == ContainerStatus::Exited
                    && current.terminal_control.as_ref() == state.control.as_ref() => {}
            Ok(_) => bail!(
                "container {} changed lifecycle state before removal; refusing unsafe removal",
                container::short_id(&id)
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                container::clear_terminal_receipt(&id)?;
                return Ok(id);
            }
            Err(error) => return Err(error.into()),
        }
    }
    // An auto-remove carrier may have removed its own entry with the terminal
    // receipt. Treat that as successful force removal.
    if let Err(error) = ContainerState::remove(&id)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        return Err(error.into());
    }
    container::clear_terminal_receipt(&id)?;
    Ok(id)
}

const LINUX_SIGKILL: i32 = 9;
const LINUX_SIGTERM: i32 = 15;
const TERMINAL_RECEIPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const CONTROL_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

fn running_control<'a>(
    id: &str,
    state: &'a ContainerState,
) -> anyhow::Result<&'a CarrierControlState> {
    state.control.as_ref().with_context(|| {
        format!(
            "running container {} has no authenticated carrier control incarnation",
            container::short_id(id)
        )
    })
}

fn send_logical_signal(
    id: &str,
    control: &CarrierControlState,
    linux_signal: i32,
    allow_missing_receipt: bool,
) -> anyhow::Result<()> {
    let outcome = match carrick_kernel::kernel::control::send(
        id,
        control,
        ControlOperation::Signal { linux_signal },
    ) {
        Ok(outcome) => outcome,
        Err(_) if has_exact_terminal_receipt(id, Some(control), allow_missing_receipt)? => {
            return Ok(());
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "authenticated carrier control failed for container {}",
                    container::short_id(id)
                )
            });
        }
    };
    match outcome {
        ControlOutcome::Signalled | ControlOutcome::AcceptedProtectedInit => Ok(()),
        ControlOutcome::NotRunning
            if has_exact_terminal_receipt(id, Some(control), allow_missing_receipt)? =>
        {
            Ok(())
        }
        ControlOutcome::NotRunning => bail!(
            "container {} logical init is not running and has no terminal receipt",
            container::short_id(id)
        ),
        ControlOutcome::StaleIncarnation => bail!(
            "container {} carrier incarnation changed; refusing to signal a stale owner",
            container::short_id(id)
        ),
        ControlOutcome::StaleTask => bail!(
            "container {} logical init identity changed; refusing to signal a stale task",
            container::short_id(id)
        ),
        // The carrier stopped admission and is persisting its terminal
        // receipt: the logical init is already past signalling, and the
        // caller's terminal-receipt wait observes the outcome. Linux/docker
        // treat a signal to an exiting container the same way: accepted.
        ControlOutcome::TearingDown => Ok(()),
        ControlOutcome::InvalidSignal => bail!(
            "container {} rejected invalid Linux signal {linux_signal}",
            container::short_id(id)
        ),
        ControlOutcome::InvalidSchema => bail!(
            "container {} rejected the carrier control schema",
            container::short_id(id)
        ),
        ControlOutcome::Alive
        | ControlOutcome::InvalidExec
        | ControlOutcome::ExecUnavailable
        | ControlOutcome::ExecRejected
        | ControlOutcome::ExecAccepted { .. }
        | ControlOutcome::ExecPending
        | ControlOutcome::ExecRunning
        | ControlOutcome::ExecComplete { .. }
        | ControlOutcome::UnknownExecCapability
        | ControlOutcome::ArchiveAccepted { .. }
        | ControlOutcome::ArchiveReadAccepted { .. }
        | ControlOutcome::ArchiveMetadata { .. }
        | ControlOutcome::ArchiveChunk { .. }
        | ControlOutcome::ArchiveWriteReady
        | ControlOutcome::ArchiveComplete
        | ControlOutcome::ArchiveError { .. } => bail!(
            "container {} returned an invalid status outcome for a signal request",
            container::short_id(id)
        ),
    }
}

fn has_exact_terminal_receipt(
    id: &str,
    expected: Option<&CarrierControlState>,
    allow_missing: bool,
) -> anyhow::Result<bool> {
    match ContainerState::load(id) {
        Ok(state) => Ok(state.status == ContainerStatus::Exited
            && expected.is_none_or(|control| state.terminal_control.as_ref() == Some(control))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && allow_missing => {
            Ok(container::terminal_receipt(id)?
                .is_some_and(|receipt| expected.is_none_or(|control| receipt.control == *control)))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Wait for the exact carrier to publish terminal state. Each live observation
/// is authenticated against the same nonce and logical init TaskKey. A replaced
/// incarnation is an error, not success; disappearance is success only when the
/// carrier's auto-remove policy removed the registry entry.
fn wait_for_terminal_receipt(
    id: &str,
    expected: &CarrierControlState,
    allow_missing: bool,
    timeout: std::time::Duration,
) -> anyhow::Result<bool> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let state = match ContainerState::load(id) {
            Ok(state) => state,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && allow_missing => {
                return has_exact_terminal_receipt(id, Some(expected), true);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => bail!(
                "container {} registry disappeared without a terminal receipt",
                container::short_id(id)
            ),
            Err(error) => return Err(error.into()),
        };
        match state.status {
            ContainerStatus::Exited => {
                if state.terminal_control.as_ref() == Some(expected) {
                    return Ok(true);
                }
                bail!(
                    "container {} terminal receipt belongs to a different carrier incarnation",
                    container::short_id(id)
                );
            }
            ContainerStatus::Created => bail!(
                "container {} was relaunched while awaiting terminal state",
                container::short_id(id)
            ),
            ContainerStatus::Running => {}
        }
        if state.control.as_ref() != Some(expected) {
            bail!(
                "container {} carrier incarnation changed while awaiting terminal state",
                container::short_id(id)
            );
        }
        match carrick_kernel::kernel::control::send(id, expected, ControlOperation::Status) {
            Ok(ControlOutcome::Alive) => {}
            Ok(ControlOutcome::NotRunning) | Ok(ControlOutcome::TearingDown) => {
                // The kernel task has stopped (or the carrier is between
                // admission stop and its receipt); require its carrier to
                // persist the authoritative terminal receipt before reporting
                // success.
            }
            Ok(ControlOutcome::StaleIncarnation) => bail!(
                "container {} carrier incarnation changed while awaiting terminal state",
                container::short_id(id)
            ),
            Ok(ControlOutcome::StaleTask) => bail!(
                "container {} logical init identity changed while awaiting terminal state",
                container::short_id(id)
            ),
            Ok(other) => bail!(
                "container {} returned invalid status outcome {other:?}",
                container::short_id(id)
            ),
            Err(error) => {
                // Terminal persistence precedes endpoint shutdown. Re-read once
                // to admit that race, otherwise fail closed on a live entry.
                match ContainerState::load(id) {
                    Ok(current)
                        if current.status == ContainerStatus::Exited
                            && current.terminal_control.as_ref() == Some(expected) =>
                    {
                        return Ok(true);
                    }
                    Err(load_error)
                        if load_error.kind() == std::io::ErrorKind::NotFound && allow_missing =>
                    {
                        return has_exact_terminal_receipt(id, Some(expected), true);
                    }
                    Err(load_error) if load_error.kind() == std::io::ErrorKind::NotFound => {
                        bail!(
                            "container {} registry disappeared without a terminal receipt",
                            container::short_id(id)
                        );
                    }
                    Ok(_) => return Err(error.into()),
                    Err(load_error) => return Err(load_error.into()),
                }
            }
        }
        if std::time::Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(
            CONTROL_POLL_INTERVAL
                .min(deadline.saturating_duration_since(std::time::Instant::now())),
        );
    }
}

/// Parse a signal name (`TERM`, `SIGTERM`, `9`, `KILL`, …) to its Linux ABI
/// signal number. The value is persisted as OCI stop policy and is delivered to
/// a logical kernel task, so it must never depend on Darwin's numbering.
pub(crate) fn parse_signal(s: &str) -> Option<i32> {
    let t = s.trim();
    if let Ok(n) = t.parse::<i32>() {
        return (n > 0 && n <= 64).then_some(n);
    }
    let name = t.strip_prefix("SIG").unwrap_or(t).to_ascii_uppercase();
    let n = match name.as_str() {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "TRAP" => 5,
        "ABRT" | "IOT" => 6,
        "BUS" => 7,
        "FPE" => 8,
        "KILL" => 9,
        "USR1" => 10,
        "SEGV" => 11,
        "USR2" => 12,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        "STKFLT" => 16,
        "CHLD" | "CLD" => 17,
        "CONT" => 18,
        "STOP" => 19,
        "TSTP" => 20,
        "TTIN" => 21,
        "TTOU" => 22,
        "URG" => 23,
        "XCPU" => 24,
        "XFSZ" => 25,
        "VTALRM" => 26,
        "PROF" => 27,
        "WINCH" => 28,
        "IO" | "POLL" => 29,
        "PWR" => 30,
        "SYS" | "UNUSED" => 31,
        _ => return None,
    };
    Some(n)
}

/// Resolve a container's effective Linux stop signum from the `--stop-signal`
/// flag and the image's OCI `STOPSIGNAL`: an explicit flag wins; else the image
/// value; else `None` (stop falls back to `SIGTERM`). An invalid *explicit*
/// flag is a hard error (docker rejects it at run time); an unparseable *image*
/// value is ignored with a warning rather than failing the run.
pub(crate) fn resolve_stop_signal(
    flag: Option<&str>,
    image_stop_signal: Option<&str>,
) -> anyhow::Result<Option<i32>> {
    if let Some(f) = flag {
        let n = parse_signal(f).with_context(|| format!("invalid stop signal: {f}"))?;
        return Ok(Some(n));
    }
    if let Some(img) = image_stop_signal {
        match parse_signal(img) {
            Some(n) => return Ok(Some(n)),
            None => eprintln!("carrick: ignoring unrecognized image STOPSIGNAL {img:?}"),
        }
    }
    Ok(None)
}

/// The graceful-stop window in seconds: an explicit `stop -t` flag wins, then
/// the container's configured `--stop-timeout`, else docker's 10s default.
/// `Some(0)` (immediate SIGKILL) is honored — only an *absent* value defaults.
pub(crate) fn stop_grace_secs(flag: Option<u64>, config_timeout: Option<u64>) -> u64 {
    flag.or(config_timeout).unwrap_or(10)
}

#[derive(Debug)]
pub(crate) struct ExecArgs<'a> {
    pub(crate) store: carrick_image::ImageStore,
    pub(crate) spec: &'a str,
    pub(crate) command: Vec<String>,
    pub(crate) interactive: bool,
    pub(crate) tty: bool,
    pub(crate) user: Option<String>,
    pub(crate) workdir: Option<String>,
    pub(crate) env: Vec<String>,
}

/// `carrick exec [-u] [-w] [-e] <container> <cmd>...` — admit a fresh logical
/// process into the running container's authenticated carrier and capture its
/// result. Interactive and TTY transport remain explicitly unavailable.
pub(crate) fn exec(args: ExecArgs<'_>) -> anyhow::Result<()> {
    let ExecArgs {
        store: _store,
        spec,
        command,
        interactive,
        tty,
        user,
        workdir,
        env,
    } = args;
    if interactive || tty {
        bail!(
            "interactive/TTY exec is unavailable until carrier-control stdin and TTY framing is implemented"
        );
    }
    let id = container::resolve(spec).map_err(anyhow::Error::msg)?;
    let state = ContainerState::load(&id)?;
    if state.status != ContainerStatus::Running {
        bail!("container {} is not running", container::short_id(&id));
    }
    let request = build_control_exec_request(&state, command, user, workdir, env)?;
    let result = run_control_exec_capture(&id, &state, request)?;
    emit_exec_result(&result)?;
    std::process::exit(result.exit_code);
}

pub(crate) fn run_control_exec_capture(
    id: &str,
    state: &ContainerState,
    request: carrick_kernel::kernel::control::ExecRequest,
) -> anyhow::Result<carrick_kernel::kernel::control::ExecResult> {
    use carrick_kernel::kernel::control::{ControlOperation, ControlOutcome};

    let control = state.control.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "container {} has no authenticated carrier control endpoint",
            container::short_id(id)
        )
    })?;
    let capability = match carrick_kernel::kernel::control::send(
        id,
        control,
        ControlOperation::Exec { request },
    )? {
        ControlOutcome::ExecAccepted { capability } => capability,
        ControlOutcome::InvalidExec => bail!("logical exec request was invalid"),
        ControlOutcome::ExecUnavailable => bail!("logical exec admission is unavailable"),
        ControlOutcome::ExecRejected => bail!("logical exec admission was rejected"),
        ControlOutcome::NotRunning => {
            bail!("container {} is not running", container::short_id(id))
        }
        ControlOutcome::StaleIncarnation | ControlOutcome::StaleTask => {
            bail!(
                "container {} carrier identity changed",
                container::short_id(id)
            )
        }
        other => bail!("carrier returned invalid exec admission outcome {other:?}"),
    };
    loop {
        match carrick_kernel::kernel::control::send(
            id,
            control,
            ControlOperation::ExecWait { capability },
        )? {
            ControlOutcome::ExecComplete { result } => return Ok(result),
            ControlOutcome::ExecPending | ControlOutcome::ExecRunning => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            ControlOutcome::UnknownExecCapability => {
                bail!("logical exec capability is unknown or already consumed")
            }
            ControlOutcome::StaleIncarnation | ControlOutcome::StaleTask => {
                bail!(
                    "container {} carrier identity changed",
                    container::short_id(id)
                )
            }
            other => bail!("carrier returned invalid exec wait outcome {other:?}"),
        }
    }
}

pub(crate) fn build_control_exec_request(
    state: &ContainerState,
    command: Vec<String>,
    user: Option<String>,
    workdir: Option<String>,
    env: Vec<String>,
) -> anyhow::Result<carrick_kernel::kernel::control::ExecRequest> {
    let exec_env = env
        .into_iter()
        .map(|entry| {
            let (key, value) = entry
                .split_once('=')
                .ok_or_else(|| anyhow::anyhow!("exec environment must be KEY=VALUE: {entry}"))?;
            Ok(carrick_kernel::kernel::control::ExecEnvVar {
                key: key.to_owned(),
                value: value.to_owned(),
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let effective_user = user.or_else(|| state.config.user.clone());
    let exec_user = match effective_user.as_deref() {
        None | Some("") => Some(carrick_kernel::kernel::control::ExecUser {
            uid: 0,
            gid: 0,
            supplementary_gids: Vec::new(),
        }),
        Some(spec) => Some(parse_exec_numeric_user(spec)?),
    };
    Ok(carrick_kernel::kernel::control::ExecRequest {
        argv: command,
        env: exec_env,
        workdir: workdir.or_else(|| state.config.workdir.clone()),
        user: exec_user,
        tty: false,
        attach: carrick_kernel::kernel::control::ExecAttach::Capture,
    })
}

fn parse_exec_numeric_user(
    spec: &str,
) -> anyhow::Result<carrick_kernel::kernel::control::ExecUser> {
    let (uid, gid) = match spec.split_once(':') {
        Some((uid, gid)) => (
            uid.parse::<u32>()
                .with_context(|| format!("exec user must be numeric uid[:gid]: {spec}"))?,
            gid.parse::<u32>()
                .with_context(|| format!("exec user must be numeric uid[:gid]: {spec}"))?,
        ),
        None => (
            spec.parse::<u32>()
                .with_context(|| format!("exec user must be numeric uid[:gid]: {spec}"))?,
            0,
        ),
    };
    Ok(carrick_kernel::kernel::control::ExecUser {
        uid,
        gid,
        supplementary_gids: Vec::new(),
    })
}

fn emit_exec_result(result: &carrick_kernel::kernel::control::ExecResult) -> anyhow::Result<()> {
    use std::io::Write as _;

    std::io::stdout().write_all(&result.stdout)?;
    std::io::stdout().flush()?;
    std::io::stderr().write_all(&result.stderr)?;
    std::io::stderr().flush()?;
    if result.output_truncated {
        eprintln!("carrick: exec output was truncated by the carrier-control capture bound");
    }
    Ok(())
}

/// `carrick wait <container>...` — block until each container stops, then print
/// its exit code (like `docker wait`). An already-exited container returns
/// immediately; a `--rm` container that was already removed reports 0. If the
/// sole carrier died before it could write an exact terminal receipt, persist
/// and report the fail-closed unknown status 255 rather than fabricating 0.
pub(crate) fn wait(containers: &[String]) -> anyhow::Result<()> {
    for_each_container(
        containers,
        "one or more containers failed to wait",
        wait_one,
    )
}

fn wait_one(spec: &str) -> anyhow::Result<i32> {
    let id = container::resolve(spec).map_err(anyhow::Error::msg)?;
    loop {
        let _lifecycle_lock = container::lock_lifecycle(&id)?;
        let Ok(mut state) = ContainerState::load(&id) else {
            // Gone (e.g. a `--rm` container removed on exit): nothing to wait on.
            return Ok(0);
        };
        if container::reconcile_terminal_state(&mut state) == ContainerStatus::Exited {
            return Ok(state
                .exit_code
                .unwrap_or(container::UNKNOWN_CARRIER_EXIT_CODE));
        }
        drop(_lifecycle_lock);
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// `carrick inspect <container>... [-f FORMAT]` — render the persisted container
/// state, docker-shaped. Without `--format`, prints a JSON array; with it,
/// renders the Go-template-style expression per container (one line each).
pub(crate) fn inspect(format: Option<&str>, containers: &[String]) -> anyhow::Result<()> {
    let mut objs = Vec::new();
    let mut had_err = false;
    for spec in containers {
        let loaded = container::resolve(spec)
            .map_err(anyhow::Error::msg)
            .and_then(|id| ContainerState::load(&id).map_err(Into::into));
        match loaded {
            Ok(state) => {
                let status = container::reconciled_status(&state);
                objs.push(container_to_json(&state, status));
            }
            Err(e) => {
                eprintln!("Error: {e}");
                had_err = true;
            }
        }
    }
    match format {
        Some(fmt) => {
            for obj in &objs {
                println!("{}", render_format(fmt, obj));
            }
        }
        None => {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::Value::Array(objs))?
            );
        }
    }
    if had_err {
        bail!("one or more containers not found");
    }
    Ok(())
}

/// Build the docker-shaped inspect object for a container. A subset of docker's
/// schema covering the commonly-scripted fields (`.Id`, `.Name`, `.Image`,
/// `.State.{Status,Running,Pid,ExitCode}`, `.Path`, `.Args`, `.Config.Cmd`).
pub(crate) fn container_to_json(c: &ContainerState, status: ContainerStatus) -> serde_json::Value {
    let running = status == ContainerStatus::Running;
    let status_str = match status {
        ContainerStatus::Created => "created",
        ContainerStatus::Running => "running",
        ContainerStatus::Exited => "exited",
    };
    let (path, args) = c
        .command
        .split_first()
        .map(|(p, a)| (p.clone(), a.to_vec()))
        .unwrap_or_default();
    ::serde_json::json!({
        "Id": c.id,
        "Name": format!("/{}", c.name.as_deref().unwrap_or("")),
        "Image": c.image,
        "Created": chrono::DateTime::from_timestamp(c.created_secs as i64, 0)
            .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
            .unwrap_or_default(),
        "Path": path,
        "Args": args,
        "State": {
            "Status": status_str,
            "Running": running,
            "Pid": if running { c.init_pid } else { 0 },
            "ExitCode": c.exit_code.unwrap_or(0),
        },
        "Config": {
            "Cmd": c.command,
            "Env": c.config.env,
            "WorkingDir": c.config.workdir,
            "User": c.config.user,
            "Labels": c.labels,
        },
        "HostConfig": {
            "NetworkMode": docker_network_mode(c),
            "PortBindings": docker_port_map(c),
            "ExtraHosts": c.config.extra_hosts.clone(),
            "Dns": c.config.dns_servers.clone(),
            "DnsSearch": c.config.dns_search.clone(),
            "DnsOptions": c.config.dns_options.clone(),
            "VolumesFrom": c.config.volumes_from.clone(),
        },
        "NetworkSettings": {
            "Networks": docker_networks(c),
            "Ports": docker_port_map(c),
        },
        "Mounts": docker_mounts(c),
    })
}

fn docker_network_mode(c: &ContainerState) -> String {
    if let Some(target) = c.config.network_container.as_deref() {
        return format!("container:{target}");
    }
    if let Some(mode) = c.config.api_network_mode.as_deref() {
        return mode.to_string();
    }
    c.config
        .network_attachments
        .first()
        .map(|attachment| attachment.name.clone())
        .unwrap_or_else(|| match c.config.network {
            carrick_spec::NetworkMode::Bridge => "bridge".to_string(),
            carrick_spec::NetworkMode::Host => "host".to_string(),
            carrick_spec::NetworkMode::None => "none".to_string(),
        })
}

fn docker_networks(c: &ContainerState) -> serde_json::Value {
    let mut networks = serde_json::Map::new();
    if c.config.network_container.is_some() {
        return serde_json::Value::Object(networks);
    }
    if has_no_effective_network_endpoint(c) {
        return serde_json::Value::Object(networks);
    }
    if !c.config.network_attachments.is_empty() {
        for attachment in &c.config.network_attachments {
            networks.insert(
                attachment.name.clone(),
                docker_endpoint(c, &attachment.name, DockerEndpointView::from(attachment)),
            );
        }
    } else if c.config.network == carrick_spec::NetworkMode::Bridge {
        networks.insert(
            "bridge".to_string(),
            docker_endpoint(
                c,
                "bridge",
                DockerEndpointView::with_aliases(c.config.network_aliases.clone()),
            ),
        );
    } else if c.config.network == carrick_spec::NetworkMode::None {
        networks.insert(
            "none".to_string(),
            docker_endpoint(c, "none", DockerEndpointView::default()),
        );
    } else if c.config.network == carrick_spec::NetworkMode::Host {
        networks.insert(
            "host".to_string(),
            docker_endpoint(c, "host", DockerEndpointView::default()),
        );
    }
    serde_json::Value::Object(networks)
}

fn has_no_effective_network_endpoint(c: &ContainerState) -> bool {
    c.config.network == carrick_spec::NetworkMode::None
        && c.config.network_attachments.is_empty()
        && c.config
            .api_network_mode
            .as_deref()
            .is_some_and(|mode| mode != "none")
}

#[derive(Default)]
struct DockerEndpointView {
    aliases: Option<Vec<String>>,
    links: Option<Vec<String>>,
    mac_address: Option<String>,
    gw_priority: i64,
    ipv4_address: Option<String>,
    ipv6_address: Option<String>,
    link_local_ips: Vec<String>,
    driver_opts: std::collections::HashMap<String, String>,
}

impl DockerEndpointView {
    fn with_aliases(aliases: Vec<String>) -> Self {
        Self {
            aliases: Some(aliases),
            ..Self::default()
        }
    }
}

impl From<&carrick_kernel::container::NetworkAttachment> for DockerEndpointView {
    fn from(attachment: &carrick_kernel::container::NetworkAttachment) -> Self {
        Self {
            aliases: Some(attachment.aliases.clone()),
            links: Some(attachment.links.clone()),
            mac_address: attachment.mac_address.clone(),
            gw_priority: attachment.gw_priority,
            ipv4_address: attachment.ipv4_address.clone(),
            ipv6_address: attachment.ipv6_address.clone(),
            link_local_ips: attachment.link_local_ips.clone(),
            driver_opts: attachment.driver_opts.clone(),
        }
    }
}

fn docker_endpoint(
    c: &ContainerState,
    network_name: &str,
    endpoint: DockerEndpointView,
) -> serde_json::Value {
    let dns_names = docker_endpoint_dns_names(c, network_name, endpoint.aliases.as_deref());
    let aliases = endpoint.aliases.clone().unwrap_or_default();
    let ip_address = crate::serve::resources::endpoint_ipv4_address(
        c,
        endpoint.ipv4_address.as_deref(),
        &aliases,
    );
    let has_ipv4 = !ip_address.is_empty();
    let ipam_config = docker_endpoint_ipam_config(
        endpoint.ipv4_address.as_deref(),
        endpoint.ipv6_address.as_deref(),
        &endpoint.link_local_ips,
    );
    serde_json::json!({
        "IPAMConfig": ipam_config,
        "Links": endpoint.links,
        "Aliases": endpoint.aliases,
        "DriverOpts": (!endpoint.driver_opts.is_empty()).then_some(endpoint.driver_opts),
        "GwPriority": endpoint.gw_priority,
        "NetworkID": crate::serve::resources::network_id(network_name).unwrap_or_default(),
        "EndpointID": crate::serve::resources::endpoint_id(&c.id, network_name),
        "Gateway": if has_ipv4 { "172.31.0.1" } else { "" },
        "IPAddress": ip_address,
        "MacAddress": endpoint.mac_address.unwrap_or_default(),
        "IPPrefixLen": if has_ipv4 { 16 } else { 0 },
        "IPv6Gateway": "",
        "GlobalIPv6Address": "",
        "GlobalIPv6PrefixLen": 0,
        "DNSNames": dns_names,
    })
}

fn docker_endpoint_ipam_config(
    ipv4_address: Option<&str>,
    ipv6_address: Option<&str>,
    link_local_ips: &[String],
) -> Option<serde_json::Value> {
    if ipv4_address.is_none() && ipv6_address.is_none() && link_local_ips.is_empty() {
        return None;
    }
    let mut ipam = serde_json::Map::new();
    if let Some(ipv4) = ipv4_address {
        ipam.insert("IPv4Address".to_string(), serde_json::json!(ipv4));
    }
    if let Some(ipv6) = ipv6_address {
        ipam.insert("IPv6Address".to_string(), serde_json::json!(ipv6));
    }
    if !link_local_ips.is_empty() {
        ipam.insert(
            "LinkLocalIPs".to_string(),
            serde_json::json!(link_local_ips),
        );
    }
    Some(serde_json::Value::Object(ipam))
}

fn docker_endpoint_dns_names(
    c: &ContainerState,
    network_name: &str,
    aliases: Option<&[String]>,
) -> Option<Vec<String>> {
    if matches!(network_name, "bridge" | "host" | "none") {
        return None;
    }
    let mut names = Vec::new();
    if let Some(name) = c.name.as_deref().filter(|name| !name.is_empty()) {
        names.push(name.to_string());
    }
    if let Some(aliases) = aliases {
        for alias in aliases {
            if !alias.is_empty() && !names.contains(alias) {
                names.push(alias.clone());
            }
        }
    }
    let short_id = c.id[..12].to_string();
    if !names.contains(&short_id) {
        names.push(short_id);
    }
    Some(names)
}

fn docker_port_map(c: &ContainerState) -> serde_json::Value {
    let mut ports = serde_json::Map::new();
    if matches!(
        c.config.network,
        carrick_spec::NetworkMode::Host | carrick_spec::NetworkMode::None
    ) {
        return serde_json::Value::Object(ports);
    }
    for mapping in &c.config.published_ports {
        let key = format!(
            "{}/{}",
            mapping.container_port,
            docker_port_protocol(mapping.protocol)
        );
        let binding = serde_json::json!({
            "HostIp": mapping.host_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            "HostPort": mapping.host_port.map(|port| port.to_string()).unwrap_or_default(),
        });
        if let Some(array) = ports
            .entry(key)
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
        {
            array.push(binding);
        }
    }
    serde_json::Value::Object(ports)
}

fn docker_port_protocol(protocol: carrick_spec::PortProtocol) -> &'static str {
    match protocol {
        carrick_spec::PortProtocol::Tcp => "tcp",
        carrick_spec::PortProtocol::Udp => "udp",
    }
}

fn docker_mounts(c: &ContainerState) -> Vec<serde_json::Value> {
    c.config
        .mounts
        .iter()
        .map(|mount| {
            let source = mount.source.as_str();
            let volume_name = docker_volume_name_for_mount_source(source);
            let mount_type = if volume_name.is_some() {
                "volume"
            } else {
                "bind"
            };
            serde_json::json!({
                "Type": mount_type,
                "Name": volume_name,
                "Source": source,
                "Destination": mount.target.as_str(),
                "Driver": if mount_type == "volume" { "local" } else { "" },
                "Mode": if mount.readonly { "ro" } else { "rw" },
                "RW": !mount.readonly,
            })
        })
        .collect()
}

fn docker_volume_name_for_mount_source(source: &str) -> Option<String> {
    let parts: Vec<String> = std::path::Path::new(source)
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    parts.windows(4).rev().find_map(|window| {
        if window[0] == "docker-api" && window[1] == "volumes" && window[3] == "_data" {
            Some(window[2].clone())
        } else {
            None
        }
    })
}

/// Render a docker `--format` expression against `value`: literal text is kept,
/// `{{ .Path.To.Field }}` is replaced by the JSON value at that dotted path
/// (`<no value>` if absent), and `{{json .}}` dumps the whole object. A minimal
/// subset of Go's text/template — enough for the common `-f '{{.State.X}}'`.
fn render_format(fmt: &str, value: &serde_json::Value) -> String {
    let mut out = String::new();
    let mut rest = fmt;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str("{{");
            rest = after;
            continue;
        };
        let expr = after[..end].trim();
        rest = &after[end + 2..];
        if expr == "json ." || expr == "json." {
            out.push_str(&serde_json::to_string(value).unwrap_or_default());
        } else if let Some(path) = expr.strip_prefix('.') {
            match lookup_path(value, path) {
                Some(s) => out.push_str(&s),
                None => out.push_str("<no value>"),
            }
        }
        // Other expressions are unsupported and render to nothing.
    }
    out.push_str(rest);
    out
}

/// Follow a dotted `A.B.C` path into a JSON value, returning the leaf rendered
/// as a plain string (`None` if any segment is missing). An empty path is the
/// value itself.
fn lookup_path(value: &serde_json::Value, path: &str) -> Option<String> {
    let mut cur = value;
    if !path.is_empty() {
        for key in path.split('.') {
            cur = cur.get(key)?;
        }
    }
    Some(match cur {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    })
}

/// `carrick logs <container> [-f] [--tail N]` — replay (and optionally follow)
/// the captured stdout/stderr of a container. Detached runs redirect the
/// guest's inherited stdio to `output.log` (see [`redirect_detached_stdio`]);
/// this reads it back, mirroring `docker logs`.
pub(crate) fn logs(spec: &str, follow: bool, tail: Option<usize>) -> anyhow::Result<()> {
    let id = container::resolve(spec).map_err(anyhow::Error::msg)?;
    // `id` is a real registered id (resolve only returns existing ids), and
    // log_path runs it through the is_safe_id guard (container_dir_checked), so
    // `path` is under the registry root by construction — not traversable.
    let path = container::log_path(&id)?;

    // Dump what's already on disk (the last `tail` lines, or everything).
    let data = std::fs::read(&path).unwrap_or_default(); // nosemgrep
    let mut out = std::io::stdout();
    out.write_all(select_tail(&data, tail))?;
    out.flush()?;

    if !follow {
        return Ok(());
    }

    // `-f`/--follow: stream appended bytes until the container's init exits,
    // then drain whatever was written after the last poll. Best-effort polling
    // (no inotify on macOS); 100ms cadence matches `stop`'s grace ticks.
    let mut offset = data.len() as u64;
    let state = ContainerState::load(&id).ok();
    loop {
        offset = emit_appended(&path, offset, &mut out)?;
        let alive = state.as_ref().is_some_and(|s| s.init_alive());
        if !alive {
            // Final drain: catch bytes written between the last read and exit.
            emit_appended(&path, offset, &mut out)?;
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Write any bytes in `path` past `offset` to `out`; return the new offset.
fn emit_appended(path: &std::path::Path, offset: u64, out: &mut impl Write) -> anyhow::Result<u64> {
    use std::io::{Read, Seek};
    // `path` is the registry log_path built from an allowlisted id (see `logs`);
    // it is under the registry root by construction, not user-traversable.
    let opened = std::fs::File::open(path); // nosemgrep
    let Ok(mut f) = opened else {
        return Ok(offset);
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(offset);
    if len <= offset {
        return Ok(offset);
    }
    f.seek(std::io::SeekFrom::Start(offset))?;
    let mut buf = Vec::with_capacity((len - offset) as usize);
    f.read_to_end(&mut buf)?;
    out.write_all(&buf)?;
    out.flush()?;
    Ok(len)
}

/// Return the suffix of `data` covering its last `tail` newline-delimited lines
/// (`None` ⇒ all of it, `Some(0)` ⇒ empty). A final line without a trailing
/// newline still counts. Mirrors `docker logs --tail N`.
pub(crate) fn select_tail(data: &[u8], tail: Option<usize>) -> &[u8] {
    let Some(n) = tail else {
        return data;
    };
    if n == 0 {
        return &data[data.len()..];
    }
    // Ignore a single trailing newline so it doesn't introduce a phantom empty
    // last line when counting boundaries from the end.
    let search_end = if data.last() == Some(&b'\n') {
        data.len() - 1
    } else {
        data.len()
    };
    let mut count = 0;
    let mut i = search_end;
    while i > 0 {
        i -= 1;
        if data[i] == b'\n' {
            count += 1;
            if count == n {
                return &data[i + 1..];
            }
        }
    }
    // Fewer than `n` lines present → return everything.
    data
}

#[cfg(test)]
mod tests {
    use super::{
        CARRIER_LAUNCH_GRANT_FD, ContainerState, ContainerStatus, InitialContainerMetadata,
        RunConfig, StopSignalAbi, apply_initial_metadata, bridge_network_attachments,
        build_control_exec_request, build_created_state, carrier_entry_argv,
        configured_stop_signal, exact_clean_terminal_receipt_for_child, launch_grant_pipe,
        new_container_id, parse_exec_numeric_user, parse_signal, ps_row_json,
        published_control_for_child, rebuild_request_from_state, render_format, reset_for_relaunch,
        resolve_stop_signal, select_tail, stop_grace_secs, validate_published_port_availability,
    };

    fn sample_state() -> ContainerState {
        ContainerState {
            id: "a".repeat(64),
            name: Some("c".into()),
            image: "ubuntu:24.04".into(),
            command: vec!["echo".into(), "hi".into()],
            status: ContainerStatus::Exited,
            supervisor_pid: 5,
            init_pid: 6,
            created_secs: 1,
            exit_code: Some(3),
            auto_remove: false,
            api_auto_remove: false,
            labels: std::collections::HashMap::new(),
            control: None,
            terminal_control: None,
            launch_ticket: None,
            config: RunConfig {
                arm_ring_first: carrick_spec::ArmRingFirst::Strict,
                cap_add: Vec::new(),
                platform: Some("linux/arm64".into()),
                env: vec!["A=1".into()],
                workdir: Some("/w".into()),
                user: Some("1000".into()),
                hostname: None,
                exec_backend: carrick_spec::ExecBackendRequest::HvPatch,
                vcpu: carrick_spec::VcpuBackendRequest::Auto,
                pid: carrick_spec::PidMode::Private,
                network: carrick_spec::NetworkMode::Host,
                api_network_mode: Some("host".into()),
                network_aliases: vec!["api".into()],
                network_attachments: Vec::new(),
                network_container: None,
                extra_hosts: Vec::new(),
                dns_servers: Vec::new(),
                dns_search: Vec::new(),
                dns_options: Vec::new(),
                volumes_from: Vec::new(),
                published_ports: Vec::new(),
                scratch_path: Some("/s".into()),
                entrypoint: Some(vec!["/bin/sh".into(), "-c".into()]),
                mounts: vec![carrick_spec::Mount {
                    source: "/h".into(),
                    target: "/g".into(),
                    readonly: true,
                }],
                fs: Some(carrick_spec::FsBackendKind::Host),
                tty: true,
                interactive: false,
                max_traps: 4242,
                stop_signal: Some(libc::SIGQUIT),
                stop_signal_abi: StopSignalAbi::Linux,
                stop_timeout: Some(15),
                security_opts: vec!["seccomp=unconfined".into()],
            },
        }
    }

    #[test]
    fn control_exec_request_uses_numeric_user_workdir_and_only_exec_env_overrides() {
        let state = sample_state();
        let request = build_control_exec_request(
            &state,
            vec!["echo".to_owned(), "ok".to_owned()],
            Some("42:43".to_owned()),
            Some("/tmp".to_owned()),
            vec!["A=exec".to_owned(), "B=2".to_owned()],
        )
        .expect("control exec request");

        assert_eq!(request.argv, ["echo", "ok"]);
        assert_eq!(request.workdir.as_deref(), Some("/tmp"));
        assert_eq!(
            request.user.as_ref().map(|user| (user.uid, user.gid)),
            Some((42, 43))
        );
        assert_eq!(
            request
                .env
                .iter()
                .map(|entry| (entry.key.as_str(), entry.value.as_str()))
                .collect::<Vec<_>>(),
            [("A", "exec"), ("B", "2")],
            "the carrier merges overrides over its authoritative current full environment",
        );
        assert!(!request.tty);
        assert_eq!(
            request.attach,
            carrick_kernel::kernel::control::ExecAttach::Capture,
        );
        let defaults =
            build_control_exec_request(&state, vec!["true".to_owned()], None, None, Vec::new())
                .expect("persisted exec defaults");
        assert_eq!(defaults.workdir.as_deref(), Some("/w"));
        assert_eq!(
            defaults.user.as_ref().map(|user| (user.uid, user.gid)),
            Some((1_000, 0)),
        );
    }

    #[test]
    fn control_exec_rejects_named_users_and_malformed_env() {
        assert!(parse_exec_numeric_user("nobody").is_err());
        assert!(
            build_control_exec_request(
                &sample_state(),
                vec!["true".to_owned()],
                None,
                None,
                vec!["MISSING_EQUALS".to_owned()],
            )
            .is_err()
        );
    }

    #[test]
    fn detached_readiness_requires_running_control_from_the_exact_child() {
        let mut state = sample_state();
        state.status = ContainerStatus::Created;
        state.control = Some(carrick_kernel::container::CarrierControlState {
            schema: carrick_kernel::kernel::control::CARRIER_CONTROL_STATE_SCHEMA.to_owned(),
            owner_nonce: carrick_kernel::kernel::control::ControlNonce::fresh().expect("nonce"),
            init: carrick_kernel::kernel::control::ControlTaskKey { pid: 1, serial: 1 },
        });
        assert!(published_control_for_child(&state, 6).is_none());
        state.status = ContainerStatus::Running;
        assert!(published_control_for_child(&state, 7).is_none());
        assert!(published_control_for_child(&state, 6).is_some());
        state.control = None;
        assert!(published_control_for_child(&state, 6).is_none());
    }

    #[test]
    fn detached_readiness_accepts_only_an_exact_clean_terminal_receipt() {
        let mut state = sample_state();
        state.exit_code = Some(0);
        let control = carrick_kernel::container::CarrierControlState {
            schema: carrick_kernel::kernel::control::CARRIER_CONTROL_STATE_SCHEMA.to_owned(),
            owner_nonce: carrick_kernel::kernel::control::ControlNonce::fresh().expect("nonce"),
            init: carrick_kernel::kernel::control::ControlTaskKey { pid: 1, serial: 7 },
        };
        state.terminal_control = Some(control.clone());
        let receipt = carrick_kernel::container::CarrierTerminalReceipt {
            control: control.clone(),
            exit_code: 0,
        };
        assert!(exact_clean_terminal_receipt_for_child(&state, 6, &receipt));

        let mut wrong_child = state.clone();
        wrong_child.init_pid = 9;
        assert!(!exact_clean_terminal_receipt_for_child(
            &wrong_child,
            6,
            &receipt
        ));
        let mut live_control = state.clone();
        live_control.control = Some(control.clone());
        assert!(!exact_clean_terminal_receipt_for_child(
            &live_control,
            6,
            &receipt
        ));
        let mut bare_exit = state.clone();
        bare_exit.terminal_control = None;
        assert!(!exact_clean_terminal_receipt_for_child(
            &bare_exit, 6, &receipt
        ));
        let mut nonzero = state.clone();
        nonzero.exit_code = Some(1);
        assert!(!exact_clean_terminal_receipt_for_child(
            &nonzero, 6, &receipt
        ));
        let mismatched = carrick_kernel::container::CarrierTerminalReceipt {
            control: carrick_kernel::container::CarrierControlState {
                owner_nonce: carrick_kernel::kernel::control::ControlNonce::fresh()
                    .expect("different nonce"),
                ..control
            },
            exit_code: 0,
        };
        assert!(!exact_clean_terminal_receipt_for_child(
            &state,
            6,
            &mismatched
        ));
    }

    #[test]
    fn carrier_entry_reexec_argv_preserves_store_and_exact_id() {
        let argv = carrier_entry_argv(
            std::path::Path::new("/opt/carrick/bin/carrick"),
            std::path::Path::new("/case-sensitive/store"),
            "container-17",
        )
        .expect("argv");
        let rendered = argv
            .iter()
            .map(|arg| arg.to_str().expect("utf8 fixture"))
            .collect::<Vec<_>>();
        assert_eq!(
            rendered,
            [
                "/opt/carrick/bin/carrick",
                "--store",
                "/case-sensitive/store",
                "__carrier-entry",
                "container-17",
                "198",
            ]
        );
    }

    #[test]
    fn concurrent_launch_grant_sources_are_cloexec_and_disjoint() {
        let first = launch_grant_pipe().expect("first grant pipe");
        let second = launch_grant_pipe().expect("second grant pipe");
        let fds = [first.0, first.1, second.0, second.1];
        let distinct = fds
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(distinct.len(), fds.len());
        assert!(!fds.contains(&CARRIER_LAUNCH_GRANT_FD));
        for fd in fds {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert_ne!(flags, -1);
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
            unsafe { libc::close(fd) };
        }
    }

    #[test]
    fn container_ids_are_unique_within_one_process_and_second() {
        assert_ne!(new_container_id(17), new_container_id(17));
    }

    #[test]
    fn initial_api_metadata_is_part_of_the_created_state() {
        let mut state = sample_state();
        let metadata = InitialContainerMetadata {
            hostname: Some("api-host".to_owned()),
            labels: std::collections::HashMap::from([("role".to_owned(), "test".to_owned())]),
            api_auto_remove: true,
            api_network_mode: Some("bridge-a".to_owned()),
            network_container: Some("peer-id".to_owned()),
            network_attachments: vec![carrick_kernel::container::NetworkAttachment {
                name: "bridge-a".to_owned(),
                aliases: vec!["alias-a".to_owned()],
                links: Vec::new(),
                mac_address: None,
                gw_priority: 0,
                ipv4_address: None,
                ipv6_address: None,
                link_local_ips: Vec::new(),
                driver_opts: std::collections::HashMap::new(),
            }],
        };
        apply_initial_metadata(&mut state, metadata);
        assert_eq!(state.config.hostname.as_deref(), Some("api-host"));
        assert_eq!(state.labels.get("role").map(String::as_str), Some("test"));
        assert!(state.api_auto_remove);
        assert_eq!(state.config.api_network_mode.as_deref(), Some("bridge-a"));
        assert_eq!(state.config.network_container.as_deref(), Some("peer-id"));
        assert_eq!(state.config.network_attachments[0].name, "bridge-a");
    }

    #[test]
    fn restart_preserves_explicit_and_snapshot_arm_ring_policy() {
        for (explicit, setting, expected) in [
            (
                Some(carrick_spec::ArmRingFirst::OptOut),
                "1",
                carrick_spec::ArmRingFirst::OptOut,
            ),
            (None, "0", carrick_spec::ArmRingFirst::OptOut),
            (
                Some(carrick_spec::ArmRingFirst::Strict),
                "0",
                carrick_spec::ArmRingFirst::Strict,
            ),
        ] {
            let mut launch = rebuild_request_from_state(&sample_state());
            launch.run.arm_ring_first = explicit;
            launch.run.host_env = Some(vec![("CARRICK_ARM_RING_FIRST".into(), setting.into())]);
            let state = build_created_state(&launch, "policy", None, 17, None);
            let encoded = serde_json::to_string(&state).expect("serialize state");
            let restored: ContainerState = serde_json::from_str(&encoded).expect("restore state");
            let rebuilt = rebuild_request_from_state(&restored);
            assert_eq!(rebuilt.run.arm_ring_first, Some(expected));
        }
    }

    #[test]
    fn rebuild_request_reproduces_run_inputs_split_not_merged() {
        let req = rebuild_request_from_state(&sample_state());
        assert_eq!(req.run.image_ref, "ubuntu:24.04");
        assert_eq!(req.run.platform.as_deref(), Some("linux/arm64"));
        // D1: persisted SPLIT — args is the cmd, entrypoint is the override; the
        // engine re-merges (storing the merged argv would double-apply the image
        // entrypoint).
        assert_eq!(req.run.args, vec!["echo".to_string(), "hi".to_string()]);
        assert_eq!(
            req.run.entrypoint_override,
            Some(vec!["/bin/sh".to_string(), "-c".to_string()])
        );
        assert_eq!(req.run.env_overrides, vec!["A=1".to_string()]);
        assert_eq!(req.run.workdir.as_deref(), Some("/w"));
        assert_eq!(req.run.user.as_deref(), Some("1000"));
        assert_eq!(req.run.mounts.len(), 1);
        assert_eq!(req.run.fs, Some(carrick_spec::FsBackendKind::Host));
        assert!(req.run.tty);
        assert_eq!(req.run.max_traps, 4242);
        assert_eq!(
            req.run.exec_backend,
            carrick_spec::ExecBackendRequest::HvPatch
        );
        assert_eq!(req.run.pid, carrick_spec::PidMode::Private);
        assert_eq!(req.run.network_aliases, vec!["api".to_string()]);
        assert!(!req.rm);
        // start/restart relaunch under the SAME launch-time syscall policy the
        // container was created with.
        assert_eq!(
            req.run.security_opts,
            vec!["seccomp=unconfined".to_string()]
        );
    }

    #[test]
    fn launch_request_keeps_lifecycle_fields_beside_the_engine_request() {
        let launch = rebuild_request_from_state(&sample_state());
        // Lifecycle inputs live on the CLI wrapper, not on the engine request.
        assert!(!launch.rm);
        assert!(!launch.interactive);
        assert_eq!(launch.stop_signal, None);
        assert_eq!(launch.stop_timeout, None);
        assert!(launch.volumes_from.is_empty());
        // The CLI always lowers docker-shaped output and its own environment.
        assert_eq!(launch.run.stdio, carrick_spec::StdioMode::Inherit);
        assert!(launch.run.host_env.is_some());
        // A relaunch always carries the persisted namespace id; no anon fallback.
        assert!(launch.run.network_namespace_id.is_some());
        assert_eq!(launch.run.bridge_namespace_id, None);

        let state = build_created_state(&launch, "container-id", None, 17, Some(libc::SIGQUIT));
        assert_eq!(state.auto_remove, launch.rm);
        assert_eq!(state.config.interactive, launch.interactive);
        assert_eq!(state.config.stop_timeout, launch.stop_timeout);
        assert_eq!(state.config.volumes_from, launch.volumes_from);
        assert_eq!(state.config.stop_signal, Some(libc::SIGQUIT));
    }

    #[test]
    fn create_and_relaunch_preserve_explicit_hvpatch_backend() {
        let mut req = rebuild_request_from_state(&sample_state());
        req.run.exec_backend = carrick_spec::ExecBackendRequest::HvPatch;

        let state = build_created_state(&req, "container-id", None, 17, None);
        assert_eq!(
            state.config.exec_backend,
            carrick_spec::ExecBackendRequest::HvPatch
        );

        let rebuilt = rebuild_request_from_state(&state);
        assert_eq!(
            rebuilt.run.exec_backend,
            carrick_spec::ExecBackendRequest::HvPatch
        );
    }

    #[test]
    fn rebuild_request_preserves_custom_bridge_network_identity() {
        let mut state = sample_state();
        state.config.network = carrick_spec::NetworkMode::Bridge;
        state.config.network_attachments = vec![carrick_kernel::container::NetworkAttachment {
            name: "compose_default".to_string(),
            aliases: vec!["api".to_string()],
            links: Vec::new(),
            mac_address: None,
            gw_priority: 0,
            ipv4_address: None,
            ipv6_address: None,
            link_local_ips: Vec::new(),
            driver_opts: std::collections::HashMap::new(),
        }];

        let req = rebuild_request_from_state(&state);
        let image = carrick_image::ResolvedImage {
            layers: vec![camino::Utf8PathBuf::from("/layer")],
            config: carrick_spec::ImageConfig {
                entrypoint: None,
                cmd: Some(vec!["/bin/true".to_string()]),
                env: Vec::new(),
                working_dir: None,
                user: None,
                exposed_ports: None,
                labels: None,
                stop_signal: None,
            },
        };
        let spec = carrick_engine::resolve_run_spec(req.run, image)
            .expect("resolve run spec")
            .spec;
        // The CLI's wrapper lowers docker-shaped streaming into the spec.
        assert_eq!(spec.process.stdio, carrick_spec::StdioMode::Inherit);

        assert_eq!(
            spec.network.namespace.mode,
            carrick_spec::NetworkMode::Bridge
        );
        assert_eq!(spec.network.namespace.bridge_id.as_str(), "compose_default");
        assert_eq!(spec.network.namespace.aliases, vec!["api".to_string()]);
    }

    #[test]
    fn rebuild_request_scopes_aliases_to_selected_custom_bridge_network() {
        let mut state = sample_state();
        state.config.network = carrick_spec::NetworkMode::Bridge;
        state.config.network_aliases = vec!["api".to_string(), "private-api".to_string()];
        state.config.network_attachments = vec![
            carrick_kernel::container::NetworkAttachment {
                name: "compose_default".to_string(),
                aliases: vec!["api".to_string()],
                links: Vec::new(),
                mac_address: None,
                gw_priority: 0,
                ipv4_address: None,
                ipv6_address: None,
                link_local_ips: Vec::new(),
                driver_opts: std::collections::HashMap::new(),
            },
            carrick_kernel::container::NetworkAttachment {
                name: "compose_private".to_string(),
                aliases: vec!["private-api".to_string()],
                links: Vec::new(),
                mac_address: None,
                gw_priority: 0,
                ipv4_address: None,
                ipv6_address: None,
                link_local_ips: Vec::new(),
                driver_opts: std::collections::HashMap::new(),
            },
        ];

        let req = rebuild_request_from_state(&state);

        assert_eq!(req.run.network_bridge.as_deref(), Some("compose_default"));
        assert_eq!(req.run.network_aliases, vec!["api".to_string()]);
    }

    #[test]
    fn rebuild_request_for_shared_network_uses_targets_current_mode() {
        let target_id = format!("target-{}", std::process::id());
        let sidecar_id = format!("sidecar-{}", std::process::id());
        let mut target = sample_state();
        target.id = target_id.clone();
        target.name = Some("target".to_string());
        target.config.network = carrick_spec::NetworkMode::None;
        target.config.api_network_mode = Some("none".to_string());
        target.config.network_aliases.clear();
        target.config.network_attachments.clear();
        target.create().expect("persist target");

        let mut sidecar = sample_state();
        sidecar.id = sidecar_id;
        sidecar.name = Some("sidecar".to_string());
        sidecar.config.network = carrick_spec::NetworkMode::Bridge;
        sidecar.config.api_network_mode = Some(format!("container:{target_id}"));
        sidecar.config.network_container = Some(target_id.clone());
        sidecar.config.network_attachments.clear();

        let req = rebuild_request_from_state(&sidecar);

        assert_eq!(req.run.network, carrick_spec::NetworkMode::None);
        assert_eq!(
            req.run.network_namespace_id.as_deref(),
            Some(target_id.as_str())
        );
        assert_eq!(
            req.run.network_container.as_deref(),
            Some(target_id.as_str())
        );
        assert_eq!(req.run.network_bridge, None);
        assert!(req.run.network_attachments.is_empty());
        assert_eq!(req.run.network_ipv4, None);
        assert!(req.run.network_aliases.is_empty());

        let _ = ContainerState::remove(&target_id);
    }

    #[test]
    fn rebuild_request_preserves_all_bridge_network_attachments() {
        let mut state = sample_state();
        state.name = Some("web".to_string());
        state.config.network = carrick_spec::NetworkMode::Bridge;
        state.config.network_attachments = vec![
            carrick_kernel::container::NetworkAttachment {
                name: "compose_backend".to_string(),
                aliases: vec!["web".to_string(), "api-backend".to_string()],
                links: Vec::new(),
                mac_address: None,
                gw_priority: 0,
                ipv4_address: Some("172.31.10.9".to_string()),
                ipv6_address: None,
                link_local_ips: Vec::new(),
                driver_opts: std::collections::HashMap::new(),
            },
            carrick_kernel::container::NetworkAttachment {
                name: "compose_frontend".to_string(),
                aliases: vec!["web".to_string(), "api-frontend".to_string()],
                links: Vec::new(),
                mac_address: None,
                gw_priority: 0,
                ipv4_address: Some("172.31.20.9".to_string()),
                ipv6_address: None,
                link_local_ips: Vec::new(),
                driver_opts: std::collections::HashMap::new(),
            },
        ];

        let req = rebuild_request_from_state(&state);
        assert_eq!(req.run.network_attachments.len(), 2);
        assert_eq!(
            req.run.network_attachments[0].bridge_id.as_str(),
            "compose_backend"
        );
        assert_eq!(
            req.run.network_attachments[0].aliases,
            vec!["web".to_string(), "api-backend".to_string()]
        );
        assert_eq!(
            req.run.network_attachments[0].ipv4.as_deref(),
            Some("172.31.10.9")
        );
        assert_eq!(
            req.run.network_attachments[1].bridge_id.as_str(),
            "compose_frontend"
        );
        assert_eq!(
            req.run.network_attachments[1].aliases,
            vec!["web".to_string(), "api-frontend".to_string()]
        );
        assert_eq!(
            req.run.network_attachments[1].ipv4.as_deref(),
            Some("172.31.20.9")
        );
    }

    #[test]
    fn bridge_network_attachments_pin_implicit_ips_to_source_container_name() {
        let mut config = sample_state().config;
        config.network = carrick_spec::NetworkMode::Bridge;
        config.network_attachments = vec![
            carrick_kernel::container::NetworkAttachment {
                name: "compose_backend".to_string(),
                aliases: vec!["web".to_string(), "app".to_string()],
                links: Vec::new(),
                mac_address: None,
                gw_priority: 0,
                ipv4_address: None,
                ipv6_address: None,
                link_local_ips: Vec::new(),
                driver_opts: std::collections::HashMap::new(),
            },
            carrick_kernel::container::NetworkAttachment {
                name: "compose_frontend".to_string(),
                aliases: vec!["web".to_string(), "api".to_string()],
                links: Vec::new(),
                mac_address: None,
                gw_priority: 0,
                ipv4_address: None,
                ipv6_address: None,
                link_local_ips: Vec::new(),
                driver_opts: std::collections::HashMap::new(),
            },
        ];

        let attachments = bridge_network_attachments(&config, Some("carricksmokemultinet-web-1"));
        let expected_ip = carrick_spec::NetworkNamespaceSpec::bridge_default(
            Some("carricksmokemultinet-web-1".to_string()),
            Vec::new(),
            Vec::new(),
        )
        .ipv4
        .to_string();

        assert_eq!(attachments.len(), 2);
        assert_eq!(attachments[0].ipv4.as_deref(), Some(expected_ip.as_str()));
        assert_eq!(attachments[1].ipv4.as_deref(), Some(expected_ip.as_str()));
    }

    #[test]
    fn reset_for_relaunch_clears_volatile_state() {
        let mut s = sample_state();
        reset_for_relaunch(&mut s);
        assert_eq!(s.status, ContainerStatus::Created);
        assert_eq!(s.exit_code, None); // D5: stale exit code MUST be cleared
        assert_eq!(s.init_pid, 0);
        assert_eq!(s.supervisor_pid, 0);
        // The overlay path is preserved (the relaunch reuses it).
        assert_eq!(s.config.scratch_path.as_deref(), Some("/s"));
        // The container's stop config survives a relaunch (docker keeps the
        // configured --stop-signal / --stop-timeout across `restart`/`start`).
        assert_eq!(s.config.stop_signal, Some(libc::SIGQUIT));
        assert_eq!(s.config.stop_timeout, Some(15));
    }

    #[test]
    fn start_preflight_rejects_occupied_tcp_published_port() {
        let occupied =
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("occupy port");
        let host_port = occupied.local_addr().expect("local addr").port();
        let mut config = sample_state().config;
        config.network = carrick_spec::NetworkMode::Bridge;
        config.published_ports = vec![carrick_spec::PortMapping {
            host_ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            host_port: Some(host_port),
            container_port: 8080,
            protocol: carrick_spec::PortProtocol::Tcp,
        }];

        let err = validate_published_port_availability(&config)
            .expect_err("occupied tcp port should fail preflight");

        assert_eq!(
            err.to_string(),
            format!("published TCP port 127.0.0.1:{host_port} is already in use")
        );
    }

    #[test]
    fn start_preflight_rejects_occupied_udp_published_port() {
        let occupied =
            std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("occupy port");
        let host_port = occupied.local_addr().expect("local addr").port();
        let mut config = sample_state().config;
        config.network = carrick_spec::NetworkMode::Bridge;
        config.published_ports = vec![carrick_spec::PortMapping {
            host_ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            host_port: Some(host_port),
            container_port: 5353,
            protocol: carrick_spec::PortProtocol::Udp,
        }];

        let err = validate_published_port_availability(&config)
            .expect_err("occupied udp port should fail preflight");

        assert_eq!(
            err.to_string(),
            format!("published UDP port 127.0.0.1:{host_port} is already in use")
        );
    }

    #[test]
    fn ps_row_json_renders_bridge_published_ports() {
        let mut s = sample_state();
        s.config.network = carrick_spec::NetworkMode::Bridge;
        s.config.published_ports = vec![
            carrick_spec::PortMapping {
                host_ip: Some("127.0.0.1".parse().expect("host ip")),
                host_port: Some(18080),
                container_port: 8080,
                protocol: carrick_spec::PortProtocol::Tcp,
            },
            carrick_spec::PortMapping {
                host_ip: None,
                host_port: Some(5353),
                container_port: 53,
                protocol: carrick_spec::PortProtocol::Udp,
            },
        ];

        let row = ps_row_json(&s, ContainerStatus::Running, false);

        assert_eq!(
            row.get("Ports").and_then(serde_json::Value::as_str),
            Some("127.0.0.1:18080->8080/tcp, 0.0.0.0:5353->53/udp")
        );
    }

    #[test]
    fn parse_signal_pins_linux_numbers_and_standard_names() {
        // Names are Linux ABI numbers even when the CLI runs on Darwin. These
        // are delivered to the logical kernel task, never a host process.
        assert_eq!(parse_signal("SIGUSR1"), Some(10));
        assert_eq!(parse_signal("USR2"), Some(12));
        assert_eq!(parse_signal("SIGCHLD"), Some(17));
        assert_eq!(parse_signal("CONT"), Some(18));
        assert_eq!(parse_signal("SIGSTOP"), Some(19));
        assert_eq!(parse_signal("term"), Some(15));
        assert_eq!(parse_signal("SIGABRT"), Some(6));
        assert_eq!(parse_signal("WINCH"), Some(28));
        assert_eq!(parse_signal("SIGSYS"), Some(31));
        // Numeric form + bounds (1..=64).
        assert_eq!(parse_signal("9"), Some(9));
        assert_eq!(parse_signal("0"), None);
        assert_eq!(parse_signal("65"), None);
        assert_eq!(parse_signal("NOPE"), None);
    }

    #[test]
    fn lifecycle_host_kill_is_confined_to_exact_startup_rollback() {
        let source = include_str!("lifecycle.rs");
        let production = source
            .split_once("#[cfg(test)]\nmod tests")
            .expect("test module marker")
            .0;
        let uses = production.match_indices("libc::kill(").collect::<Vec<_>>();
        assert_eq!(uses.len(), 1, "unexpected host kill in lifecycle: {uses:?}");
        let context = &source[uses[0].0.saturating_sub(240)..uses[0].0 + 120];
        assert!(context.contains("unreaped direct child"));
        assert!(context.contains("startup rollback"));
    }

    #[test]
    fn resolve_stop_signal_precedence_flag_over_image_over_none() {
        // An explicit --stop-signal wins over the image's STOPSIGNAL.
        assert_eq!(
            resolve_stop_signal(Some("SIGUSR1"), Some("SIGQUIT")).unwrap(),
            Some(10)
        );
        // No flag → the image's STOPSIGNAL.
        assert_eq!(resolve_stop_signal(None, Some("SIGQUIT")).unwrap(), Some(3));
        // Neither → None (stop falls back to SIGTERM at stop time).
        assert_eq!(resolve_stop_signal(None, None).unwrap(), None);
        // An invalid EXPLICIT flag is a hard error (docker rejects it at run).
        assert!(resolve_stop_signal(Some("BOGUS"), None).is_err());
        // An unparseable IMAGE STOPSIGNAL is ignored (→ None), never an error —
        // we don't fail a run over a weird value baked into someone's image.
        assert_eq!(resolve_stop_signal(None, Some("BOGUS")).unwrap(), None);
    }

    #[test]
    fn configured_stop_signal_is_linux_or_fails_closed_for_ambiguous_legacy_state() {
        let mut config = RunConfig {
            stop_signal: Some(10),
            stop_signal_abi: StopSignalAbi::Linux,
            ..RunConfig::default()
        };
        assert_eq!(configured_stop_signal("abcdef", &config).unwrap(), 10);

        config.stop_signal_abi = StopSignalAbi::LegacyHost;
        let error = configured_stop_signal("abcdef", &config).expect_err("legacy is ambiguous");
        assert!(error.to_string().contains("ambiguous legacy"));

        config.stop_signal = None;
        assert_eq!(configured_stop_signal("abcdef", &config).unwrap(), 15);
    }

    #[test]
    fn stop_grace_uses_flag_then_config_then_default() {
        // An explicit `-t` wins over the container's configured timeout.
        assert_eq!(stop_grace_secs(Some(3), Some(20)), 3);
        // No `-t` → the container's --stop-timeout.
        assert_eq!(stop_grace_secs(None, Some(20)), 20);
        // Neither → docker's 10s default.
        assert_eq!(stop_grace_secs(None, None), 10);
        // `-t 0` is honored (immediate SIGKILL), not treated as "unset".
        assert_eq!(stop_grace_secs(Some(0), Some(20)), 0);
    }

    #[test]
    fn render_format_field_access() {
        let v = serde_json::json!({
            "Id": "abc",
            "State": { "Status": "exited", "ExitCode": 7, "Running": false },
        });
        assert_eq!(render_format("{{.State.ExitCode}}", &v), "7");
        assert_eq!(render_format("{{.State.Status}}", &v), "exited");
        assert_eq!(render_format("{{.Id}}", &v), "abc");
        assert_eq!(
            render_format("s={{.State.Status}} c={{.State.ExitCode}}", &v),
            "s=exited c=7"
        );
        assert_eq!(render_format("{{.State.Running}}", &v), "false");
    }

    #[test]
    fn render_format_missing_field_is_no_value() {
        let v = serde_json::json!({ "Id": "abc" });
        assert_eq!(render_format("{{.Nope.Here}}", &v), "<no value>");
    }

    #[test]
    fn render_format_json_dot_dumps_object() {
        let v = serde_json::json!({ "Id": "abc" });
        assert_eq!(render_format("{{json .}}", &v), "{\"Id\":\"abc\"}");
    }

    #[test]
    fn select_tail_none_returns_all() {
        assert_eq!(select_tail(b"a\nb\nc\n", None), b"a\nb\nc\n");
    }

    #[test]
    fn select_tail_returns_last_n_lines_with_trailing_newline() {
        // tail=2 over three trailing-newline-terminated lines → last two.
        assert_eq!(
            select_tail(b"line1\nline2\nline3\n", Some(2)),
            b"line2\nline3\n"
        );
    }

    #[test]
    fn select_tail_returns_last_line_without_trailing_newline() {
        // A final partial line (no trailing \n) still counts as one line.
        assert_eq!(select_tail(b"a\nb", Some(1)), b"b");
    }

    #[test]
    fn select_tail_zero_is_empty() {
        assert_eq!(select_tail(b"a\nb\n", Some(0)), b"");
    }

    #[test]
    fn select_tail_more_than_available_returns_all() {
        assert_eq!(select_tail(b"only\n", Some(10)), b"only\n");
    }
}
