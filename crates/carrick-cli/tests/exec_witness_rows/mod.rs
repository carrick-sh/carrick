//! The rows of `fixtures/exec_witness.c` (#4352, scouting #3948 L7b.5), one
//! list for the soft A64 and the x86 lanes. A row's name is the fixture's
//! case; the module names its form. `or` and `only` name the other end Linux
//! allows a race, and the one end a case has instead of 42.

/// How a row ends on Linux.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ends {
    /// The successor's checks pass and it exits 42.
    Successor,
    /// A race: the successor exits 42, or the process ends with this status.
    SuccessorOr(i32),
    /// The process ends with this status after the exec.
    Only(i32),
}

/// Runs in a race row: the child forms in one guest, the root form one guest
/// each.
pub const CHILD_ROUNDS: u32 = 16;
pub const ROOT_ROUNDS: u32 = 4;

#[macro_export]
macro_rules! exec_witness_rows {
    ($check:path) => {
        $crate::exec_witness_rows!(@form $check, root, [
            vs_exit_group or 7, nonleader_vs_exit_group or 7, vs_sibling_sigkill or 137,
            vs_sigkill or 137, vs_caught or 138, pending_default only 138,
            two_execs race, vs_stop race, vs_stop_threads race, vs_clone race, vs_fork race,
            plain one, parked_futex one, parked_sleep one, parked_sigsuspend one,
            parked_pipe one, parked_poll one, parked_stdin one, parked_wait4 one,
            running one, children one, nonleader one, nonleader_running one,
            nonleader_pipe one, nonleader_pending one, pending_thread one,
            pending_process one, pending_beside one, dispositions one, in_handler one,
            itimer one, itimer_fires one, posix_timer one, cloexec one, fail one,
            fail_threads one, map_shared one, map_file one, robust one, chain one,
            succ_forks one, ids one, regs one, args_40k one, big_args one,
        ]);
        $crate::exec_witness_rows!(@form $check, fork, [
            vs_exit_group or 7, nonleader_vs_exit_group or 7, vs_sibling_sigkill or 137,
            vs_sigkill or 137, vs_caught or 138, pending_default only 138,
            two_execs race, vs_stop race, vs_stop_threads race, vs_clone race, vs_fork race,
            plain one, parked_futex one, parked_sleep one, parked_sigsuspend one,
            parked_pipe one, parked_poll one, parked_stdin one, parked_wait4 one,
            running one, children one, nonleader one, nonleader_running one,
            nonleader_pipe one, nonleader_pending one, pending_thread one,
            pending_process one, pending_beside one, dispositions one, in_handler one,
            itimer one, itimer_fires one, posix_timer one, cloexec one, fail one,
            fail_threads one, map_shared one, map_file one, robust one, chain one,
            succ_forks one, ids one, regs one, args_40k one, big_args one,
        ]);
        $crate::exec_witness_rows!(@form $check, vfork, [
            pending_default only 138, plain one, pending_thread one, pending_process one,
            itimer one, itimer_fires one, cloexec one, chain one, succ_forks one,
            regs one, args_40k one, big_args one, vfork_fail one,
        ]);
        $crate::exec_witness_rows!(@form $check, tfork, [
            two_execs race, vs_exit_group or 7, plain one, parked_futex one,
            parked_pipe one, children one, nonleader one, pending_thread one,
            pending_process one, in_handler one, cloexec one, fail_threads one,
            map_shared one, chain one, succ_forks one,
        ]);
    };
    (@form $check:path, $form:ident, [$($case:ident $kind:ident $($status:literal)?,)*]) => {
        mod $form {
            $(#[test]
            fn $case() {
                use $crate::exec_witness_rows::{CHILD_ROUNDS, Ends, ROOT_ROUNDS};
                let _ = (CHILD_ROUNDS, ROOT_ROUNDS);
                $crate::exec_witness_rows!(@run $check, $form, $case, $kind $($status)?);
            })*
        }
    };
    (@run $check:path, $form:ident, $case:ident, one) => {
        $check(stringify!($form), stringify!($case), Ends::Successor, false)
    };
    (@run $check:path, $form:ident, $case:ident, race) => {
        $check(stringify!($form), stringify!($case), Ends::Successor, true)
    };
    (@run $check:path, $form:ident, $case:ident, only $status:literal) => {
        $check(stringify!($form), stringify!($case), Ends::Only($status), false)
    };
    (@run $check:path, $form:ident, $case:ident, or $status:literal) => {
        $check(stringify!($form), stringify!($case), Ends::SuccessorOr($status), true)
    };
}

/// The files the failing-exec and file-mapping rows use, in the guest's `/`
/// (natively, under `XW_DIR`): name, contents, mode.
pub const FILES: [(&str, &[u8], u32); 4] = [
    ("xw_not_elf", b"not an ELF, no interpreter line\n", 0o755),
    ("xw_noexec", b"no execute bit\n", 0o644),
    ("xw_no_interp", b"#!/xw_no_such_interpreter\n", 0o755),
    ("xw_shared", b"....................", 0o644),
];

/// Compiler flags for `exec_witness.c`.
pub const CC_FLAGS: [&str; 2] = ["-fno-stack-protector", "-O1"];

/// Every failing exec's errno on Linux (the `E` line of the `fail` rows),
/// from the native runs on x86_64 and arm64.
pub const FAIL_ERRNOS: &str = "E enoent=-2 empty=-2 notdir=-20 dir=-13 noexec_mode=-13 \
     not_elf=-8 no_interp=-2 toobig=-7 toolong=-36 badpath=-14 badargv=-14\n";

/// Each guest run's arguments after the program: one per root round, else
/// one that repeats in the guest.
pub fn arguments(form: &str, case: &str, race: bool) -> Vec<[String; 3]> {
    let row = |n: u32| [form.to_owned(), case.to_owned(), n.to_string()];
    match (form, race) {
        ("root", true) => (0..ROOT_ROUNDS).map(row).collect(),
        ("root", false) => vec![row(0)],
        (_, true) => vec![row(CHILD_ROUNDS)],
        (_, false) => vec![row(1)],
    }
}

/// Check one run's end against Linux's; the error names what differs.
pub fn judge(
    form: &str,
    case: &str,
    race: bool,
    ends: Ends,
    status: Option<i32>,
    stdout: &str,
) -> Result<(), String> {
    let marker = format!("S {case}\n");
    let markers = stdout.matches(&marker).count();
    let errnos = if case.starts_with("fail") {
        FAIL_ERRNOS
    } else {
        ""
    };
    let ok = if form == "root" {
        match ends {
            Ends::Successor => status == Some(42) && stdout == format!("{errnos}{marker}"),
            // A fatal signal may land before or after the successor's line.
            Ends::SuccessorOr(also) => {
                (status == Some(42) && stdout == marker)
                    || (status == Some(also) && (stdout.is_empty() || stdout == marker))
            }
            // An init root (`carrick run`'s pid 1) is not sent the signal and
            // lives; any other root dies of it.
            Ends::Only(only) => {
                (status == Some(only) && stdout == "S pending seen\n")
                    || (status == Some(42) && stdout == format!("S pending seen\n{marker}"))
            }
        }
    } else {
        let rounds = if race { CHILD_ROUNDS } else { 1 };
        let last = format!("P {case} rounds={rounds} ok\n");
        status == Some(42)
            && stdout.ends_with(&last)
            && match ends {
                Ends::Successor => markers == rounds as usize && stdout.starts_with(errnos),
                Ends::SuccessorOr(_) => markers <= rounds as usize,
                Ends::Only(_) => stdout.starts_with("S pending seen\n"),
            }
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{form} {case}: status {status:?}, stdout {stdout:?}; Linux ends {ends:?}{}",
            if errnos.is_empty() {
                String::new()
            } else {
                format!(" with {errnos:?}")
            }
        ))
    }
}
