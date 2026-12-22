use super::*;

const IDLE: &str = "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::idle::h1";

fn switch_call(caller: &str, mnemonic: &str) -> String {
    format!("1000 <{caller}>:\n1000: {mnemonic} 0x2000 <{IDLE}>\n2000 <{IDLE}>:\n2000: ret\n")
}

#[test]
fn an_entry_may_run_the_scheduler_switch() {
    for caller in [
        "carrick_el1_linux::dispatch::dispatch_irq::h2",
        "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::run_entry_switch::h3",
    ] {
        assert_eq!(check_switch_venues(&switch_call(caller, "bl")), Ok(()));
    }
}

#[test]
fn a_park_site_that_switches_on_its_own_stack_is_refused() {
    // The #3093 chain: the IPC park ran the scheduler beneath the
    // transfer, so the resumed wait4 nested under the whole IPC prefix.
    let park = "_$LT$carrick_el1..substrate..sched..Sched$LT$C$C$U$GT$$u20$as$u20$\
                carrick_el1_linux..ipc..execution..IpcExecution$GT$::park::h4";
    for mnemonic in ["bl", "b"] {
        let error = check_switch_venues(&switch_call(park, mnemonic)).unwrap_err();
        assert!(error.contains("outside an entry"), "{error}");
        assert!(error.contains("IpcExecution"), "{error}");
    }
}

/// #3106 pre-review: a park that called the entry tail itself, rather
/// than returning its owed switch to the entry, must be refused too.
#[test]
fn a_park_site_that_runs_the_entry_tail_is_refused() {
    let park = "_$LT$carrick_el1..substrate..sched..Sched$LT$C$C$U$GT$$u20$as$u20$\
                carrick_el1_linux..ipc..execution..IpcExecution$GT$::park::h4";
    for tail in [
        "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::run_entry_switch::h5",
        "carrick_el1_linux::dispatch::run_owed_entry_switch::h6",
    ] {
        let disassembly =
            format!("1000 <{park}>:\n1000: bl 0x2000 <{tail}>\n2000 <{tail}>:\n2000: ret\n");
        let error = check_switch_venues(&disassembly).unwrap_err();
        assert!(error.contains("outside an entry"), "{error}");
        assert!(error.contains(tail), "{error}");
    }
    let entry = "carrick_el1_linux::dispatch::dispatch_entry::h7";
    let tail = "carrick_el1_linux::dispatch::run_owed_entry_switch::h6";
    let disassembly =
        format!("1000 <{entry}>:\n1000: bl 0x2000 <{tail}>\n2000 <{tail}>:\n2000: ret\n");
    assert_eq!(check_switch_venues(&disassembly), Ok(()));
}

/// A switch's own loop branches to a label inside itself
/// (`b <run_ready+0x98>`, #3117's owed-pass delivery in `run_ready`):
/// that is not a switch called outside an entry. A real call from a
/// switch into another switch is still measured.
#[test]
fn a_branch_inside_a_switch_is_not_a_switch_call() {
    let run_ready = "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::run_ready::h8";
    let disassembly = format!(
        "1000 <{run_ready}>:\n1000: b 0x1098 <{run_ready}+0x98>\n1098: bl 0x2000 <{IDLE}>\n\
         2000 <{IDLE}>:\n2000: ret\n"
    );
    let error = check_switch_venues(&disassembly).unwrap_err();
    assert!(!error.contains("+0x98"), "{error}");
    assert!(error.contains(IDLE), "{error}");
    let loop_only = format!(
        "1000 <{run_ready}>:\n1000: b 0x1098 <{run_ready}+0x98>\n\
         3000 <{IDLE}>:\n3000: ret\n4000 <x::h9>:\n4000: bl 0x3000 <{IDLE}>\n"
    );
    let error = check_switch_venues(&loop_only).unwrap_err();
    assert!(!error.contains("+0x98"), "{error}");
}

/// #3117 pre-review P0 3: the exemption is a `b` to an interior label
/// only. A recursive `bl` from a switch outside the venues adds a frame
/// and is refused, even beside a valid venue edge that sets `seen`; so
/// is a `b` back to the switch's own entry.
#[test]
fn a_recursive_call_or_entry_branch_of_a_switch_is_still_refused() {
    let run_ready = "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::run_ready::h8";
    let venue = "carrick_el1_syscall";
    for (edge, shown) in [
        (
            format!("bl 0x1000 <{run_ready}>"),
            format!("{run_ready} -> {run_ready}"),
        ),
        (
            format!("bl 0x1098 <{run_ready}+0x98>"),
            format!("{run_ready} -> {run_ready}+0x98"),
        ),
        (
            format!("b 0x1000 <{run_ready}+0x0>"),
            format!("{run_ready} -> {run_ready}+0x0"),
        ),
        (
            format!("b 0x1000 <{run_ready}>"),
            format!("{run_ready} -> {run_ready}"),
        ),
    ] {
        let disassembly = format!(
            "1000 <{run_ready}>:\n1010: {edge}\n1098: ret\n\
             2000 <{IDLE}>:\n2000: ret\n3000 <{venue}>:\n3000: bl 0x2000 <{IDLE}>\n"
        );
        let error = check_switch_venues(&disassembly).unwrap_err();
        assert!(error.contains(&shown), "{edge}: {error}");
    }
}

#[test]
fn the_switch_check_requires_a_measured_switch() {
    assert!(check_switch_venues("1000 <x::h0>:\n1000: ret\n").is_err());
}

#[test]
fn native_backing_reply_keeps_imported_headroom() {
    assert_eq!(retained_chain_limit("native backing reply", 12_288), 11_311);
    assert_eq!(retained_chain_limit("native wait copy", 12_288), 12_288);
}

#[test]
fn counts_long_probe_prologue_and_does_not_borrow_next_frame() {
    let mut input = "1000 <large>:\n1000: stp x29, x30, [sp, #-0x60]!\n".to_owned();
    for _ in 0..8 {
        input.push_str("1004: sub sp, sp, #0x1, lsl #12\n1008: str xzr, [sp]\n100c: nop\n");
    }
    input.push_str("1010: sub sp, sp, #0x20\n1014: bl 0x2000 <tail>\n2000 <tail>:\n2000: b 0x3000 <leaf>\n3000 <leaf>:\n3000: stp x29, x30, [sp, #-0x10]!\n3004: ret\n");
    let frames = Frames::parse(&input).unwrap();
    assert_eq!(frames.maximum("large"), 8 * 4096 + 128);
    assert_eq!(frames.maximum("tail"), 0);
    assert_eq!(frames.maximum("leaf"), 16);
}

/// #369 (folded from #704's ring audit): LLVM probes a large frame to
/// the page multiple in x9 and subtracts the remainder after the loop.
/// That residual is part of the frame; it was dropped, an undercount of
/// up to 4 KiB per function.
#[test]
fn counts_the_residual_after_a_probe_loop() {
    let input = "1000 <entry>:\n\
                 1000: stp x29, x30, [sp, #-0x40]!\n\
                 1004: sub x9, sp, #0x20, lsl #12\n\
                 1008: sub sp, sp, #0x1, lsl #12\n\
                 100c: str xzr, [sp]\n\
                 1010: cmp sp, x9\n\
                 1014: b.ne 0x1008 <entry+0x8>\n\
                 1018: sub sp, sp, #0x40\n\
                 101c: str xzr, [sp]\n\
                 1020: bl 0x2000 <leaf>\n\
                 2000 <leaf>:\n\
                 2000: ret\n";
    let frames = Frames::parse(input).unwrap();
    // The pre-index, the loop target, the residual, realignment slack.
    assert_eq!(frames.maximum("entry"), 0x40 + 0x20000 + 0x40 + 63);
}

/// A realigned frame (`and sp, x9, #mask`) ends at its realignment.
#[test]
fn a_realigned_frame_counts_its_target_once() {
    let input = "1000 <entry>:\n\
                 1000: stp x29, x30, [sp, #-0x10]!\n\
                 1004: sub x9, sp, #0xc0\n\
                 1008: and sp, x9, #0xffffffffffffffc0\n\
                 100c: bl 0x2000 <leaf>\n\
                 2000 <leaf>:\n\
                 2000: ret\n";
    assert_eq!(
        Frames::parse(input).unwrap().maximum("entry"),
        0x10 + 0xc0 + 63
    );
}

/// A dynamic allocation has no bound the gate could charge.
#[test]
fn a_dynamic_stack_allocation_fails_closed() {
    let input = "1000 <entry>:\n\
                 1000: stp x29, x30, [sp, #-0x10]!\n\
                 1004: sub sp, sp, x8\n\
                 1008: ret\n";
    assert!(Frames::parse(input).is_err());
}

/// The `with_admitted_process` dispatch adapter as the image emits it.
const ADMITTED_PROCESS_ADAPTER: &str =
    "x::aarch64_process::with_admitted_process_at::_$u7b$$u7b$closure$u7d$$u7d$::h0";

fn small_frames() -> Frames {
    let mut values = BTreeMap::new();
    for name in [
        "carrick_el1_syscall",
        "x::dispatch::dispatch_entry::h0",
        "x::dispatch::dispatch_syscall::h0",
        "x::cow_resolver::dispatch_fault::h0",
        "x::dispatch::arm_deliver_declined_fault_signal_current::h0",
        "x::dispatch::arm_deliver_declined_fault_signal::h0",
        "x::dispatch::arm_signal_user_return::h0",
        "x::aarch64_process::with_process_entry::h0",
        ADMITTED_PROCESS_ADAPTER,
        "x::aarch64_process::resume_unregistered::h0",
        "x::copy_signal_bytes::h0",
        "x::finish_copyout::h0",
        "x::write_user_bytes::h0",
        "x::access_user_target::h0",
        "x::arm_signal::deliver_on_user_return::h0",
        "x::signal_delivery::deliver_signal_on_syscall_return::h0",
        "x::admit_entry_runtime::h0",
        "x::fork_owned::h0",
        "x::fork_fd_table::h0",
        "x::retire_fd_table::h0",
        "x::settle_mm::h0",
        "x::prepare_mm::h0",
        "x::fork_child_context_boxed::h0",
        "x::wait_query::h0",
        "x::gather_poll::h0",
        "x::dispatch::dispatch_syscall_with_native::h0",
        "x::dispatch::arm_native_service_exit::h0",
        "x::park_service::h0",
        "x::begin_service_inner::h0",
        "x::prepare_service_inner::h0",
        "x::finish_service_result::h0",
        "x::prepare_fault_repark::h0",
        "x::settle_service_exit::h0",
        "x::begin_return_work::h0",
        "x::retain_and_defer_signal_delivery::h0",
        "x::park_owner_wait::h0",
        "x::park_notice_wait::h0",
        "x::apply_fault_reply::h0",
        "x::settle_native_descriptor_reply::h0",
        "x::setup_arm_signal_frame::h0",
        "x::restore_live_arm_signal_frame::h0",
        "x::serve_delegated_anonymous_for_origin::h0",
        "x::serve_grant_hw::h0",
        "x::serve_backing_maintenance_hw::h0",
    ] {
        values.insert(name.to_owned(), 128);
    }
    Frames(values)
}

#[test]
fn backing_reply_rejects_consuming_the_recovered_reserve() {
    let mut frames = small_frames();
    // Each frame is legal, and their sum fits the old 11,311 ceiling,
    // but it consumes the KiB reserved by #1426.
    for method in ["apply_fault_reply", "apply_grant", "execute_descriptor_txn"] {
        frames.0.insert(format!("x::{method}::h0"), 2950);
    }
    frames.0.insert("x::visit_live_table::h0".to_owned(), 100);
    let error = frames.check(16384, 288).unwrap_err();
    assert!(error.contains("native backing reply"), "{error}");
    assert!(error.contains("required headroom 1024 bytes"), "{error}");
    assert!(!error.contains("individual frame"), "{error}");
}

#[test]
fn native_admission_and_completion_locals_remain_charged() {
    for (symbol, chain) in [
        ("prepare_service_inner", "native service admission"),
        ("park_notice_wait", "native service continuation"),
        ("finish_notice_wait", "native service continuation"),
        ("finish_service_result", "native service continuation"),
        ("prepare_fault_repark", "native service continuation"),
    ] {
        let mut frames = small_frames();
        frames.0.insert(format!("x::{symbol}::h0"), 12000);
        let error = frames.check(16384, 288).unwrap_err();
        assert!(error.contains(chain), "{symbol}: {error}");
    }
}

#[test]
fn unregistered_resume_outline_remains_charged_to_retirement() {
    let mut frames = small_frames();
    frames.0.insert(
        "x::aarch64_process::resume_unregistered::h0".to_owned(),
        12000,
    );
    let error = frames.check(16384, 288).unwrap_err();
    assert!(error.contains("unregistered native retirement"));
}

#[test]
fn native_descriptor_settlement_is_charged_to_the_backing_reply() {
    let mut frames = small_frames();
    frames
        .0
        .insert("x::settle_native_descriptor_reply::h0".to_owned(), 11000);
    let error = frames.check(16384, 288).unwrap_err();
    assert!(error.contains("native backing reply"));
}

#[test]
fn retained_ring_copyout_chains_are_bounded() {
    let mut frames = small_frames();
    frames.0.insert("x::copy_owner_frame::h0".to_owned(), 11500);
    frames
        .0
        .insert("x::prepare_owned_copyout::h0".to_owned(), 11500);
    let error = frames.check(16384, 288).unwrap_err();
    assert!(error.contains("ring completed copyout"));
    assert!(error.contains("ring pipe copyout"));
}

/// #3093: a resumed wait4 reruns its query beneath the owned checkpoint
/// and the pending wait, so both frames are charged to the wait copy.
#[test]
fn a_resumed_wait_copy_charges_its_whole_checkpoint_chain() {
    for frame in [
        "x::NativeProcessEntry::resume_owned_checkpoint::h0",
        "x::NativeProcessEntry::resume_pending_wait::h0",
    ] {
        let mut frames = small_frames();
        frames.0.insert(frame.to_owned(), 12000);
        let error = frames.check(16384, 288).unwrap_err();
        assert!(error.contains("native wait copy"), "{frame}: {error}");
    }
}

/// #3106: a poll gathers its readiness beneath `gather_poll`, which has
/// returned before the answer's copyout runs, so the gathering frame is
/// charged to readiness and never to the completed copyout.
#[test]
fn a_poll_gathers_readiness_in_a_frame_its_copyout_does_not_retain() {
    let mut frames = small_frames();
    frames
        .0
        .insert("x::El1PendingFamilies::gather_poll::h1".to_owned(), 12000);
    let error = frames.check(16384, 288).unwrap_err();
    assert!(error.contains("ring poll readiness"), "{error}");
    assert!(!error.contains("ring completed copyout"), "{error}");
}

/// #3106 pre-review: the personality dispatcher, the closure that
/// reaches it and a readiness set's serve stay live beneath a ring poll,
/// so each is charged to the chains that run beneath them.
#[test]
fn ring_poll_chains_charge_the_dispatcher_and_the_readiness_set() {
    for (frame, chains) in [
        (
            "x::dispatch::dispatch_syscall_with_native::h1",
            &["ring completed copyout", "ring poll readiness"][..],
        ),
        (
            "x::dispatch::dispatch_arm_syscall_with_native_process::_$u7b$$u7b$closure$u7d$$u7d$::h1",
            &["ring completed copyout", "ring poll readiness"][..],
        ),
        (
            "x::ipc::readiness_set::serve::h1",
            &["ring poll readiness"][..],
        ),
    ] {
        let mut frames = small_frames();
        frames.0.insert(frame.to_owned(), 12000);
        let error = frames.check(16384, 288).unwrap_err();
        for chain in chains {
            assert!(error.contains(chain), "{frame}: {chain}: {error}");
        }
    }
}

/// #3336 pre-review: the process entry calls each call site's dispatch
/// through one `with_admitted_process` adapter closure, into which the
/// dispatch closure inlines. That frame is live beneath the boundary, so
/// every chain that charges the boundary charges it too.
#[test]
fn process_entry_chains_charge_the_admitted_dispatch_adapter() {
    let mut frames = small_frames();
    let before = frames.check(16384, 288).unwrap();
    frames
        .0
        .insert(ADMITTED_PROCESS_ADAPTER.to_owned(), 128 + 336);
    let after = frames.check(16384, 288).unwrap();
    let value = |lines: &[String], chain: &str| -> usize {
        let line = lines
            .iter()
            .find(|line| line.starts_with(&format!("EL1 stack {chain}: ")))
            .unwrap_or_else(|| panic!("no {chain} line in {lines:?}"));
        line.split(": ")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    for chain in [
        "native admission",
        "native service admission",
        "native service refusal",
        "native service signal delivery",
        "declined fault signal",
        // The `service` term: its admission arm enters the process.
        "native service continuation",
        "native backing reply",
        // The tightest chain: its `native` arm enters the process.
        "native wait copy",
    ] {
        assert_eq!(
            value(&after, chain),
            value(&before, chain) + 336,
            "{chain}: {after:?}"
        );
    }
    frames.0.insert(ADMITTED_PROCESS_ADAPTER.to_owned(), 12000);
    let error = frames.check(16384, 288).unwrap_err();
    assert!(error.contains("native admission"), "{error}");
}

#[test]
fn a_missing_admitted_dispatch_adapter_fails_closed() {
    let mut frames = small_frames();
    frames.0.remove(ADMITTED_PROCESS_ADAPTER);
    assert_eq!(
        frames.check(16384, 288).unwrap_err(),
        "missing retained EL1 frame \
         ::aarch64_process::with_admitted_process_at::_$u7b$$u7b$closure"
    );
}

#[test]
fn native_service_return_charges_its_signal_checkpoint() {
    let mut frames = small_frames();
    frames.0.insert(
        "x::dispatch::native_service_user_return::h0".to_owned(),
        11000,
    );
    let error = frames.check(16384, 288).unwrap_err();
    assert!(error.contains("native service signal delivery"));
}

#[test]
fn host_owned_work_keeps_admission_and_yield_frames_charged() {
    let mut missing = Vec::new();
    for method in [
        "begin_return_work",
        "finish_host_resume",
        "park_notice_wait",
        "cancel_unpublished_service",
        "abort_unpublished_service",
        "yield_service_checkpoint",
        "yield_service_checkpoint_as",
        "retire_closing_entry",
        "retire_closing_member",
    ] {
        let mut frames = small_frames();
        frames.0.insert(format!("x::{method}::h0"), 12000);
        let error = frames.check(16384, 288).unwrap_err();
        if !error.contains("host-owned return work") {
            missing.push(format!("{method}: {error}"));
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

#[test]
fn host_owned_resume_charges_its_saved_signal_checkpoint() {
    let mut frames = small_frames();
    frames.0.insert(
        "x::arm_signal::checkpoint_saved_user_return::h0".to_owned(),
        11000,
    );
    let error = frames.check(16384, 288).unwrap_err();
    assert!(error.contains("resumed signal delivery copy"));
}

#[test]
fn signal_supply_admission_charges_resumed_and_service_frames() {
    for symbol in [
        "x::arm_signal::checkpoint_saved_user_return::h0",
        "x::retain_and_defer_signal_delivery::h0",
        "x::begin_return_work::h0",
        "x::begin_service_inner::h0",
        "x::park_owner_wait::h0",
        "x::finish_owner_wait::h0",
        "x::finish_service::h0",
    ] {
        let mut frames = small_frames();
        frames.0.insert(symbol.to_owned(), 11000);
        let error = frames.check(16384, 288).unwrap_err();
        assert!(
            error.contains("signal supply admission"),
            "{symbol}: {error}"
        );
    }
}

/// #4390: abandoning an unpublished service can retire the calling thread,
/// which removes its row and then checks the pending close. Each step keeps
/// its own frame, so both chains that reach it charge every one of them.
#[test]
fn abandoned_service_chains_charge_every_member_retirement_frame() {
    let mut missing = Vec::new();
    for method in [
        "retire_closing_entry",
        "retire_closing_member",
        "retire_cancelled_pool_member",
        "retire_thread_verdict",
        "retire_thread_identity",
        "remove_thread_identity",
        "lifecycle_admission_settled",
        "take_settled_close_wake",
    ] {
        let mut frames = small_frames();
        frames.0.insert(format!("x::{method}::h0"), 12000);
        let error = frames.check(16384, 288).unwrap_err();
        for chain in ["host-owned return work", "signal supply admission"] {
            if !error.contains(chain) {
                missing.push(format!("{method}: {chain}"));
            }
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

#[test]
fn native_service_refusal_charges_handoff_and_adapter_retirement() {
    reject_fd_chain(
        "native service refusal",
        &[
            "x::settle_service_exit",
            "x::yield_service_checkpoint",
            "x::dispatch::arm_native_service_exit",
            "x::aarch64_process::with_process_entry",
        ],
    );
    reject_fd_chain(
        "native service refusal",
        &[
            "x::settle_service_exit",
            "x::retire_adapter_result",
            "x::retire_native_operation",
            "x::unpin_filtered",
        ],
    );
}

#[test]
fn ring_poll_readiness_chain_is_bounded() {
    let mut frames = small_frames();
    frames
        .0
        .insert("x::epoll_ready_count::h0".to_owned(), 11500);
    let error = frames.check(16384, 288).unwrap_err();
    assert!(error.contains("ring poll readiness"));
}

#[test]
fn cumulative_frames_and_an_oversized_new_function_are_rejected() {
    let mut frames = small_frames();
    assert!(frames.check(16384, 288).is_ok());
    frames.0.insert("x::settle_mm::h0".to_owned(), 12000);
    assert!(
        frames
            .check(16384, 288)
            .unwrap_err()
            .contains("native fork settlement")
    );
    frames.0.insert("x::settle_mm::h0".to_owned(), 128);
    for method in ["fork_owned", "prepare_mm", "publish_fork", "root_any"] {
        frames.0.insert(format!("x::{method}::h0"), 3000);
    }
    // Every individual frame is below 3 KiB; their retained sum fails.
    let error = frames.check(16384, 288).unwrap_err();
    assert!(error.contains("native fork publication"));
    assert!(!error.contains("individual frame"));
    frames
        .0
        .insert("new_fixture_personality::entry::h0".to_owned(), 16384);
    assert!(
        frames
            .check(16384, 288)
            .unwrap_err()
            .contains("individual frame")
    );
}

/// Bytes a report line charges to `chain`.
fn chain_bytes(report: &[String], chain: &str) -> usize {
    let prefix = format!("EL1 stack {chain}: ");
    report
        .iter()
        .find_map(|line| line.strip_prefix(&prefix))
        .and_then(|rest| rest.split(' ').next())
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or_else(|| panic!("missing chain {chain} in {report:?}"))
}

#[test]
fn an_outlined_fork_body_is_charged_to_every_fork_chain() {
    // `fork_owned` wraps `fork_reserved` (#2095). Should the body ever be
    // emitted as its own frame, both are live across every fork callee.
    let chains = [
        "native fork publication",
        "native fork descriptors",
        "native fd inheritance",
        "native fd retirement",
        "native fork context",
        "native fork settlement",
    ];
    let mut frames = small_frames();
    // Let the fork side, not exit, dominate fd retirement's `max`.
    frames.0.insert("x::fork_owned::h0".to_owned(), 1000);
    let inlined = frames.check(16384, 288).unwrap();
    frames.0.insert("x::fork_reserved::h0".to_owned(), 700);
    let outlined = frames.check(16384, 288).unwrap();
    for chain in chains {
        assert_eq!(
            chain_bytes(&outlined, chain),
            chain_bytes(&inlined, chain) + 700,
            "{chain}"
        );
    }
}

#[test]
fn declined_fault_prefix_is_charged() {
    for prefix in [
        "cow_resolver::dispatch_fault",
        "dispatch::arm_signal_user_return",
    ] {
        let mut frames = small_frames();
        for method in [
            prefix,
            "dispatch::arm_deliver_declined_fault_signal_current",
            "dispatch::arm_deliver_declined_fault_signal",
            "aarch64_process::deliver_declined_fault_signal_with",
            "aarch64_process::with_process_entry",
        ] {
            frames.0.insert(format!("x::{method}::h0"), 3000);
        }
        let error = frames.check(16384, 288).unwrap_err();
        assert!(error.contains("declined fault signal"), "{error}");
        assert!(!error.contains("individual frame"), "{error}");
    }
}

fn reject_fd_chain(chain: &str, methods: &[&str]) {
    let mut frames = small_frames();
    for method in methods {
        frames.0.insert(format!("{method}::h0"), 3000);
    }
    let error = frames
        .check(16384, 288)
        .expect_err("FD chain must be charged");
    assert!(error.contains(chain), "{error}");
    assert!(!error.contains("individual frame"), "{error}");
}

#[test]
fn fd_inheritance_charges_retained_core_and_storage_frames() {
    reject_fd_chain(
        "native fd inheritance",
        &[
            "x::fork_fd_table",
            "x::fork_descriptors",
            "x::fork_published",
            "carrick_fd_core::Authority::storage",
            "carrick_fd_core::TableStorage::new",
        ],
    );
}

#[test]
fn fd_retirement_charges_release_callbacks_after_revocation() {
    reject_fd_chain(
        "native fd retirement",
        &[
            "x::retire_fd_table",
            "x::retire_table",
            "x::ipc::release_native_description",
            "x::release_backing",
            "x::detach_all_member_items",
        ],
    );
}

#[test]
fn aligned_frames_include_padding_and_malformed_allocations_fail() {
    let frames = Frames::parse("1000 <aligned>:\n1000: stp x29, x30, [sp, #-0x60]!\n1004: sub x9, sp, #0x2, lsl #12\n1008: sub x9, x9, #0x20\n100c: and sp, x9, #0xffffffffffffffc0\n1010: ret\n").unwrap();
    assert_eq!(frames.maximum("aligned"), 96 + 8192 + 32 + 63);
    assert!(Frames::parse("1000 <bad>:\n1000: sub sp, sp, x8\n").is_err());
    assert!(frames.required("missing").is_err());
    assert!(Frames::parse("").is_err());
}
