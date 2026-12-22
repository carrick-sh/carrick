//! Compiled-frame contracts for the ARM entry chains that retain native owners.
//!
//! These are conservative, reviewed chain envelopes, not a whole-program Rust
//! call-graph analysis. In particular, indirect copy/descriptor calls must be
//! charged explicitly; following only `bl` misses precisely those callees.
//! See docs/el1-stack-budget.md for the scope and nesting arguments.
use std::collections::BTreeMap;

#[derive(Debug)]
pub(crate) struct Frames(BTreeMap<String, usize>);

fn immediate(operands: &str) -> Result<usize, String> {
    let number = operands
        .split('#')
        .nth(1)
        .and_then(|value| value.split([',', ' ', ']']).next())
        .ok_or_else(|| format!("missing stack immediate: {operands}"))?;
    let amount = if let Some(hex) = number.strip_prefix("0x") {
        usize::from_str_radix(hex, 16)
    } else {
        number.parse()
    }
    .map_err(|_| format!("invalid stack immediate: {operands}"))?;
    Ok(if operands.contains("lsl #12") {
        amount << 12
    } else {
        amount
    })
}

fn retained_chain_limit(name: &str, broad_limit: usize) -> usize {
    if name == "native backing reply" {
        // Slice 3b plus boxed exit custody established this compiled-clippy
        // ceiling. Exec service growth must not spend that recovered headroom.
        broad_limit.min(11_311)
    } else {
        broad_limit
    }
}

impl Frames {
    pub(crate) fn parse(disassembly: &str) -> Result<Self, String> {
        let mut frames = BTreeMap::new();
        let mut current: Option<(String, usize)> = None;
        let mut prologue = true;
        let mut aligned = false;
        // Between `sub x9, sp, #N` and the end of LLVM's probe loop
        // (`cmp sp, x9`) or realignment (`and sp, x9`), the loop's
        // `sub sp, sp, #4096` steps are part of N. A residual
        // `sub sp, sp, #R` after the loop is a further allocation.
        let mut in_probe = false;
        for line in disassembly.lines() {
            let line = line.trim();
            if let Some((address, name)) = line.strip_suffix(">:").and_then(|s| s.split_once(" <"))
                && u64::from_str_radix(address, 16).is_ok()
            {
                if let Some((name, size)) = current.take() {
                    frames.insert(name, size);
                }
                current = Some((name.to_owned(), 0));
                prologue = true;
                aligned = false;
                in_probe = false;
                continue;
            }
            let Some((_, size)) = current.as_mut() else {
                continue;
            };
            if !prologue {
                continue;
            }
            let Some((address, instruction)) = line.split_once(':') else {
                continue;
            };
            if u64::from_str_radix(address, 16).is_err() {
                continue;
            }
            let instruction = instruction.split("//").next().unwrap_or("").trim();
            let Some((mnemonic, operands)) = instruction.split_once(char::is_whitespace) else {
                continue;
            };
            let operands = operands.trim();
            // LLVM can shrink-wrap the allocation past an early fast-path
            // branch. Follow the allocation through its first call/return,
            // rather than stopping at a branch or an arbitrary N instructions.
            if *size > 0 && matches!(mnemonic, "bl" | "blr" | "ret") {
                prologue = false;
                continue;
            }
            if matches!(mnemonic, "stp" | "str")
                && operands.contains("[sp, #-")
                && operands.contains("]!")
            {
                *size += immediate(&operands.replace("#-", "#"))?;
            }
            if mnemonic == "sub" {
                if operands.starts_with("x9, sp,") {
                    aligned = true;
                    in_probe = true;
                    // LLVM rounds down to the 64-byte ThreadCtx alignment.
                    // Charge its maximum padding as well as the target SP.
                    *size += 63;
                }
                if operands.starts_with("sp, sp,") && !in_probe
                    || in_probe
                        && (operands.starts_with("x9, sp,") || operands.starts_with("x9, x9,"))
                {
                    // A register operand (a dynamic allocation) has no
                    // immediate and fails the build here.
                    *size += immediate(operands)?;
                }
            }
            if mnemonic == "cmp" && operands == "sp, x9"
                || mnemonic == "and" && operands.starts_with("sp, x9,")
            {
                in_probe = false;
            }
            if mnemonic == "and"
                && operands.starts_with("sp,")
                && (!aligned || !operands.ends_with("#0xffffffffffffffc0"))
            {
                return Err(format!("unrecognized stack realignment: {instruction}"));
            }
        }
        if let Some((name, size)) = current {
            frames.insert(name, size);
        }
        if frames.is_empty() {
            return Err("no ARM function frames measured".to_owned());
        }
        Ok(Self(frames))
    }

    /// Max across all emitted monomorphizations. Inlined callees are charged
    /// by their caller's measured frame, so an absent optional leaf costs zero.
    pub(crate) fn maximum(&self, fragment: &str) -> usize {
        self.0
            .iter()
            .filter(|(name, _)| {
                name.contains(fragment)
                    && (!fragment.ends_with("::")
                        || name.rsplit_once("::").is_some_and(|(head, _)| {
                            head.ends_with(fragment.trim_end_matches("::"))
                        }))
                    && (fragment.contains("closure") || !name.contains("closure"))
            })
            .map(|(_, size)| *size)
            .max()
            .unwrap_or(0)
    }

    fn qualified(&self, owner: &str, method: &str) -> usize {
        self.0
            .iter()
            .filter(|(name, _)| name.contains(owner) && name.contains(method))
            .map(|(_, size)| *size)
            .max()
            .unwrap_or(0)
    }

    fn required(&self, fragment: &str) -> Result<usize, String> {
        let size = self.maximum(fragment);
        if size == 0 {
            return Err(format!("missing retained EL1 frame {fragment}"));
        }
        Ok(size)
    }

    /// The process entry boundary plus the adapter closure it calls through
    /// `&mut dyn FnMut` (#3336). Each call site's dispatch closure inlines
    /// into its `with_admitted_process` adapter, so that frame is live
    /// beneath the boundary on every chain that enters a process. The
    /// `dyn` call means the adapter is always emitted, so both frames are
    /// required: a renamed closure symbol fails the build rather than
    /// dropping the adapter's charge to zero.
    fn process_entry(&self) -> Result<usize, String> {
        Ok(self.required("::aarch64_process::with_process_entry::")?
            + self.required("::aarch64_process::with_admitted_process_at::_$u7b$$u7b$closure")?)
    }

    fn sum(&self, fragments: &[&str]) -> usize {
        fragments
            .iter()
            .map(|fragment| self.maximum(fragment))
            .sum()
    }

    pub(crate) fn check(
        &self,
        stack_size: usize,
        vector_size: usize,
    ) -> Result<Vec<String>, String> {
        let limit = stack_size * 3 / 4;
        let entry = vector_size
            + self.required("carrick_el1_syscall")?
            + self.required("::dispatch::dispatch_entry::")?;
        // The native syscall entry reaches the personality dispatcher (a
        // never-inlined frame) through the process entry's closure, or
        // through the refused-call fallback: both stay live beneath every
        // family the dispatcher serves (#3106 pre-review).
        let native = entry
            + self
                .required("::dispatch::dispatch_syscall::")?
                .max(self.required("::dispatch::arm_signal_user_return::")?)
            + self.process_entry()?
            + self
                .maximum("::dispatch_arm_syscall_with_native_process::_$u7b$$u7b$closure")
                .max(self.maximum("::dispatch::fallback_or_refuse_arm_process_call::"))
            + self.required("::dispatch::dispatch_syscall_with_native::")?;
        // A park's owed switch runs from `dispatch_entry` (#3093), beside
        // the interrupt and idle entries.
        let resume_entry = entry
            + self.sum(&[
                "::run_owed_entry_switch::",
                "::run_entry_switch::",
                "::interrupt::",
                "::preempt_record::",
                "::idle::",
                "::load::",
                "::aarch64_process::resume_production::",
            ]);
        let resume = resume_entry
            + self.sum(&[
                "::aarch64_process::resume_selected::",
                "::resume_checkpoint::",
                "::resume_pending_lifecycle::",
            ]);
        // The checkpoint's owned stage, live beneath a drained copyout and a
        // rerun pending wait; the signal checkpoint runs after it returns.
        let owned_resume = resume + self.maximum("::resume_owned_checkpoint::");
        // Notification retirement and allocation can wake a guest while every
        // outer owner/editor frame is live. Include panic tails as well.
        let schedule = self.sum(&[
            "ObjectWaitGuard$LT$C$GT$$u20$as$u20$core..ops..drop..Drop$GT$::drop::",
            "::place_in_guest::",
            "::find_idle_except::",
            "::accepts::",
            "::running_raw::",
            "::panic_bounds_check",
            "::panic_fmt",
            "__rustc::rust_begin_unwind",
        ]);
        let allocation = self
            .maximum("MetadataStorage::allocate::")
            .max(self.maximum("MetadataStorage::deallocate::"))
            + self.sum(&[
                "MetadataStorage::service_mailbox::",
                "MetadataStorage::publish_pending_return::",
            ])
            + schedule;
        let root = self.sum(&[
            "::root_any::",
            "::lock_using::",
            "core::ptr::drop_in_place$LT$carrick_core..mm..reservation..root..Reservations",
            "::release_retiring_resource::",
            "::release_resource::",
        ]) + schedule;
        // Four architectural table levels. Charge descend at every level too,
        // although the level-3 leaf cannot descend. Trait calls are included.
        let descriptors = self
            .maximum("::execute_descriptor_txn::")
            .max(self.maximum("::execute_descriptor_op::"))
            + 4 * self.sum(&["::visit_live_table::", "::visit_entry::", "::descend::"])
            + self.sum(&["::store::", "::unlink::"])
            + self.qualified("descriptor_txn::InlineJournal", "::reserve::")
            + allocation;
        // One user write: the ISA venue, the shared protocol, and the editor
        // hold its page is selected, and its bytes copied, under.
        let hold = self.required("::access_user_target::")?
            + self.maximum("::access_user::")
            + self
                .maximum("::write_user_bytes::")
                .max(self.maximum("::write_user::"))
            + self.required("::step_user_target::")?
            + self.required("::write_held::")?;
        let select = self.sum(&[
            "::select_window::",
            "::select_held::",
            "::authorize::",
            "::root_for::",
        ]) + root;
        let write = self.required("::copy_signal_bytes::")? + hold + select;
        // A ring output its owner delivers: the operation's own pass runs as
        // the held write's source, so it nests beneath the hold (#4374).
        let deliver = self.sum(&[
            "::deliver_copyout::",
            "::deliver_owned_copyout::",
            "::write_owner_output::",
            "::access_owned::",
        ]) + hold;
        let source = self.sum(&[
            "::deliver_owned_copyout::_$u7b$$u7b$closure",
            "::deliver_copyout::_$u7b$$u7b$closure",
        ]);
        // What a pass publishes once its bytes moved.
        let publish = self.sum(&["::notify_epolls::", "::notify::", "::notify_object::"]);
        // A failed caught signal can force SIGSEGV once; a failed SIGSEGV
        // delivery terminates, so two delivery frames is the maximum nesting.
        let shared_delivery = 2 * self
            .required("::signal_delivery::deliver_signal_on_syscall_return::")?
            + self.maximum("::signal_delivery::force_delivery_fault::");
        let delivery = self.required("::arm_signal::deliver_on_user_return::")? + shared_delivery;
        // Host-owned records must publish their signal frame before host
        // handback. Their scheduler/owner resume frames remain live here.
        let resumed_signal = resume
            + self.maximum("::finish_host_resume::")
            + self.maximum("::arm_signal::checkpoint_saved_user_return::")
            + self.maximum("::arm_signal::deliver_on_user_return_with::")
            + shared_delivery;
        // A service cancelled in ring returns after dispatch_entry has
        // unwound, but retains the service-exit adapter across delivery.
        let service_signal = entry
            + self.required("::dispatch::arm_native_service_exit::")?
            + self.maximum("::dispatch::native_service_user_return::")
            + self.required("::dispatch::arm_signal_user_return::")?
            + self.process_entry()?
            + delivery;
        let _copyout = self.required("::finish_copyout::")?;
        let service = (entry
            + self.required("::dispatch::arm_native_service_exit::")?
            + self.process_entry()?
            + self.maximum("::begin_service::")
            + self.required("::begin_service_inner::")?)
        .max(resume + self.maximum("::resume_service::"))
        .max(
            resume
                + self.maximum("::begin_service::")
                + self.required("::begin_service_inner::")?,
        ) + self
            .required("::park_service::")?
            .max(self.required("::park_owner_wait::")? + self.maximum("::finish_owner_wait::"))
            .max(
                self.required("::park_notice_wait::")?
                    .max(self.maximum("::finish_notice_wait::"))
                    + self
                        .maximum("::cancel_unpublished_service::")
                        .max(self.maximum("::abort_unpublished_service::")),
            )
            + self
                .maximum("::finish_service::")
                .max(self.maximum("::take_preparation_operation::"))
                .max(self.maximum("::restore_preparation_operation::"));
        // IPC dispatch returns before physical enrollment; the handoff
        // boundary drains one captured request. Ready replies requeue to the
        // scheduler checkpoint rather than nesting physical application here.
        let adapter_stage = native
            + self.sum(&[
                "::take_handoff_receipt::",
                "::drain_owned_preparation::",
                "::begin_adapter_service::",
                "::begin_service_inner::",
            ])
            + self.required("::prepare_service_inner::")?.max(
                self.maximum("::park_service::")
                    .max(self.maximum("::park_notice_wait::"))
                    + self
                        .maximum("::yield_service_checkpoint::")
                        .max(self.maximum("::yield_service_checkpoint_as::"))
                        .max(self.maximum("::take_preparation_operation::")),
            )
            + self.maximum("::release_service_claim::")
            + allocation;
        // FD inheritance is distinct from the page-table descriptor executor.
        // Optional helpers can inline into their caller in one feature closure
        // and remain emitted in another; charge both when both retain frames.
        let fd_storage = self.qualified("carrick_fd_core::Authority", "::storage::")
            + self.qualified("carrick_fd_core::TableStorage", "::new::")
            + self.qualified("SlotBacking", "::resolve::");
        let fd_panic = self.sum(&[
            "::panic_bounds_check",
            "::panic_fmt",
            "__rustc::rust_begin_unwind",
            "::panic_const::panic_const_add_overflow",
            "::panic_const::panic_const_mul_overflow",
        ]);
        let fd_publish = self.sum(&[
            "IpcTableMap::publish_owned::",
            "IpcTableMap::publish_with_owner::",
            "IpcTableMap::store::",
            "IpcTableMap::lock::",
        ]);
        let fd_references = self.qualified("carrick_fd_core::Authority", "::drop_hold::")
            + self.qualified("carrick_fd_core::Authority", "::snapshot::")
            + self.qualified("carrick_fd_core::Authority", "::free_ofd::")
            + self.maximum("carrick_fd_core::free_list::push::");
        let fd_pool = self.sum(&[
            "IpcRegion::provision_descriptors::",
            "IpcRegion::reclaim_descriptors::",
        ]) + self
            .qualified("carrick_fd_core::storage::Storage", "::allocate::")
            .max(self.qualified("carrick_fd_core::storage::Storage", "::release::"))
            + self.qualified("carrick_fd_core::storage::Storage", "::acquire::")
            + self.qualified("carrick_fd_core::storage::Storage", "::order::");
        let fd_fork = self.sum(&["::fork_descriptors::", "::fork_published::"])
            + (fd_storage + self.qualified("carrick_fd_core::Authority", "::backing_capacity::"))
                .max(fd_publish)
                .max(fd_references)
                .max(fd_pool)
                .max(self.qualified("carrick_fd_core::TableStorage", "::clear::"))
                .max(self.qualified("carrick_fd_core::TableStorage", "::rebuild::"))
            + fd_panic;
        // Retirement follows publish_exit's return; it does not nest beneath
        // finish_exit or receipt publication. Object release and wake delivery
        // are separate tails of the release callback. Sibling leaf sums below
        // conservatively cover differences between image feature closures.
        let fd_release = self.sum(&[
            "::release_backing::",
            "::detach_all_member_items::",
            "::lock_epoll::",
            "IpcObjectGuard::publish::",
            "IpcObjectGuard::free::",
            "IpcObjectGuard::pipe::",
            "IpcObjectGuard::eventfd::",
            "::epoll_state::",
            "::unlink_item::",
            "::unlink_member_item::",
            "::drain_ready_stack::",
            "::free_item::",
            "::EpollWakes::add::",
        ]) + fd_panic;
        let fd_notify = self.maximum("carrick_core::wait::notify_object::")
            + self.qualified("carrick_sched_core::object_wait", "::object_wait::")
            + self.qualified("ObjectWaitGuard", "::notify_object::")
            + self.sum(&["::claim_for_el1::", "::claim_for_el1_with_wait::"])
            + schedule;
        let fd_deliver = self.sum(&[
            "::object_wait::deliver_wake_effects::",
            "::object_wait::deliver_effects_with::",
        ]) + self.qualified("FlatMap", "::next::")
            + schedule;
        let fd_retire = self.sum(&["::ipc::retire_namespace::", "::retire_table::"])
            + (fd_storage.max(fd_references) + fd_panic).max(
                self.maximum("::ipc::release_native_description::")
                    + fd_release.max(fd_notify).max(fd_deliver),
            );
        // Fault delivery retains the resolver and declined-fault admission
        // wrappers, rather than the syscall/user-return prefix in `native`.
        // Optional frames may be inlined and are then charged by their caller.
        let declined = entry
            + self
                .required("::cow_resolver::dispatch_fault::")?
                .max(self.maximum("::dispatch::arm_signal_user_return::"))
            + self.required("::dispatch::arm_deliver_declined_fault_signal_current::")?
            + self.maximum("::dispatch::arm_deliver_declined_fault_signal::")
            + self.maximum("::dispatch::arm_deliver_declined_fault_signal_with::")
            + self.maximum("::aarch64_process::deliver_declined_fault_signal_with::")
            + self.process_entry()?;
        // `fork_reserved` folds into `fork_owned`; should it ever be emitted
        // on its own, both frames are live across every fork callee.
        let fork = self.required("::fork_owned::")? + self.maximum("::fork_reserved::");
        let chains = [
            (
                "unregistered native retirement",
                resume_entry
                    + self.required("::aarch64_process::resume_unregistered::")?
                    + self.sum(&[
                        "::reserve_member::", "::retire_zone_current::",
                        "::retire_current::", "::retire_cancelled_pool_member::",
                        "::settle_losing_zone_current::",
                    ])
                    + allocation + schedule,
            ),
            (
                "ring vector input",
                native + self.sum(&[
                    "::ipc_transfer::", "::ipc::serve_ipc_with_signals::",
                    "::ipc::admit::", "::ipc::run::",
                    "::substrate::ipc::transfer_with_input::",
                    "::copy_vector_input::", "::import_vectors::",
                ]) + self.qualified("PrefixCopy", "::copy_in::") + fd_storage,
            ),
            (
                "native admission",
                native
                    + self.required("::admit_entry_runtime::")?
                    + self.sum(&[
                        "::admit_fresh_root::",
                        "::process_owner::GuestTask$LT$C$C$U$C$N$GT$::new::",
                        "::process_owner::GuestThreads::new::",
                    ])
                    + allocation,
            ),
            (
                "native fork publication",
                native
                    + fork
                    + self.required("::prepare_mm::")?
                    + self.maximum("::publish_fork::")
                    + self.maximum("::root::")
                    + root,
            ),
            (
                "native fork descriptors",
                native
                    + fork
                    + self.required("::prepare_mm::")?
                    + self.maximum("::prepare_fork::")
                    + descriptors,
            ),
            (
                "native fd inheritance",
                native
                    + fork
                    + self.required("::fork_fd_table::")?
                    + fd_fork,
            ),
            (
                "native fd retirement",
                ((native + delivery).max(resume)
                    + self.sum(&["::exit_with_signal::", "::exit_with_status::"]))
                .max(native + fork)
                    + self.required("::retire_fd_table::")?
                    + fd_retire,
            ),
            (
                "native fork context",
                native
                    + fork
                    + self.maximum("::fork_child_context_boxed::")
                    + allocation,
            ),
            // Commit copies the 128-byte settlement onto the stopped CPU's
            // stack. The release of the child's space gate may also schedule
            // another lane, so retain the owner and allocation frames here.
            (
                "native fork settlement",
                native
                    + fork
                    + self.required("::settle_mm::")?
                    + allocation,
            ),
            // Admission publishes into boxed pending storage and returns before
            // parking can consume a ready reply. Charge its allocation/release
            // descent separately, never erase it from the checked population.
            (
                "native service admission",
                entry
                    + self.required("::dispatch::arm_native_service_exit::")?
                    + self.process_entry()?
                    + self.maximum("::begin_service::")
                    + self.required("::begin_service_inner::")?
                    + self.required("::prepare_service_inner::")?
                    + self.maximum("::abort_unpublished_service::")
                    + self.maximum("::release_service_claim::")
                    + allocation,
            ),
            // Return-work staging always defers a ready reply to the next
            // owner checkpoint. Admission and yield retain these frames;
            // backing reply application cannot nest beneath begin_return_work.
            (
                "host-owned return work",
                resume
                    + self.maximum("::finish_host_resume::")
                    + self.required("::begin_return_work::")?
                    + self.required("::begin_service_inner::")?
                    + (self.required("::prepare_service_inner::")?
                        + self.maximum("::abort_unpublished_service::").max(self.sum(&[
                            "::retire_closing_entry::",
                            "::retire_closing_member::",
                            "::retire_cancelled_pool_member::",
                            "::retire_thread_verdict::",
                            "::retire_thread_identity::",
                            "::lifecycle_admission_settled::",
                        ])))
                    .max(
                        self.required("::park_service::")?
                            .max(
                                self.required("::park_notice_wait::")?
                                    + self
                                        .maximum("::cancel_unpublished_service::")
                                        .max(self.maximum("::abort_unpublished_service::")),
                            )
                            + self.sum(&[
                                "::yield_service_checkpoint::",
                                "::yield_service_checkpoint_as::",
                            ]),
                    )
                    + self.maximum("::release_service_claim::")
                    + allocation,
            ),
            (
                "native service continuation",
                service
                    + self.required("::finish_service_result::")?
                        .max(self.required("::prepare_fault_repark::")?)
                    + self.maximum("::release_service_claim::")
                    + allocation,
            ),
            // An inline-completed native service drains `copyout_ready` only
            // after `begin_*_service` has returned; charge the outer service
            // exit entry plus the copyout write chain, never nested under
            // `begin_service_inner` (#4164).
            (
                "native service inline copyout",
                entry
                    + self.required("::dispatch::arm_native_service_exit::")?
                    + self.process_entry()?
                    + self.maximum("::arm_native_service_exit::_$u7b$$u7b$closure")
                    + self.maximum("::dispatch::begin_native_service::")
                    + self.sum(&[
                        "::drain_copyout::",
                        "::finish_copyout::",
                        "::copy_owner_frame::",
                        "::copy_owned_bytes::",
                    ])
                    + write,
            ),
            // Refusal folding runs after service preparation has returned.
            // It can yield or retire an adapter, but never nests a backing
            // reply under its own frame. Charge the new cold handoff path.
            (
                "native service refusal",
                entry
                    + self.required("::dispatch::arm_native_service_exit::")?
                    + self.process_entry()?
                    + self.maximum("::arm_native_service_exit::_$u7b$$u7b$closure")
                    + self.required("::settle_service_exit::")?
                    + self.maximum("::yield_service_checkpoint::").max(
                        self.sum(&[
                            "::retire_adapter_result::",
                            "::retire_native_operation::",
                            "::unpin_filtered::",
                        ]) + fd_storage.max(fd_references)
                            + fd_release.max(fd_notify).max(fd_deliver),
                    )
                    + allocation,
            ),
            (
                "native backing reply",
                service
                    + self.required("::apply_fault_reply::")?
                    // Application and physical settlement are sequential:
                    // the aligned crossing buffer is not live in descent.
                    + (self.sum(&["::grant_target::", "::root_for::"]) + root)
                        .max(self.maximum("::apply_grant::") + descriptors)
                        .max(self.required("::settle_native_descriptor_reply::")?),
            ),
            // Completed output is re-driven only after the service stack has
            // unwound. Charging `service + write` here would describe exactly
            // the forbidden nested completion/copy chain.
            (
                "ring completed copyout",
                native.max(owned_resume)
                    + self.sum(&[
                        "::drain_copyout::",
                        "::finish_copyout::",
                        "::copy_owner_frame::",
                        "::copy_owned_bytes::",
                    ])
                    + self.maximum("::complete_copyout::")
                    + self.qualified("El1PendingFamilies", "::poll::")
                    + self
                        .maximum("::complete_poll_copyout::")
                        .max(self.maximum("::complete_poll_array::"))
                    + write,
            ),
            // Readiness is gathered beneath `gather_poll`, whose frame has
            // returned before the answer's copyout runs (#3093): the
            // completed copyout above charges only `poll`'s own frame.
            (
                "ring poll readiness",
                native
                    + self.qualified("El1PendingFamilies", "::poll::")
                    + self.required("::gather_poll::")?
                    // A fresh readiness set, or a replayed one, beneath it.
                    + self
                        .maximum("::readiness_set::serve::")
                        .max(self.maximum("::readiness_set::resume::"))
                    + self.sum(&[
                        "::resolve_poll::",
                        "::resolve_poll_with_host_readiness::",
                        "::epoll_zone_only_ready_count::",
                        "::epoll_ready_count::",
                        "::member_level::",
                    ])
                    + self.maximum("::lock_epoll::"),
            ),
            (
                "ring pipe copyout",
                native
                    + self.sum(&[
                        "::ipc_transfer::",
                        "::ipc::serve_ipc_with_sigpipe::",
                        "::ipc::run::",
                    ])
                    + deliver
                    + select.max(
                        source
                            + self.maximum("::ipc::run::_$u7b$$u7b$closure")
                            + self.required("::ipc::pass::")?
                            + publish.max(
                                self.sum(&[
                                    "::transfer_with_io::",
                                    "::read_action::",
                                    "::copy_vector_range::",
                                ]) + self.qualified("PrefixCopy", "::copy_out::")
                                    + self.qualified("HeldCopy", "::copy_out::"),
                            ),
                    ),
            ),
            (
                "ring epoll copyout",
                native
                    + self.sum(&[
                        "::ipc_transfer::",
                        "::ipc::serve_ipc_with_sigpipe::",
                        "::epoll::deliver::",
                    ])
                    // A woken call goes on in the delivery it parked in, or
                    // is served again; a fresh one is served.
                    + self
                        .maximum("::epoll::serve::")
                        .max(self.maximum("::epoll::resume::"))
                    + self
                        .required("::epoll::serve_with::")?
                        .max(self.maximum("::epoll::resume_delivery::"))
                    + deliver
                    + select.max(
                        source
                            + self.maximum("::epoll::deliver::_$u7b$$u7b$closure")
                            + self.required("::epoll::report::")?
                            + (self.maximum("::epoll_harvest::harvest::")
                                + self
                                    .maximum("::epoll_harvest::")
                                    .max(self.maximum("::epoll_harvest_locked::")))
                            .max(
                                self.required("::epoll::copy_events::")?
                                    + self.qualified("HeldCopy", "::copy_out::"),
                            ),
                    ),
            ),
            ("ring pipe backing preparation", adapter_stage),
            (
                "native wait copy",
                // A resumed wait4 reruns its query beneath the whole
                // checkpoint chain (#3093).
                native.max(owned_resume + self.maximum("::resume_pending_wait::"))
                    + self.required("::wait_query::")?
                    + self.maximum("::copy_with::")
                    + write,
            ),
            (
                "declined fault signal",
                declined
                    + (self.required("::admit_entry_runtime::")?
                        + self.sum(&[
                            "::admit_fresh_root::",
                            "::process_owner::GuestTask$LT$C$C$U$C$N$GT$::new::",
                            "::process_owner::GuestThreads::new::",
                        ])
                        + allocation)
                        .max(delivery
                            + self.required("::setup_arm_signal_frame::")?
                            + self.maximum("::signal_delivery::deliver_signal_on_syscall_return::_$u7b$$u7b$closure")
                            + write)
                        .max(delivery
                            + self.sum(&[
                                "::exit_with_signal::",
                                "::exit_with_status::",
                                "::native_process_entry::publish_exit::",
                                "::finish_exit::",
                                "::publish_exit_receipt::",
                                "::insert_recursing::",
                            ])
                            + allocation),
            ),
            (
                "signal delivery copy",
                native
                    + delivery
                    + self.required("::setup_arm_signal_frame::")?
                    + self.maximum(
                        "::signal_delivery::deliver_signal_on_syscall_return::_$u7b$$u7b$closure",
                    )
                    + write,
            ),
            (
                "native service signal delivery",
                service_signal
                    + self.required("::setup_arm_signal_frame::")?
                    + self.maximum(
                        "::signal_delivery::deliver_signal_on_syscall_return::_$u7b$$u7b$closure",
                    )
                    + write,
            ),
            (
                "resumed signal delivery copy",
                resumed_signal
                    + self.required("::setup_arm_signal_frame::")?
                    + self.maximum(
                        "::signal_delivery::deliver_signal_on_syscall_return::_$u7b$$u7b$closure",
                    )
                    + write,
            ),
            // A frame-supply or copy deferral descends from the active
            // delivery frames into retain_and_defer_signal_delivery and
            // begin_service_inner (and can continue into begin_return_work).
            (
                "signal supply admission",
                (native + delivery).max(service_signal).max(resumed_signal)
                    + self.required("::retain_and_defer_signal_delivery::")?
                    + self.required("::begin_return_work::")?
                    + self.required("::begin_service_inner::")?
                    + (self.required("::prepare_service_inner::")?
                        + self.maximum("::abort_unpublished_service::").max(self.sum(&[
                            "::retire_closing_entry::",
                            "::retire_closing_member::",
                            "::retire_cancelled_pool_member::",
                            "::retire_thread_verdict::",
                            "::retire_thread_identity::",
                            "::lifecycle_admission_settled::",
                        ])))
                    .max(
                        self.required("::park_service::")?
                            .max(
                                self.required("::park_owner_wait::")?
                                    + self.maximum("::finish_owner_wait::"),
                            )
                            .max(
                                self.required("::park_notice_wait::")?
                                    + self
                                        .maximum("::cancel_unpublished_service::")
                                        .max(self.maximum("::abort_unpublished_service::")),
                            )
                            + self.sum(&[
                                "::yield_service_checkpoint::",
                                "::yield_service_checkpoint_as::",
                            ]),
                    )
                    + self
                        .maximum("::finish_service::")
                        .max(self.maximum("::take_preparation_operation::"))
                        .max(self.maximum("::restore_preparation_operation::"))
                    + self.maximum("::release_service_claim::")
                    + allocation,
            ),
            // Both ordinary returns and host-owned resume checkpoints can
            // select terminal delivery while their respective owners are live.
            (
                "signal terminal exit",
                (native + delivery).max(service_signal).max(resumed_signal)
                    + self.sum(&[
                        "::exit_with_signal::",
                        "::exit_with_status::",
                        "::native_process_entry::publish_exit::",
                        "::finish_exit::",
                        "::publish_exit_receipt::",
                        "::insert_recursing::",
                    ])
                    + allocation,
            ),
            (
                "signal return",
                native
                    + self.required("::restore_live_arm_signal_frame::")?
                    + self.sum(&[
                        "::restore_signal_frame::",
                        "::arm_signal::restore::",
                        "::arm::decode::",
                    ])
                    + allocation,
            ),
            (
                "anonymous munmap",
                entry
                    + self.required("::dispatch::dispatch_syscall::")?
                    + self.required("::serve_delegated_anonymous_for_origin::")?
                    + self.maximum("::protect_existing_el1_private_pages::")
                    + descriptors,
            ),
            (
                "metadata grant",
                entry
                    + self.required("::serve_grant_hw::")?
                    + self.sum(&["::apply_grant::", "::execute_grant::"])
                    + descriptors,
            ),
            (
                "backing retirement",
                entry
                    + self.required("::serve_backing_maintenance_hw::")?
                    + self.maximum("::begin_backing_maintenance::")
                    + root
                    + descriptors,
            ),
            (
                "descriptor drain",
                entry
                    + self.maximum("::drain_before_el0_hw::")
                    + self.maximum("::dispatch_fault::")
                    + self.maximum("HardwareDescriptorTxnApplier")
                    + descriptors,
            ),
        ];
        let mut report = Vec::new();
        let mut failures = Vec::new();
        for (name, bytes) in chains {
            let chain_limit = retained_chain_limit(name, limit);
            let line = format!(
                "EL1 stack {name}: {bytes} / {chain_limit} bytes (stack {stack_size}, vector included)"
            );
            // #1426 recovers a KiB beneath the existing retained ceiling.
            // Preserve that reserve across every compiled feature closure.
            let reserve = if name == "native backing reply" {
                1024
            } else {
                0
            };
            if bytes > chain_limit.saturating_sub(reserve) {
                failures.push(format!("{line}; required headroom {reserve} bytes"));
            }
            report.push(line);
        }
        // No new giant frame may hide outside the registered chain families.
        for (name, size) in &self.0 {
            if *size > stack_size * 3 / 16 {
                failures.push(format!(
                    "EL1 individual frame {name}: {size} > {} bytes",
                    stack_size * 3 / 16
                ));
            }
        }
        if failures.is_empty() {
            Ok(report)
        } else {
            Err(failures.join("\n"))
        }
    }
}

/// The scheduler's switch: it loads the next thread and runs that thread's
/// resume (a wait4 checkpoint, a signal delivery) on the current stack.
/// The entry tail that runs an owed switch is a switch too: a park that
/// called it directly would nest the resumed thread beneath its own frames
/// exactly as a direct `run_next` would.
const SWITCHES: [&str; 5] = [
    "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::run_next::",
    "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::run_ready::",
    "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::idle::",
    "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::run_entry_switch::",
    "carrick_el1_linux::dispatch::run_owed_entry_switch::",
];

/// The only frames that may call a [`SWITCHES`] function: the scheduler's
/// own loop and the entry boundaries, whose stack holds nothing but the
/// vector record and the entry frames the `resume` chains charge. A park
/// site (an IPC transfer, a fault wait, a futex wait, an exit) that switched
/// itself would nest the whole resumed thread beneath its own frames: the
/// arm64 apt overflow of #3093 resumed a wait4 checkpoint under
/// `serve_ipc_with_signals`. A park owes its switch to the entry instead.
const SWITCH_VENUES: [&str; 10] = [
    "carrick_el1_syscall",
    "carrick_el1_linux::dispatch::run_owed_entry_switch::",
    "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::run_next::",
    "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::idle::",
    "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::idle_entry::",
    "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::preempt_record::",
    "carrick_el1::substrate::sched::Sched$LT$C$C$U$GT$::run_entry_switch::",
    "carrick_el1_linux::dispatch::dispatch_irq::",
    "carrick_el1_linux::dispatch::dispatch_irq_with_regions::",
    "carrick_el1_linux::dispatch::dispatch_entry::",
];

/// Refuse a scheduler switch called from anywhere but an entry boundary
/// ([`SWITCH_VENUES`]). Direct `bl`/`b` edges suffice: a caller that inlines
/// the switch's own callers still branches to one of [`SWITCHES`].
pub(crate) fn check_switch_venues(disassembly: &str) -> Result<(), String> {
    let mut current: Option<&str> = None;
    let mut seen = false;
    let mut failures = std::collections::BTreeSet::new();
    for line in disassembly.lines() {
        let line = line.trim();
        if let Some((address, name)) = line.strip_suffix(">:").and_then(|s| s.split_once(" <"))
            && u64::from_str_radix(address, 16).is_ok()
        {
            current = Some(name);
            continue;
        }
        let Some(caller) = current else {
            continue;
        };
        let Some((_, instruction)) = line.split_once(':') else {
            continue;
        };
        let mut words = instruction.split_whitespace();
        let mnemonic = words.next();
        if !matches!(mnemonic, Some("bl" | "b")) {
            continue;
        }
        let Some(target) = instruction
            .split_once(" <")
            .and_then(|(_, rest)| rest.strip_suffix('>'))
        else {
            continue;
        };
        // A plain `b` to an interior label of the caller itself
        // (`b <f+0x98>` from `f`) is control flow within that function, not
        // a call into a switch. A `bl` adds a frame even to the caller itself,
        // and a `b` to its entry is a re-entry: both are still measured.
        if mnemonic == Some("b")
            && target
                .split_once('+')
                .is_some_and(|(base, offset)| base == caller && is_interior_offset(offset))
        {
            continue;
        }
        if !SWITCHES.iter().any(|switch| target.starts_with(switch)) {
            continue;
        }
        seen = true;
        if !SWITCH_VENUES.iter().any(|venue| caller.starts_with(venue)) {
            failures.insert(format!(
                "EL1 scheduler switch outside an entry: {caller} -> {target}"
            ));
        }
    }
    if !seen {
        return Err("no EL1 scheduler switch measured".to_owned());
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.into_iter().collect::<Vec<_>>().join("\n"))
    }
}

/// `0x98` (from `f+0x98`): a nonzero hexadecimal offset, so a label past
/// the function's entry.
fn is_interior_offset(offset: &str) -> bool {
    offset
        .strip_prefix("0x")
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .is_some_and(|value| value != 0)
}

#[cfg(test)]
#[path = "frame_budget_tests.rs"]
mod tests;
