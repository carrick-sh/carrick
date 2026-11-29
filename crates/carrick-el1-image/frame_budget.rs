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
            + self.required("::aarch64_process::with_admitted_process::_$u7b$$u7b$closure")?)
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
        let write = self.required("::copy_signal_bytes::")?
            + self.required("::access_user_target::")?
            + self
                .maximum("::write_user_bytes::")
                .max(self.maximum("::prepare_user_write::"))
            + self.maximum("::write_user_target::")
            + self.sum(&["::authorize::", "::root_for::"])
            + root;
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
                        "::substrate::ipc::transfer::",
                        "::prepare_copyout::",
                        "::prepare_owned_copyout::",
                        "::prepare_owned_write::",
                    ])
                    + self.qualified("PrefixCopy", "::copy_out::")
                    + self.qualified("OwnerCopy", "::copy_out::")
                    + write,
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
mod tests {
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
        "x::aarch64_process::with_admitted_process::_$u7b$$u7b$closure$u7d$$u7d$::h0";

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
             ::aarch64_process::with_admitted_process::_$u7b$$u7b$closure"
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
}
