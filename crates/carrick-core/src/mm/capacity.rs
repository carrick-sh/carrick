//! The sole bounded metadata allocator and extent accounting.

pub const MIN_BLOCK_SIZE: usize = 32;
pub const HEADER_SIZE: usize = 32;
/// Two size classes per power of two from 64 bytes, through 2^37 bytes.
/// Every class but the last is bounded above, so a block in any class
/// above a request's class fits it: the two-head search below never misses
/// a fitting block because a smaller one in a catch-all class was freed
/// last (#1715: with 28 classes, everything from 768 KiB up shared one).
pub const NUM_BINS: usize = 64;
pub const MAX_EXTENTS: usize = 128;
pub const BLOCK_MAGIC: u16 = 0xCA77;
pub const NO_PREV_BLOCK: u32 = 0xFFFF_FFFF;

/// Boundary tag block header preceding every allocated and free payload.
#[repr(C, align(16))]
pub struct BlockHeader {
    /// Integrity magic (`0xCA77`).
    pub magic: u16,
    /// Containing extent index in the allocator's extent table.
    pub extent_idx: u8,
    /// Allocation flag (`true` when in active use, `false` when free).
    pub is_allocated: bool,
    /// Relative offset to preceding physical block within the extent, or `NO_PREV_BLOCK`.
    pub prev_phys_offset: u32,
    /// Total block size in bytes (including this 32-byte header).
    pub size: usize,
    /// Intrusive free-list pointer to previous free block in the bin.
    pub prev_free: *mut BlockHeader,
    /// Intrusive free-list pointer to next free block in the bin.
    pub next_free: *mut BlockHeader,
}

const _: () = assert!(core::mem::size_of::<BlockHeader>() == HEADER_SIZE);
const _: () = assert!(core::mem::align_of::<BlockHeader>() == 16);

/// Descriptor for an admitted contiguous memory extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentDescriptor {
    pub base_va: u64,
    pub size: usize,
    pub kind: ExtentKind,
    pub state: ExtentState,
    pub live_allocations: usize,
}

impl ExtentDescriptor {
    pub const fn unused() -> Self {
        Self {
            base_va: 0,
            size: 0,
            kind: ExtentKind::Bootstrap,
            state: ExtentState::Unused,
            live_allocations: 0,
        }
    }
}

/// Provenance of an extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentKind {
    /// Pre-mapped bootstrap arena in the EL1 region (e.g. 9 MiB bootstrap).
    Bootstrap,
    /// Dynamically granted extent from the host hypervisor.
    Dynamic { token: u64 },
}

/// State of an extent descriptor slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentState {
    Unused,
    Active,
    PendingReturn,
    ReturnRequested,
    Returned,
}

/// Dynamic extent to be returned to the host hypervisor after complete deallocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentToReturn {
    pub base_va: u64,
    pub size: usize,
    pub token: u64,
    pub slot_idx: usize,
}

pub use carrick_core_abi::ExtentGrantReceipt;

/// Errors occurring during extent admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentAdmissionError {
    TableFull,
    InvalidSize,
    InvalidAlignment,
    OverlapWithExisting,
    BufferTooSmall,
}

/// Operation metrics recorded during allocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllocMetrics {
    pub bins_checked: usize,
    pub blocks_inspected: usize,
    pub splits_performed: usize,
}

/// Operation metrics recorded during deallocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeallocMetrics {
    pub merges_performed: usize,
}

/// Bounded segregated-fit allocator core.
pub struct MetadataAllocatorCore {
    bins: [*mut BlockHeader; NUM_BINS],
    active_bins: u64,
    extents: [ExtentDescriptor; MAX_EXTENTS],
    extents_admitted_count: usize,
    active_extents_count: usize,
    pending_return_count: usize,
    return_requested_count: usize,
    total_capacity_bytes: usize,
    allocated_bytes: usize,
    /// The most `allocated_bytes` has been (#3231 heap gauge).
    high_water_bytes: usize,
    #[cfg(any(target_os = "none", test, feature = "host-test"))]
    grant_denied_pending: bool,
}

// SAFETY: All raw pointers point into admitted memory buffers protected by external synchronization.
unsafe impl Send for MetadataAllocatorCore {}

impl Default for MetadataAllocatorCore {
    fn default() -> Self {
        Self::new()
    }
}

/// Where a free block at `block_addr` of `block_size` bytes would place
/// a `size`-byte payload aligned to `align` (a power of two): the prefix
/// before the payload's header, or `None` when it does not fit. Every step
/// is checked: an alignment that runs past the top of the address space
/// does not fit, it never wraps to a small prefix.
#[inline]
fn fit_prefix(block_addr: usize, block_size: usize, size: usize, align: usize) -> Option<usize> {
    let min_p = block_addr.checked_add(HEADER_SIZE)?;
    let mut p = min_p.checked_add(align - 1)? & !(align - 1);
    let mut prefix = (p - HEADER_SIZE) - block_addr;
    if prefix > 0 && prefix < MIN_BLOCK_SIZE {
        p = p.checked_add(align)?;
        prefix = (p - HEADER_SIZE) - block_addr;
    }
    let total_needed = prefix.checked_add(HEADER_SIZE)?.checked_add(size)?;
    (total_needed <= block_size).then_some(prefix)
}

impl MetadataAllocatorCore {
    /// Create a new empty allocator state.
    pub const fn new() -> Self {
        Self {
            bins: [core::ptr::null_mut(); NUM_BINS],
            active_bins: 0,
            extents: [ExtentDescriptor::unused(); MAX_EXTENTS],
            extents_admitted_count: 0,
            active_extents_count: 0,
            pending_return_count: 0,
            return_requested_count: 0,
            total_capacity_bytes: 0,
            allocated_bytes: 0,
            high_water_bytes: 0,
            #[cfg(any(target_os = "none", test, feature = "host-test"))]
            grant_denied_pending: false,
        }
    }

    #[cfg(any(target_os = "none", test, feature = "host-test"))]
    pub fn note_grant_denied(&mut self) {
        self.grant_denied_pending = true;
    }

    #[cfg(any(target_os = "none", test, feature = "host-test"))]
    pub fn take_grant_denied(&mut self) -> bool {
        core::mem::replace(&mut self.grant_denied_pending, false)
    }

    /// Calculate bin index for a given required block size.
    #[inline]
    pub fn bin_for_size(size: usize) -> usize {
        if size <= 64 {
            return 0;
        }
        let fls = (usize::BITS - 1 - size.leading_zeros()) as usize;
        if fls <= 6 {
            return 0;
        }
        let half = 1usize << (fls - 1);
        let bin = (fls - 6) * 2 + usize::from(size & half != 0);
        bin.min(NUM_BINS - 1)
    }

    #[inline]
    fn insert_free_block(&mut self, block: *mut BlockHeader) {
        unsafe {
            let size = (*block).size;
            let bin = Self::bin_for_size(size);
            let head = self.bins[bin];

            (*block).prev_free = core::ptr::null_mut();
            (*block).next_free = head;
            (*block).is_allocated = false;
            (*block).magic = BLOCK_MAGIC;

            if !head.is_null() {
                (*head).prev_free = block;
            }
            self.bins[bin] = block;
            self.active_bins |= 1u64 << bin;
        }
    }

    #[inline]
    fn unlink_free_block(&mut self, block: *mut BlockHeader) {
        unsafe {
            let bin = Self::bin_for_size((*block).size);
            let prev = (*block).prev_free;
            let next = (*block).next_free;

            if !prev.is_null() {
                (*prev).next_free = next;
            } else {
                self.bins[bin] = next;
                if next.is_null() {
                    self.active_bins &= !(1u64 << bin);
                }
            }

            if !next.is_null() {
                (*next).prev_free = prev;
            }

            (*block).prev_free = core::ptr::null_mut();
            (*block).next_free = core::ptr::null_mut();
        }
    }

    /// The prefix at which a free block satisfies a requested payload size
    /// and alignment, or `None` when it cannot.
    #[inline]
    fn can_fit(&self, block: *mut BlockHeader, size: usize, align: usize) -> Option<usize> {
        // SAFETY: `block` is a live free block's header.
        let block_size = unsafe { (*block).size };
        fit_prefix(block as usize, block_size, size, align)
    }

    /// Calculate required host grant size to satisfy layout requirements.
    pub fn needed_grant_size(&self, size: usize, align: usize) -> Option<usize> {
        let max_block_req = size
            .checked_add(HEADER_SIZE)?
            .checked_add(align)?
            .checked_add(MIN_BLOCK_SIZE)?;
        let min_quantum = carrick_core_abi::EL1_DYNAMIC_METADATA_EXTENT_SIZE;
        let needed = max_block_req.max(min_quantum);
        Some(needed.checked_add(0x0FFF)? & !0x0FFF)
    }

    /// Admit an extent into the allocator.
    pub fn admit_extent(
        &mut self,
        base_va: u64,
        size: usize,
        kind: ExtentKind,
    ) -> Result<usize, ExtentAdmissionError> {
        if size < MIN_BLOCK_SIZE || !size.is_multiple_of(16) {
            return Err(ExtentAdmissionError::InvalidSize);
        }
        if base_va == 0 || !(base_va as usize).is_multiple_of(16) {
            return Err(ExtentAdmissionError::InvalidAlignment);
        }

        let end_va = base_va
            .checked_add(size as u64)
            .ok_or(ExtentAdmissionError::InvalidSize)?;

        // Authenticate non-overlap with any currently active extents
        for ext in &self.extents {
            if matches!(
                ext.state,
                ExtentState::Active | ExtentState::PendingReturn | ExtentState::ReturnRequested
            ) {
                let ext_end = ext.base_va.saturating_add(ext.size as u64);
                if base_va < ext_end && end_va > ext.base_va {
                    return Err(ExtentAdmissionError::OverlapWithExisting);
                }
            }
        }

        // Find a free descriptor slot
        let slot_idx = self
            .extents
            .iter()
            .position(|e| e.state == ExtentState::Unused || e.state == ExtentState::Returned)
            .ok_or(ExtentAdmissionError::TableFull)?;

        self.extents[slot_idx] = ExtentDescriptor {
            base_va,
            size,
            kind,
            state: ExtentState::Active,
            live_allocations: 0,
        };
        self.extents_admitted_count += 1;
        self.active_extents_count += 1;
        self.total_capacity_bytes += size;

        // Initialize extent as one single free block
        unsafe {
            let initial_block = base_va as *mut BlockHeader;
            (*initial_block).size = size;
            (*initial_block).prev_phys_offset = NO_PREV_BLOCK;
            (*initial_block).extent_idx = slot_idx as u8;
            (*initial_block).is_allocated = false;
            (*initial_block).magic = BLOCK_MAGIC;
            self.insert_free_block(initial_block);
        }

        Ok(slot_idx)
    }

    /// Allocate a block satisfying layout requirements, recording structural work metrics.
    pub fn allocate_with_metrics(
        &mut self,
        size: usize,
        align: usize,
    ) -> (Option<*mut u8>, AllocMetrics) {
        let metrics = AllocMetrics::default();
        if align == 0 || !align.is_power_of_two() {
            return (None, metrics);
        }
        let align = align.max(16);
        let Some(aligned_size) = size.max(1).checked_add(15).map(|value| value & !15) else {
            return (None, metrics);
        };
        let Some(max_needed) = aligned_size
            .checked_add(HEADER_SIZE)
            .and_then(|value| value.checked_add(align))
            .and_then(|value| value.checked_add(MIN_BLOCK_SIZE))
        else {
            return (None, metrics);
        };
        let target_bin = Self::bin_for_size(max_needed);

        let mut metrics = metrics;
        let mut chosen: Option<(*mut BlockHeader, usize)> = None;

        // 1. Try head of target bin
        if (self.active_bins & (1u64 << target_bin)) != 0 {
            metrics.bins_checked += 1;
            let head = self.bins[target_bin];
            if !head.is_null() {
                metrics.blocks_inspected += 1;
                chosen = self
                    .can_fit(head, aligned_size, align)
                    .map(|prefix| (head, prefix));
            }
        }

        // 2. If target bin head didn't fit, check head of next non-empty bin
        if chosen.is_none() && target_bin + 1 < NUM_BINS {
            let mask = !((1u64 << (target_bin + 1)) - 1);
            let next_bins = self.active_bins & mask;
            if next_bins != 0 {
                metrics.bins_checked += 1;
                let bin = next_bins.trailing_zeros() as usize;
                let head = self.bins[bin];
                if !head.is_null() {
                    metrics.blocks_inspected += 1;
                    chosen = self
                        .can_fit(head, aligned_size, align)
                        .map(|prefix| (head, prefix));
                }
            }
        }

        let Some((chosen_block, prefix_size)) = chosen else {
            return (None, metrics);
        };

        self.unlink_free_block(chosen_block);

        unsafe {
            let block_addr = chosen_block as usize;
            let orig_block_size = (*chosen_block).size;
            let extent_idx = (*chosen_block).extent_idx as usize;
            let orig_prev_phys = (*chosen_block).prev_phys_offset;
            let extent_base = self.extents[extent_idx].base_va as usize;

            let mut cur_block_addr = block_addr;
            let mut cur_prev_phys = orig_prev_phys;

            // Prefix split
            if prefix_size >= MIN_BLOCK_SIZE {
                metrics.splits_performed += 1;
                let prefix_block = block_addr as *mut BlockHeader;
                (*prefix_block).size = prefix_size;
                (*prefix_block).extent_idx = extent_idx as u8;
                (*prefix_block).prev_phys_offset = orig_prev_phys;
                (*prefix_block).is_allocated = false;
                (*prefix_block).magic = BLOCK_MAGIC;
                self.insert_free_block(prefix_block);

                cur_block_addr = block_addr + prefix_size;
                cur_prev_phys = (block_addr - extent_base) as u32;
            }

            let allocated_block = cur_block_addr as *mut BlockHeader;
            let remaining_from_cur = orig_block_size - prefix_size;
            let needed_for_alloc = HEADER_SIZE + aligned_size;
            let suffix_size = remaining_from_cur.saturating_sub(needed_for_alloc);

            // Suffix split
            if suffix_size >= MIN_BLOCK_SIZE {
                metrics.splits_performed += 1;
                let actual_alloc_size = remaining_from_cur - suffix_size;
                (*allocated_block).size = actual_alloc_size;

                let suffix_addr = cur_block_addr + actual_alloc_size;
                let suffix_block = suffix_addr as *mut BlockHeader;
                (*suffix_block).size = suffix_size;
                (*suffix_block).extent_idx = extent_idx as u8;
                (*suffix_block).prev_phys_offset = (cur_block_addr - extent_base) as u32;
                (*suffix_block).is_allocated = false;
                (*suffix_block).magic = BLOCK_MAGIC;

                let after_suffix_offset = (suffix_addr + suffix_size) - extent_base;
                if after_suffix_offset < self.extents[extent_idx].size {
                    let after_suffix = (extent_base + after_suffix_offset) as *mut BlockHeader;
                    (*after_suffix).prev_phys_offset = (suffix_addr - extent_base) as u32;
                }

                self.insert_free_block(suffix_block);
            } else {
                (*allocated_block).size = remaining_from_cur;

                let after_alloc_offset = (cur_block_addr + remaining_from_cur) - extent_base;
                if after_alloc_offset < self.extents[extent_idx].size {
                    let after_alloc = (extent_base + after_alloc_offset) as *mut BlockHeader;
                    (*after_alloc).prev_phys_offset = (cur_block_addr - extent_base) as u32;
                }
            }

            (*allocated_block).extent_idx = extent_idx as u8;
            (*allocated_block).prev_phys_offset = cur_prev_phys;
            (*allocated_block).is_allocated = true;
            (*allocated_block).magic = BLOCK_MAGIC;
            (*allocated_block).prev_free = core::ptr::null_mut();
            (*allocated_block).next_free = core::ptr::null_mut();

            self.extents[extent_idx].live_allocations += 1;
            self.allocated_bytes += (*allocated_block).size;
            self.high_water_bytes = self.high_water_bytes.max(self.allocated_bytes);

            let payload_ptr = (cur_block_addr + HEADER_SIZE) as *mut u8;
            (Some(payload_ptr), metrics)
        }
    }

    /// Allocate a block satisfying layout requirements.
    pub fn allocate(&mut self, size: usize, align: usize) -> Option<*mut u8> {
        let (ptr, _) = self.allocate_with_metrics(size, align);
        ptr
    }

    /// Deallocate a previously allocated block, recording structural work metrics.
    pub fn deallocate_with_metrics(
        &mut self,
        ptr: *mut u8,
        _align: usize,
    ) -> (Option<ExtentToReturn>, DeallocMetrics) {
        if ptr.is_null() || (ptr as usize) < HEADER_SIZE {
            return (None, DeallocMetrics::default());
        }

        let mut metrics = DeallocMetrics::default();
        let mut block = (ptr as usize - HEADER_SIZE) as *mut BlockHeader;

        unsafe {
            if (*block).magic != BLOCK_MAGIC || !(*block).is_allocated {
                return (None, metrics);
            }

            let extent_idx = (*block).extent_idx as usize;
            if extent_idx >= MAX_EXTENTS || self.extents[extent_idx].state != ExtentState::Active {
                return (None, metrics);
            }

            (*block).is_allocated = false;
            self.extents[extent_idx].live_allocations =
                self.extents[extent_idx].live_allocations.saturating_sub(1);
            self.allocated_bytes = self.allocated_bytes.saturating_sub((*block).size);

            let extent_base = self.extents[extent_idx].base_va as usize;
            let extent_size = self.extents[extent_idx].size;

            // 1. Coalesce with physically subsequent block if free
            let next_offset = (block as usize + (*block).size) - extent_base;
            if next_offset < extent_size {
                let next_phys = (extent_base + next_offset) as *mut BlockHeader;
                if (*next_phys).magic == BLOCK_MAGIC && !(*next_phys).is_allocated {
                    metrics.merges_performed += 1;
                    self.unlink_free_block(next_phys);
                    (*block).size += (*next_phys).size;

                    let after_next_offset = (block as usize + (*block).size) - extent_base;
                    if after_next_offset < extent_size {
                        let after_next = (extent_base + after_next_offset) as *mut BlockHeader;
                        (*after_next).prev_phys_offset = (block as usize - extent_base) as u32;
                    }
                }
            }

            // 2. Coalesce with physically preceding block if free
            if (*block).prev_phys_offset != NO_PREV_BLOCK {
                let prev_phys =
                    (extent_base + (*block).prev_phys_offset as usize) as *mut BlockHeader;
                if (*prev_phys).magic == BLOCK_MAGIC && !(*prev_phys).is_allocated {
                    metrics.merges_performed += 1;
                    self.unlink_free_block(prev_phys);
                    (*prev_phys).size += (*block).size;

                    let after_offset = (prev_phys as usize + (*prev_phys).size) - extent_base;
                    if after_offset < extent_size {
                        let after = (extent_base + after_offset) as *mut BlockHeader;
                        (*after).prev_phys_offset = (prev_phys as usize - extent_base) as u32;
                    }

                    block = prev_phys;
                }
            }

            // 3. Dynamic extent reclamation check
            if let ExtentKind::Dynamic { token } = self.extents[extent_idx].kind
                && self.extents[extent_idx].live_allocations == 0
                && (*block).size == extent_size
            {
                self.set_extent_state(extent_idx, ExtentState::PendingReturn);

                return (
                    Some(ExtentToReturn {
                        base_va: self.extents[extent_idx].base_va,
                        size: extent_size,
                        token,
                        slot_idx: extent_idx,
                    }),
                    metrics,
                );
            }

            self.insert_free_block(block);
            (None, metrics)
        }
    }

    fn set_extent_state(&mut self, slot_idx: usize, next: ExtentState) {
        let prev = self.extents[slot_idx].state;
        if prev == next {
            return;
        }
        match prev {
            ExtentState::PendingReturn => {
                self.pending_return_count = self.pending_return_count.saturating_sub(1);
            }
            ExtentState::ReturnRequested => {
                self.return_requested_count = self.return_requested_count.saturating_sub(1);
            }
            _ => {}
        }
        match next {
            ExtentState::PendingReturn => self.pending_return_count += 1,
            ExtentState::ReturnRequested => self.return_requested_count += 1,
            _ => {}
        }
        self.extents[slot_idx].state = next;
    }

    /// Prepare to deallocate a block, returning dynamic extent to return if ready.
    pub fn prepare_deallocate_extent(
        &mut self,
        ptr: *mut u8,
        align: usize,
    ) -> Option<ExtentToReturn> {
        let (to_return, _) = self.deallocate_with_metrics(ptr, align);
        to_return
    }

    fn authenticates_return(&self, receipt: ExtentToReturn) -> bool {
        self.extents.get(receipt.slot_idx).is_some_and(|extent| {
            matches!(
                extent.state,
                ExtentState::PendingReturn | ExtentState::ReturnRequested
            ) && extent.base_va == receipt.base_va
                && extent.size == receipt.size
                && extent.kind
                    == ExtentKind::Dynamic {
                        token: receipt.token,
                    }
        })
    }

    /// Complete the exact dynamic extent return after backend confirmation.
    pub fn complete_extent_return(&mut self, receipt: ExtentToReturn) -> bool {
        if !self.authenticates_return(receipt) {
            return false;
        }
        self.set_extent_state(receipt.slot_idx, ExtentState::Returned);
        self.active_extents_count = self.active_extents_count.saturating_sub(1);
        self.total_capacity_bytes = self.total_capacity_bytes.saturating_sub(receipt.size);
        true
    }

    /// Cancel only the exact refused return, retaining the successor unchanged.
    pub fn cancel_extent_return(&mut self, receipt: ExtentToReturn) -> bool {
        if !self.authenticates_return(receipt) {
            return false;
        }
        self.set_extent_state(receipt.slot_idx, ExtentState::Active);
        unsafe {
            let initial_block = receipt.base_va as *mut BlockHeader;
            (*initial_block).size = receipt.size;
            (*initial_block).prev_phys_offset = NO_PREV_BLOCK;
            (*initial_block).extent_idx = receipt.slot_idx as u8;
            (*initial_block).is_allocated = false;
            (*initial_block).magic = BLOCK_MAGIC;
            self.insert_free_block(initial_block);
        }
        true
    }

    /// Deallocate a previously allocated block.
    pub fn deallocate(&mut self, ptr: *mut u8, align: usize) -> Option<ExtentToReturn> {
        self.prepare_deallocate_extent(ptr, align)
    }

    /// Retire unused grants only when allocation transactions have quiesced.
    /// An empty new grant may still serve a suspended allocation; ordinary
    /// allocation/deallocation and progress checks must leave it available.
    /// The caller holds the allocator lock across drain and return selection.
    #[cfg(any(target_os = "none", test, feature = "host-test"))]
    pub fn prepare_unused_extent_returns(&mut self) {
        for slot_idx in 0..MAX_EXTENTS {
            let extent = self.extents[slot_idx];
            if extent.state == ExtentState::Active
                && extent.live_allocations == 0
                && matches!(extent.kind, ExtentKind::Dynamic { .. })
            {
                self.unlink_free_block(extent.base_va as *mut BlockHeader);
                self.set_extent_state(slot_idx, ExtentState::PendingReturn);
            }
        }
    }

    /// Select one exact return in the fixed 128-descriptor table.
    #[cfg(any(target_os = "none", test, feature = "host-test"))]
    pub fn next_pending_return(&self) -> Option<ExtentToReturn> {
        if self.pending_return_count == 0 {
            return None;
        }
        let slot_idx = self.extents.iter().position(|extent| {
            matches!(extent.kind, ExtentKind::Dynamic { .. })
                && extent.state == ExtentState::PendingReturn
        })?;
        let extent = self.extents[slot_idx];
        let ExtentKind::Dynamic { token } = extent.kind else {
            return None;
        };
        Some(ExtentToReturn {
            base_va: extent.base_va,
            size: extent.size,
            token,
            slot_idx,
        })
    }

    #[cfg(any(target_os = "none", test, feature = "host-test"))]
    pub fn mark_return_requested(&mut self, slot_idx: usize) {
        if slot_idx < MAX_EXTENTS && self.extents[slot_idx].state == ExtentState::PendingReturn {
            self.set_extent_state(slot_idx, ExtentState::ReturnRequested);
        }
    }

    #[cfg(any(target_os = "none", test, feature = "host-test"))]
    pub fn has_pending_return(&self) -> bool {
        self.pending_return_count != 0 || self.return_requested_count != 0
    }

    pub fn extent(&self, index: usize) -> Option<&ExtentDescriptor> {
        self.extents.get(index)
    }

    /// The payload must be a live allocation owned by this allocator.
    /// # Safety
    /// The caller retains exclusive lifetime custody until the view is read.
    pub unsafe fn allocation_extent(&self, ptr: *mut u8) -> Option<ExtentGrantReceipt> {
        let index = unsafe { (*(ptr.sub(HEADER_SIZE).cast::<BlockHeader>())).extent_idx as usize };
        let extent = self.extents.get(index)?;
        Some(ExtentGrantReceipt {
            base_va: extent.base_va,
            size: extent.size,
            token: match extent.kind {
                ExtentKind::Bootstrap => 0,
                ExtentKind::Dynamic { token } => token,
            },
        })
    }

    /// Read diagnostics snapshot.
    pub fn diagnostics(&self) -> AllocatorDiagnostics {
        AllocatorDiagnostics {
            extents_admitted: self.extents_admitted_count,
            active_extents: self.active_extents_count,
            total_capacity_bytes: self.total_capacity_bytes,
            allocated_bytes: self.allocated_bytes,
            high_water_bytes: self.high_water_bytes,
            active_bins_mask: self.active_bins,
        }
    }

    /// The largest free block, header included: the largest of the highest
    /// non-empty bin, whose class bounds every block below it. Walks one
    /// bin's list, so callers read it on a miss, not per allocation.
    pub fn largest_free_block(&self) -> usize {
        if self.active_bins == 0 {
            return 0;
        }
        let bin = (u64::BITS - 1 - self.active_bins.leading_zeros()) as usize;
        let mut largest = 0;
        let mut block = self.bins[bin];
        while !block.is_null() {
            // SAFETY: free-list links point at free blocks in admitted
            // extents; the caller holds the allocator.
            unsafe {
                largest = largest.max((*block).size);
                block = (*block).next_free;
            }
        }
        largest
    }
}

/// Snapshot of allocator operational diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocatorDiagnostics {
    pub extents_admitted: usize,
    pub active_extents: usize,
    pub total_capacity_bytes: usize,
    pub allocated_bytes: usize,
    pub high_water_bytes: usize,
    pub active_bins_mask: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::alloc::Layout;
    use std::vec;
    use std::vec::Vec;

    #[test]
    fn test_arbitrary_alignments_and_memory_writes() {
        let mut backing = vec![0u8; 1024 * 1024];
        let base = backing.as_mut_ptr() as u64;
        let mut alloc = MetadataAllocatorCore::new();
        alloc
            .admit_extent(base, backing.len(), ExtentKind::Bootstrap)
            .expect("admit bootstrap");

        let test_alignments = [16, 32, 64, 128, 256, 512, 1024, 2048, 4096];
        for &align in &test_alignments {
            let layout = Layout::from_size_align(128, align).unwrap();
            let (ptr_opt, metrics) = alloc.allocate_with_metrics(layout.size(), layout.align());
            let ptr = ptr_opt.expect("allocate aligned block");
            assert_eq!(
                ptr as usize % align,
                0,
                "payload address must strictly satisfy alignment {align}"
            );
            assert!(metrics.bins_checked <= 2);
            assert!(metrics.blocks_inspected <= 2);
            assert!(metrics.splits_performed <= 2);

            unsafe {
                core::ptr::write_bytes(ptr, 0xCC, 128);
                for j in 0..128 {
                    assert_eq!(*ptr.add(j), 0xCC);
                }
            }

            let (to_return, dealloc_metrics) = alloc.deallocate_with_metrics(ptr, layout.align());
            assert!(to_return.is_none());
            assert!(dealloc_metrics.merges_performed <= 2);
        }

        let diag = alloc.diagnostics();
        assert_eq!(diag.allocated_bytes, 0);
    }

    #[test]
    fn test_fragmentation_coalescing_and_reuse() {
        let mut arena = vec![0u8; 64 * 1024];
        let base = arena.as_mut_ptr() as u64;
        let mut alloc = MetadataAllocatorCore::new();
        alloc
            .admit_extent(base, arena.len(), ExtentKind::Bootstrap)
            .expect("admit");

        let l = Layout::from_size_align(128, 16).unwrap();
        let p_a = alloc.allocate(l.size(), l.align()).unwrap();
        let p_b = alloc.allocate(l.size(), l.align()).unwrap();
        let p_c = alloc.allocate(l.size(), l.align()).unwrap();

        // Free B and C (they coalesce together)
        alloc.deallocate(p_b, l.align());
        alloc.deallocate(p_c, l.align());

        // Allocate larger block fitting in coalesced B+C
        let big_l = Layout::from_size_align(256, 16).unwrap();
        let p_bc = alloc.allocate(big_l.size(), big_l.align()).unwrap();
        assert_eq!(p_bc, p_b, "coalesced B+C space must be reused");

        alloc.deallocate(p_a, l.align());
        alloc.deallocate(p_bc, big_l.align());

        let diag = alloc.diagnostics();
        assert_eq!(diag.allocated_bytes, 0);
    }

    #[repr(C, align(4096))]
    struct PrefixSplitArena([u8; 4096]);

    /// A 768-byte free hole starts on a 256-byte boundary. Reusing it for
    /// (size=512, align=256) leaves a 224-byte prefix and no suffix.
    fn prefix_split_fixture() -> (
        std::boxed::Box<PrefixSplitArena>,
        MetadataAllocatorCore,
        *mut u8,
        *mut u8,
    ) {
        let mut backing = std::boxed::Box::new(PrefixSplitArena([0; 4096]));
        let base = backing.0.as_mut_ptr() as u64;
        let mut allocator = MetadataAllocatorCore::new();
        allocator
            .admit_extent(base, 4096, ExtentKind::Bootstrap)
            .unwrap();
        let hole = allocator.allocate(736, 16).unwrap();
        let following = allocator.allocate(96, 16).unwrap();
        let _guard = allocator.allocate(96, 16).unwrap();
        allocator.deallocate(hole, 16);
        let (live, metrics) = allocator.allocate_with_metrics(512, 256);
        let live = live.unwrap();
        assert_eq!(live as u64, base + 256);
        assert_eq!(following as u64, base + 800);
        assert_eq!(metrics.splits_performed, 1);
        assert!(metrics.bins_checked <= 2 && metrics.blocks_inspected <= 2);
        (backing, allocator, live, following)
    }

    #[test]
    fn prefix_only_split_keeps_following_physical_predecessor() {
        let (backing, _allocator, live, following) = prefix_split_fixture();
        // SAFETY: both payloads are live allocations in retained aligned RAM.
        let predecessor =
            unsafe { (*following.sub(HEADER_SIZE).cast::<BlockHeader>()).prev_phys_offset };
        let live_header_offset = live as usize - HEADER_SIZE - backing.0.as_ptr() as usize;
        assert_eq!(
            predecessor as usize, live_header_offset,
            "following block must name the live allocation, not its free prefix"
        );
    }

    #[test]
    fn prefix_only_split_payload_writes_cannot_corrupt_free_links() {
        let (backing, mut allocator, live, following) = prefix_split_fixture();
        allocator.deallocate(following, 16);
        let replacement = allocator.allocate(256, 16).unwrap();
        // Exercise ordinary caller data, exclusively inside the still-live
        // 512-byte payload. Never forge or write an allocator header directly.
        for word in 0..64 {
            // SAFETY: the allocator issued this aligned 512-byte allocation;
            // this caller has not freed it, and every write stays in bounds.
            unsafe {
                live.cast::<u64>()
                    .add(word)
                    .write(if word % 2 == 0 { 7 } else { 1 });
            }
        }
        let head = allocator.bins[0];
        if !head.is_null() {
            let base = backing.0.as_ptr() as usize;
            let address = head as usize;
            assert!(address >= base && address <= base + 4096 - HEADER_SIZE);
            assert_eq!(address % core::mem::align_of::<BlockHeader>(), 0);
            // Inspect only the checked bin head; never dereference its links.
            let (prev, next) = unsafe { ((*head).prev_free, (*head).next_free) };
            assert!(
                prev.is_null(),
                "legal payload writes corrupted bin head: offset={:#x}, prev={:#x}, next={:#x}",
                address - base,
                prev as usize,
                next as usize
            );
        }
        let replacement_end = replacement as usize + 256;
        let live_end = live as usize + 512;
        assert!(
            replacement_end <= live as usize || live_end <= replacement as usize,
            "allocator returned overlapping live payloads"
        );
    }

    #[test]
    fn test_extent_admission_validation_and_overlap_rejection() {
        let mut alloc = MetadataAllocatorCore::new();
        // Unaligned base
        assert_eq!(
            alloc.admit_extent(0x1005, 4096, ExtentKind::Bootstrap),
            Err(ExtentAdmissionError::InvalidAlignment)
        );
        // Zero base
        assert_eq!(
            alloc.admit_extent(0, 4096, ExtentKind::Bootstrap),
            Err(ExtentAdmissionError::InvalidAlignment)
        );
        // Size too small
        assert_eq!(
            alloc.admit_extent(0x2000, 16, ExtentKind::Bootstrap),
            Err(ExtentAdmissionError::InvalidSize)
        );
        let mut backing = vec![0u8; 8192];
        let base = backing.as_mut_ptr() as u64;
        // Valid admission
        assert!(
            alloc
                .admit_extent(base, 4096, ExtentKind::Bootstrap)
                .is_ok()
        );
        // Overlapping admission
        assert_eq!(
            alloc.admit_extent(base + 2048, 4096, ExtentKind::Bootstrap),
            Err(ExtentAdmissionError::OverlapWithExisting)
        );
    }

    #[test]
    fn return_selection_preserves_bootstrap_and_live_grants() {
        let mut bootstrap = vec![0u128; 1024];
        let mut granted = vec![0u128; 2048];
        let mut allocator = MetadataAllocatorCore::new();
        allocator
            .admit_extent(bootstrap.as_mut_ptr() as u64, 16384, ExtentKind::Bootstrap)
            .unwrap();
        allocator
            .admit_extent(
                granted.as_mut_ptr() as u64,
                32768,
                ExtentKind::Dynamic { token: 43 },
            )
            .unwrap();
        // As in MetadataStorage::allocate, first use precedes return selection.
        let pointer = allocator.allocate(24000, 16).unwrap();
        allocator.prepare_unused_extent_returns();
        assert!(allocator.next_pending_return().is_none());
        assert!(!allocator.has_pending_return());
        let receipt = allocator.deallocate(pointer, 16).unwrap();
        assert_eq!(allocator.next_pending_return(), Some(receipt));
        allocator.mark_return_requested(receipt.slot_idx);
        assert!(allocator.next_pending_return().is_none());
        assert!(allocator.complete_extent_return(receipt));
        assert!(allocator.next_pending_return().is_none());
        assert_eq!(allocator.diagnostics().active_extents, 1);
    }

    #[test]
    fn delayed_grant_after_last_deallocation_is_returned_exactly_once() {
        // A misses while B owns the usable extent. A's host grant is delayed
        // until B frees its last allocation. B/drain then admits A's response,
        // but nobody needs to allocate from it: it still owes a host return.
        let mut first = vec![0u128; 1024];
        let mut delayed = vec![0u128; 1024];
        let mut allocator = MetadataAllocatorCore::new();
        allocator
            .admit_extent(
                first.as_mut_ptr() as u64,
                16384,
                ExtentKind::Dynamic { token: 41 },
            )
            .unwrap();
        let pointer = allocator.allocate(12000, 16).unwrap();
        assert!(allocator.allocate(12000, 16).is_none());
        let first_return = allocator.deallocate(pointer, 16).unwrap();
        allocator
            .admit_extent(
                delayed.as_mut_ptr() as u64,
                16384,
                ExtentKind::Dynamic { token: 42 },
            )
            .unwrap();
        assert!(allocator.complete_extent_return(first_return));
        assert!(
            !allocator.has_pending_return(),
            "fresh capacity remains available until drain"
        );
        allocator.prepare_unused_extent_returns();
        assert!(
            allocator.has_pending_return(),
            "unused delayed grant lost its return"
        );
        let receipt = allocator
            .next_pending_return()
            .expect("delayed grant return");
        assert_eq!(receipt.token, 42);
        assert_eq!(receipt.base_va, delayed.as_mut_ptr() as u64);
        allocator.mark_return_requested(receipt.slot_idx);
        assert!(allocator.next_pending_return().is_none());
        assert!(
            allocator.allocate(12000, 16).is_none(),
            "returning bytes remain allocatable"
        );
        assert!(allocator.complete_extent_return(receipt));
        assert!(!allocator.complete_extent_return(receipt));
        assert!(!allocator.has_pending_return());
        assert_eq!(allocator.diagnostics().active_extents, 0);
    }

    #[test]
    fn test_dynamic_growth_and_exact_once_return() {
        let mut bootstrap = vec![0u8; 4096];
        let boot_base = bootstrap.as_mut_ptr() as u64;
        let mut alloc = MetadataAllocatorCore::new();
        alloc
            .admit_extent(boot_base, bootstrap.len(), ExtentKind::Bootstrap)
            .expect("admit bootstrap");

        let large_layout = Layout::from_size_align(8192, 64).unwrap();
        assert!(
            alloc
                .allocate(large_layout.size(), large_layout.align())
                .is_none()
        );

        // Admit dynamic extent
        let mut dynamic_backing = vec![0u8; 16 * 1024];
        let dyn_base = dynamic_backing.as_mut_ptr() as u64;
        alloc
            .admit_extent(
                dyn_base,
                dynamic_backing.len(),
                ExtentKind::Dynamic { token: 42 },
            )
            .expect("admit dynamic");

        let p_dyn = alloc
            .allocate(large_layout.size(), large_layout.align())
            .expect("alloc from dynamic");
        assert!(p_dyn as u64 >= dyn_base);

        let to_return = alloc.deallocate(p_dyn, large_layout.align());
        assert_eq!(
            to_return,
            Some(ExtentToReturn {
                base_va: dyn_base,
                size: dynamic_backing.len(),
                token: 42,
                slot_idx: 1,
            })
        );
        assert!(alloc.complete_extent_return(to_return.unwrap()));

        let diag = alloc.diagnostics();
        assert_eq!(diag.allocated_bytes, 0);
        assert_eq!(diag.active_extents, 1);
    }

    #[test]
    fn test_grant_refusal_preserves_state_and_allows_subsequent_retry() {
        let mut bootstrap = vec![0u8; 4096];
        let boot_base = bootstrap.as_mut_ptr() as u64;
        let mut alloc = MetadataAllocatorCore::new();
        alloc
            .admit_extent(boot_base, bootstrap.len(), ExtentKind::Bootstrap)
            .expect("admit boot");

        let small_layout = Layout::from_size_align(256, 16).unwrap();
        let p1 = alloc
            .allocate(small_layout.size(), small_layout.align())
            .expect("p1");
        unsafe {
            core::ptr::write_bytes(p1, 0x77, 256);
        }

        let large_layout = Layout::from_size_align(16 * 1024, 64).unwrap();
        // Allocation fails (simulated refusal)
        assert!(
            alloc
                .allocate(large_layout.size(), large_layout.align())
                .is_none()
        );

        // Verify p1 data was preserved
        unsafe {
            for j in 0..256 {
                assert_eq!(*p1.add(j), 0x77);
            }
        }

        // Retry with admitted extent succeeds
        let mut dynamic_backing = vec![0u8; 32 * 1024];
        let dyn_base = dynamic_backing.as_mut_ptr() as u64;
        alloc
            .admit_extent(
                dyn_base,
                dynamic_backing.len(),
                ExtentKind::Dynamic { token: 101 },
            )
            .expect("admit dyn");

        let p2 = alloc
            .allocate(large_layout.size(), large_layout.align())
            .expect("p2");
        alloc.deallocate(p1, small_layout.align());
        alloc.deallocate(p2, large_layout.align());
    }

    #[test]
    fn test_extent_return_cancellation_preserves_reusable_memory() {
        let mut dynamic_backing = vec![0u8; 16 * 1024];
        let dyn_base = dynamic_backing.as_mut_ptr() as u64;
        let mut alloc = MetadataAllocatorCore::new();
        alloc
            .admit_extent(
                dyn_base,
                dynamic_backing.len(),
                ExtentKind::Dynamic { token: 88 },
            )
            .expect("admit dyn");

        let layout = Layout::from_size_align(8192, 64).unwrap();
        let p = alloc.allocate(layout.size(), layout.align()).expect("p");
        let to_return = alloc
            .prepare_deallocate_extent(p, layout.align())
            .expect("to_return");

        // Simulate host refusal: cancel return
        assert!(alloc.cancel_extent_return(to_return));
        let diag = alloc.diagnostics();
        assert_eq!(diag.active_extents, 1);

        // Reallocate into canceled extent must succeed
        let p2 = alloc.allocate(layout.size(), layout.align()).expect("p2");
        assert_eq!(p2, p);
        alloc.deallocate(p2, layout.align());
    }

    #[test]
    fn test_bounded_operations_and_bytes_at_scales_1_8_32_128() {
        for &scale in &[1, 8, 32, 128] {
            let mut backings: Vec<Vec<u8>> = (0..scale).map(|_| vec![0u8; 64 * 1024]).collect();
            let mut alloc = MetadataAllocatorCore::new();

            for (i, backing) in backings.iter_mut().enumerate() {
                let base = backing.as_mut_ptr() as u64;
                let kind = if i == 0 {
                    ExtentKind::Bootstrap
                } else {
                    ExtentKind::Dynamic {
                        token: (i + 1) as u64,
                    }
                };
                alloc
                    .admit_extent(base, backing.len(), kind)
                    .expect("admit extent");
            }

            let diag = alloc.diagnostics();
            assert_eq!(diag.active_extents, scale);
            assert_eq!(diag.total_capacity_bytes, scale * 64 * 1024);

            // Bounded O(1) allocation metrics check
            let layout = Layout::from_size_align(256, 64).unwrap();
            let (ptr_opt, metrics) = alloc.allocate_with_metrics(layout.size(), layout.align());
            let ptr = ptr_opt.expect("allocate at scale");
            assert!(metrics.bins_checked <= 2, "bins_checked bound");
            assert!(metrics.blocks_inspected <= 2, "blocks_inspected bound");
            assert!(metrics.splits_performed <= 2, "splits_performed bound");

            let (_, dealloc_metrics) = alloc.deallocate_with_metrics(ptr, layout.align());
            assert!(
                dealloc_metrics.merges_performed <= 2,
                "merges_performed bound"
            );
        }
    }

    /// A large request must find a free block that fits whenever one sits in
    /// a larger size class, even when a smaller large block was freed last.
    /// The x86 ring's exec build hit this: node's 2 MiB `Vec` growth failed
    /// in a 9 MiB heap with 6.5 MiB free (#1715).
    #[test]
    fn large_request_reaches_a_fitting_block_behind_a_smaller_large_one() {
        const MIB: usize = 1024 * 1024;
        let mut backing = vec![0u8; 4 * MIB];
        let base = (backing.as_mut_ptr() as usize + 15) & !15;
        let len = (backing.len() - 16) & !15;
        let mut alloc = MetadataAllocatorCore::new();
        alloc
            .admit_extent(base as u64, len, ExtentKind::Bootstrap)
            .expect("admit");
        let small = alloc.allocate(MIB, 16).expect("1 MiB block");
        let guard_a = alloc.allocate(64, 16).expect("guard");
        let large = alloc.allocate(5 * MIB / 2, 16).expect("2.5 MiB block");
        let guard_b = alloc.allocate(64, 16).expect("guard");
        // Leave the tail smaller than the request, so only the 2.5 MiB hole fits.
        let tail = len - (MIB + 5 * MIB / 2 + 2 * 64 + 4 * HEADER_SIZE) - 2 * MIB / 8;
        let tail_block = alloc.allocate(tail, 16).expect("tail");
        // Free the 2.5 MiB block first and the 1 MiB block last.
        alloc.deallocate(large, 16);
        alloc.deallocate(small, 16);

        let (grown, metrics) = alloc.allocate_with_metrics(2 * MIB, 8);
        assert_eq!(grown, Some(large), "the 2.5 MiB hole fits a 2 MiB request");
        assert!(metrics.bins_checked <= 2, "bins_checked bound");
        assert!(metrics.blocks_inspected <= 2, "blocks_inspected bound");

        for ptr in [grown.unwrap(), guard_a, guard_b, tail_block] {
            alloc.deallocate(ptr, 16);
        }
        assert_eq!(alloc.diagnostics().allocated_bytes, 0);
    }

    /// An arena of 16-aligned storage holding exactly `blocks` (payload
    /// sizes, in address order), with no free remainder. Returns the arena
    /// and each payload.
    fn exact_arena(blocks: &[usize]) -> (Vec<u128>, MetadataAllocatorCore, Vec<*mut u8>) {
        let total: usize = blocks.iter().map(|size| size + HEADER_SIZE).sum();
        let mut backing = vec![0u128; total / 16];
        let mut alloc = MetadataAllocatorCore::new();
        alloc
            .admit_extent(backing.as_mut_ptr() as u64, total, ExtentKind::Bootstrap)
            .expect("admit");
        let payloads = blocks
            .iter()
            .map(|&size| alloc.allocate(size, 16).expect("exact block"))
            .collect();
        assert_eq!(
            alloc.diagnostics().allocated_bytes,
            total,
            "no free remainder"
        );
        (backing, alloc, payloads)
    }

    /// The two-head rule's known miss, pinned (#3257, #3272): a request
    /// inspects only the head of its worst-case class and the head of the
    /// next non-empty class, so a fitting block behind a smaller head of
    /// its own class is not used. Cobra's fork scratch (737,280 bytes)
    /// missed this way with a 737,312-byte block free. Removing the miss
    /// needs exact small classes and an ordered large set (#3272, an owner
    /// budget decision); until then the allocator answers `None` in two
    /// inspections, never a walk.
    #[test]
    fn the_two_head_rule_misses_a_fitting_block_behind_a_smaller_head() {
        const SCRATCH: usize = 737_280;
        let (_backing, mut alloc, payloads) =
            exact_arena(&[SCRATCH, 64, 600_000, 64, 4096 - HEADER_SIZE]);
        assert_eq!(
            MetadataAllocatorCore::bin_for_size(SCRATCH + HEADER_SIZE),
            MetadataAllocatorCore::bin_for_size(600_000 + HEADER_SIZE),
            "both holes share the request's class"
        );
        // Free the fitting block first, so the smaller one heads the class.
        alloc.deallocate(payloads[0], 16);
        alloc.deallocate(payloads[2], 16);

        let (found, metrics) = alloc.allocate_with_metrics(SCRATCH, 16);
        assert_eq!(found, None, "the known miss (#3272)");
        // Exactly the class's smaller head; no next class holds a block.
        assert_eq!(
            metrics.blocks_inspected, 1,
            "the miss inspects only its class head: {metrics:?}"
        );
    }

    /// The other pinned miss (#3272): a request's worst-case size
    /// (alignment slack included) names the class above the one its
    /// fitting block sits in, so that block is not inspected.
    #[test]
    fn the_two_head_rule_misses_a_fitting_block_one_class_below_the_worst_case() {
        // 786,384 + 32 is the last size of its class; + 16 + 32 is the next.
        const REQUEST: usize = 786_384;
        let (_backing, mut alloc, payloads) = exact_arena(&[REQUEST, 64, 4096 - HEADER_SIZE]);
        let exact = MetadataAllocatorCore::bin_for_size(REQUEST + HEADER_SIZE);
        let worst =
            MetadataAllocatorCore::bin_for_size(REQUEST + HEADER_SIZE + 16 + MIN_BLOCK_SIZE);
        assert_eq!(worst, exact + 1, "the fixture straddles a class boundary");
        alloc.deallocate(payloads[0], 16);

        let (found, metrics) = alloc.allocate_with_metrics(REQUEST, 16);
        assert_eq!(found, None, "the known miss (#3272)");
        // The fitting block's class is below the searched one: nothing is
        // inspected.
        assert_eq!(metrics.blocks_inspected, 0, "{metrics:?}");
    }

    /// While a larger class holds a block (which always fits), a request
    /// inspects at most two blocks, however many non-fitting ones its own
    /// class holds.
    #[test]
    fn a_request_that_a_larger_class_serves_inspects_at_most_two_blocks() {
        const SCRATCH: usize = 737_280;
        let mut sizes = Vec::new();
        for _ in 0..4 {
            sizes.extend([530_000, 64]);
        }
        sizes.extend([1_000_000, 64, 4096 - HEADER_SIZE]);
        let (_backing, mut alloc, payloads) = exact_arena(&sizes);
        let large = payloads[8];
        assert!(
            MetadataAllocatorCore::bin_for_size(1_000_000 + HEADER_SIZE)
                > MetadataAllocatorCore::bin_for_size(SCRATCH + HEADER_SIZE + 16 + MIN_BLOCK_SIZE)
        );
        alloc.deallocate(large, 16);
        for index in [0, 2, 4, 6] {
            alloc.deallocate(payloads[index], 16);
        }

        let (found, metrics) = alloc.allocate_with_metrics(SCRATCH, 16);
        assert_eq!(found, Some(large));
        assert!(metrics.bins_checked <= 2, "bins_checked bound: {metrics:?}");
        // The class head, which does not fit, then the larger class's head.
        assert_eq!(metrics.blocks_inspected, 2, "blocks_inspected: {metrics:?}");
    }

    /// The fit arithmetic both allocation sites share answers "no fit" for
    /// an alignment that runs past the top of the address space, never a
    /// wrapped prefix. The x86 CPL0 heap sits at `0xffff_ffff_a800_0000`,
    /// so a 2 GiB alignment there overflows `min_p + (align - 1)`. Main's
    /// two-head search never reaches it (the request's class is above every
    /// block), but the arithmetic must not depend on that (#3262 review P0).
    #[test]
    fn a_huge_alignment_at_an_upper_half_block_does_not_fit() {
        const KERNEL_HEAP: usize = 0xffff_ffff_a800_0000;
        let fits = std::panic::catch_unwind(|| fit_prefix(KERNEL_HEAP, 9 << 20, 16, 1 << 31));
        assert_eq!(fits.ok(), Some(None), "no wrap, no panic, no fit");
        // The prefix bump past a too-small prefix is checked too: the block
        // rounds to the last 2 GiB boundary with a 16-byte prefix, too small
        // for a block, so the bump would pass the top.
        let top = usize::MAX - (1 << 31) + 1;
        let bumped =
            std::panic::catch_unwind(|| fit_prefix(top - HEADER_SIZE - 16, 1 << 20, 16, 1 << 31));
        assert_eq!(bumped.ok(), Some(None));
        // An ordinary fit is unchanged: a 64-byte alignment at the heap's
        // base needs a 32-byte prefix, which is a whole block.
        assert_eq!(fit_prefix(KERNEL_HEAP, 4096, 16, 64), Some(32));
    }

    #[test]
    fn oversized_layout_fails_without_panic_or_state_change() {
        let mut alloc = MetadataAllocatorCore::new();
        let before = alloc.diagnostics();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            alloc.allocate_with_metrics(usize::MAX, 4096)
        }));
        assert!(result.is_ok(), "oversized layout arithmetic panicked");
        let (ptr, metrics) = result.expect("checked allocation result");
        assert!(ptr.is_none());
        assert_eq!(metrics, AllocMetrics::default());
        assert_eq!(alloc.diagnostics(), before);
    }
    #[test]
    fn delayed_return_cannot_settle_or_cancel_a_reused_extent_slot() {
        for complete in [true, false] {
            let mut bytes = vec![0u128; 4096];
            let base = bytes.as_mut_ptr() as u64;
            let mut allocator = MetadataAllocatorCore::new();
            let first = allocator
                .admit_extent(base, bytes.len() * 16, ExtentKind::Dynamic { token: 41 })
                .unwrap();
            let ptr = allocator.allocate(4096, 16).unwrap();
            let old = allocator.deallocate(ptr, 16).unwrap();
            assert!(allocator.complete_extent_return(old));
            let second = allocator
                .admit_extent(base, bytes.len() * 16, ExtentKind::Dynamic { token: 42 })
                .unwrap();
            assert_eq!(first, second);
            let ptr = allocator.allocate(4096, 16).unwrap();
            let current = allocator.deallocate(ptr, 16).unwrap();
            if complete {
                assert!(!allocator.complete_extent_return(old));
            } else {
                assert!(!allocator.cancel_extent_return(old));
            }
            assert_eq!(
                allocator.extent(second).unwrap().state,
                ExtentState::PendingReturn,
                "delayed return changed successor custody"
            );
            assert_eq!(allocator.diagnostics().active_extents, 1);
            assert!(allocator.complete_extent_return(current));
        }
    }
    #[test]
    fn return_in_flight_keeps_its_extent_excluded_from_admission() {
        let mut bytes = vec![0u128; 4096];
        let base = bytes.as_mut_ptr() as u64;
        let mut allocator = MetadataAllocatorCore::new();
        let slot = allocator
            .admit_extent(base, bytes.len() * 16, ExtentKind::Dynamic { token: 41 })
            .unwrap();
        let ptr = allocator.allocate(4096, 16).unwrap();
        allocator.deallocate(ptr, 16).unwrap();
        allocator.mark_return_requested(slot);
        assert!(allocator.has_pending_return());
        assert_eq!(allocator.next_pending_return(), None);
        assert_eq!(
            allocator.admit_extent(base, bytes.len() * 16, ExtentKind::Dynamic { token: 42 }),
            Err(ExtentAdmissionError::OverlapWithExisting)
        );
    }

    /// #3231 heap gauge: the high-water mark survives frees, and the
    /// largest free block is the largest hole left, not the sum of holes.
    #[test]
    fn the_gauge_keeps_the_high_water_mark_and_the_largest_hole() {
        let mut bytes = vec![0u128; 64 * 1024];
        let base = bytes.as_mut_ptr() as u64;
        let size = bytes.len() * 16;
        let mut allocator = MetadataAllocatorCore::new();
        allocator
            .admit_extent(base, size, ExtentKind::Bootstrap)
            .unwrap();
        assert_eq!(allocator.largest_free_block(), size);
        let blocks: Vec<_> = (0..8)
            .map(|_| allocator.allocate(100 * 1024, 16).unwrap())
            .collect();
        let peak = allocator.diagnostics().allocated_bytes;
        assert!(peak >= 8 * 100 * 1024);
        assert_eq!(allocator.diagnostics().high_water_bytes, peak);
        // Free every other block: four 100 KiB holes, none adjacent, plus
        // the tail after the eighth block.
        for ptr in blocks.iter().step_by(2) {
            allocator.deallocate(*ptr, 16);
        }
        let diagnostics = allocator.diagnostics();
        assert_eq!(diagnostics.high_water_bytes, peak);
        assert!(diagnostics.allocated_bytes < peak);
        let tail = size - peak;
        assert!(tail > 2 * 100 * 1024, "{tail}");
        assert_eq!(allocator.largest_free_block(), tail);
        // Four holes of 100 KiB and the tail are free, but no request larger
        // than the tail fits.
        assert!(size - diagnostics.allocated_bytes > tail + 4 * 100 * 1024);
        assert!(allocator.allocate(tail + 4096, 16).is_none());
        // Free the rest: everything coalesces into one block again.
        for ptr in blocks.iter().skip(1).step_by(2) {
            allocator.deallocate(*ptr, 16);
        }
        assert_eq!(allocator.largest_free_block(), size);
        assert_eq!(allocator.diagnostics().high_water_bytes, peak);
    }

    /// The largest free block is the largest of its whole bin, not the
    /// bin's head: two separated holes share the top class, and the one
    /// freed last (the head) is the smaller.
    #[test]
    fn the_largest_free_block_is_the_largest_of_its_bin() {
        // Three holes of one class, freed so the largest is neither the
        // head nor the tail of the bin's list.
        let mut bytes = vec![0u128; 48 * 1024];
        let base = bytes.as_mut_ptr() as u64;
        let mut allocator = MetadataAllocatorCore::new();
        allocator
            .admit_extent(base, bytes.len() * 16, ExtentKind::Bootstrap)
            .unwrap();
        let small = allocator.allocate(200 * 1024, 16).unwrap();
        let _fence = allocator.allocate(64, 16).unwrap();
        let large = allocator.allocate(230 * 1024, 16).unwrap();
        let _middle_fence = allocator.allocate(64, 16).unwrap();
        let medium = allocator.allocate(210 * 1024, 16).unwrap();
        let _tail_fence = allocator.allocate(64, 16).unwrap();
        let class = MetadataAllocatorCore::bin_for_size(230 * 1024 + HEADER_SIZE);
        for size in [200 * 1024, 210 * 1024] {
            assert_eq!(
                MetadataAllocatorCore::bin_for_size(size + HEADER_SIZE),
                class
            );
        }
        assert!(allocator.largest_free_block() < 200 * 1024);
        allocator.deallocate(small, 16);
        allocator.deallocate(large, 16);
        allocator.deallocate(medium, 16);
        let largest = allocator.largest_free_block();
        assert!(
            (230 * 1024..230 * 1024 + 2 * HEADER_SIZE).contains(&largest),
            "{largest}"
        );
    }

    #[test]
    fn pending_return_counters_track_every_dynamic_extent_transition() {
        let mut bytes_a = vec![0u128; 4096];
        let mut bytes_b = vec![0u128; 4096];
        let mut allocator = MetadataAllocatorCore::new();
        assert!(!allocator.has_pending_return());
        assert_eq!(allocator.next_pending_return(), None);

        let slot_a = allocator
            .admit_extent(
                bytes_a.as_mut_ptr() as u64,
                bytes_a.len() * 16,
                ExtentKind::Dynamic { token: 11 },
            )
            .unwrap();
        let slot_b = allocator
            .admit_extent(
                bytes_b.as_mut_ptr() as u64,
                bytes_b.len() * 16,
                ExtentKind::Dynamic { token: 22 },
            )
            .unwrap();
        assert!(!allocator.has_pending_return());
        assert_eq!(allocator.next_pending_return(), None);

        // Quiesced unused extents move to PendingReturn.
        allocator.prepare_unused_extent_returns();
        assert!(allocator.has_pending_return());
        let first = allocator.next_pending_return().unwrap();
        assert_eq!(first.slot_idx, slot_a);
        allocator.mark_return_requested(slot_a);
        assert!(allocator.has_pending_return());
        let second = allocator.next_pending_return().unwrap();
        assert_eq!(second.slot_idx, slot_b);

        // Cancelling a ReturnRequested extent drops its count cleanly; the
        // remaining PendingReturn extent stays visible.
        assert!(allocator.cancel_extent_return(first));
        assert!(allocator.has_pending_return());
        assert_eq!(allocator.next_pending_return(), Some(second));

        // Completing the second clears all pending returns.
        assert!(allocator.complete_extent_return(second));
        assert!(!allocator.has_pending_return());
        assert_eq!(allocator.next_pending_return(), None);

        // Allocation then deallocation on the cancelled first extent moves it
        // back to PendingReturn, then mark + complete clears it again.
        let ptr = allocator.allocate(4096, 16).unwrap();
        let receipt = allocator.deallocate(ptr, 16).unwrap();
        assert!(allocator.has_pending_return());
        assert_eq!(allocator.next_pending_return(), Some(receipt));
        allocator.mark_return_requested(receipt.slot_idx);
        assert!(allocator.has_pending_return());
        assert_eq!(allocator.next_pending_return(), None);
        assert!(allocator.complete_extent_return(receipt));
        assert!(!allocator.has_pending_return());
        assert_eq!(allocator.next_pending_return(), None);
    }
}
