//! Exact typed host-shared atomic ABI field table for [`crate::facade::SoftStage2`].
//!
//! Replaces coarse whole-window `Stage2Coherency::HostSharedAbi` with the exact
//! byte offsets and atomic widths derived from the ABI structs via
//! [`HostSharedAbiLayout`]. Every guest access overlapping a registered
//! host-shared atomic word must match its exact base GPA and declared width
//! (`U8`, `U16`, `U32`, or `U64`); any narrow, wide, misaligned, or raw-copy
//! access is refused before touching host memory or invalidating code.

use std::sync::{Arc, OnceLock};

use carrick_core::mm::reservation::ReservationNode;
use carrick_el1_abi::{
    EL1_FRAME_GRANT_RESIDENCY_OFFSET, FrameGrantResidencyTable, ResidencySegment,
    THREAD_POOL_ENTRIES, ThreadControlSlot, ThreadLedgerActivity, ThreadLifecyclePage,
};
use carrick_guest_arch::host_shared_abi::{
    HostSharedAbiLayout, HostSharedAbiSink, HostSharedAtomicWidth,
};
use carrick_hal::TrapError;
use carrick_hal::fork_stock::{LIFECYCLE_CONTROLS_OFFSET, LIFECYCLE_SLOT_STRIDE};
use carrick_hal::retained_metadata::{
    AbiSlabGranuleKind, AbiSlabLayoutQuery, RetainedMetadataLayout,
};
use carrick_softcpu_aarch64::handler::AtomicWidth;

use crate::facade::GUEST_PAGE_BYTES;

/// Result of classifying a memory access `[gpa, gpa + len)` against the exact
/// host-shared atomic ABI field table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostSharedAccess {
    /// No byte in `[gpa, gpa + len)` overlaps any registered host-shared atomic word.
    NonAtomic,
    /// `[gpa, gpa + len)` matches ONE registered host-shared atomic word at its
    /// exact base GPA and declared atomic width (`len == width.bytes()`).
    Atomic {
        field_gpa: u64,
        width: HostSharedAtomicWidth,
    },
    /// `[gpa, gpa + len)` overlaps at least one registered host-shared atomic
    /// word at a mismatched width, misaligned offset, or spanning beyond that
    /// single word.
    WidthMismatch {
        field_gpa: u64,
        field_width: HostSharedAtomicWidth,
    },
}

/// Convert a declared ABI atomic width into a soft-CPU [`AtomicWidth`].
#[inline]
pub(crate) const fn to_atomic_width(width: HostSharedAtomicWidth) -> AtomicWidth {
    match width {
        HostSharedAtomicWidth::U8 => AtomicWidth::U8,
        HostSharedAtomicWidth::U16 => AtomicWidth::U16,
        HostSharedAtomicWidth::U32 => AtomicWidth::U32,
        HostSharedAtomicWidth::U64 => AtomicWidth::U64,
    }
}

/// Contiguous run of tightly packed atomic words of one width inside a struct
/// element (`offset` and `len` are multiples of `width.bytes()`, `len > 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RelativeSpan {
    offset: u64,
    len: u64,
    width: HostSharedAtomicWidth,
}

#[derive(Clone, Debug)]
enum RegionKind {
    /// Tightly packed uniform array of `width`-byte atomic words across `[start, end)`.
    Uniform { width: HostSharedAtomicWidth },
    /// Repeated struct array of `stride`-byte elements across `[start, end)`,
    /// each element containing sorted, non-overlapping, non-empty `fields`.
    Strided {
        stride: u64,
        fields: Arc<[RelativeSpan]>,
    },
    /// Dynamic multi-granule ABI slab whose 16 KiB granules may transition
    /// between `Vacant`, `ControlPage`, `LifecyclePage`, and `ActivityPage`.
    DynamicSlab { slab: Arc<dyn AbiSlabLayoutQuery> },
}

#[derive(Clone, Debug)]
struct RegionEntry {
    start: u64,
    end: u64,
    kind: RegionKind,
}

#[derive(Clone, Copy, Debug)]
struct BootstrapDynamic {
    el1_region_base: u64,
    /// Host pointer backing the mapped EL1 region (`SoftStage2` owns the
    /// mapping and clears `bootstrap_dynamic` if the EL1 region is unmapped).
    el1_region_host: usize,
}

/// Sorted, non-overlapping table of every host-shared atomic ABI field mapped
/// in a [`crate::facade::SoftStage2`].
#[derive(Debug, Default)]
pub(crate) struct HostSharedAbiTable {
    regions: Vec<RegionEntry>,
    bootstrap_dynamic: Option<BootstrapDynamic>,
}

/// Flattens one struct type into sorted, coalesced [`RelativeSpan`]s.
struct FlatSpanCollector {
    spans: Vec<RelativeSpan>,
    overflow: bool,
}

impl FlatSpanCollector {
    fn new() -> Self {
        Self {
            spans: Vec::new(),
            overflow: false,
        }
    }

    fn collect<T: HostSharedAbiLayout>() -> Arc<[RelativeSpan]> {
        let mut collector = Self::new();
        T::describe_host_shared_abi(0, &mut collector);
        collector.finish(core::mem::size_of::<T>() as u64)
    }

    fn finish(mut self, total_bytes: u64) -> Arc<[RelativeSpan]> {
        assert!(!self.overflow, "host-shared atomic span length overflow");
        self.spans.sort_unstable_by_key(|s| s.offset);
        let mut merged: Vec<RelativeSpan> = Vec::with_capacity(self.spans.len());
        for span in self.spans {
            let w = span.width.bytes() as u64;
            assert!(
                span.len > 0 && span.offset.is_multiple_of(w) && span.len.is_multiple_of(w),
                "host-shared atomic span {span:?} misaligned or empty"
            );
            let span_end = match span.offset.checked_add(span.len) {
                Some(end) => end,
                None => {
                    assert!(
                        span.len == 0,
                        "host-shared atomic span {span:?} overflows u64"
                    );
                    0
                }
            };
            assert!(
                span_end <= total_bytes,
                "host-shared atomic span {span:?} escapes struct size {total_bytes}"
            );
            if let Some(prev) = merged.last_mut() {
                let prev_end = prev.offset + prev.len;
                assert!(
                    span.offset >= prev_end,
                    "overlapping host-shared atomic spans {prev:?} and {span:?}"
                );
                if span.offset == prev_end && prev.width == span.width {
                    prev.len += span.len;
                    continue;
                }
            }
            merged.push(span);
        }
        Arc::from(merged)
    }
}

impl HostSharedAbiSink for FlatSpanCollector {
    fn push_words(&mut self, offset: u64, width: HostSharedAtomicWidth, count: u64) {
        if count == 0 {
            return;
        }
        let Some(len) = count.checked_mul(width.bytes() as u64) else {
            self.overflow = true;
            return;
        };
        self.spans.push(RelativeSpan { offset, len, width });
    }
}

/// Top-level sink that preserves large arrays as compact [`RegionKind::Strided`]
/// or [`RegionKind::Uniform`] entries instead of expanding every element.
struct RegionBuilder {
    entries: Vec<RegionEntry>,
    error: Option<String>,
}

impl RegionBuilder {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            error: None,
        }
    }

    fn finish(self) -> Result<Vec<RegionEntry>, TrapError> {
        if let Some(err) = self.error {
            return Err(TrapError::Hypervisor(err));
        }
        Ok(self.entries)
    }
}

impl HostSharedAbiSink for RegionBuilder {
    fn push_words(&mut self, offset: u64, width: HostSharedAtomicWidth, count: u64) {
        if count == 0 || self.error.is_some() {
            return;
        }
        let Some(len) = count.checked_mul(width.bytes() as u64) else {
            self.error = Some(format!(
                "host-shared uniform length overflow at {offset:#x} count={count}"
            ));
            return;
        };
        let Some(end) = offset.checked_add(len) else {
            self.error = Some(format!(
                "host-shared uniform end overflow at {offset:#x} len={len:#x}"
            ));
            return;
        };
        self.entries.push(RegionEntry {
            start: offset,
            end,
            kind: RegionKind::Uniform { width },
        });
    }

    fn push_array<T: HostSharedAbiLayout>(&mut self, offset: u64, count: u64) {
        if count == 0 || self.error.is_some() {
            return;
        }
        let stride = core::mem::size_of::<T>() as u64;
        if stride == 0 {
            return;
        }
        let fields = FlatSpanCollector::collect::<T>();
        if fields.is_empty() {
            return;
        }
        let Some(total) = count.checked_mul(stride) else {
            self.error = Some(format!(
                "host-shared array length overflow at {offset:#x} count={count} stride={stride}"
            ));
            return;
        };
        let Some(end) = offset.checked_add(total) else {
            self.error = Some(format!(
                "host-shared array end overflow at {offset:#x} total={total:#x}"
            ));
            return;
        };
        if fields.len() == 1 && fields[0].offset == 0 && fields[0].len == stride {
            self.entries.push(RegionEntry {
                start: offset,
                end,
                kind: RegionKind::Uniform {
                    width: fields[0].width,
                },
            });
        } else {
            self.entries.push(RegionEntry {
                start: offset,
                end,
                kind: RegionKind::Strided { stride, fields },
            });
        }
    }
}

fn control_page_spans() -> &'static [RelativeSpan] {
    static SPANS: OnceLock<Arc<[RelativeSpan]>> = OnceLock::new();
    SPANS.get_or_init(|| {
        const PAGE_BYTES: usize = 16 * 1024;
        const SLOTS: usize = PAGE_BYTES / core::mem::size_of::<ThreadControlSlot>();
        let mut collector = FlatSpanCollector::new();
        <[ThreadControlSlot; SLOTS]>::describe_host_shared_abi(0, &mut collector);
        collector.finish(PAGE_BYTES as u64)
    })
}

fn lifecycle_page_spans() -> &'static [RelativeSpan] {
    static SPANS: OnceLock<Arc<[RelativeSpan]>> = OnceLock::new();
    SPANS.get_or_init(FlatSpanCollector::collect::<ThreadLifecyclePage>)
}

fn activity_page_spans() -> &'static [RelativeSpan] {
    static SPANS: OnceLock<Arc<[RelativeSpan]>> = OnceLock::new();
    SPANS.get_or_init(FlatSpanCollector::collect::<ThreadLedgerActivity>)
}

fn reservation_node_spans() -> &'static Arc<[RelativeSpan]> {
    static SPANS: OnceLock<Arc<[RelativeSpan]>> = OnceLock::new();
    SPANS.get_or_init(FlatSpanCollector::collect::<ReservationNode>)
}

fn residency_segment_spans() -> &'static [RelativeSpan] {
    static SPANS: OnceLock<Arc<[RelativeSpan]>> = OnceLock::new();
    SPANS.get_or_init(FlatSpanCollector::collect::<ResidencySegment>)
}

fn fork_lifecycle_slot_spans() -> &'static Arc<[RelativeSpan]> {
    static SPANS: OnceLock<Arc<[RelativeSpan]>> = OnceLock::new();
    SPANS.get_or_init(|| {
        let mut collector = FlatSpanCollector::new();
        ThreadLifecyclePage::describe_host_shared_abi(0, &mut collector);
        <[ThreadControlSlot; THREAD_POOL_ENTRIES]>::describe_host_shared_abi(
            LIFECYCLE_CONTROLS_OFFSET,
            &mut collector,
        );
        collector.finish(LIFECYCLE_SLOT_STRIDE)
    })
}

fn classify_spans(
    gpa: u64,
    end: u64,
    base: u64,
    span_len: u64,
    fields: &[RelativeSpan],
) -> HostSharedAccess {
    if fields.is_empty() || span_len == 0 {
        return HostSharedAccess::NonAtomic;
    }
    let Some(region_end) = base.checked_add(span_len) else {
        return HostSharedAccess::NonAtomic;
    };
    let overlap_start = gpa.max(base);
    let overlap_end = end.min(region_end);
    if overlap_start >= overlap_end {
        return HostSharedAccess::NonAtomic;
    }
    let local_start = overlap_start - base;
    let local_end = overlap_end - base;
    let fidx = fields.partition_point(|s| s.offset + s.len <= local_start);
    if fidx < fields.len() && fields[fidx].offset < local_end {
        let spec = fields[fidx];
        let spec_start = base + spec.offset;
        let w = spec.width.bytes() as u64;
        let word_overlap = overlap_start.max(spec_start);
        let field_gpa = spec_start + ((word_overlap - spec_start) / w) * w;
        if gpa == field_gpa && end == field_gpa + w {
            HostSharedAccess::Atomic {
                field_gpa,
                width: spec.width,
            }
        } else {
            HostSharedAccess::WidthMismatch {
                field_gpa,
                field_width: spec.width,
            }
        }
    } else {
        HostSharedAccess::NonAtomic
    }
}

fn classify_strided(
    gpa: u64,
    end: u64,
    region_start: u64,
    region_end: u64,
    stride: u64,
    fields: &[RelativeSpan],
) -> HostSharedAccess {
    if fields.is_empty() || stride == 0 {
        return HostSharedAccess::NonAtomic;
    }
    let overlap_start = gpa.max(region_start);
    let overlap_end = end.min(region_end);
    if overlap_start >= overlap_end {
        return HostSharedAccess::NonAtomic;
    }
    let first_elem = (overlap_start - region_start) / stride;
    let last_elem = (overlap_end - 1 - region_start) / stride;
    // Check `first_elem`.
    let first_base = region_start + first_elem * stride;
    let first_hit = classify_spans(gpa, end, first_base, stride, fields);
    if first_hit != HostSharedAccess::NonAtomic {
        return first_hit;
    }
    if last_elem == first_elem {
        return HostSharedAccess::NonAtomic;
    }
    // If at least one full element lies strictly between `first_elem` and
    // `last_elem`, its very first atomic field is completely overlapped in O(1).
    if last_elem > first_elem + 1 {
        let mid_base = region_start + (first_elem + 1) * stride;
        let spec = fields[0];
        return HostSharedAccess::WidthMismatch {
            field_gpa: mid_base + spec.offset,
            field_width: spec.width,
        };
    }
    // Otherwise check `last_elem` (at most 2 elements checked total!).
    let last_base = region_start + last_elem * stride;
    classify_spans(gpa, end, last_base, stride, fields)
}

impl HostSharedAbiTable {
    /// Insert and validate a batch of new non-overlapping region entries,
    /// coalescing adjacent uniform runs of identical width.
    fn insert_entries(&mut self, mut entries: Vec<RegionEntry>) -> Result<(), TrapError> {
        if entries.is_empty() {
            return Ok(());
        }
        entries.sort_unstable_by_key(|e| e.start);
        // Validate each new entry and coalesce adjacent identical Uniforms.
        let mut normalized: Vec<RegionEntry> = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.start >= entry.end {
                return Err(TrapError::Hypervisor(format!(
                    "host-shared ABI: empty or inverted region {:#x}..{:#x}",
                    entry.start, entry.end
                )));
            }
            match &entry.kind {
                RegionKind::Uniform { width } => {
                    let w = width.bytes() as u64;
                    if !entry.start.is_multiple_of(w)
                        || !(entry.end - entry.start).is_multiple_of(w)
                    {
                        return Err(TrapError::Hypervisor(format!(
                            "host-shared ABI: misaligned {:?} region {:#x}..{:#x}",
                            width, entry.start, entry.end
                        )));
                    }
                }
                RegionKind::Strided { stride, fields } => {
                    if *stride == 0
                        || fields.is_empty()
                        || !(entry.end - entry.start).is_multiple_of(*stride)
                    {
                        return Err(TrapError::Hypervisor(format!(
                            "host-shared ABI: malformed strided region {:#x}..{:#x} stride={stride}",
                            entry.start, entry.end
                        )));
                    }
                    for spec in fields.iter() {
                        let w = spec.width.bytes() as u64;
                        if !(entry.start + spec.offset).is_multiple_of(w) {
                            return Err(TrapError::Hypervisor(format!(
                                "host-shared ABI: misaligned strided field {:#x}+{:#x} ({:?})",
                                entry.start, spec.offset, spec.width
                            )));
                        }
                    }
                }
                RegionKind::DynamicSlab { slab } => {
                    let g = slab.granule_bytes() as u64;
                    if g == 0
                        || !entry.start.is_multiple_of(g)
                        || !(entry.end - entry.start).is_multiple_of(g)
                    {
                        return Err(TrapError::Hypervisor(format!(
                            "host-shared ABI: malformed dynamic slab {:#x}..{:#x} granule={g}",
                            entry.start, entry.end
                        )));
                    }
                }
            }
            if let Some(prev) = normalized.last_mut() {
                if entry.start < prev.end {
                    return Err(TrapError::Hypervisor(format!(
                        "host-shared ABI: overlapping regions {:#x}..{:#x} and {:#x}..{:#x}",
                        prev.start, prev.end, entry.start, entry.end
                    )));
                }
                if let (RegionKind::Uniform { width: w1 }, RegionKind::Uniform { width: w2 }) =
                    (&prev.kind, &entry.kind)
                    && prev.end == entry.start
                    && w1 == w2
                {
                    prev.end = entry.end;
                    continue;
                }
            }
            normalized.push(entry);
        }

        // Validate strict non-overlap against existing regions, then merge.
        for entry in &normalized {
            let idx = self.regions.partition_point(|r| r.end <= entry.start);
            if idx < self.regions.len() && self.regions[idx].start < entry.end {
                let existing = &self.regions[idx];
                return Err(TrapError::Hypervisor(format!(
                    "host-shared ABI: new region {:#x}..{:#x} overlaps existing {:#x}..{:#x}",
                    entry.start, entry.end, existing.start, existing.end
                )));
            }
        }

        self.regions.extend(normalized);
        self.regions.sort_unstable_by_key(|r| r.start);
        // Coalesce across insertion seams for adjacent identical Uniforms.
        let mut coalesced: Vec<RegionEntry> = Vec::with_capacity(self.regions.len());
        for entry in self.regions.drain(..) {
            if let Some(prev) = coalesced.last_mut()
                && let (RegionKind::Uniform { width: w1 }, RegionKind::Uniform { width: w2 }) =
                    (&prev.kind, &entry.kind)
                && prev.end == entry.start
                && w1 == w2
            {
                prev.end = entry.end;
                continue;
            }
            coalesced.push(entry);
        }
        self.regions = coalesced;
        Ok(())
    }

    /// Register all fixed host-shared atomic ABI fields of the AArch64 EL1
    /// region at `region_base` and record the bootstrap metadata window so
    /// dynamically published reservation/residency banks are classified too.
    pub(crate) fn register_aarch64_el1_region(
        &mut self,
        region_base: u64,
        el1_region_host: *mut u8,
    ) -> Result<(), TrapError> {
        let mut builder = RegionBuilder::new();
        carrick_kernel::dispatch::mem::el1_reservations::describe_el1_region_host_shared(
            region_base,
            &mut builder,
        );
        self.insert_entries(builder.finish()?)?;
        self.bootstrap_dynamic = Some(BootstrapDynamic {
            el1_region_base: region_base,
            el1_region_host: el1_region_host as usize,
        });
        Ok(())
    }

    /// Register the exact two 32-bit atomic words (`ceiling` at +0, `gate` at +4)
    /// of the descriptor-ceiling control page.
    pub(crate) fn register_fd_ceiling(&mut self, base: u64) -> Result<(), TrapError> {
        let mut builder = RegionBuilder::new();
        carrick_el1_abi::describe_fd_ceiling_host_shared(base, &mut builder);
        self.insert_entries(builder.finish()?)
    }

    /// Register every host-shared atomic ABI field in `EL1_IPC_BASE`.
    pub(crate) fn register_ipc_directory(
        &mut self,
        base: u64,
        dir_len: u64,
    ) -> Result<(), TrapError> {
        let mut builder = RegionBuilder::new();
        carrick_el1_abi::ipc::describe_ipc_directory_host_shared(base, dir_len, &mut builder);
        self.insert_entries(builder.finish()?)
    }

    /// Register ONLY `ipc_descriptor_area` (uniform `AtomicU64`) in
    /// `EL1_IPC_POOL_BASE`, leaving `ipc_ring_area` non-atomic.
    pub(crate) fn register_ipc_pool(&mut self, base: u64, pool_len: u64) -> Result<(), TrapError> {
        let mut builder = RegionBuilder::new();
        carrick_el1_abi::ipc::describe_ipc_pool_host_shared(base, pool_len, &mut builder);
        self.insert_entries(builder.finish()?)
    }

    /// Register a retained dynamic metadata extent according to its declared
    /// [`RetainedMetadataLayout`].
    pub(crate) fn register_retained_metadata(
        &mut self,
        gpa: u64,
        len: u64,
        layout: RetainedMetadataLayout,
    ) -> Result<(), TrapError> {
        match layout {
            RetainedMetadataLayout::None => Ok(()),
            RetainedMetadataLayout::AbiSlab(slab) => {
                let end = gpa.checked_add(len).ok_or_else(|| {
                    TrapError::Hypervisor("host-shared ABI: dynamic slab range overflow".into())
                })?;
                self.insert_entries(vec![RegionEntry {
                    start: gpa,
                    end,
                    kind: RegionKind::DynamicSlab { slab },
                }])
            }
            RetainedMetadataLayout::ReservationNodes => {
                let stride = core::mem::size_of::<ReservationNode>() as u64;
                let count = len / stride;
                if count == 0 {
                    return Ok(());
                }
                let end = gpa + count * stride;
                self.insert_entries(vec![RegionEntry {
                    start: gpa,
                    end,
                    kind: RegionKind::Strided {
                        stride,
                        fields: Arc::clone(reservation_node_spans()),
                    },
                }])
            }
            RetainedMetadataLayout::ForkLifecycleSlots => {
                let count = len / LIFECYCLE_SLOT_STRIDE;
                if count == 0 {
                    return Ok(());
                }
                let end = gpa + count * LIFECYCLE_SLOT_STRIDE;
                self.insert_entries(vec![RegionEntry {
                    start: gpa,
                    end,
                    kind: RegionKind::Strided {
                        stride: LIFECYCLE_SLOT_STRIDE,
                        fields: Arc::clone(fork_lifecycle_slot_spans()),
                    },
                }])
            }
        }
    }

    /// Register a uniform run of `count` tightly packed host-shared atomic
    /// words of width `width` starting at `gpa`.
    pub(crate) fn register_uniform(
        &mut self,
        gpa: u64,
        count: u64,
        width: HostSharedAtomicWidth,
    ) -> Result<(), TrapError> {
        if count == 0 {
            return Ok(());
        }
        let len = count
            .checked_mul(width.bytes() as u64)
            .ok_or_else(|| TrapError::Hypervisor("host-shared ABI: uniform len overflow".into()))?;
        let end = gpa
            .checked_add(len)
            .ok_or_else(|| TrapError::Hypervisor("host-shared ABI: uniform end overflow".into()))?;
        self.insert_entries(vec![RegionEntry {
            start: gpa,
            end,
            kind: RegionKind::Uniform { width },
        }])
    }

    /// Register all host-shared atomic fields of `T` starting at `gpa`.
    pub(crate) fn register_layout<T: HostSharedAbiLayout>(
        &mut self,
        gpa: u64,
    ) -> Result<(), TrapError> {
        let mut builder = RegionBuilder::new();
        T::describe_host_shared_abi(gpa, &mut builder);
        self.insert_entries(builder.finish()?)
    }

    /// Remove every host-shared descriptor contained within `[start, start + len)`
    /// (called when unmapping a stage-2 window so retired extents leave no stale
    /// descriptors behind).
    pub(crate) fn unregister_range(&mut self, start: u64, len: u64) {
        let Some(end) = start.checked_add(len) else {
            return;
        };
        self.regions.retain(|r| r.end <= start || r.start >= end);
        if let Some(boot) = self.bootstrap_dynamic
            && boot.el1_region_base >= start
            && boot.el1_region_base < end
        {
            self.bootstrap_dynamic = None;
        }
    }

    /// Number of compact registered regions (diagnostics/tests).
    #[cfg(test)]
    pub(crate) fn region_count(&self) -> usize {
        self.regions.len()
    }

    /// Classify `[gpa, gpa + len)` against all static, dynamic slab, and
    /// dynamically published bootstrap-metadata host-shared atomic fields.
    pub(crate) fn classify(&self, gpa: u64, len: usize) -> HostSharedAccess {
        if len == 0 {
            return HostSharedAccess::NonAtomic;
        }
        let Some(end) = gpa.checked_add(len as u64) else {
            return HostSharedAccess::NonAtomic;
        };

        let mut idx = self.regions.partition_point(|r| r.end <= gpa);
        while idx < self.regions.len() && self.regions[idx].start < end {
            let region = &self.regions[idx];
            let hit = match &region.kind {
                RegionKind::Uniform { width } => {
                    let w = width.bytes() as u64;
                    let overlap_start = gpa.max(region.start);
                    let field_gpa = region.start + ((overlap_start - region.start) / w) * w;
                    if gpa == field_gpa && end == field_gpa + w {
                        HostSharedAccess::Atomic {
                            field_gpa,
                            width: *width,
                        }
                    } else {
                        HostSharedAccess::WidthMismatch {
                            field_gpa,
                            field_width: *width,
                        }
                    }
                }
                RegionKind::Strided { stride, fields } => {
                    classify_strided(gpa, end, region.start, region.end, *stride, fields)
                }
                RegionKind::DynamicSlab { slab } => {
                    let granule_bytes = slab.granule_bytes() as u64;
                    let overlap_start = gpa.max(region.start);
                    let overlap_end = end.min(region.end);
                    let first_g = (overlap_start - region.start) / granule_bytes;
                    let last_g = (overlap_end - 1 - region.start) / granule_bytes;
                    let mut result = HostSharedAccess::NonAtomic;
                    for g in first_g..=last_g {
                        let spans = match slab.granule_kind(g as usize) {
                            AbiSlabGranuleKind::Vacant => &[],
                            AbiSlabGranuleKind::ControlPage => control_page_spans(),
                            AbiSlabGranuleKind::LifecyclePage => lifecycle_page_spans(),
                            AbiSlabGranuleKind::ActivityPage => activity_page_spans(),
                        };
                        let g_base = region.start + g * granule_bytes;
                        let h = classify_spans(gpa, end, g_base, granule_bytes, spans);
                        if h != HostSharedAccess::NonAtomic {
                            result = h;
                            break;
                        }
                    }
                    result
                }
            };
            if hit != HostSharedAccess::NonAtomic {
                return hit;
            }
            idx += 1;
        }

        self.classify_bootstrap_dynamic(gpa, end)
    }

    /// Monotonic count of dynamically published host-shared ABI extents
    /// (residency segment extensions + reservation node banks) referenced by
    /// the mapped EL1 region. Folded into `SoftStage2::tlb_generation()` so
    /// every new publication immediately invalidates stale `SoftTlbPlane`
    /// inline loans (both mid-run on guest `STLR` and between runs on host
    /// bank installation).
    pub(crate) fn dynamic_publication_count(&self) -> u64 {
        let Some(boot) = self.bootstrap_dynamic else {
            return 0;
        };
        let host_ptr = boot.el1_region_host as *const u8;
        // SAFETY: `bootstrap_dynamic` is cleared when the EL1 region unmaps.
        let residency = unsafe {
            &*host_ptr
                .add(EL1_FRAME_GRANT_RESIDENCY_OFFSET as usize)
                .cast::<FrameGrantResidencyTable>()
        };
        let ext_count = residency.extension_count() as u64;
        // SAFETY: `bootstrap_dynamic` is cleared when the EL1 region unmaps.
        let bank_count = unsafe {
            carrick_kernel::dispatch::mem::el1_reservations::published_reservation_bank_count(
                host_ptr,
            )
        } as u64;
        ext_count.saturating_add(bank_count)
    }

    /// Classify `[gpa, end)` against all dynamically published residency
    /// segment extensions and reservation node banks (whether allocated out of
    /// `EL1_BOOTSTRAP_METADATA` or a dynamic metadata heap extent).
    fn classify_bootstrap_dynamic(&self, gpa: u64, end: u64) -> HostSharedAccess {
        let Some(boot) = self.bootstrap_dynamic else {
            return HostSharedAccess::NonAtomic;
        };
        let host_ptr = boot.el1_region_host as *const u8;
        // SAFETY: `bootstrap_dynamic` is cleared when the EL1 region unmaps.
        let residency = unsafe {
            &*host_ptr
                .add(EL1_FRAME_GRANT_RESIDENCY_OFFSET as usize)
                .cast::<FrameGrantResidencyTable>()
        };
        let ext_count = residency.extension_count();
        if ext_count > 0 {
            let seg_len = core::mem::size_of::<ResidencySegment>() as u64;
            for i in 0..ext_count {
                if let Some(loc) = residency.extension_location(i)
                    && let Some(seg_end) = loc.guest_base.checked_add(seg_len)
                    && gpa < seg_end
                    && end > loc.guest_base
                {
                    let hit = classify_spans(
                        gpa,
                        end,
                        loc.guest_base,
                        seg_len,
                        residency_segment_spans(),
                    );
                    if hit != HostSharedAccess::NonAtomic {
                        return hit;
                    }
                }
            }
        }
        // SAFETY: `bootstrap_dynamic` is cleared when the EL1 region unmaps.
        let bank_count = unsafe {
            carrick_kernel::dispatch::mem::el1_reservations::published_reservation_bank_count(
                host_ptr,
            )
        };
        if bank_count > 0 {
            let node_stride = core::mem::size_of::<ReservationNode>() as u64;
            for idx in 0..bank_count {
                // SAFETY: `bootstrap_dynamic` is cleared when the EL1 region unmaps.
                if let Some((bank_base, bank_len)) = unsafe {
                    carrick_kernel::dispatch::mem::el1_reservations::published_reservation_bank_guest_range(
                        host_ptr, idx,
                    )
                } && let Some(bank_end) = bank_base.checked_add(bank_len)
                    && gpa < bank_end
                    && end > bank_base
                {
                    let hit = classify_strided(
                        gpa,
                        end,
                        bank_base,
                        bank_end,
                        node_stride,
                        reservation_node_spans(),
                    );
                    if hit != HostSharedAccess::NonAtomic {
                        return hit;
                    }
                }
            }
        }
        HostSharedAccess::NonAtomic
    }

    /// Return `Some((field_gpa, field_width))` if ANY byte of `[gpa, gpa + len)`
    /// overlaps ANY registered host-shared atomic word (used by `read_gpa_bytes`
    /// and `write_gpa_bytes` to refuse raw byte copies over host-shared atomics).
    pub(crate) fn overlaps_any_atomic(
        &self,
        gpa: u64,
        len: usize,
    ) -> Option<(u64, HostSharedAtomicWidth)> {
        match self.classify(gpa, len) {
            HostSharedAccess::NonAtomic => None,
            HostSharedAccess::Atomic { field_gpa, width } => Some((field_gpa, width)),
            HostSharedAccess::WidthMismatch {
                field_gpa,
                field_width,
            } => Some((field_gpa, field_width)),
        }
    }

    /// Return `true` if the 4 KiB frame `[frame_gpa, frame_gpa + 4096)` contains
    /// ANY host-shared atomic word, ANY dynamic ABI slab granule, or ANY
    /// dynamically published residency extension / reservation node bank (so
    /// `inline_ram_page_pinned` returns `None` and never hands out a raw JIT
    /// pointer bypassing `SoftStage2` width checks, while leaving non-atomic
    /// EL1 kernel heap pages inside `EL1_BOOTSTRAP_METADATA` inline-eligible).
    pub(crate) fn frame_has_host_shared(&self, frame_gpa: u64) -> bool {
        let Some(frame_end) = frame_gpa.checked_add(GUEST_PAGE_BYTES) else {
            return true;
        };
        let mut idx = self.regions.partition_point(|r| r.end <= frame_gpa);
        while idx < self.regions.len() && self.regions[idx].start < frame_end {
            match &self.regions[idx].kind {
                RegionKind::Uniform { .. } | RegionKind::DynamicSlab { .. } => return true,
                RegionKind::Strided { stride, fields } => {
                    if classify_strided(
                        frame_gpa,
                        frame_end,
                        self.regions[idx].start,
                        self.regions[idx].end,
                        *stride,
                        fields,
                    ) != HostSharedAccess::NonAtomic
                    {
                        return true;
                    }
                }
            }
            idx += 1;
        }
        self.classify_bootstrap_dynamic(frame_gpa, frame_end) != HostSharedAccess::NonAtomic
    }
}
