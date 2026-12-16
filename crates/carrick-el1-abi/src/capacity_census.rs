//! Capacity census rows the kernel counts in [`crate::Counters`] (#3231
//! section 5), on both ISAs: native fork refusals by stage and outcome, with
//! the first few errno refusals as text; owner fault selections that ended
//! with no supply, by the step that failed; and the kernel heap gauge.
//!
//! Counters only. Each event is a relaxed add or store into the counters
//! page the host already reads for the terminal census; nothing here logs
//! or crosses to the host.

use core::sync::atomic::{AtomicU64, Ordering};

/// The step of a native fork that refused. Moved here from
/// `carrick-el1-linux` so the census can name each stage on the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeForkStage {
    ParentLifecycleGate {
        observed: crate::GateState,
    },
    BirthReservation,
    ParentSpaceEdit,
    ParentForkReady,
    ChildLifecycleClaim,
    ChildControlReset,
    BirthPublication,
    PrepareService,
    ForkFileTable,
    CommitChildService,
    MappingCount,
    SpaceAccess,
    ParentRoot,
    ObserveMappings,
    TransferSequence,
    Census,
    PublishRoot,
    Scratch,
    Prepare,
    Publish,
    Reserve,
    Commit,
    Abort,
    OpenChildSpace,
    StockCrossing,
    /// The child's space index: the spaces table had no free entry.
    SpaceIndex,
    /// The fork's custody rows: the kernel heap could not hold them.
    Custody,
}

impl NativeForkStage {
    /// One row per stage: the last stage's ordinal plus one. A new stage
    /// goes last, and the census drops (never panics on) an ordinal past it.
    pub const COUNT: usize = Self::Custody.ordinal() + 1;

    /// The census row: one per stage, whatever a stage carries.
    pub const fn ordinal(self) -> usize {
        match self {
            Self::ParentLifecycleGate { .. } => 0,
            Self::BirthReservation => 1,
            Self::ParentSpaceEdit => 2,
            Self::ParentForkReady => 3,
            Self::ChildLifecycleClaim => 4,
            Self::ChildControlReset => 5,
            Self::BirthPublication => 6,
            Self::PrepareService => 7,
            Self::ForkFileTable => 8,
            Self::CommitChildService => 9,
            Self::MappingCount => 10,
            Self::SpaceAccess => 11,
            Self::ParentRoot => 12,
            Self::ObserveMappings => 13,
            Self::TransferSequence => 14,
            Self::Census => 15,
            Self::PublishRoot => 16,
            Self::Scratch => 17,
            Self::Prepare => 18,
            Self::Publish => 19,
            Self::Reserve => 20,
            Self::Commit => 21,
            Self::Abort => 22,
            Self::OpenChildSpace => 23,
            Self::StockCrossing => 24,
            Self::SpaceIndex => 25,
            Self::Custody => 26,
        }
    }

    /// Stable snake_case names by [`Self::ordinal`], for reports.
    pub const NAMES: [&'static str; Self::COUNT] = [
        "parent_lifecycle_gate",
        "birth_reservation",
        "parent_space_edit",
        "parent_fork_ready",
        "child_lifecycle_claim",
        "child_control_reset",
        "birth_publication",
        "prepare_service",
        "fork_file_table",
        "commit_child_service",
        "mapping_count",
        "space_access",
        "parent_root",
        "observe_mappings",
        "transfer_sequence",
        "census",
        "publish_root",
        "scratch",
        "prepare",
        "publish",
        "reserve",
        "commit",
        "abort",
        "open_child_space",
        "stock_crossing",
        "space_index",
        "custody",
    ];
}

/// What a fork refusal answers the guest, as the census groups it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum ForkRefusalOutcome {
    /// Contention: the fork is retained and reruns; no errno.
    NotNow,
    /// `EAGAIN`.
    Again,
    /// `ENOMEM`.
    NoMemory,
    /// Any other answer: a broken invariant or an unsupported shape.
    Other,
}

impl ForkRefusalOutcome {
    pub const COUNT: usize = 4;
    pub const ALL: [Self; Self::COUNT] = [Self::NotNow, Self::Again, Self::NoMemory, Self::Other];

    pub const fn name(self) -> &'static str {
        match self {
            Self::NotNow => "not_now",
            Self::Again => "eagain",
            Self::NoMemory => "enomem",
            Self::Other => "other",
        }
    }
}

/// Typed cause of a native fork rerun ("not now"), counted per run so the
/// part bounded by the fork-intent handoff (`EditorHeldByOrdinary`) is split
/// cleanly from host pauses (`Gate`), passing holds (`EditorHeldByPassing`),
/// foreign fork intents (`EditorHeldByForeignIntent`), parent changes
/// (`ParentChangedMetadata`, `ParentChangedWord`), and intent give-ups
/// (`IntentGiveUp`) (#3633).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum ForkRerunCause {
    EditorHeldByOrdinary,
    EditorHeldByPassing,
    EditorHeldByForeignIntent,
    Gate,
    ParentChangedMetadata,
    ParentChangedWord,
    IntentGiveUp,
    Other,
}

impl ForkRerunCause {
    pub const COUNT: usize = 8;
    pub const ALL: [Self; Self::COUNT] = [
        Self::EditorHeldByOrdinary,
        Self::EditorHeldByPassing,
        Self::EditorHeldByForeignIntent,
        Self::Gate,
        Self::ParentChangedMetadata,
        Self::ParentChangedWord,
        Self::IntentGiveUp,
        Self::Other,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::EditorHeldByOrdinary => "editor_held_ordinary",
            Self::EditorHeldByPassing => "editor_held_passing",
            Self::EditorHeldByForeignIntent => "editor_held_foreign_intent",
            Self::Gate => "gate",
            Self::ParentChangedMetadata => "parent_changed_metadata",
            Self::ParentChangedWord => "parent_changed_word",
            Self::IntentGiveUp => "intent_give_up",
            Self::Other => "other",
        }
    }
}

/// The first [`FORK_REFUSAL_SAMPLES`] fork refusals that answered an errno,
/// each as up to [`FORK_REFUSAL_SAMPLE_BYTES`] bytes of its rendered stage
/// and cause. Word 0 of a row commits it: the text length plus one.
pub const FORK_REFUSAL_SAMPLES: usize = 8;
pub const FORK_REFUSAL_SAMPLE_BYTES: usize = 128;
const SAMPLE_WORDS: usize = 1 + FORK_REFUSAL_SAMPLE_BYTES / 8;

#[repr(C)]
pub struct ForkRefusalCensus {
    /// Refusals by `[stage ordinal][outcome]`.
    pub counts: [[AtomicU64; ForkRefusalOutcome::COUNT]; NativeForkStage::COUNT],
    /// Every failed fork attempt, by outcome: typed refusals and bare
    /// errors alike, including the "not now" attempts the fork retains and
    /// reruns.
    pub attempts: [AtomicU64; ForkRefusalOutcome::COUNT],
    /// Every errno a fork answered the guest, by outcome, counted once at
    /// the one return that answers it. A retained attempt that later
    /// succeeds counts here never, so this, not the stage rows or
    /// [`Self::attempts`], is the population of fork errnos.
    pub finals: [AtomicU64; ForkRefusalOutcome::COUNT],
    /// The part of [`Self::finals`] that carried no typed refusal, so no
    /// stage row names it.
    pub untyped: [AtomicU64; ForkRefusalOutcome::COUNT],
    /// Contended ("not now") fork reruns split by typed cause (#3633).
    pub rerun_causes: [AtomicU64; ForkRerunCause::COUNT],
    /// Completed native forks (successful `fork_answer` returns).
    pub completed: AtomicU64,
    /// Times a fork newly placed its intent marker on the parent space entry.
    pub intent_marks: AtomicU64,
    /// Times a marked fork gave up its intent before an unkept wait.
    pub intent_give_ups: AtomicU64,
    rows: [[AtomicU64; SAMPLE_WORDS]; FORK_REFUSAL_SAMPLES],
    claimed: AtomicU64,
}

/// Writes a sample's text straight into its claimed row, truncating at
/// [`FORK_REFUSAL_SAMPLE_BYTES`]. The row is zero and owned by this writer
/// until its length word is published.
struct SampleRow<'a> {
    words: &'a [AtomicU64],
    len: usize,
}

impl core::fmt::Write for SampleRow<'_> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for &byte in text.as_bytes() {
            if self.len == FORK_REFUSAL_SAMPLE_BYTES {
                break;
            }
            self.words[self.len / 8]
                .fetch_or(u64::from(byte) << ((self.len % 8) * 8), Ordering::Relaxed);
            self.len += 1;
        }
        Ok(())
    }
}

impl ForkRefusalCensus {
    pub const fn new() -> Self {
        Self {
            counts: [const { [const { AtomicU64::new(0) }; ForkRefusalOutcome::COUNT] };
                NativeForkStage::COUNT],
            attempts: [const { AtomicU64::new(0) }; ForkRefusalOutcome::COUNT],
            finals: [const { AtomicU64::new(0) }; ForkRefusalOutcome::COUNT],
            untyped: [const { AtomicU64::new(0) }; ForkRefusalOutcome::COUNT],
            rerun_causes: [const { AtomicU64::new(0) }; ForkRerunCause::COUNT],
            completed: AtomicU64::new(0),
            intent_marks: AtomicU64::new(0),
            intent_give_ups: AtomicU64::new(0),
            rows: [const { [const { AtomicU64::new(0) }; SAMPLE_WORDS] }; FORK_REFUSAL_SAMPLES],
            claimed: AtomicU64::new(0),
        }
    }

    /// Count one refusal. An errno answer also keeps its rendering while a
    /// sample row is free: `render` runs only then, writing into the row,
    /// so contention and a full sample table format nothing.
    pub fn record(
        &self,
        stage: NativeForkStage,
        outcome: ForkRefusalOutcome,
        render: impl FnOnce(&mut dyn core::fmt::Write),
    ) {
        // A stage past `COUNT` (a new stage whose row was not added) is
        // dropped, never a kernel panic on a fork's refusal path.
        if let Some(row) = self.counts.get(stage.ordinal()) {
            row[outcome as usize].fetch_add(1, Ordering::Relaxed);
        }
        if outcome == ForkRefusalOutcome::NotNow
            || self.claimed.load(Ordering::Relaxed) as usize >= FORK_REFUSAL_SAMPLES
        {
            return;
        }
        let index = self.claimed.fetch_add(1, Ordering::Relaxed) as usize;
        let Some(row) = self.rows.get(index) else {
            return;
        };
        let mut writer = SampleRow {
            words: &row[1..],
            len: 0,
        };
        render(&mut writer);
        row[0].store(writer.len as u64 + 1, Ordering::Release);
    }

    /// Count one failed fork attempt, retained or answered.
    pub fn record_attempt(&self, outcome: ForkRefusalOutcome) {
        self.attempts[outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one errno a fork answered the guest; `typed` is false when it
    /// carried no stage.
    pub fn record_final(&self, outcome: ForkRefusalOutcome, typed: bool) {
        self.finals[outcome as usize].fetch_add(1, Ordering::Relaxed);
        if !typed {
            self.untyped[outcome as usize].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Count one contended fork rerun by typed cause (#3633).
    pub fn record_rerun_cause(&self, cause: ForkRerunCause) {
        self.rerun_causes[cause as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn rerun_cause_count(&self, cause: ForkRerunCause) -> u64 {
        self.rerun_causes[cause as usize].load(Ordering::Relaxed)
    }

    pub fn record_completed(&self) {
        self.completed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_intent_mark(&self) {
        self.intent_marks.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_intent_give_up(&self) {
        self.intent_give_ups.fetch_add(1, Ordering::Relaxed);
    }

    pub fn count(&self, stage: NativeForkStage, outcome: ForkRefusalOutcome) -> u64 {
        self.counts
            .get(stage.ordinal())
            .map_or(0, |row| row[outcome as usize].load(Ordering::Relaxed))
    }

    /// The committed sample in row `index`, as bytes into `out`.
    pub fn sample<'a>(
        &self,
        index: usize,
        out: &'a mut [u8; FORK_REFUSAL_SAMPLE_BYTES],
    ) -> Option<&'a [u8]> {
        let row = self.rows.get(index)?;
        let len = (row[0].load(Ordering::Acquire) as usize).checked_sub(1)?;
        let len = len.min(FORK_REFUSAL_SAMPLE_BYTES);
        for (chunk, word) in out.chunks_mut(8).zip(&row[1..]) {
            chunk.copy_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
        }
        Some(&out[..len])
    }

    fn copy_from(&self, source: &Self) {
        for (target, source) in self
            .counts
            .iter()
            .flatten()
            .zip(source.counts.iter().flatten())
        {
            target.store(source.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        for (target, source) in self
            .attempts
            .iter()
            .chain(&self.finals)
            .chain(&self.untyped)
            .zip(
                source
                    .attempts
                    .iter()
                    .chain(&source.finals)
                    .chain(&source.untyped),
            )
        {
            target.store(source.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        for (target, source) in self.rerun_causes.iter().zip(&source.rerun_causes) {
            target.store(source.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        self.completed
            .store(source.completed.load(Ordering::Relaxed), Ordering::Relaxed);
        self.intent_marks.store(
            source.intent_marks.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.intent_give_ups.store(
            source.intent_give_ups.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        for (target, source) in self.rows.iter().zip(&source.rows) {
            if source[0].load(Ordering::Acquire) == 0 {
                continue;
            }
            for (to, from) in target[1..].iter().zip(&source[1..]) {
                to.store(from.load(Ordering::Relaxed), Ordering::Relaxed);
            }
            target[0].store(source[0].load(Ordering::Relaxed), Ordering::Release);
        }
        self.claimed
            .store(source.claimed.load(Ordering::Relaxed), Ordering::Relaxed);
    }
}

impl Default for ForkRefusalCensus {
    fn default() -> Self {
        Self::new()
    }
}

/// The step at which an owner fault's window selection found nothing to
/// build or publish, so the fault ends with no supply
/// (`FaultVerdict::SelectionUnavailable`). Each was an untyped `?` before
/// (the `0x1209` reason, #3231).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum FaultSelectionStep {
    /// The dispatch carried no prepared path with reservation roots.
    Roots,
    /// The MM key is no reservation MM.
    Mm,
    /// The MM has no published address-space slot.
    Space,
    /// The MM's editor could not be taken.
    Editor,
    /// The reservation root could not be locked.
    Root,
    /// The owner's portal is bound to no carrier.
    Carrier,
    /// The access has no reservation protection.
    Protection,
    /// The prepared path was gone after the window was chosen.
    Path,
    /// An inherited page's host source could not advance to the page.
    InheritedSource,
    /// An inherited page's one-page range could not be formed.
    InheritedRange,
    /// The CPU has no grant slot for an inherited page.
    InheritedSlot,
    /// The inherited page's prepared selection was not published.
    InheritedPublish,
    /// The CPU has no grant slot.
    Slot,
    /// The selection was not published.
    Publish,
}

impl FaultSelectionStep {
    pub const COUNT: usize = 14;
    pub const ALL: [Self; Self::COUNT] = [
        Self::Roots,
        Self::Mm,
        Self::Space,
        Self::Editor,
        Self::Root,
        Self::Carrier,
        Self::Protection,
        Self::Path,
        Self::InheritedSource,
        Self::InheritedRange,
        Self::InheritedSlot,
        Self::InheritedPublish,
        Self::Slot,
        Self::Publish,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Roots => "roots",
            Self::Mm => "mm",
            Self::Space => "space",
            Self::Editor => "editor",
            Self::Root => "root",
            Self::Carrier => "carrier",
            Self::Protection => "protection",
            Self::Path => "path",
            Self::InheritedSource => "inherited_source",
            Self::InheritedRange => "inherited_range",
            Self::InheritedSlot => "inherited_slot",
            Self::InheritedPublish => "inherited_publish",
            Self::Slot => "slot",
            Self::Publish => "publish",
        }
    }
}

/// Allocation misses by request size: up to 4 KiB, then one bucket per
/// factor of four (16 KiB, 64 KiB, 256 KiB, 1 MiB, 4 MiB, 16 MiB), then
/// everything larger.
pub const HEAP_MISS_BUCKETS: usize = 8;
pub const HEAP_MISS_BUCKET_NAMES: [&str; HEAP_MISS_BUCKETS] = [
    "le_4k", "le_16k", "le_64k", "le_256k", "le_1m", "le_4m", "le_16m", "gt_16m",
];

/// The bucket of a request of `size` bytes.
pub const fn heap_miss_bucket(size: usize) -> usize {
    if size <= 4096 {
        return 0;
    }
    // ceil(log2(size)) for size > 4096 is at least 13.
    let ceil_log2 = (usize::BITS - (size - 1).leading_zeros()) as usize;
    let bucket = (ceil_log2 - 11) / 2;
    if bucket >= HEAP_MISS_BUCKETS {
        HEAP_MISS_BUCKETS - 1
    } else {
        bucket
    }
}

/// The kernel heap gauge, published by the guest allocator after each
/// allocation and free (#3231 section 5). Zero until the first allocation.
#[repr(C)]
pub struct KernelHeapGauge {
    /// Bytes admitted into the allocator (bootstrap plus live grants).
    pub capacity_bytes: AtomicU64,
    /// Bytes in live blocks, headers included.
    pub live_bytes: AtomicU64,
    /// The most `live_bytes` has been.
    pub high_water_bytes: AtomicU64,
    /// Requests no admitted block could hold, by [`heap_miss_bucket`]. A
    /// miss may be followed by a grant and a rerun (ARM today);
    /// [`Self::exhausted`] counts the ones that failed.
    pub misses: [AtomicU64; HEAP_MISS_BUCKETS],
    /// Misses the allocator answered `Exhausted`: no grant could follow, so
    /// the request failed. By [`heap_miss_bucket`].
    pub exhausted: [AtomicU64; HEAP_MISS_BUCKETS],
    /// The size of the last missed request.
    pub last_miss_bytes: AtomicU64,
    /// The largest free block when the last miss happened.
    pub last_miss_largest_free: AtomicU64,
    /// Live bytes when the last miss happened: with the capacity, the free
    /// total, so a miss reads as full or as fragmented.
    pub last_miss_live_bytes: AtomicU64,
    /// One more than the smallest "largest free block" any miss saw; zero
    /// while no miss happened.
    least_largest_free_at_miss_plus_one: AtomicU64,
}

impl KernelHeapGauge {
    pub const fn new() -> Self {
        Self {
            capacity_bytes: AtomicU64::new(0),
            live_bytes: AtomicU64::new(0),
            high_water_bytes: AtomicU64::new(0),
            misses: [const { AtomicU64::new(0) }; HEAP_MISS_BUCKETS],
            exhausted: [const { AtomicU64::new(0) }; HEAP_MISS_BUCKETS],
            last_miss_bytes: AtomicU64::new(0),
            last_miss_largest_free: AtomicU64::new(0),
            last_miss_live_bytes: AtomicU64::new(0),
            least_largest_free_at_miss_plus_one: AtomicU64::new(0),
        }
    }

    /// Publish the allocator's levels.
    pub fn publish(&self, capacity: u64, live: u64, high_water: u64) {
        self.capacity_bytes.store(capacity, Ordering::Relaxed);
        self.live_bytes.store(live, Ordering::Relaxed);
        self.high_water_bytes.store(high_water, Ordering::Relaxed);
    }

    /// Count one miss of `size` bytes, with the largest block then free and
    /// the live bytes then allocated.
    pub fn record_miss(&self, size: usize, largest_free: u64, live: u64) {
        self.misses[heap_miss_bucket(size)].fetch_add(1, Ordering::Relaxed);
        self.last_miss_bytes.store(size as u64, Ordering::Relaxed);
        self.last_miss_largest_free
            .store(largest_free, Ordering::Relaxed);
        self.last_miss_live_bytes.store(live, Ordering::Relaxed);
        let plus_one = largest_free.saturating_add(1);
        let mut seen = self
            .least_largest_free_at_miss_plus_one
            .load(Ordering::Relaxed);
        while seen == 0 || plus_one < seen {
            match self
                .least_largest_free_at_miss_plus_one
                .compare_exchange_weak(seen, plus_one, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(now) => seen = now,
            }
        }
    }

    /// Count one miss of `size` bytes that failed: no grant follows it.
    pub fn record_exhausted(&self, size: usize) {
        self.exhausted[heap_miss_bucket(size)].fetch_add(1, Ordering::Relaxed);
    }

    /// The smallest "largest free block" any miss saw.
    pub fn least_largest_free_at_miss(&self) -> Option<u64> {
        self.least_largest_free_at_miss_plus_one
            .load(Ordering::Relaxed)
            .checked_sub(1)
    }

    fn copy_from(&self, source: &Self) {
        let pairs = [
            (&self.capacity_bytes, &source.capacity_bytes),
            (&self.live_bytes, &source.live_bytes),
            (&self.high_water_bytes, &source.high_water_bytes),
            (&self.last_miss_bytes, &source.last_miss_bytes),
            (&self.last_miss_largest_free, &source.last_miss_largest_free),
            (&self.last_miss_live_bytes, &source.last_miss_live_bytes),
            (
                &self.least_largest_free_at_miss_plus_one,
                &source.least_largest_free_at_miss_plus_one,
            ),
        ];
        for (target, source) in pairs
            .into_iter()
            .chain(self.misses.iter().zip(&source.misses))
            .chain(self.exhausted.iter().zip(&source.exhausted))
        {
            target.store(source.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
}

impl Default for KernelHeapGauge {
    fn default() -> Self {
        Self::new()
    }
}

/// The capacity census block of [`crate::Counters`].
#[repr(C)]
pub struct CapacityCensus {
    pub fork_refusals: ForkRefusalCensus,
    /// Owner fault selections that ended with no supply, by
    /// [`FaultSelectionStep`].
    pub fault_selection_steps: [AtomicU64; FaultSelectionStep::COUNT],
    pub kernel_heap: KernelHeapGauge,
}

impl CapacityCensus {
    pub const fn new() -> Self {
        Self {
            fork_refusals: ForkRefusalCensus::new(),
            fault_selection_steps: [const { AtomicU64::new(0) }; FaultSelectionStep::COUNT],
            kernel_heap: KernelHeapGauge::new(),
        }
    }

    pub fn record_fault_selection(&self, step: FaultSelectionStep) {
        self.fault_selection_steps[step as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn fault_selections(&self, step: FaultSelectionStep) -> u64 {
        self.fault_selection_steps[step as usize].load(Ordering::Relaxed)
    }

    pub fn copy_from(&self, source: &Self) {
        self.fork_refusals.copy_from(&source.fork_refusals);
        for (target, source) in self
            .fault_selection_steps
            .iter()
            .zip(&source.fault_selection_steps)
        {
            target.store(source.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        self.kernel_heap.copy_from(&source.kernel_heap);
    }
}

impl Default for CapacityCensus {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for ForkRefusalCensus {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                counts: _,
                attempts: _,
                finals: _,
                untyped: _,
                rerun_causes: _,
                completed: _,
                intent_marks: _,
                intent_give_ups: _,
                rows: _,
                claimed: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.counts,
            base_offset + ::core::mem::offset_of!(Self, counts) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.attempts,
            base_offset + ::core::mem::offset_of!(Self, attempts) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.finals,
            base_offset + ::core::mem::offset_of!(Self, finals) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.untyped,
            base_offset + ::core::mem::offset_of!(Self, untyped) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.rerun_causes,
            base_offset + ::core::mem::offset_of!(Self, rerun_causes) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.completed,
            base_offset + ::core::mem::offset_of!(Self, completed) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.intent_marks,
            base_offset + ::core::mem::offset_of!(Self, intent_marks) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.intent_give_ups,
            base_offset + ::core::mem::offset_of!(Self, intent_give_ups) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.rows,
            base_offset + ::core::mem::offset_of!(Self, rows) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.claimed,
            base_offset + ::core::mem::offset_of!(Self, claimed) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for KernelHeapGauge {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                capacity_bytes: _,
                live_bytes: _,
                high_water_bytes: _,
                misses: _,
                exhausted: _,
                last_miss_bytes: _,
                last_miss_largest_free: _,
                last_miss_live_bytes: _,
                least_largest_free_at_miss_plus_one: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.capacity_bytes,
            base_offset + ::core::mem::offset_of!(Self, capacity_bytes) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.live_bytes,
            base_offset + ::core::mem::offset_of!(Self, live_bytes) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.high_water_bytes,
            base_offset + ::core::mem::offset_of!(Self, high_water_bytes) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.misses,
            base_offset + ::core::mem::offset_of!(Self, misses) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.exhausted,
            base_offset + ::core::mem::offset_of!(Self, exhausted) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.last_miss_bytes,
            base_offset + ::core::mem::offset_of!(Self, last_miss_bytes) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.last_miss_largest_free,
            base_offset + ::core::mem::offset_of!(Self, last_miss_largest_free) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.last_miss_live_bytes,
            base_offset + ::core::mem::offset_of!(Self, last_miss_live_bytes) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.least_largest_free_at_miss_plus_one,
            base_offset + ::core::mem::offset_of!(Self, least_largest_free_at_miss_plus_one) as u64,
            sink,
        );
    }
}

#[cfg(all(not(target_os = "none"), not(all(test, feature = "loom"))))]
impl carrick_guest_arch::host_shared_abi::HostSharedAbiLayout for CapacityCensus {
    fn describe_host_shared_abi<
        S: carrick_guest_arch::host_shared_abi::HostSharedAbiSink + ?Sized,
    >(
        base_offset: u64,
        sink: &mut S,
    ) {
        let _exhaustive = |value: &Self| {
            let Self {
                fork_refusals: _,
                fault_selection_steps: _,
                kernel_heap: _,
            } = value;
        };
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fork_refusals,
            base_offset + ::core::mem::offset_of!(Self, fork_refusals) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.fault_selection_steps,
            base_offset + ::core::mem::offset_of!(Self, fault_selection_steps) as u64,
            sink,
        );
        carrick_guest_arch::host_shared_abi::describe_field_via(
            |value: &Self| &value.kernel_heap,
            base_offset + ::core::mem::offset_of!(Self, kernel_heap) as u64,
            sink,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_names_follow_their_ordinals() {
        assert_eq!(NativeForkStage::NAMES.len(), NativeForkStage::COUNT);
        assert_eq!(
            NativeForkStage::Custody.ordinal(),
            NativeForkStage::COUNT - 1
        );
        assert_eq!(
            NativeForkStage::NAMES[NativeForkStage::Publish.ordinal()],
            "publish"
        );
        assert_eq!(
            NativeForkStage::ParentLifecycleGate {
                observed: crate::GateState::Closed
            }
            .ordinal(),
            0
        );
        for (index, step) in FaultSelectionStep::ALL.into_iter().enumerate() {
            assert_eq!(step as usize, index);
        }
    }

    #[test]
    fn heap_miss_buckets_split_by_factors_of_four() {
        for (size, bucket) in [
            (1, 0),
            (4096, 0),
            (4097, 1),
            (16 << 10, 1),
            ((16 << 10) + 1, 2),
            (64 << 10, 2),
            (256 << 10, 3),
            (1 << 20, 4),
            ((1 << 20) + 1, 5),
            (4 << 20, 5),
            (16 << 20, 6),
            ((16 << 20) + 1, 7),
            (usize::MAX, 7),
        ] {
            assert_eq!(heap_miss_bucket(size), bucket, "{size}");
        }
    }

    #[test]
    fn errno_refusals_keep_a_sample_and_contention_only_counts() {
        let census = ForkRefusalCensus::new();
        let rendered = core::cell::Cell::new(0);
        let render = |text: &'static str| {
            let rendered = &rendered;
            move |out: &mut dyn core::fmt::Write| {
                rendered.set(rendered.get() + 1);
                out.write_str(text).unwrap();
            }
        };
        census.record(
            NativeForkStage::Prepare,
            ForkRefusalOutcome::NotNow,
            render("busy"),
        );
        // Contention formats nothing.
        assert_eq!(rendered.get(), 0);
        census.record(
            NativeForkStage::Publish,
            ForkRefusalOutcome::NoMemory,
            render("Publish NoMemory"),
        );
        assert_eq!(
            census.count(NativeForkStage::Prepare, ForkRefusalOutcome::NotNow),
            1
        );
        assert_eq!(
            census.count(NativeForkStage::Publish, ForkRefusalOutcome::NoMemory),
            1
        );
        let mut out = [0; FORK_REFUSAL_SAMPLE_BYTES];
        assert_eq!(census.sample(0, &mut out), Some(&b"Publish NoMemory"[..]));
        assert_eq!(census.sample(1, &mut out), None);
        let long = |out: &mut dyn core::fmt::Write| {
            rendered.set(rendered.get() + 1);
            for _ in 0..30 {
                out.write_str("0123456789").unwrap();
            }
        };
        for _ in 0..FORK_REFUSAL_SAMPLES + 2 {
            census.record(NativeForkStage::Reserve, ForkRefusalOutcome::Again, long);
        }
        // Only a free row is rendered: one plus the seven left.
        assert_eq!(rendered.get(), FORK_REFUSAL_SAMPLES);
        let text = census.sample(1, &mut out).unwrap();
        assert_eq!(text.len(), FORK_REFUSAL_SAMPLE_BYTES);
        assert!(text.starts_with(b"0123456789012"));
        let copy = ForkRefusalCensus::new();
        copy.copy_from(&census);
        assert_eq!(
            copy.count(NativeForkStage::Reserve, ForkRefusalOutcome::Again),
            10
        );
        assert_eq!(copy.sample(0, &mut out), Some(&b"Publish NoMemory"[..]));
    }

    #[test]
    fn final_answers_count_typed_and_untyped_alike() {
        let census = ForkRefusalCensus::new();
        census.record_final(ForkRefusalOutcome::NoMemory, true);
        census.record_final(ForkRefusalOutcome::Again, false);
        census.record_attempt(ForkRefusalOutcome::NotNow);
        census.record_attempt(ForkRefusalOutcome::Other);
        let load = |row: &[AtomicU64; ForkRefusalOutcome::COUNT]| {
            row.each_ref().map(|count| count.load(Ordering::Relaxed))
        };
        assert_eq!(load(&census.attempts), [1, 0, 0, 1]);
        assert_eq!(load(&census.finals), [0, 1, 1, 0]);
        assert_eq!(load(&census.untyped), [0, 1, 0, 0]);
        let copy = ForkRefusalCensus::new();
        copy.copy_from(&census);
        assert_eq!(load(&copy.attempts), [1, 0, 0, 1]);
        assert_eq!(load(&copy.finals), [0, 1, 1, 0]);
        assert_eq!(load(&copy.untyped), [0, 1, 0, 0]);
    }

    #[test]
    fn the_gauge_keeps_the_least_largest_free_block_any_miss_saw() {
        let gauge = KernelHeapGauge::new();
        assert_eq!(gauge.least_largest_free_at_miss(), None);
        gauge.record_miss(4 << 20, 900 << 10, 7 << 20);
        gauge.record_miss(64, 0, 8 << 20);
        gauge.record_miss(2 << 20, 1 << 20, 6 << 20);
        gauge.record_exhausted(2 << 20);
        assert_eq!(gauge.least_largest_free_at_miss(), Some(0));
        assert_eq!(
            gauge.last_miss_largest_free.load(Ordering::Relaxed),
            1 << 20
        );
        assert_eq!(gauge.last_miss_live_bytes.load(Ordering::Relaxed), 6 << 20);
        assert_eq!(gauge.misses[5].load(Ordering::Relaxed), 2);
        assert_eq!(gauge.misses[0].load(Ordering::Relaxed), 1);
        assert_eq!(gauge.exhausted[5].load(Ordering::Relaxed), 1);
        assert_eq!(gauge.exhausted[0].load(Ordering::Relaxed), 0);
        let copy = KernelHeapGauge::new();
        copy.copy_from(&gauge);
        assert_eq!(copy.last_miss_live_bytes.load(Ordering::Relaxed), 6 << 20);
        assert_eq!(copy.exhausted[5].load(Ordering::Relaxed), 1);
    }
}
