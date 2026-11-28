//! The unpublished x86 initial address-space owner.
//! ELF parsing is supplied by `carrick-mem::elf` on the host crossing; the
//! stack bytes, frame initialization and descriptor edits belong to CPL0.
extern crate alloc as image_alloc;

use carrick_core_abi::successor_image::{ImageGeometry, ImageRow, ImageStack, validate_image_rows};
use carrick_el1_abi::GuestMmuPublication;
use carrick_guest_arch::{
    AddressContext, ContextGeneration, EditBacking, EditIntent, EditOperation, EditOwner,
    EditPermissions, FrameGpa, GuestLen, MmGeneration, RootGpa, UserRange, UserVa,
};
use carrick_mmu_core::x86::descriptor_txn::{
    DescriptorOutcome, DescriptorTxn, InlineJournal, LiveDescriptorWords, PRESENT, USER,
    execute_descriptor_txn,
};
use carrick_sched_core::ParkedContextWords;
use core::num::NonZeroU64;
use image_alloc::{collections::BTreeSet, vec::Vec};

const PAGE: u64 = 4096;
const USER_END: u64 = 0x0000_8000_0000_0000;

/// Linux auxiliary-vector tags from the common Linux ABI. The values are
/// encoded here because the guest image cannot link the host-side ABI crate.
#[repr(u64)]
#[derive(Clone, Copy)]
enum AuxvTag {
    Null = 0,
    Phdr = 3,
    Phent = 4,
    Phnum = 5,
    Pagesz = 6,
    Base = 7,
    Flags = 8,
    Entry = 9,
    Uid = 11,
    Euid = 12,
    Gid = 13,
    Egid = 14,
    Platform = 15,
    Hwcap = 16,
    Clktck = 17,
    Secure = 23,
    Random = 25,
    Hwcap2 = 26,
    Execfn = 31,
    SysinfoEhdr = 33,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitialMmError {
    InvalidRange,
    InvalidString,
    StackTooLarge,
    FrameUnavailable,
    DescriptorRefused,
    DescriptorIndeterminate,
    PublicationRefused,
    /// The kernel heap could not hold one of the build's bounded records
    /// (its region, string or table lists, or a publication batch): real
    /// carrier memory exhaustion, never a per-page cost (#3204). The
    /// carrier survives it. An exec successor's build runs past the point
    /// of no return, so the exec caller is terminated (SIGSEGV), not
    /// answered ENOMEM, until the build moves before it (#3217).
    HeapExhausted,
}

/// Inputs from a validated executable load plan. `random` is a fresh 16-byte
/// carrier CSPRNG grant; the guest places its bytes and publishes the address.
pub struct InitialStackSpec<'a> {
    pub entry: u64,
    pub interpreter_base: u64,
    pub phdr: u64,
    pub phent: u16,
    pub phnum: u16,
    pub argv: &'a [&'a [u8]],
    pub envp: &'a [&'a [u8]],
    pub random: [u8; 16],
    pub stack_top: u64,
    pub stack_size: u64,
    pub vdso: Option<UserVa>,
}

/// Only the initialized tail is serialized. The MM owner supplies private
/// zeroed frames for the full configured stack. `base` and `bytes` cover
/// whole 4 KiB pages.
pub struct InitialStackImage {
    pub base: u64,
    pub bytes: Vec<u8>,
    pub rsp: u64,
    pub auxv: Vec<(u64, u64)>,
}

fn push_string(
    bytes: &mut [u8],
    base: u64,
    cursor: &mut usize,
    string: &[u8],
) -> Result<u64, InitialMmError> {
    if string.contains(&0) {
        return Err(InitialMmError::InvalidString);
    }
    let len = string
        .len()
        .checked_add(1)
        .ok_or(InitialMmError::StackTooLarge)?;
    *cursor = cursor
        .checked_sub(len)
        .ok_or(InitialMmError::StackTooLarge)?;
    bytes[*cursor..*cursor + string.len()].copy_from_slice(string);
    bytes[*cursor + string.len()] = 0;
    Ok(base + *cursor as u64)
}

fn put_word(bytes: &mut [u8], cursor: &mut usize, value: u64) {
    bytes[*cursor..*cursor + 8].copy_from_slice(&value.to_le_bytes());
    *cursor += 8;
}

/// Construct Linux's x86_64 process-entry stack in guest-owned bytes.
/// `RSP` points at argc, is 16-byte aligned, and the auxv follows the two
/// terminated pointer vectors. No host-written stack page is admitted.
pub fn build_initial_stack(
    spec: &InitialStackSpec<'_>,
) -> Result<InitialStackImage, InitialMmError> {
    if spec.stack_top == 0
        || spec.stack_top > USER_END
        || spec.stack_top & (PAGE - 1) != 0
        || spec.stack_size == 0
        || spec.stack_size & (PAGE - 1) != 0
        || spec.stack_top.checked_sub(spec.stack_size).is_none()
        || spec.entry >= USER_END
        || spec.interpreter_base >= USER_END
        || spec.phdr >= USER_END
        || spec.phent == 0
        || spec.phnum == 0
    {
        return Err(InitialMmError::InvalidRange);
    }
    let string_bytes = spec
        .argv
        .iter()
        .chain(spec.envp.iter())
        .try_fold(0usize, |sum, value| {
            sum.checked_add(value.len().checked_add(1)?)
        })
        .ok_or(InitialMmError::StackTooLarge)?;
    let execfn = spec.argv.first().copied().unwrap_or(b"");
    let auxv_count = 19 + usize::from(spec.vdso.is_some());
    let pointer_words = 1usize
        .checked_add(spec.argv.len())
        .and_then(|sum| sum.checked_add(1 + spec.envp.len() + 1))
        .and_then(|sum| sum.checked_add(auxv_count * 2))
        .ok_or(InitialMmError::StackTooLarge)?;
    let required = string_bytes
        .checked_add(
            execfn
                .len()
                .checked_add(1)
                .ok_or(InitialMmError::StackTooLarge)?,
        )
        .and_then(|sum| sum.checked_add(b"x86_64".len() + 1 + 16 + 32))
        .and_then(|sum| sum.checked_add(pointer_words * 8))
        .ok_or(InitialMmError::StackTooLarge)?;
    let tail_len = required
        .checked_add(PAGE as usize - 1)
        .map(|sum| sum & !(PAGE as usize - 1))
        .ok_or(InitialMmError::StackTooLarge)?;
    if tail_len as u64 > spec.stack_size {
        return Err(InitialMmError::StackTooLarge);
    }
    let base = spec.stack_top - tail_len as u64;
    let mut bytes = image_alloc::vec![0; tail_len];
    let mut cursor = tail_len;
    let mut argv = Vec::with_capacity(spec.argv.len());
    for value in spec.argv.iter().rev() {
        argv.push(push_string(&mut bytes, base, &mut cursor, value)?);
    }
    argv.reverse();
    let mut envp = Vec::with_capacity(spec.envp.len());
    for value in spec.envp.iter().rev() {
        envp.push(push_string(&mut bytes, base, &mut cursor, value)?);
    }
    envp.reverse();
    let execfn = push_string(&mut bytes, base, &mut cursor, execfn)?;
    let platform = push_string(&mut bytes, base, &mut cursor, b"x86_64")?;
    cursor &= !15;
    cursor = cursor
        .checked_sub(16)
        .ok_or(InitialMmError::StackTooLarge)?;
    bytes[cursor..cursor + 16].copy_from_slice(&spec.random);
    let random = base + cursor as u64;
    cursor &= !15;
    let mut auxv = image_alloc::vec![
        (AuxvTag::Phdr as u64, spec.phdr),
        (AuxvTag::Phent as u64, u64::from(spec.phent)),
        (AuxvTag::Phnum as u64, u64::from(spec.phnum)),
        (AuxvTag::Pagesz as u64, PAGE),
        (AuxvTag::Base as u64, spec.interpreter_base),
        (AuxvTag::Flags as u64, 0),
        (AuxvTag::Entry as u64, spec.entry),
        (AuxvTag::Uid as u64, 0),
        (AuxvTag::Euid as u64, 0),
        (AuxvTag::Gid as u64, 0),
        (AuxvTag::Egid as u64, 0),
        (AuxvTag::Platform as u64, platform),
        (AuxvTag::Hwcap as u64, 0),
        (AuxvTag::Clktck as u64, 100),
        (AuxvTag::Secure as u64, 0),
        (AuxvTag::Random as u64, random),
        (AuxvTag::Hwcap2 as u64, 0),
        (AuxvTag::Execfn as u64, execfn),
    ];
    if let Some(vdso) = spec.vdso {
        auxv.push((AuxvTag::SysinfoEhdr as u64, vdso.raw()));
    }
    auxv.push((AuxvTag::Null as u64, 0));
    let occupied = pointer_words
        .checked_mul(8)
        .ok_or(InitialMmError::StackTooLarge)?;
    let sp_offset = cursor
        .checked_sub(occupied)
        .ok_or(InitialMmError::StackTooLarge)?
        & !15;
    let mut at = sp_offset;
    put_word(&mut bytes, &mut at, argv.len() as u64);
    for address in argv {
        put_word(&mut bytes, &mut at, address);
    }
    put_word(&mut bytes, &mut at, 0);
    for address in envp {
        put_word(&mut bytes, &mut at, address);
    }
    put_word(&mut bytes, &mut at, 0);
    for &(tag, value) in &auxv {
        put_word(&mut bytes, &mut at, tag);
        put_word(&mut bytes, &mut at, value);
    }
    Ok(InitialStackImage {
        base,
        bytes,
        rsp: base + sp_offset as u64,
        auxv,
    })
}

/// File bytes already staged in guest physical memory by the carrier.
#[derive(Clone, Copy)]
pub struct InitialSourceRange {
    pub start: FrameGpa,
    pub len: GuestLen,
}

/// One page-aligned PT_LOAD span. File bytes begin at
/// `start + initialized_offset`; every other byte owes private zero fill.
pub struct InitialImageRegion {
    pub start: UserVa,
    pub len: GuestLen,
    pub initialized_offset: GuestLen,
    pub initialized: InitialSourceRange,
    pub perms: EditPermissions,
}

pub struct InitialImageSpec<'a> {
    pub regions: &'a [InitialImageRegion],
    /// Only executable PT_LOAD regions determine the initial program break.
    pub executable_region_count: usize,
    /// Entry into the interpreter, or the executable for a static image.
    pub entry: UserVa,
    pub stack: InitialStackSpec<'a>,
}

#[derive(Clone, Copy)]
enum RegionContents<'a> {
    Guest(InitialSourceRange),
    Stack(&'a [u8]),
}

impl RegionContents<'_> {
    fn len(&self) -> u64 {
        match self {
            Self::Guest(source) => source.len.raw(),
            Self::Stack(bytes) => bytes.len() as u64,
        }
    }
}

struct MappedRegion<'a> {
    start: u64,
    len: u64,
    initialized_offset: u64,
    contents: RegionContents<'a>,
    perms: EditPermissions,
}

/// A carrier-inventory grant of one zeroed, private 4 KiB frame. The owner
/// authenticates its shape before writing bytes or publishing a user leaf.
#[derive(Clone, Copy)]
pub struct InitialDataGrant {
    pub frame: FrameGpa,
    pub backing: EditBacking,
}

/// The carrier supplies physical custody; the guest owns its page tables.
/// The source retains every granted frame until the complete unpublished MM
/// either publishes or aborts. On error the caller aborts all grants as one
/// inventory transaction; it must never expose a partially built root.
///
/// The editor keeps no record per page (#3204). Its data grants must form
/// one ascending run of consecutive frames, which the editor checks as it
/// takes them, so no two leaves alias a frame and no table lies in the run;
/// its descriptor publications go straight back to the source.
pub trait InitialFrameSource {
    fn take_zeroed_table(&mut self) -> Option<RootGpa>;
    /// The next data grant: the frame after the previous one.
    fn take_zeroed_data(&mut self) -> Option<InitialDataGrant>;
    /// Keep the editor's publication for the data grant it just mapped, in
    /// grant order. False refuses the build.
    fn record_publication(&mut self, publication: GuestMmuPublication) -> bool;
    fn copy_guest_data(
        &mut self,
        grant: InitialDataGrant,
        offset: u16,
        source: FrameGpa,
        len: u16,
    ) -> bool;
    fn write_data(&mut self, grant: InitialDataGrant, offset: u16, bytes: &[u8]) -> bool;
}

/// The frames one image costs the editor: `tables` page-table pages (the
/// root, one table per new 512 GiB, 1 GiB and 2 MiB prefix the image and
/// its stack touch, and the private COW copy branch) and `data` zeroed
/// leaf frames (every page of every row and of the stack). An exec
/// successor reserves exactly this before the arm, so the build that runs
/// after it never meets an empty source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImageFrameDemand {
    pub tables: usize,
    pub data: usize,
}

/// The editor's exact demand for `rows` and `stack`; `None` when a count
/// overflows. The rows are assumed valid (`validate_image_rows`).
pub fn image_frame_demand(rows: &[ImageRow], stack: ImageStack) -> Option<ImageFrameDemand> {
    // The editor's own walk: one table per new prefix at the page that
    // first uses it (`install_initial_image`), so the prefixes are counted
    // over the same pages it maps.
    let floor = stack.top.raw().checked_sub(stack.size.raw())?;
    let spans = rows
        .iter()
        .map(|row| (row.start.raw(), row.len.raw()))
        .chain(core::iter::once((floor, stack.size.raw())));
    let mut prefixes = [BTreeSet::new(), BTreeSet::new(), BTreeSet::new()];
    let mut data = 0usize;
    for (start, len) in spans {
        let end = start.checked_add(len)?;
        for va in (start..end).step_by(PAGE as usize) {
            data = data.checked_add(1)?;
            for (prefixes, shift) in prefixes.iter_mut().zip([39, 30, 21]) {
                prefixes.insert(va >> shift);
            }
        }
    }
    let tables = prefixes
        .iter()
        .map(BTreeSet::len)
        .try_fold(1usize, usize::checked_add)?
        .checked_add(carrick_mmu_core::x86::copy_window::COW_COPY_TABLE_PAGES)?;
    Some(ImageFrameDemand { tables, data })
}

/// One completed but still unpublished address space. The caller consumes all
/// descriptor publications (recorded with its frame source, one per data
/// grant) under its closed-MM editor before opening the task.
pub struct InitialMmImage {
    pub address: AddressContext<RootGpa>,
    pub context: ParkedContextWords,
    pub stack_pointer: u64,
    /// First byte beyond the highest ELF PT_LOAD page; Linux brk begins here.
    pub initial_break: UserVa,
    /// The publications the source recorded, one per data grant.
    pub publication_count: usize,
}

/// The data frames one image takes: one ascending run of consecutive
/// frames, from the first grant on. A frame inside the run is never a
/// table, and none repeats, so the editor checks both with no per-page
/// record.
struct DataRun {
    first: u64,
    taken: u64,
    pages: u64,
}

impl DataRun {
    fn contains(&self, frame: u64) -> bool {
        frame
            .checked_sub(self.first)
            .is_some_and(|offset| offset / PAGE < self.pages)
    }
}

/// The tables one image has taken. Tables come one per new 512 GiB,
/// 1 GiB or 2 MiB prefix, so this list is bounded by the image's tables,
/// never its pages; it is reserved once, before the walk.
struct TakenTables {
    frames: Vec<u64>,
}

impl TakenTables {
    fn with_capacity(tables: usize) -> Result<Self, InitialMmError> {
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(tables)
            .map_err(|_| InitialMmError::HeapExhausted)?;
        Ok(Self { frames })
    }

    /// Admit `table` if it is a fresh page no other frame of this image
    /// names; the list never grows past its reservation.
    fn admit(&mut self, table: RootGpa, run: Option<&DataRun>) -> Result<(), InitialMmError> {
        let frame = table.address().raw();
        if !valid_page(table.address())
            || self.frames.contains(&frame)
            || run.is_some_and(|run| run.contains(frame))
            || self.frames.len() == self.frames.capacity()
        {
            return Err(InitialMmError::FrameUnavailable);
        }
        self.frames.push(frame);
        Ok(())
    }
}

fn valid_page(frame: FrameGpa) -> bool {
    frame.raw() != 0 && frame.raw() & (PAGE - 1) == 0 && frame.raw() < (1 << 52)
}

/// What the shared row validator leaves to this owner: the staged file bytes
/// must name real physical memory, the stack bytes must fit their row, and
/// every leaf is a user leaf.
fn owner_checked(region: &MappedRegion<'_>) -> bool {
    region
        .initialized_offset
        .checked_add(region.contents.len())
        .is_some_and(|initialized_end| initialized_end <= region.len)
        && !matches!(region.contents, RegionContents::Guest(source) if source.start.raw() == 0
            || source.start.raw().checked_add(source.len.raw()).is_none_or(|end| end > (1 << 52)))
        && region.perms.user
}

/// Build a fresh x86 address space under the closed exact-MM editor.
///
/// # Safety
/// The caller owns an unpublished MM with `mm_key`/`generation`, authenticates
/// the live `source_root`, and excludes every other descriptor writer to the
/// supplied zeroed frame grants. The carrier retains the supervisor direct
/// window and all grants through publication or complete abort. On error it
/// must discard the uninstalled root and all its grants together.
pub unsafe fn install_initial_image<W: LiveDescriptorWords + ?Sized, S: InitialFrameSource>(
    words: &W,
    source: &mut S,
    source_root: RootGpa,
    mm_key: NonZeroU64,
    generation: NonZeroU64,
    image: &InitialImageSpec<'_>,
) -> Result<InitialMmImage, InitialMmError> {
    if let Some(vdso) = image.stack.vdso {
        let [.., data, code] = image.regions else {
            return Err(InitialMmError::InvalidRange);
        };
        if code.start != vdso
            || ![(data, false), (code, true)]
                .into_iter()
                .all(|(row, executable)| {
                    row.len.raw() == PAGE
                        && row.initialized_offset.raw() == 0
                        && row.initialized.len.raw() != 0
                        && row.perms.readable
                        && !row.perms.writable
                        && row.perms.executable == executable
                })
        {
            return Err(InitialMmError::InvalidRange);
        }
    }
    let stack = build_initial_stack(&image.stack)?;
    let rows: Vec<ImageRow> = image
        .regions
        .iter()
        .map(|region| ImageRow {
            start: region.start,
            len: region.len,
            initialized_offset: region.initialized_offset,
            initialized_len: region.initialized.len,
            readable: region.perms.readable,
            writable: region.perms.writable,
            executable: region.perms.executable,
        })
        .collect();
    // Boot and exec share the row checks; the editor refuses any of them
    // as one range refusal.
    let validated = validate_image_rows(
        &rows,
        image.executable_region_count,
        image.entry,
        ImageStack {
            top: UserVa::new(image.stack.stack_top),
            size: GuestLen::new(image.stack.stack_size),
        },
        ImageGeometry::X86_64,
    )
    .map_err(|_| InitialMmError::InvalidRange)?;
    let stack_floor = image.stack.stack_top - image.stack.stack_size;
    let stack_region = MappedRegion {
        start: stack_floor,
        len: image.stack.stack_size,
        initialized_offset: stack.base - stack_floor,
        contents: RegionContents::Stack(&stack.bytes),
        perms: EditPermissions {
            readable: true,
            writable: true,
            executable: false,
            user: true,
        },
    };
    let mut spans: Vec<MappedRegion<'_>> = image
        .regions
        .iter()
        .map(|region| MappedRegion {
            start: region.start.raw(),
            len: region.len.raw(),
            initialized_offset: region.initialized_offset.raw(),
            contents: RegionContents::Guest(region.initialized),
            perms: region.perms,
        })
        .collect();
    spans.push(stack_region);
    if !spans.iter().all(owner_checked) {
        return Err(InitialMmError::InvalidRange);
    }
    spans.sort_by_key(|region| region.start);
    let initial_break = validated.initial_break;
    // The walk's bounded state: the data run's length, and room for every
    // table it can take (one per prefix each span reaches, over-counting a
    // prefix two spans share), the root, the copy branch and the source.
    let mut data_pages = 0u64;
    let mut table_bound = 2 + carrick_mmu_core::x86::copy_window::COW_COPY_TABLE_PAGES;
    for region in &spans {
        let last = region
            .start
            .checked_add(region.len)
            .and_then(|end| end.checked_sub(1))
            .ok_or(InitialMmError::InvalidRange)?;
        data_pages = data_pages
            .checked_add(region.len.div_ceil(PAGE))
            .ok_or(InitialMmError::InvalidRange)?;
        for shift in [39, 30, 21] {
            table_bound = table_bound
                .checked_add(((last >> shift) - (region.start >> shift) + 1) as usize)
                .ok_or(InitialMmError::InvalidRange)?;
        }
    }
    let mut tables_taken = TakenTables::with_capacity(table_bound)?;
    tables_taken.admit(source_root, None)?;
    let root = source
        .take_zeroed_table()
        .ok_or(InitialMmError::FrameUnavailable)?;
    tables_taken.admit(root, None)?;
    // Inherit shared supervisor branches only. The fresh MM must never
    // borrow another MM's temporary copy tables; its lower half is zero.
    // Shared PML4 entries are fixed at boot: every root (each MM's, and
    // the carrier maintenance root built by KVM `install_fork_stock`)
    // holds a by-value copy, so a shared entry added after boot would have
    // to update every copy; `install_maintenance_root` refuses a stale one.
    for index in 256..512_u64 {
        if !<carrick_mmu_core::x86::owner_mmu::X86Mmu as
            carrick_mmu_core::owner_mmu::OwnerForkMmu>::is_shared_root_entry(index as usize) {
            continue;
        }
        let word = words
            .load(source_root.address().raw() + index * 8)
            .map_err(|_| InitialMmError::DescriptorRefused)?;
        if word != 0 && (word & PRESENT == 0 || word & USER != 0 || word & (1 << 7) != 0) {
            return Err(InitialMmError::DescriptorRefused);
        }
        words
            .store_unlinked(root.address().raw() + index * 8, word)
            .map_err(|_| InitialMmError::DescriptorRefused)?;
    }
    // The lower half starts empty and this owner installs only 4 KiB
    // leaves. Each new VA prefix therefore needs exactly one table. Acquire
    // those tables at the page that first uses them, rather than lending the
    // entire image's stock to a single bounded descriptor transaction. The
    // spans are sorted and disjoint, so the walk's addresses ascend and a
    // prefix is new exactly when it differs from the last one at its level.
    let mut prefixes: [Option<u64>; 3] = [None; 3];
    let mut previous: Option<u64> = None;
    let mut run: Option<DataRun> = None;
    let mut published = 0usize;
    for region in spans {
        let end = region.start + region.len;
        let initialized_start = region.start + region.initialized_offset;
        let initialized_end = initialized_start + region.contents.len();
        for va in (region.start..end).step_by(PAGE as usize) {
            if previous.is_some_and(|previous| va <= previous) {
                return Err(InitialMmError::InvalidRange);
            }
            previous = Some(va);
            let grant = source
                .take_zeroed_data()
                .ok_or(InitialMmError::FrameUnavailable)?;
            let frame = grant.frame.raw();
            if !valid_page(grant.frame) {
                return Err(InitialMmError::FrameUnavailable);
            }
            match &mut run {
                None => {
                    let first = DataRun {
                        first: frame,
                        taken: 1,
                        pages: data_pages,
                    };
                    if data_pages
                        .checked_mul(PAGE)
                        .and_then(|len| frame.checked_add(len))
                        .is_none_or(|end| end > 1 << 52)
                        || tables_taken
                            .frames
                            .iter()
                            .any(|&table| first.contains(table))
                    {
                        return Err(InitialMmError::FrameUnavailable);
                    }
                    run = Some(first);
                }
                Some(run) => {
                    if run.taken >= run.pages || frame != run.first + run.taken * PAGE {
                        return Err(InitialMmError::FrameUnavailable);
                    }
                    run.taken += 1;
                }
            }
            let copy_start = va.max(initialized_start);
            let copy_end = (va + PAGE).min(initialized_end);
            if copy_start < copy_end {
                let offset = (copy_start - va) as u16;
                let from = copy_start - initialized_start;
                let len = (copy_end - copy_start) as u16;
                let copied = match region.contents {
                    RegionContents::Guest(staged) => source.copy_guest_data(
                        grant,
                        offset,
                        FrameGpa::new(staged.start.raw() + from),
                        len,
                    ),
                    RegionContents::Stack(bytes) => source.write_data(
                        grant,
                        offset,
                        &bytes[from as usize..from as usize + usize::from(len)],
                    ),
                };
                if !copied {
                    return Err(InitialMmError::FrameUnavailable);
                }
            }
            // SAFETY: the caller's closed-MM edit right and exact root remain
            // held across the complete unpublished image transaction.
            let owner = unsafe { EditOwner::issue(root, mm_key, generation) };
            let range = UserRange::checked(UserVa::new(va), GuestLen::new(PAGE))
                .ok_or(InitialMmError::InvalidRange)?;
            let mut new_tables = [root; 3];
            let mut linked = 0;
            for (last, shift) in prefixes.iter_mut().zip([39, 30, 21]) {
                if *last != Some(va >> shift) {
                    *last = Some(va >> shift);
                    let table = source
                        .take_zeroed_table()
                        .ok_or(InitialMmError::FrameUnavailable)?;
                    tables_taken.admit(table, run.as_ref())?;
                    new_tables[linked] = table;
                    linked += 1;
                }
            }
            let tables = &new_tables[..linked];
            let intent = EditIntent::checked(
                owner,
                range,
                EditOperation::Prepare {
                    output: grant.frame,
                    permissions: region.perms,
                    resident: range,
                    backing: grant.backing,
                },
                tables,
            )
            .ok_or(InitialMmError::InvalidRange)?;
            let txn = DescriptorTxn::from_intent(&intent)
                .map_err(|_| InitialMmError::DescriptorRefused)?;
            let receipt = execute_descriptor_txn(words, &txn, root, &mut InlineJournal::new());
            let DescriptorOutcome::Applied { tables_linked, .. } = receipt.outcome else {
                return Err(InitialMmError::DescriptorRefused);
            };
            let publication = GuestMmuPublication::from_x86_receipt(&txn, &receipt)
                .ok_or(InitialMmError::PublicationRefused)?;
            if tables_linked != tables.len() {
                return Err(InitialMmError::DescriptorRefused);
            }
            if !source.record_publication(publication) {
                return Err(InitialMmError::PublicationRefused);
            }
            published += 1;
        }
    }
    if run.as_ref().is_none_or(|run| run.taken != run.pages) {
        return Err(InitialMmError::FrameUnavailable);
    }
    let mut copy_tables = [root; carrick_mmu_core::x86::copy_window::COW_COPY_TABLE_PAGES];
    for table in &mut copy_tables {
        *table = source
            .take_zeroed_table()
            .ok_or(InitialMmError::FrameUnavailable)?;
        tables_taken.admit(*table, run.as_ref())?;
    }
    carrick_mmu_core::x86::copy_window::provision_cow_copy_window(words, root, copy_tables)
        .map_err(|outcome| match outcome {
            DescriptorOutcome::Indeterminate(_) => InitialMmError::DescriptorIndeterminate,
            _ => InitialMmError::DescriptorRefused,
        })?;
    let address = AddressContext {
        root,
        mm: MmGeneration::new(mm_key),
        generation: ContextGeneration::new(generation),
    };
    #[cfg(target_os = "none")]
    super::x86::mmu::register_shared_supervisor_tables(words, source_root)
        .map_err(|_| InitialMmError::DescriptorRefused)?;
    Ok(InitialMmImage {
        address,
        context: ParkedContextWords::user_entry(address, image.entry.raw(), stack.rsp),
        stack_pointer: stack.rsp,
        initial_break,
        publication_count: published,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use carrick_mmu_core::descriptor_refusal::DescriptorRefusal;
    use carrick_mmu_core::x86::descriptor_txn::{Access, translate_leaf};
    use std::{boxed::Box, collections::BTreeMap, sync::Mutex};

    pub(crate) struct TestWords(Mutex<BTreeMap<u64, u64>>);
    impl TestWords {
        pub(crate) fn new() -> Self {
            let mut words = BTreeMap::new();
            words.insert(0x60_0000 + 511 * 8, 0x20_0003);
            Self(Mutex::new(words))
        }
    }
    impl LiveDescriptorWords for TestWords {
        fn load(&self, pa: u64) -> Result<u64, DescriptorRefusal> {
            Ok(*self.0.lock().unwrap().get(&pa).unwrap_or(&0))
        }
        fn compare_exchange(
            &self,
            pa: u64,
            before: u64,
            after: u64,
        ) -> Result<bool, DescriptorRefusal> {
            let mut words = self.0.lock().unwrap();
            if *words.get(&pa).unwrap_or(&0) != before {
                return Ok(false);
            }
            words.insert(pa, after);
            Ok(true)
        }
        fn store_unlinked(&self, pa: u64, value: u64) -> Result<(), DescriptorRefusal> {
            let mut words = self.0.lock().unwrap();
            if *words.get(&pa).unwrap_or(&0) != 0 {
                return Err(DescriptorRefusal::Contended);
            }
            words.insert(pa, value);
            Ok(())
        }
        fn publish_barrier(&self) {}
        fn invalidate_range(&self, _: u64, _: u64) {}
    }

    struct TestFrames {
        next_table: u64,
        /// Reserved stock pages, taken in order before `next_table`.
        table_stock: Vec<u64>,
        taken_tables: Vec<u64>,
        next_data: u64,
        data: BTreeMap<u64, Box<[u8; 4096]>>,
        staged: BTreeMap<u64, Vec<u8>>,
        publications: Vec<GuestMmuPublication>,
        /// Data frames handed out in this order before `next_data`.
        data_order: Vec<u64>,
    }
    impl TestFrames {
        fn new() -> Self {
            Self {
                next_table: 0x80_0000,
                table_stock: Vec::new(),
                taken_tables: Vec::new(),
                next_data: 0x90_0000,
                data: BTreeMap::new(),
                staged: BTreeMap::new(),
                publications: Vec::new(),
                data_order: Vec::new(),
            }
        }
        fn data_at(&self, pa: u64) -> &[u8; 4096] {
            self.data.get(&pa).unwrap()
        }
    }
    impl InitialFrameSource for TestFrames {
        fn take_zeroed_table(&mut self) -> Option<RootGpa> {
            let address = if self.table_stock.is_empty() {
                let address = self.next_table;
                self.next_table += PAGE;
                address
            } else {
                self.table_stock.remove(0)
            };
            self.taken_tables.push(address);
            RootGpa::page_aligned(FrameGpa::new(address))
        }
        fn take_zeroed_data(&mut self) -> Option<InitialDataGrant> {
            let address = if self.data_order.is_empty() {
                let address = self.next_data;
                self.next_data += PAGE;
                address
            } else {
                self.data_order.remove(0)
            };
            self.data.insert(address, Box::new([0; 4096]));
            let identity = NonZeroU64::new(address)?;
            Some(InitialDataGrant {
                frame: FrameGpa::new(address),
                backing: EditBacking {
                    frame_id: identity,
                    mapping_id: identity,
                    owner_generation: NonZeroU64::MIN,
                    inventory_revision: NonZeroU64::MIN,
                },
            })
        }
        fn copy_guest_data(
            &mut self,
            grant: InitialDataGrant,
            offset: u16,
            source: FrameGpa,
            len: u16,
        ) -> bool {
            let Some((&base, staged)) = self.staged.range(..=source.raw()).next_back() else {
                return false;
            };
            let from = (source.raw() - base) as usize;
            let Some(bytes) = staged.get(from..from + usize::from(len)) else {
                return false;
            };
            let Some(target) = self.data.get_mut(&grant.frame.raw()) else {
                return false;
            };
            let offset = usize::from(offset);
            let Some(target) = target.get_mut(offset..offset + usize::from(len)) else {
                return false;
            };
            target.copy_from_slice(bytes);
            true
        }
        fn record_publication(&mut self, publication: GuestMmuPublication) -> bool {
            self.publications.push(publication);
            true
        }
        fn write_data(&mut self, grant: InitialDataGrant, offset: u16, bytes: &[u8]) -> bool {
            let Some(page) = self.data.get_mut(&grant.frame.raw()) else {
                return false;
            };
            let start = usize::from(offset);
            let Some(target) = page.get_mut(start..start + bytes.len()) else {
                return false;
            };
            target.copy_from_slice(bytes);
            true
        }
    }

    fn static_successor(text: u64) -> [InitialImageRegion; 2] {
        let perms = |writable, executable| EditPermissions {
            readable: true,
            writable,
            executable,
            user: true,
        };
        [
            InitialImageRegion {
                start: UserVa::new(text),
                len: GuestLen::new(PAGE),
                initialized_offset: GuestLen::new(0),
                initialized: InitialSourceRange {
                    start: FrameGpa::new(0x10_000),
                    len: GuestLen::new(12),
                },
                perms: perms(false, true),
            },
            InitialImageRegion {
                start: UserVa::new(0x40_2000),
                len: GuestLen::new(PAGE),
                initialized_offset: GuestLen::new(0),
                initialized: InitialSourceRange {
                    start: FrameGpa::new(0x11_000),
                    len: GuestLen::new(3),
                },
                perms: perms(true, false),
            },
        ]
    }

    fn successor_stack() -> InitialStackSpec<'static> {
        InitialStackSpec {
            entry: 0x40_0000,
            interpreter_base: 0,
            phdr: 0x40_0040,
            phent: 56,
            phnum: 1,
            argv: &[b"/successor"],
            envp: &[],
            random: [0x11; 16],
            stack_top: 0x7fff_0000,
            stack_size: 0x4000,
            vdso: None,
        }
    }

    /// The exec successor is the boot editor run over reserved fork-stock
    /// table frames, which need not be one contiguous run, with the
    /// predecessor's live root (not the bootstrap root) as the source of the
    /// shared supervisor entries.
    #[test]
    fn successor_editor_builds_over_multi_run_stock_tables_from_the_predecessor_root() {
        let words = TestWords::new();
        let predecessor = RootGpa::page_aligned(FrameGpa::new(0x70_0000)).unwrap();
        words
            .store_unlinked(predecessor.address().raw() + 511 * 8, 0x20_0003)
            .unwrap();
        carrick_mmu_core::x86::copy_window::provision_cow_copy_window(
            &words,
            predecessor,
            [0x71_0000, 0x71_1000, 0x71_2000]
                .map(|pa| RootGpa::page_aligned(FrameGpa::new(pa)).unwrap()),
        )
        .unwrap();
        let mut frames = TestFrames::new();
        // Two runs: neither alone holds the successor's nine tables.
        frames.table_stock = (0..3)
            .map(|page| 0xa0_0000 + page * PAGE)
            .chain((0..8).map(|page| 0xc0_0000 + page * PAGE))
            .collect();
        frames.next_table = 0;
        frames
            .staged
            .insert(0x10_000, b"\xb8\xe7\0\0\0\xbf\x07\0\0\0\x0f\x05".to_vec());
        frames.staged.insert(0x11_000, b"ok\n".to_vec());
        let regions = static_successor(0x40_0000);
        // SAFETY: this isolated fixture owns the predecessor root and every
        // stock table and data frame until the unpublished image is read.
        let loaded = unsafe {
            install_initial_image(
                &words,
                &mut frames,
                predecessor,
                NonZeroU64::new(91).unwrap(),
                NonZeroU64::MIN,
                &InitialImageSpec {
                    regions: &regions,
                    executable_region_count: 2,
                    entry: UserVa::new(0x40_0000),
                    stack: successor_stack(),
                },
            )
        }
        .unwrap();
        assert_eq!(loaded.address.root.address().raw(), 0xa0_0000);
        assert!(
            frames
                .taken_tables
                .iter()
                .all(|table| (0xa0_0000..0xa0_3000).contains(table)
                    || (0xc0_0000..0xc0_8000).contains(table)),
            "every successor table is a reserved stock frame"
        );
        let taken: Vec<FrameGpa> = frames
            .taken_tables
            .iter()
            .map(|pa| FrameGpa::new(*pa))
            .collect();
        let runs = carrick_core_abi::successor_image::frame_runs(&taken, PAGE).unwrap();
        assert_eq!(runs.len(), 2, "the build spans both stock runs");
        assert_eq!(
            words.load(loaded.address.root.address().raw() + 511 * 8),
            Ok(0x20_0003),
            "the shared supervisor entry is the predecessor's"
        );
        let leaf = translate_leaf(
            &words,
            loaded.address.root,
            UserVa::new(0x40_0000),
            Access::Execute,
            true,
        )
        .unwrap();
        assert_eq!(
            frames.data_at(leaf.output.raw())[..12],
            frames.staged[&0x10_000][..]
        );
        assert_eq!(loaded.initial_break.raw(), 0x40_3000);
    }

    /// The demand the host reserves before an exec's arm is exactly what the
    /// editor takes: every table and data frame, and one table fewer is
    /// refused. Layouts cover one 2 MiB table, rows across 2 MiB and 1 GiB
    /// prefixes, and an interpreter in its own 512 GiB prefix.
    #[test]
    fn image_frame_demand_is_exactly_what_the_editor_takes() {
        let layouts: [&[u64]; 4] = [
            &[0x40_0000, 0x40_2000],
            &[0x40_0000, 0x40_2000, 0x60_0000, 0x6000_0000],
            &[0x40_0000, 0x40_2000, 0x8c_0000_0000],
            &[0x40_0000, 0x40_2000, 0x7ffe_0000],
        ];
        for starts in layouts {
            let template = static_successor(0x40_0000);
            let regions: Vec<InitialImageRegion> = starts
                .iter()
                .enumerate()
                .map(|(index, start)| {
                    let base = &template[index.min(1)];
                    InitialImageRegion {
                        start: UserVa::new(*start),
                        len: base.len,
                        initialized_offset: base.initialized_offset,
                        initialized: base.initialized,
                        perms: base.perms,
                    }
                })
                .collect();
            let rows: Vec<ImageRow> = regions
                .iter()
                .map(|region| ImageRow {
                    start: region.start,
                    len: region.len,
                    initialized_offset: region.initialized_offset,
                    initialized_len: region.initialized.len,
                    readable: region.perms.readable,
                    writable: region.perms.writable,
                    executable: region.perms.executable,
                })
                .collect();
            let stack = successor_stack();
            let demand = image_frame_demand(
                &rows,
                ImageStack {
                    top: UserVa::new(stack.stack_top),
                    size: GuestLen::new(stack.stack_size),
                },
            )
            .unwrap();
            let build = |tables: usize| {
                let words = TestWords::new();
                let source = RootGpa::page_aligned(FrameGpa::new(0x60_0000)).unwrap();
                carrick_mmu_core::x86::copy_window::provision_cow_copy_window(
                    &words,
                    source,
                    [0x61_0000, 0x61_1000, 0x61_2000]
                        .map(|pa| RootGpa::page_aligned(FrameGpa::new(pa)).unwrap()),
                )
                .unwrap();
                let mut frames = TestFrames::new();
                frames.table_stock = (0..tables as u64).map(|n| 0xa0_0000 + n * PAGE).collect();
                frames.next_table = 0;
                frames
                    .staged
                    .insert(0x10_000, b"\xb8\xe7\0\0\0\xbf\x07\0\0\0\x0f\x05".to_vec());
                frames.staged.insert(0x11_000, b"ok\n".to_vec());
                // SAFETY: isolated fixture owning every frame it hands out.
                let loaded = unsafe {
                    install_initial_image(
                        &words,
                        &mut frames,
                        source,
                        NonZeroU64::new(93).unwrap(),
                        NonZeroU64::MIN,
                        &InitialImageSpec {
                            regions: &regions,
                            executable_region_count: regions.len(),
                            entry: UserVa::new(0x40_0000),
                            stack: successor_stack(),
                        },
                    )
                };
                (
                    loaded.map(|_| ()),
                    frames.taken_tables.len(),
                    frames.data.len(),
                )
            };
            let (built, tables, data) = build(demand.tables);
            assert_eq!(built, Ok(()), "{starts:#x?}");
            assert_eq!((tables, data), (demand.tables, demand.data), "{starts:#x?}");
            let (short, _, _) = build(demand.tables - 1);
            assert_eq!(short, Err(InitialMmError::FrameUnavailable), "{starts:#x?}");
        }
    }

    /// The editor refuses through the shared row validator, before it takes a
    /// single frame, so a refused successor leaves the stock untouched.
    #[test]
    fn editor_refuses_an_overlapping_successor_before_taking_a_frame() {
        let words = TestWords::new();
        let mut frames = TestFrames::new();
        let mut regions = static_successor(0x40_0000);
        regions[1].start = UserVa::new(0x40_0000);
        let source_root = RootGpa::page_aligned(FrameGpa::new(0x60_0000)).unwrap();
        // SAFETY: isolated fixture; the refusal precedes any descriptor edit.
        let refused = unsafe {
            install_initial_image(
                &words,
                &mut frames,
                source_root,
                NonZeroU64::new(92).unwrap(),
                NonZeroU64::MIN,
                &InitialImageSpec {
                    regions: &regions,
                    executable_region_count: 2,
                    entry: UserVa::new(0x40_0000),
                    stack: successor_stack(),
                },
            )
        };
        assert!(matches!(refused, Err(InitialMmError::InvalidRange)));
        assert!(frames.taken_tables.is_empty());
        assert!(frames.data.is_empty());
    }

    #[test]
    fn fresh_owner_maps_static_text_data_and_stack_with_publications() {
        check_fresh_owner(false, 0);
    }

    #[test]
    fn fresh_owner_enters_interpreter_but_break_and_auxv_belong_to_executable() {
        check_fresh_owner(true, 0);
    }

    #[test]
    fn fresh_owner_allocates_sparse_tables_on_demand() {
        for extra in [3, 6, 9] {
            check_fresh_owner(false, extra);
        }
    }

    fn check_fresh_owner(interpreted: bool, extra: u64) {
        use carrick_guest_arch::EditPermissions;
        let mut regions = image_alloc::vec![
            InitialImageRegion {
                start: UserVa::new(0x400000),
                len: GuestLen::new(0x1000),
                initialized_offset: GuestLen::new(0),
                initialized: InitialSourceRange {
                    start: FrameGpa::new(0x10_000),
                    len: GuestLen::new(12),
                },
                perms: EditPermissions {
                    readable: true,
                    writable: false,
                    executable: true,
                    user: true,
                },
            },
            InitialImageRegion {
                start: UserVa::new(0x402000),
                len: GuestLen::new(0x1000),
                initialized_offset: GuestLen::new(0),
                initialized: InitialSourceRange {
                    start: FrameGpa::new(0x11_000),
                    len: GuestLen::new(3),
                },
                perms: EditPermissions {
                    readable: true,
                    writable: true,
                    executable: false,
                    user: true,
                },
            },
        ];
        for index in 0..extra {
            regions.push(InitialImageRegion {
                start: UserVa::new(0x200_0000 + index * 0x20_0000),
                len: GuestLen::new(PAGE),
                initialized_offset: GuestLen::new(0),
                initialized: InitialSourceRange {
                    start: FrameGpa::new(0x11_000),
                    len: GuestLen::new(0),
                },
                perms: regions[1].perms,
            });
        }
        let expected_break = regions.last().unwrap().start.raw() + PAGE;
        let interpreter_base = if interpreted { 0x8c_0000_0000 } else { 0 };
        if interpreted {
            regions.push(InitialImageRegion {
                start: UserVa::new(interpreter_base),
                len: GuestLen::new(PAGE),
                initialized_offset: GuestLen::new(0),
                initialized: InitialSourceRange {
                    start: FrameGpa::new(0x10_000),
                    len: GuestLen::new(12),
                },
                perms: regions[0].perms,
            });
        }
        let entry = if interpreted {
            interpreter_base
        } else {
            0x400000
        };
        let stack = InitialStackSpec {
            entry: 0x400000,
            interpreter_base,
            phdr: 0x400040,
            phent: 56,
            phnum: 1,
            argv: &[b"/tiny"],
            envp: &[],
            random: [0x5a; 16],
            stack_top: 0x7fff_0000,
            stack_size: 0x4000,
            vdso: None,
        };
        let words = TestWords::new();
        let mut frames = TestFrames::new();
        frames
            .staged
            .insert(0x10_000, b"\xb8\xe7\0\0\0\xbf\x07\0\0\0\x0f\x05".to_vec());
        frames.staged.insert(0x11_000, b"hi\n".to_vec());
        let auxv = build_initial_stack(&stack).unwrap().auxv;
        for pair in [(7, interpreter_base), (9, 0x400000), (3, 0x400040), (5, 1)] {
            assert!(auxv.contains(&pair));
        }
        let image = InitialImageSpec {
            regions: &regions,
            executable_region_count: 2 + extra as usize,
            entry: UserVa::new(entry),
            stack,
        };
        let source_root = RootGpa::page_aligned(FrameGpa::new(0x60_0000)).unwrap();
        let source_copy_tables = [0x61_0000, 0x61_1000, 0x61_2000]
            .map(|pa| RootGpa::page_aligned(FrameGpa::new(pa)).unwrap());
        carrick_mmu_core::x86::copy_window::provision_cow_copy_window(
            &words,
            source_root,
            source_copy_tables,
        )
        .unwrap();
        // SAFETY: this isolated fixture owns its source root and every fresh
        // table/data frame until the unpublished image is inspected.
        let loaded = unsafe {
            install_initial_image(
                &words,
                &mut frames,
                source_root,
                core::num::NonZeroU64::new(77).unwrap(),
                core::num::NonZeroU64::MIN,
                &image,
            )
        }
        .unwrap();
        let stack_floor = image.stack.stack_top - image.stack.stack_size;
        let lower_stack = translate_leaf(
            &words,
            loaded.address.root,
            UserVa::new(stack_floor),
            Access::Write,
            true,
        )
        .expect("the configured bootstrap stack must be backed before interpreter entry");
        assert!(
            frames
                .data_at(lower_stack.output.raw())
                .iter()
                .all(|byte| *byte == 0)
        );
        let child_copy_tables =
            carrick_mmu_core::x86::copy_window::cow_copy_table_frames(&words, loaded.address.root)
                .unwrap();
        for (child, source) in child_copy_tables.iter().zip(source_copy_tables) {
            assert_ne!(
                *child, source,
                "initial MM must own its private supervisor branch"
            );
        }
        let stack_leaf = translate_leaf(
            &words,
            loaded.address.root,
            UserVa::new(loaded.stack_pointer),
            Access::Write,
            true,
        )
        .unwrap();
        assert_ne!(
            stack_leaf.descriptor & carrick_mmu_core::x86::descriptor_txn::PRIVATE,
            0,
            "the initial anonymous stack needs owner-private COW custody"
        );
        let data_leaf = translate_leaf(
            &words,
            loaded.address.root,
            UserVa::new(0x402000),
            Access::Write,
            true,
        )
        .unwrap();
        assert_ne!(
            data_leaf.descriptor & carrick_mmu_core::x86::descriptor_txn::PRIVATE,
            0,
            "initial ELF data is private Linux mapping custody too"
        );
        assert_eq!(
            loaded.publication_count,
            6 + usize::from(interpreted) + extra as usize
        );
        assert_eq!(loaded.initial_break.raw(), expected_break);
        assert_eq!(loaded.context.frame[15], entry);
        assert_eq!(loaded.context.frame[16], 0x23);
        assert_eq!(loaded.context.frame[17], 0x202);
        assert_eq!(loaded.context.frame[18], loaded.stack_pointer);
        assert_eq!(loaded.context.frame[19], 0x1b);
        assert!(loaded.context.authenticates(loaded.address));
        let leaf = translate_leaf(
            &words,
            loaded.address.root,
            UserVa::new(0x400000),
            Access::Execute,
            true,
        )
        .unwrap();
        assert_eq!(
            frames.data_at(leaf.output.raw())[..12],
            frames.staged[&0x10_000][..]
        );
        assert!(
            frames.data_at(leaf.output.raw())[12..]
                .iter()
                .all(|byte| *byte == 0)
        );
        assert!(
            translate_leaf(
                &words,
                loaded.address.root,
                UserVa::new(0x400000),
                Access::Write,
                true,
            )
            .is_err()
        );
        let data = translate_leaf(
            &words,
            loaded.address.root,
            UserVa::new(0x402000),
            Access::Write,
            true,
        )
        .unwrap();
        assert_eq!(&frames.data_at(data.output.raw())[..3], b"hi\n");
        assert!(
            frames.data_at(data.output.raw())[3..]
                .iter()
                .all(|byte| *byte == 0)
        );
        assert_eq!(
            frames.next_data,
            0x90_6000 + PAGE * (u64::from(interpreted) + extra),
            "one data grant per user page"
        );
        assert_eq!(
            frames.next_table,
            0x80_9000 + 3 * PAGE * u64::from(interpreted) + PAGE * extra,
            "one root, five user tables and three private copy tables"
        );
        assert_ne!(loaded.address.root.address().raw(), 0x60_0000);
    }

    #[test]
    fn guest_stack_has_sysv_order_and_exact_auxv_addresses() {
        let spec = InitialStackSpec {
            entry: 0x401000,
            interpreter_base: 0,
            phdr: 0x400040,
            phent: 56,
            phnum: 2,
            argv: &[b"/tiny", b"seven"],
            envp: &[b"MODE=test"],
            random: [0x5a; 16],
            stack_top: 0x7fff_0000,
            stack_size: 0x4000,
            vdso: None,
        };
        let stack = build_initial_stack(&spec).unwrap();
        let word = |va: u64| {
            let offset = (va - stack.base) as usize;
            u64::from_le_bytes(stack.bytes[offset..offset + 8].try_into().unwrap())
        };
        assert_eq!(stack.rsp & 15, 0);
        assert_eq!(word(stack.rsp), 2);
        assert_eq!(word(stack.rsp + 24), 0);
        assert_eq!(word(stack.rsp + 40), 0);
        for (address, expected) in [
            (word(stack.rsp + 8), b"/tiny\0".as_slice()),
            (word(stack.rsp + 16), b"seven\0".as_slice()),
            (word(stack.rsp + 32), b"MODE=test\0".as_slice()),
        ] {
            assert_eq!(
                &stack.bytes[(address - stack.base) as usize..][..expected.len()],
                expected
            );
        }
        let aux_start = stack.rsp + 48;
        for (index, &(tag, value)) in stack.auxv.iter().enumerate() {
            assert_eq!(word(aux_start + index as u64 * 16), tag);
            assert_eq!(word(aux_start + index as u64 * 16 + 8), value);
        }
        let random = stack.auxv.iter().find(|(tag, _)| *tag == 25).unwrap().1;
        assert_eq!(
            &stack.bytes[(random - stack.base) as usize..][..16],
            &[0x5a; 16]
        );
        assert_eq!(stack.auxv.last(), Some(&(0, 0)));
    }

    /// The editor's one build of `static_successor` and its stack over
    /// `frames`, from a fresh predecessor root.
    fn build_over(frames: &mut TestFrames) -> Result<InitialMmImage, InitialMmError> {
        let words = TestWords::new();
        let predecessor = RootGpa::page_aligned(FrameGpa::new(0x70_0000)).unwrap();
        words
            .store_unlinked(predecessor.address().raw() + 511 * 8, 0x20_0003)
            .unwrap();
        frames
            .staged
            .insert(0x10_000, b"\xb8\xe7\0\0\0\xbf\x07\0\0\0\x0f\x05".to_vec());
        frames.staged.insert(0x11_000, b"ok\n".to_vec());
        let regions = static_successor(0x40_0000);
        // SAFETY: this isolated fixture owns the predecessor root and every
        // table and data frame until the unpublished image is dropped.
        unsafe {
            install_initial_image(
                &words,
                frames,
                predecessor,
                NonZeroU64::new(91).unwrap(),
                NonZeroU64::MIN,
                &InitialImageSpec {
                    regions: &regions,
                    executable_region_count: 2,
                    entry: UserVa::new(0x40_0000),
                    stack: successor_stack(),
                },
            )
        }
    }

    /// #3204: with no per-frame set, the editor still refuses every alias
    /// the set refused: the data grants must be one ascending run of
    /// consecutive frames, and a table may neither repeat nor lie in it.
    /// The image takes 2 text/data pages and 4 stack pages.
    #[test]
    fn the_editor_refuses_aliased_or_gapped_frames_without_a_frame_set() {
        assert_eq!(
            build_over(&mut TestFrames::new()).map(|image| image.publication_count),
            Ok(6)
        );
        let refused = |frames: &mut TestFrames| build_over(frames).err();
        // A repeated data frame.
        let mut frames = TestFrames::new();
        frames.data_order = vec![0x90_0000, 0x90_0000];
        assert_eq!(refused(&mut frames), Some(InitialMmError::FrameUnavailable));
        // A gap in the data run.
        let mut frames = TestFrames::new();
        frames.data_order = vec![0x90_0000, 0x90_2000];
        assert_eq!(refused(&mut frames), Some(InitialMmError::FrameUnavailable));
        // A descending data frame.
        let mut frames = TestFrames::new();
        frames.data_order = vec![0x90_1000, 0x90_0000];
        assert_eq!(refused(&mut frames), Some(InitialMmError::FrameUnavailable));
        // A table taken twice.
        let mut frames = TestFrames::new();
        frames.table_stock = vec![0xa0_0000, 0xa0_1000, 0xa0_1000];
        assert_eq!(refused(&mut frames), Some(InitialMmError::FrameUnavailable));
        // A table inside the data run (the run's fourth frame).
        let mut frames = TestFrames::new();
        frames.table_stock = vec![0xa0_0000, 0x90_3000];
        assert_eq!(refused(&mut frames), Some(InitialMmError::FrameUnavailable));
        // A data run over the root taken before it.
        let mut frames = TestFrames::new();
        frames.table_stock = vec![0x90_1000];
        assert_eq!(refused(&mut frames), Some(InitialMmError::FrameUnavailable));
        // The predecessor root as a table.
        let mut frames = TestFrames::new();
        frames.table_stock = vec![0xa0_0000, 0x70_0000];
        assert_eq!(refused(&mut frames), Some(InitialMmError::FrameUnavailable));
    }
}
